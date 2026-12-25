from __future__ import annotations

import base64
import json
import shlex
import threading
import time
from dataclasses import dataclass
from typing import Any

import paramiko


class SSHCommandError(RuntimeError):
    pass


@dataclass
class SSHResult:
    rc: int
    stdout: str
    stderr: str


class SSHManager:
    """SSH runner with per-host connection reuse (one TCP/SSH connection per server)."""

    def __init__(self, timeout: int = 20, retries: int = 3):
        self.timeout = timeout
        self.retries = retries
        self._lock = threading.Lock()  # guards the dicts only, never held while connecting
        self._host_locks: dict[tuple[str, int, str], threading.Lock] = {}
        self._clients: dict[tuple[str, int, str], paramiko.SSHClient] = {}

    @staticmethod
    def _key(server: dict[str, Any]) -> tuple[str, int, str]:
        return (str(server["host"]), int(server.get("port", 22)), str(server.get("user", "root")))

    def _get_client(self, server: dict[str, Any], timeout: int | None) -> paramiko.SSHClient:
        key = self._key(server)
        # The command timeout must not become the connect timeout: a dead host would hang for minutes.
        connect_timeout = min(timeout or self.timeout, self.timeout)
        with self._lock:
            host_lock = self._host_locks.setdefault(key, threading.Lock())
        # One lock per host, so an unreachable server does not block the healthy ones.
        with host_lock:
            with self._lock:
                client = self._clients.get(key)
            if client is not None:
                tr = client.get_transport()
                if tr is not None and tr.is_active():
                    return client
                self._drop_client(server)
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    server["host"],
                    port=int(server.get("port", 22)),
                    username=server.get("user", "root"),
                    password=server.get("password", ""),
                    timeout=connect_timeout,
                    banner_timeout=connect_timeout,
                    auth_timeout=connect_timeout,
                    look_for_keys=False,
                    allow_agent=False,
                )
            except Exception:
                client.close()
                raise
            with self._lock:
                self._clients[key] = client
            return client

    def _drop_client(self, server: dict[str, Any]) -> None:
        key = self._key(server)
        with self._lock:
            client = self._clients.pop(key, None)
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for c in clients:
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass

    def run(self, server: dict[str, Any], script: str, timeout: int | None = None) -> SSHResult:
        """Run a script. Only connecting is retried: once the script was sent it may have run,
        and running a restart or an UPDATE a second time is worse than reporting the failure."""
        host = server["host"]
        last_exc: Exception | None = None
        attempts = max(1, self.retries)
        for attempt in range(attempts):
            sent = False
            try:
                client = self._get_client(server, timeout)
                chan = client.get_transport().open_session()
                chan.settimeout(timeout or 120)
                chan.exec_command("bash -s")
                sent = True
                payload = script if script.endswith("\n") else script + "\n"
                chan.sendall(payload.encode("utf-8"))
                chan.shutdown_write()
                out = bytearray()
                err = bytearray()
                deadline = time.time() + (timeout or 120)
                exited_at = 0.0
                while True:
                    if chan.recv_ready():
                        out += chan.recv(65536)
                    if chan.recv_stderr_ready():
                        err += chan.recv_stderr(65536)
                    if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                        # The exit status can overtake the last output: wait for EOF, but not forever
                        # (a background child may keep the channel open).
                        exited_at = exited_at or time.time()
                        if chan.eof_received or chan.closed or time.time() - exited_at > 2:
                            if not chan.recv_ready() and not chan.recv_stderr_ready():
                                break
                            continue
                    if time.time() > deadline:
                        chan.close()
                        raise TimeoutError(f"command timed out on {host}")
                    time.sleep(0.02)
                rc = chan.recv_exit_status()
                chan.close()
                return SSHResult(rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
            except paramiko.AuthenticationException as exc:
                # Repeating a wrong password only gets the bot banned by fail2ban.
                raise SSHCommandError(f"SSH login rejected by {host}: wrong user or password") from exc
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                self._drop_client(server)
                if sent:
                    raise SSHCommandError(f"SSH failed for {host} after the command was sent: {exc!r}") from exc
                if attempt + 1 < attempts:
                    time.sleep(0.5 + attempt)
        raise SSHCommandError(f"SSH failed for {host}: {last_exc!r}")

    def run_checked(self, server: dict[str, Any], script: str, timeout: int | None = None) -> str:
        res = self.run(server, script, timeout=timeout)
        if res.rc != 0:
            raise SSHCommandError(
                f"command failed on {server.get('alias', server['host'])} rc={res.rc}: {res.stderr.strip() or res.stdout.strip()}"
            )
        return res.stdout

    def run_python(self, server: dict[str, Any], script: str, timeout: int | None = None) -> str:
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        cmd = f"echo {b64} | base64 -d | python3 -"
        return self.run_checked(server, cmd, timeout=timeout)

    def run_python_json(self, server: dict[str, Any], script: str, timeout: int | None = None) -> Any:
        raw = self.run_python(server, script, timeout=timeout)
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SSHCommandError(f"remote probe returned invalid JSON: {exc}: {raw[:300]}") from exc

    def write_file(self, server: dict[str, Any], remote_path: str, content: bytes, mode: str = "600") -> None:
        b64 = base64.b64encode(content).decode("ascii")
        parent = remote_path.rsplit("/", 1)[0] if "/" in remote_path else "."
        script = (
            f"set -e\numask 077\nmkdir -p {shlex.quote(parent)}\n"
            f"echo {b64} | base64 -d > {shlex.quote(remote_path)}\nchmod {mode} {shlex.quote(remote_path)}\n"
        )
        self.run_checked(server, script)

    def read_file(self, server: dict[str, Any], remote_path: str) -> str:
        q = shlex.quote(remote_path)
        script = f"base64 -w0 {q} 2>/dev/null || base64 {q} | tr -d '\\n'"
        raw = self.run_checked(server, script).strip()
        return base64.b64decode(raw).decode("utf-8", "replace")
