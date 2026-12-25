from __future__ import annotations

import base64
import json
import shlex
import uuid
from typing import Any

from .ssh import SSHManager, SSHCommandError


def api_port_from_config(cfg: dict[str, Any]) -> int | None:
    for inb in cfg.get("inbounds", []) or []:
        tag = str(inb.get("tag", ""))
        proto = str(inb.get("protocol", ""))
        if tag == "API_INBOUND" or proto == "dokodemo-door":
            port = inb.get("port")
            if isinstance(port, int):
                return port
            if isinstance(port, str) and port.isdigit():
                return int(port)
    return None


def run_api(ssh: SSHManager, server: dict[str, Any], xray_bin: str, api_port: int, subcmd: str) -> str:
    if not xray_bin:
        raise SSHCommandError("xray binary path is unknown")
    cmd = f"{shlex.quote(xray_bin)} api {shlex.quote(subcmd)} --server=127.0.0.1:{int(api_port)}"
    return ssh.run_checked(server, cmd, timeout=30)


def _load_json(text: str) -> Any:
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Some xray versions prefix warnings; find first { or [
        idx_candidates = [i for i in (text.find("{"), text.find("[")) if i >= 0]
        if not idx_candidates:
            raise
        start = min(idx_candidates)
        return json.loads(text[start:])


def parse_lsi(text: str) -> list[dict[str, Any]]:
    """Return [{'tag': str, 'ports': [int,...]}] from `xray api lsi` output."""
    data = _load_json(text)
    inbounds = data.get("inbounds", []) if isinstance(data, dict) else data
    out: list[dict[str, Any]] = []
    for inb in inbounds or []:
        if not isinstance(inb, dict):
            continue
        tag = str(inb.get("tag", ""))
        ports: list[int] = []

        def collect(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k == "portList":
                        if isinstance(v, int):
                            ports.append(v)
                        elif isinstance(v, str) and v.isdigit():
                            ports.append(int(v))
                        elif isinstance(v, list):
                            for x in v:
                                if isinstance(x, int):
                                    ports.append(x)
                                elif isinstance(x, str) and x.isdigit():
                                    ports.append(int(x))
                    else:
                        collect(v)
            elif isinstance(obj, list):
                for x in obj:
                    collect(x)

        collect(inb.get("receiverSettings", {}))
        if not ports:
            collect(inb)
        out.append({"tag": tag, "ports": sorted(set(ports))})
    return out


def parse_lso(text: str) -> list[str]:
    """Return list of outbound tags from `xray api lso` output."""
    data = _load_json(text)
    outbounds = data.get("outbounds", []) if isinstance(data, dict) else data
    tags: list[str] = []
    for ob in outbounds or []:
        if isinstance(ob, dict) and ob.get("tag"):
            tags.append(str(ob["tag"]))
    return tags


def validate_config(ssh: SSHManager, server: dict[str, Any], xray_bin: str, cfg: dict[str, Any]) -> tuple[bool, str]:
    if not xray_bin:
        return False, "xray binary path is unknown"
    remote_path = f"/tmp/opsbot-validate-{uuid.uuid4().hex}.json"
    payload = json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        ssh.write_file(server, remote_path, payload, mode="600")
        res = ssh.run(server, f"{shlex.quote(xray_bin)} run -test -config {shlex.quote(remote_path)} 2>&1", timeout=45)
        out = (res.stdout + res.stderr).strip()
        return res.rc == 0, out
    finally:
        try:
            ssh.run(server, f"rm -f {shlex.quote(remote_path)}")
        except Exception:  # noqa: BLE001
            pass


def _compact_lsi_script() -> str:
    return r'''
import sys, json
d = json.load(sys.stdin)
out = []
for i in d.get("inbounds", []):
    ports = []
    rs = i.get("receiverSettings") or {}
    pl = rs.get("portList")
    if isinstance(pl, int):
        ports.append(pl)
    elif isinstance(pl, str) and pl.isdigit():
        ports.append(int(pl))
    elif isinstance(pl, list):
        for x in pl:
            if isinstance(x, int):
                ports.append(x)
            elif isinstance(x, str) and x.isdigit():
                ports.append(int(x))
    out.append({"tag": i.get("tag"), "ports": sorted(set(ports))})
print(json.dumps(out))
'''


def _compact_lso_script() -> str:
    return r'''
import sys, json
d = json.load(sys.stdin)
print(json.dumps([o.get("tag") for o in d.get("outbounds", []) if o.get("tag")]))
'''


def _run_compact(ssh: SSHManager, server: dict[str, Any], xray_bin: str, api_port: int, subcmd: str) -> Any:
    script = _compact_lsi_script() if subcmd == "lsi" else _compact_lso_script()
    s64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    cmd = (
        f"{shlex.quote(xray_bin)} api {shlex.quote(subcmd)} --server=127.0.0.1:{int(api_port)} 2>/dev/null "
        f"| python3 -c \"import base64;exec(base64.b64decode('{s64}'))\""
    )
    raw = ssh.run_checked(server, cmd, timeout=45)
    return _load_json(raw)


def runtime_summary(ssh: SSHManager, server: dict[str, Any], xray_bin: str, api_port: int) -> dict[str, Any]:
    result: dict[str, Any] = {"lsi": None, "lso": None, "errors": []}
    try:
        result["lsi"] = _run_compact(ssh, server, xray_bin, api_port, "lsi")
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"lsi failed: {exc}")
    try:
        result["lso"] = _run_compact(ssh, server, xray_bin, api_port, "lso")
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"lso failed: {exc}")
    return result
