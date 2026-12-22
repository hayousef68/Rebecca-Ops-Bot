"""Strict allowlist for commands the AI may run without asking, and secret redaction."""
from __future__ import annotations

import posixpath
import re

_FORBIDDEN = re.compile(r"""[;&|`$><\n\r\\(){}!*?~'"]""")
_UNIT = re.compile(r"^[A-Za-z0-9_.@:-]{1,100}$")
_WORD = re.compile(r"^[A-Za-z0-9_.:+-]{1,60}$")
_HOST = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
_NUM = re.compile(r"^\d{1,4}$")
_READ_ROOTS = ("/var/log/", "/etc/backpack/", "/etc/systemd/system/", "/proc/net/")
_SYSTEMCTL_VERBS = {"status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "show", "cat"}
_SYSTEMCTL_FLAGS = {"--no-pager", "-l", "--full", "--failed", "--all", "-a", "--type=service", "--state=failed", "--state=active"}
_IP_OBJECTS = {"a", "addr", "address", "r", "route", "link", "l", "neigh", "n", "rule"}
_IP_FLAGS = {"-s", "-br", "-4", "-6", "-o", "-c"}
_IP_VERBS = {"show", "list", "ls"}
_JOURNAL_VALUE_FLAGS = {"-u", "-n", "-p", "--since", "--until", "-o"}
_JOURNAL_FLAGS = {"--no-pager", "-k", "-x", "-r"}
_DMESG_FLAGS = {"-T", "-H", "-x", "--ctime", "--human"}
_FILE_FLAGS = {"-l", "-la", "-lh", "-a", "-h"}
_REDACT = re.compile(
    r"""(?ix)((?:token|password|passwd|secret|private[_-]?key|psk|api[_-]?key|authorization|bearer)
        ["']?\s*[:=]?\s*["']?(?:bearer\s+)?)([^\s"',;]{4,})"""
)


def redact(text: str) -> str:
    """Mask secrets before text goes to an external AI provider."""
    return _REDACT.sub(lambda m: m.group(1) + "***", text)


def _path_ok(path: str, need_file: bool) -> bool:
    if ".." in path or not path.startswith("/"):
        return False
    norm = posixpath.normpath(path)
    if norm != path.rstrip("/"):
        return False
    if norm in ("/proc/meminfo", "/proc/loadavg", "/proc/uptime"):
        return True
    return norm.startswith(tuple(r.rstrip("/") + "/" for r in _READ_ROOTS)) or (
        not need_file and norm + "/" in _READ_ROOTS
    )


def _values(args: list[str], flags: set[str], valued: set[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        if a in flags:
            i += 1
        elif a in valued and i + 1 < len(args) and _WORD.match(args[i + 1]):
            i += 2
        else:
            return False
    return True


def is_safe_readonly(command: str) -> bool:
    cmd = (command or "").strip()
    if not cmd or len(cmd) > 300 or _FORBIDDEN.search(cmd):
        return False
    head, *args = cmd.split()
    if head in ("uptime", "whoami", "hostname"):
        return not args
    if head == "date":
        return all(a.startswith("+") and _WORD.match(a[1:] or "x") for a in args)
    if head == "uname":
        return all(re.fullmatch(r"-[a-z]+", a) for a in args)
    if head in ("free", "df", "ps"):
        return all(re.fullmatch(r"-{1,2}[A-Za-z-]+|[A-Za-z0-9_./=,:-]{1,60}", a) and ".." not in a for a in args)
    if head == "ss":
        return all(re.fullmatch(r"-[a-zA-Z]+", a) and "K" not in a for a in args)
    if head == "systemctl":
        if not args or args[0] not in _SYSTEMCTL_VERBS:
            return False
        return all(a in _SYSTEMCTL_FLAGS or (_UNIT.match(a) and not a.startswith("-")) for a in args[1:])
    if head == "journalctl":
        return _values(args, _JOURNAL_FLAGS, _JOURNAL_VALUE_FLAGS)
    if head == "ip":
        rest = [a for a in args if a not in _IP_FLAGS]
        if not rest or rest[0] not in _IP_OBJECTS:
            return False
        tail = rest[1:]
        if tail and tail[0] in _IP_VERBS:
            tail = tail[1:]
        return len(tail) <= 1 and all(re.fullmatch(r"[A-Za-z0-9_.:-]{1,30}", t) and t not in
                                      {"add", "del", "delete", "set", "change", "replace", "flush", "append", "exec"}
                                      for t in tail)
    if head == "ping":
        return len(args) == 3 and args[0] == "-c" and _NUM.match(args[1]) and 1 <= int(args[1]) <= 10 and bool(_HOST.match(args[2]))
    if head == "dmesg":
        if "-l" in args or "--level" in args:
            i = args.index("-l") if "-l" in args else args.index("--level")
            if i + 1 >= len(args) or not re.fullmatch(r"[a-z,]+", args[i + 1]):
                return False
            args = args[:i] + args[i + 2:]
        return all(a in _DMESG_FLAGS for a in args)
    if head in ("ls", "cat", "head", "tail"):
        paths = [a for a in args if a.startswith("/")]
        rest = [a for a in args if not a.startswith("/")]
        if len(paths) != 1 or not _path_ok(paths[0], need_file=head != "ls"):
            return False
        if head in ("head", "tail") and "-n" in rest:
            i = rest.index("-n")
            if i + 1 >= len(rest) or not _NUM.match(rest[i + 1]):
                return False
            rest = rest[:i] + rest[i + 2:]
        return all(a in _FILE_FLAGS for a in rest) and (head != "cat" or not rest)
    if head == "curl":
        urls = [a for a in args if a.startswith("http")]
        rest = [a for a in args if not a.startswith("http")]
        return len(urls) == 1 and bool(re.fullmatch(r"https?://(127\.0\.0\.1|localhost)(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?", urls[0])) \
            and all(a in {"-I", "-sI", "-s", "-k"} for a in rest)
    return False
