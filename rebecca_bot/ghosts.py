"""Leftovers of deleted nodes/xray that still affect clients. Every rule needs positive evidence."""
from __future__ import annotations

import re
from typing import Any

_UNIT = re.compile(r"rebecca-node[A-Za-z0-9_.@-]*\.service")
_UNIT_PATH = re.compile(r"/(?:etc|lib|usr/lib)/systemd/system/rebecca-node[A-Za-z0-9_.@-]*\.service")
_PORT_LINE = re.compile(r"(?im)^[^#\n]*port[^\n]*$")
_NUMBER = re.compile(r"(?<![\d.])(\d{2,5})(?![\d.])")


def ghost_hosts(hosts: list[dict[str, Any]], served_tags: set[str], configs_complete: bool) -> list[dict[str, Any]]:
    """Enabled hosts whose inbound no active node serves: subscriptions list them, clients cannot connect.

    A node that is merely disconnected still serves its tags, so it never produces a ghost.
    Returns nothing unless every active node's config was read; otherwise we would delete live hosts.
    """
    if not configs_complete or not served_tags:
        return []
    return [h for h in hosts if h["inbound_tag"] and not h["is_disabled"] and h["inbound_tag"] not in served_tags]


def ghost_units(
    probes: dict[str, dict[str, Any]],
    active_nodes: list[dict[str, Any]],
    unit_of_active: dict[str, set[str]],
    server_of_node: dict[int, str | None],
) -> list[dict[str, Any]]:
    """Stopped rebecca-node unit files whose explicit port belongs to no active node.

    Enabled ones come back to life after a reboot. If the unit file states no port we cannot
    prove whose it is, so it is left alone.
    """
    out: list[dict[str, Any]] = []
    for alias, probe in probes.items():
        ports = {int(n["port"]) for n in active_nodes
                 if n.get("status") != "deleted" and server_of_node.get(n["id"]) in (alias, None)}
        for u in probe.get("node_units") or []:
            name, path = u.get("unit", ""), u.get("path", "")
            if not _UNIT.fullmatch(name) or not _UNIT_PATH.fullmatch(path):
                continue
            if u.get("active") in ("active", "activating", "reloading") or name in unit_of_active.get(alias, set()):
                continue
            stated = {int(m) for line in _PORT_LINE.findall(u.get("text", "")) for m in _NUMBER.findall(line)
                      if 1024 <= int(m) <= 65535}
            if str(u.get("env_port") or "").isdigit():
                stated.add(int(u["env_port"]))
            if not stated or stated & ports:
                continue
            out.append({"server_alias": alias, "unit": name, "path": path, "enabled": u.get("enabled", ""),
                        "ports": sorted(stated)})
    return out
