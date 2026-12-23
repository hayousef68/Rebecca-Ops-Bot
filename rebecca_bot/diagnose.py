"""Active network checks and root-cause correlation."""
from __future__ import annotations

import json
import re
from typing import Any

from .config import panel_server
from .runtime import server_by_host

_HOST = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
SLOW_MS = 800


def _ident(f: Any) -> tuple:
    return (f.code, f.server, f.node_id, f.target)


def active_checks(cfg: dict[str, Any], ssh: Any, report: Any, nodes: list[dict[str, Any]], down: set[str], add: Any) -> None:
    """From the panel host, really connect to each node's service port."""
    targets = []
    for n in nodes:
        srv = server_by_host(cfg, n.get("address", ""))
        host, port = str(n.get("address") or ""), int(n.get("port") or 0)
        # Node addresses come from the panel database: treat them as untrusted input.
        if not _HOST.match(host) or not 0 < port < 65536 or (srv and srv["alias"] in down):
            continue
        targets.append({"id": n["id"], "name": n["name"], "host": host, "port": port})
    if not targets:
        return
    script = (
        "import json, socket, time\n"
        f"targets = json.loads({json.dumps(json.dumps(targets))})\n"
        "out = []\n"
        "for t in targets:\n"
        "    r = {'id': t['id'], 'dns': True}\n"
        "    try:\n"
        "        socket.getaddrinfo(t['host'], None)\n"
        "    except Exception:\n"
        "        r['dns'] = False\n"
        "    if r['dns']:\n"
        "        s = time.time()\n"
        "        try:\n"
        "            socket.create_connection((t['host'], t['port']), 4).close()\n"
        "            r['open'], r['ms'] = True, int((time.time() - s) * 1000)\n"
        "        except Exception as e:\n"
        "            r['open'], r['err'] = False, str(e)[:80]\n"
        "    out.append(r)\n"
        "print(json.dumps(out))\n"
    )
    try:
        results = ssh.run_python_json(panel_server(cfg), script, timeout=60)
    except Exception:  # noqa: BLE001 - the panel host itself is reported elsewhere
        return
    by_id = {t["id"]: t for t in targets}
    for r in results:
        report.net[r["id"]] = r
        t = by_id.get(r["id"])
        if not t:
            continue
        where = f"{t['host']}:{t['port']}"
        if not r["dns"]:
            add("critical", "net_node_dns_failed", f"آدرس نود {t['id']} ({t['name']}) حل نمی‌شود", t["host"], t["id"])
        elif not r["open"]:
            add("critical", "net_node_port_closed",
                f"پنل به پورت نود {t['id']} ({t['name']}) نمی‌رسد", f"{where} — {r.get('err', '')}", t["id"])
        elif r["ms"] > SLOW_MS:
            add("warn", "net_node_slow", f"ارتباط پنل با نود {t['id']} کند است", f"{where} — {r['ms']}ms", t["id"])


def correlate(cfg: dict[str, Any], report: Any) -> None:
    """Point symptoms at their root cause so one fault is reported once."""
    fs = report.findings
    down = {f.server: f for f in fs if f.code == "server_unreachable"}
    svc = {f.server: f for f in fs if f.code == "health_service" and f.severity == "critical"}
    net = {f.node_id: f for f in fs if f.code in ("net_node_port_closed", "net_node_dns_failed")}
    nodes = {n["id"]: n for n in report.nodes}

    def alias_of(nid: int | None) -> str | None:
        node = nodes.get(nid)
        srv = server_by_host(cfg, node["address"]) if node else None
        return srv["alias"] if srv else None

    try:
        panel_host = panel_server(cfg).get("host")
    except Exception:  # noqa: BLE001
        panel_host = None
    panel_down = next((f for a, f in down.items()
                       if a == "panel-host" or (cfg["servers"].get(a) or {}).get("host") == panel_host), None)

    orphan_by_server: dict[str, Any] = {}
    for f in fs:
        if f.code in ("orphan_agent", "orphan_xray", "orphan_unit") and f.server:
            orphan_by_server.setdefault(f.server, f)
    for f in fs:
        if f.code == "server_unreachable":
            continue
        alias = f.server if f.server in down else alias_of(f.node_id)
        if alias in down:
            f.cause = _ident(down[alias])
        elif f.code == "panel_unreachable" and panel_down:
            f.cause = _ident(panel_down)
        elif f.code == "duplicate_listener" and f.server in orphan_by_server:
            # Two listeners on one port are usually the active node plus a leftover of a deleted node.
            f.cause = _ident(orphan_by_server[f.server])
        elif f.node_id is not None and f.code.startswith(("node_", "net_")):
            root = svc.get(alias_of(f.node_id)) or (net.get(f.node_id) if f.code.startswith("node_") else None)
            if root is not None and root is not f:
                f.cause = _ident(root)
