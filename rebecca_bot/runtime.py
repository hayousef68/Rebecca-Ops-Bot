from __future__ import annotations

import os
from typing import Any

from .config import server_by_host


def proc_basename(proc: dict[str, Any]) -> str:
    args = (proc.get("args") or "").strip().split()
    if args:
        return os.path.basename(args[0])
    exe = proc.get("exe") or ""
    return os.path.basename(exe)


def is_xray_proc(proc: dict[str, Any]) -> bool:
    """The xray binary itself, not any program whose path merely contains "xray"."""
    names = (proc_basename(proc), os.path.basename(proc.get("exe") or ""))
    return any(n == "xray" or n.startswith(("xray-linux", "xray-core")) for n in names)


def is_agent_proc(proc: dict[str, Any]) -> bool:
    """The rebecca-node binary itself (installed as <app>/bin/rebecca-node), not any command
    that merely mentions it, such as `journalctl -fu rebecca-node` or `vim .../rebecca-node/.env`."""
    argv0 = (proc.get("args") or "").split(" ", 1)[0]
    return os.path.basename(proc.get("exe") or "") == "rebecca-node" or os.path.basename(argv0) == "rebecca-node"


def is_backpack_proc(proc: dict[str, Any]) -> bool:
    return proc_basename(proc) == "backpack" or "/backpack" in (proc.get("exe") or "")


def find_agent_for_node(probe: dict[str, Any], node: dict[str, Any]) -> dict[str, Any] | None:
    """Match a panel node to its rebecca-node process.

    Primary match is the agent listen port (nodes.port). Reverse-transport nodes
    (docs/node-control-transport.md) may not listen on that port at all; the panel's
    installer names their unit ``rebecca-node-<id>``, so fall back to that.
    """
    port = int(node.get("port") or 0)
    for proc in probe.get("interesting_procs", []):
        if is_agent_proc(proc) and port and port in proc.get("ports", []):
            return proc
    node_id = node.get("id")
    if node_id is not None:
        unit = f"rebecca-node-{int(node_id)}"
        for proc in probe.get("interesting_procs", []):
            if is_agent_proc(proc) and (proc.get("unit") or "") == unit:
                return proc
    return None


def find_xray_for_agent(probe: dict[str, Any], agent: dict[str, Any]) -> dict[str, Any] | None:
    for proc in probe.get("interesting_procs", []):
        if proc.get("ppid") == agent.get("pid") and is_xray_proc(proc):
            return proc
    unit = agent.get("unit")
    if unit:
        for proc in probe.get("interesting_procs", []):
            if proc.get("unit") == unit and is_xray_proc(proc):
                return proc
    return None


def missing_server_message(cfg: dict[str, Any], node: dict[str, Any]) -> str:
    known = "، ".join(f"{a}={s.get('host')}" for a, s in cfg.get("servers", {}).items()) or "هیچ سروری ثبت نشده"
    return (
        f"سرور نود {node.get('id')} با آدرس {node.get('address')} در ربات ثبت نشده است.\n"
        f"سرورهای ثبت‌شده: {known}\n"
        "راه‌حل: از ⚙️ تنظیمات ← سرورها، همین سرور را با آدرس بالا (یا دامنه‌ای که به آن اشاره می‌کند) "
        "و اطلاعات SSH اضافه کنید."
    )


def node_server(cfg: dict[str, Any], node: dict[str, Any]) -> dict[str, Any] | None:
    srv = server_by_host(cfg, node.get("address", ""))
    return srv


def node_runtime_map(cfg: dict[str, Any], probes: dict[str, dict[str, Any]], nodes: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for node in nodes:
        srv = node_server(cfg, node)
        info: dict[str, Any] = {
            "node": node,
            "server": srv,
            "server_alias": srv["alias"] if srv else None,
            "probe": probes.get(srv["alias"]) if srv else None,
            "agent": None,
            "xray": None,
            "xray_bin": None,
            "unit": None,
            "api_port": None,
            "error": None,
        }
        if not srv:
            info["error"] = f"no configured server for node address {node.get('address')}"
            out[int(node["id"])] = info
            continue
        probe = probes.get(srv["alias"], {})
        agent = find_agent_for_node(probe, node)
        info["agent"] = agent
        if agent:
            info["unit"] = agent.get("unit") or None
            xray = find_xray_for_agent(probe, agent)
            info["xray"] = xray
            if xray:
                info["xray_bin"] = xray.get("exe") or None
                for l in probe.get("listeners", []):
                    if int(l.get("pid") or 0) == int(xray.get("pid") or 0) and str(l.get("addr", "")).startswith("127.0.0.1:"):
                        info["api_port"] = int(l["port"])
                        break
        if not agent:
            info["error"] = f"rebecca-node agent not found on {srv['alias']} (expected agent port {node.get('port')})"
        elif not info["xray"]:
            info["error"] = f"xray process not found for node {node['id']} on {srv['alias']}"
        out[int(node["id"])] = info
    return out


def orphan_agents(probes: dict[str, dict[str, Any]], active_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Running rebecca-node processes that belong to no active panel node.

    A reverse-transport node may not listen on its port at all, so a process matched to
    an active node (by port or by its rebecca-node-<id> unit) is never an orphan.
    """
    active_ports = {int(n.get("port") or 0) for n in active_nodes if n.get("status") != "deleted"}
    out: list[dict[str, Any]] = []
    for alias, probe in probes.items():
        active_pids: set[int] = set()
        for n in active_nodes:
            if n.get("status") == "deleted":
                continue
            matched = find_agent_for_node(probe, n)
            if matched:
                active_pids.add(int(matched.get("pid") or 0))
        for proc in probe.get("interesting_procs", []):
            if not is_agent_proc(proc):
                continue
            if int(proc.get("pid") or 0) in active_pids:
                continue
            ports = set(int(p) for p in proc.get("ports", []))
            if ports & active_ports:
                continue
            out.append(
                {
                    "server_alias": alias,
                    "pid": proc.get("pid"),
                    "unit": proc.get("unit") or "",
                    "ports": sorted(ports),
                    "etime": proc.get("etime"),
                    "args": proc.get("args"),
                    "probe": probe,
                }
            )
    return out


def active_agent_pids(cfg: dict[str, Any], probe: dict[str, Any], alias: str, active_nodes: list[dict[str, Any]]) -> set[int]:
    """Agents serving an active node. A node whose address does not map to a known
    server is matched by port on every server, which can only make us kill less."""
    pids: set[int] = set()
    for node in active_nodes:
        if node.get("status") == "deleted":
            continue
        srv = node_server(cfg, node)
        if srv and srv["alias"] != alias:
            continue
        agent = find_agent_for_node(probe, node)
        if agent:
            pids.add(int(agent["pid"]))
    return pids


def orphan_xray_procs(cfg: dict[str, Any], probes: dict[str, dict[str, Any]], active_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Xray processes left behind by Rebecca.

    kind="leftover": provably Rebecca's (child of an inactive rebecca-node, or in a rebecca unit).
    kind="suspect":  parentless and started with a stdin config; probably Rebecca's, never auto-fixed.
    Xray run by anything else (x-ui, standalone services) is not reported at all.
    """
    out: list[dict[str, Any]] = []
    for alias, probe in probes.items():
        procs = probe.get("interesting_procs", [])
        by_pid = {int(p.get("pid") or 0): p for p in procs}
        active = active_agent_pids(cfg, probe, alias, active_nodes)
        for proc in procs:
            if not is_xray_proc(proc):
                continue
            ppid = int(proc.get("ppid") or 0)
            if ppid in active:
                continue
            unit = proc.get("unit") or ""
            parent = by_pid.get(ppid)
            if (parent and is_agent_proc(parent)) or unit.startswith("rebecca-node"):
                kind = "leftover"
            elif ppid == 1 and "stdin:" in (proc.get("args") or ""):
                kind = "suspect"
            else:
                continue
            out.append(
                {
                    "server_alias": alias,
                    "kind": kind,
                    "pid": proc.get("pid"),
                    "ppid": proc.get("ppid"),
                    "unit": unit,
                    "ports": proc.get("ports", []),
                    "etime": proc.get("etime"),
                    "args": proc.get("args"),
                    "exe": proc.get("exe"),
                }
            )
    return out
