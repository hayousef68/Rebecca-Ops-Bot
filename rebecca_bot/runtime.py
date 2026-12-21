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
    return proc_basename(proc) == "xray" or "/xray" in (proc.get("exe") or "")


def is_agent_proc(proc: dict[str, Any]) -> bool:
    return "rebecca-node" in (proc.get("args") or "") or "rebecca-node" in (proc.get("exe") or "")


def is_backpack_proc(proc: dict[str, Any]) -> bool:
    return proc_basename(proc) == "backpack" or "/backpack" in (proc.get("exe") or "")


def find_agent_for_node(probe: dict[str, Any], node: dict[str, Any]) -> dict[str, Any] | None:
    """Match a panel node to its rebecca-node process by the agent listen port."""
    port = int(node.get("port") or 0)
    for proc in probe.get("interesting_procs", []):
        if is_agent_proc(proc) and port and port in proc.get("ports", []):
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
    """Running rebecca-node processes whose agent port is not owned by an active node."""
    active_ports = {int(n.get("port") or 0) for n in active_nodes if n.get("status") != "deleted"}
    out: list[dict[str, Any]] = []
    for alias, probe in probes.items():
        for proc in probe.get("interesting_procs", []):
            if not is_agent_proc(proc):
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


def orphan_xray_procs(cfg: dict[str, Any], probes: dict[str, dict[str, Any]], active_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """xray processes that are not children of an active node's rebecca-node."""
    out: list[dict[str, Any]] = []
    for alias, probe in probes.items():
        active_agent_pids: set[int] = set()
        for node in active_nodes:
            if node.get("status") == "deleted":
                continue
            srv = node_server(cfg, node)
            if not srv or srv["alias"] != alias:
                continue
            agent = find_agent_for_node(probe, node)
            if agent:
                active_agent_pids.add(int(agent["pid"]))
        for proc in probe.get("interesting_procs", []):
            if not is_xray_proc(proc):
                continue
            if int(proc.get("ppid") or 0) in active_agent_pids:
                continue
            out.append(
                {
                    "server_alias": alias,
                    "pid": proc.get("pid"),
                    "ppid": proc.get("ppid"),
                    "unit": proc.get("unit") or "",
                    "ports": proc.get("ports", []),
                    "etime": proc.get("etime"),
                    "args": proc.get("args"),
                    "exe": proc.get("exe"),
                }
            )
    return out
