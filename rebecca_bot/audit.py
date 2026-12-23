from __future__ import annotations

import copy
import datetime as dt
import time
from dataclasses import dataclass, field
from typing import Any

from . import diagnose
from . import errors as errs
from . import health
from . import orphans as orph
from . import phpmyadmin as pma
from . import runtime as rt
from . import wireguard as wg
from . import xray
from .config import audit_settings, panel_server
from .panel import PanelDB, PanelError
from .remote_probe import probe_all, probe_server
from .ssh import SSHManager, SSHCommandError


@dataclass
class Finding:
    severity: str  # critical | warn | info
    code: str
    title: str
    detail: str = ""
    server: str | None = None
    node_id: int | None = None
    fixable: bool = False
    fix_kind: str | None = None
    target: str = ""
    cause: tuple | None = None


@dataclass
class AuditReport:
    generated_at: float = field(default_factory=time.time)
    findings: list[Finding] = field(default_factory=list)
    probes: dict[str, dict[str, Any]] = field(default_factory=dict)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    active_nodes: list[dict[str, Any]] = field(default_factory=list)
    runtime: dict[int, dict[str, Any]] = field(default_factory=dict)
    matrix: dict[str, Any] = field(default_factory=dict)
    errors: list[Any] = field(default_factory=list)
    phpmyadmin: dict[str, Any] = field(default_factory=dict)
    host_probes: dict[str, dict[str, Any]] = field(default_factory=dict)
    net: dict[int, dict[str, Any]] = field(default_factory=dict)
    orphans: dict[str, Any] = field(default_factory=dict)

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def counts(self) -> dict[str, int]:
        c = {"critical": 0, "warn": 0, "info": 0}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def fixable(self, kind: str | None = None) -> list[Finding]:
        return [f for f in self.findings if f.fixable and (kind is None or f.fix_kind == kind)]

    def by_severity(self, sev: str) -> list[Finding]:
        return [f for f in self.findings if f.severity == sev]


def _ports_from_l3(entry: dict[str, Any]) -> list[int]:
    l3 = entry.get("l3") or {}
    raw = l3.get("ports") or entry.get("ports_regex") or []
    out: list[int] = []
    for p in raw:
        s = str(p)
        if s.isdigit():
            out.append(int(s))
    return out


def _parse_dt(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return dt.datetime.strptime(value[:19], fmt)
        except ValueError:
            continue
    return None


def _listener_owners(probe: dict[str, Any], port: int) -> list[dict[str, Any]]:
    seen: dict[int, dict[str, Any]] = {}
    for l in probe.get("listeners", []):
        if int(l.get("port", 0)) != int(port):
            continue
        pid = int(l.get("pid") or 0)
        if pid not in seen:
            seen[pid] = {"pid": pid, "process": l.get("process"), "addr": l.get("addr"), "ports": []}
        seen[pid]["ports"].append(port)
    procs = {int(p.get("pid", 0)): p for p in probe.get("interesting_procs", [])}
    for pid, owner in seen.items():
        p = procs.get(pid)
        if p:
            owner["unit"] = p.get("unit", "")
            owner["args"] = p.get("args", "")
    return list(seen.values())


def build_port_matrix(cfg: dict[str, Any], probes: dict[str, dict[str, Any]], panel_nodes: list[dict[str, Any]]) -> dict[str, Any]:
    foreign: dict[str, Any] = {}
    iran: dict[str, Any] = {}
    for alias, srv in cfg["servers"].items():
        probe = probes.get(alias, {})
        if srv["role"] == "foreign":
            xports = sorted(
                {
                    int(l["port"])
                    for l in probe.get("listeners", [])
                    if l.get("process") == "xray" and not str(l.get("addr", "")).startswith("127.0.0.1")
                }
            )
            foreign[alias] = {"label": srv.get("label", alias), "host": srv["host"], "ports": xports}
        else:
            tunnel_ports: list[int] = []
            for proc in probe.get("interesting_procs", []):
                if rt.proc_basename(proc) == "backpack" and (proc.get("unit") == srv.get("tunnel_unit")):
                    tunnel_ports = sorted({int(l["port"]) for l in probe.get("listeners", []) if int(l.get("pid", 0)) == int(proc.get("pid", 0))})
                    break
            cfg_ports: list[int] = []
            cfg_entry = next((b for b in probe.get("backpack_configs", []) if b.get("path") == srv.get("tunnel_config")), None)
            if cfg_entry:
                cfg_ports = _ports_from_l3(cfg_entry)
            iran[alias] = {
                "label": srv.get("label", alias),
                "host": srv["host"],
                "pair": srv.get("pair"),
                "unit": srv.get("tunnel_unit"),
                "config_ports": sorted(set(cfg_ports)),
                "listening": tunnel_ports,
                "raw_config_ports": cfg_ports,
            }
    panel_ports: set[int] = set()
    for n in panel_nodes:
        if n.get("status") == "deleted":
            continue
        # panel inbound ports are only known from node configs; filled by caller if needed
    return {"foreign": foreign, "iran": iran, "panel_inbound_ports": sorted(panel_ports)}


def _scan_hosts(cfg, ssh, report, probes):
    """Probe every server, plus the panel host when it is not one of them."""
    if probes is None:
        try:
            probes = probe_all(cfg, ssh)
        except Exception as exc:  # noqa: BLE001
            report.add(Finding("critical", "servers_unreachable", "خطا در اتصال به سرورها", str(exc)))
            probes = {}
    # Kept apart from report.probes: orphan detection must never act on the panel host.
    hosts = dict(probes)
    try:
        ps = panel_server(cfg)
    except Exception:  # noqa: BLE001
        ps = {}
    if ps.get("host") and ps["host"] not in {s.get("host") for s in cfg["servers"].values()}:
        try:
            hosts["panel-host"] = probe_server(cfg, ssh, {**ps, "alias": "panel-host"})
        except Exception as exc:  # noqa: BLE001
            hosts["panel-host"] = {"probe_error": str(exc)[:300]}
    for alias, probe in hosts.items():
        if probe.get("probe_error"):
            report.add(Finding("critical", "server_unreachable", f"سرور {alias} از طریق SSH در دسترس نیست",
                               probe["probe_error"], server=alias))
        for sev, code, title, detail, target in health.findings(probe):
            report.add(Finding(sev, code, f"[{alias}] {title}", detail, server=alias, target=target))
    report.probes = probes
    report.host_probes = hosts
    return probes, hosts


def run_audit(
    cfg: dict[str, Any],
    ssh: SSHManager,
    panel: PanelDB | None = None,
    probes: dict[str, dict[str, Any]] | None = None,
    check_runtime: bool = True,
) -> AuditReport:
    settings = audit_settings(cfg)
    report = AuditReport()
    panel = panel or PanelDB(cfg, ssh)

    try:
        snap = panel.snapshot()
        nodes = snap["nodes"]
        snap_configs = snap["configs"]
        snap_deleted_configs = snap.get("deleted_configs") or {}
        snap_ops = snap["ops"]
        snap_inbounds = snap["inbounds"]
        snap_hosts = snap["hosts"]
        snap_actions = snap["actions"]
        snap_settings = snap.get("settings") or {}
    except Exception as exc:  # noqa: BLE001
        report.add(Finding("critical", "panel_unreachable", "پنل در دسترس نیست", str(exc), server="panel"))
        # The database being down is when host checks matter most.
        _, hosts = _scan_hosts(cfg, ssh, report, probes)
        report.errors = errs.scan_errors(hosts)
        for ev in report.errors:
            report.add(Finding(ev.severity, f"{'oldlog' if ev.stale else 'log'}_{ev.code}",
                               f"[{ev.server}/{ev.unit}] {ev.title}", ev.last_line[:200], server=ev.server))
        diagnose.correlate(cfg, report)
        return report

    report.nodes = nodes
    active_nodes = [n for n in nodes if n["status"] != "deleted"]
    deleted_nodes = [n for n in nodes if n["status"] == "deleted"]
    report.active_nodes = active_nodes


    probes, host_probes = _scan_hosts(cfg, ssh, report, probes)
    down = {alias for alias, p in probes.items() if p.get("probe_error")}

    # ---- phpMyAdmin embedded in the panel -------------------------------
    try:
        pma_data = pma.probe(cfg, ssh, snap_settings)
        report.phpmyadmin = pma_data
        for item in pma.findings(pma_data):
            report.add(Finding(
                item["severity"], item["code"], item["title"], item["detail"], server="panel"
            ))
    except Exception as exc:  # noqa: BLE001
        report.add(Finding("warn", "phpmyadmin_probe_failed", "بررسی phpMyAdmin ناموفق بود", str(exc), server="panel"))

    # ---- panel-level node state -----------------------------------------
    for n in active_nodes:
        nid = n["id"]
        if n["status"] != "connected":
            report.add(Finding("critical", "node_not_connected", f"نود {nid} ({n['name']}) وصل نیست",
                               f"status={n['status']} agent={n['agent_status']} message={n['message']}", node_id=nid))
        if n["xray_status"] != "running":
            report.add(Finding("critical", "node_xray_not_running", f"Xray نود {nid} در حال اجرا نیست",
                               f"xray_status={n['xray_status']}", node_id=nid))
        if n["desired_revision"] != n["applied_revision"]:
            report.add(Finding("warn", "node_revision_mismatch", f"نود {nid}: نسخه کانفیگ اعمال نشده",
                               f"desired={n['desired_revision']} applied={n['applied_revision']} message={n['message']}",
                               node_id=nid, fixable=True, fix_kind="stuck_ops"))
        last_seen = _parse_dt(n.get("last_seen_at"))
        if last_seen:
            # last_seen_at is stored in UTC by the panel database.
            age = (dt.datetime.utcnow() - last_seen).total_seconds()
            if age > 600:
                report.add(Finding("warn", "node_stale_heartbeat", f"نود {nid}: آخرین ارتباط قدیمی است",
                                   f"last_seen_at={n['last_seen_at']} (~{int(age)}s ago)", node_id=nid))

    diagnose.active_checks(
        cfg, ssh, report, active_nodes, down,
        lambda sev, code, title, detail, nid: report.add(Finding(sev, code, title, detail, node_id=nid)),
    )

    stale_deleted = [n for n in deleted_nodes if n["xray_status"] == "running" and (n["applied_revision"] or 0) > 0]
    if stale_deleted:
        ids = ", ".join(str(n["id"]) for n in stale_deleted)
        report.add(
            Finding(
                "info",
                "stale_deleted_node_row",
                f"{len(stale_deleted)} ردیف نود حذف‌شده در پنل هنوز وضعیت running دارد",
                f"ids=[{ids}] (ردیف‌های دیتابیس پنل؛ سرویس/پردازش متناظر روی سرور بررسی شد)",
            )
        )

    # ---- server-level: duplicates, orphans ------------------------------
    runtime_map = rt.node_runtime_map(cfg, probes, active_nodes)
    report.runtime = runtime_map
    active_units = {info.get("unit") for info in runtime_map.values() if info.get("unit")}
    # host_probes includes the panel host too: an orphan there is just as real.
    all_probes = host_probes
    deleted_by_port: dict[int, dict[str, Any]] = {}
    deleted_owner_by_port: dict[int, dict[str, Any]] = {}
    for n in deleted_nodes:
        if n.get("port"):
            deleted_by_port[int(n["port"])] = n
        dc = snap_deleted_configs.get(int(n["id"]))
        if dc:
            for p in orph.config_ports(dc):
                deleted_owner_by_port.setdefault(p, n)

    def _deleted_label(node: dict[str, Any] | None) -> str:
        if not node:
            return ""
        return f" — متعلق به نود حذف‌شده #{node['id']} ({node.get('name') or '-'})"

    relevant = {"xray", "backpack", "rebecca-node"}
    for alias, probe in all_probes.items():
        ports_seen = sorted({int(l["port"]) for l in probe.get("listeners", [])})
        for port in ports_seen:
            owners = [o for o in _listener_owners(probe, port) if o.get("process") in relevant]
            pids = sorted({int(o.get("pid") or 0) for o in owners if int(o.get("pid") or 0) > 0})
            if len(pids) <= 1:
                continue
            any_orphan = any((o.get("unit") not in active_units) for o in owners if o.get("unit"))
            desc = ", ".join(f"{o.get('process')}[pid={o.get('pid')},unit={o.get('unit','?')}]" for o in owners)
            report.add(Finding("critical", "duplicate_listener", f"پورت {port} روی {alias} چند شنودکننده دارد",
                               desc, server=alias, fixable=any_orphan, fix_kind="orphans" if any_orphan else None))

    orphans_agent = rt.orphan_agents(all_probes, active_nodes)
    orphan_agent_units: set[str] = set()
    for o in orphans_agent:
        unit = o.get("unit") or ""
        if unit:
            orphan_agent_units.add(unit)
        dnode = next((deleted_by_port[int(p)] for p in (o.get("ports") or []) if int(p) in deleted_by_port), None)
        report.add(Finding("critical", "orphan_agent",
                           f"سرویس/ایجنت یتیم روی {o['server_alias']}: {unit or '?'}{_deleted_label(dnode)}",
                           f"pid={o['pid']} ports={o['ports']} etime={o['etime']} args={str(o.get('args') or '')[:120]}",
                           server=o["server_alias"], target=str(o["pid"]), fixable=True, fix_kind="orphans"))
    orphans_xray = rt.orphan_xray_procs(cfg, all_probes, active_nodes)
    for o in orphans_xray:
        # xray belonging to an orphan unit will be removed by stopping that unit; report separately for clarity.
        leftover = o["kind"] == "leftover"
        dnode = next((deleted_owner_by_port[int(p)] for p in (o.get("ports") or []) if int(p) in deleted_owner_by_port), None)
        report.add(Finding("warn", "orphan_xray" if leftover else "xray_unverified",
                           (f"پردازش Xray یتیم روی {o['server_alias']}{_deleted_label(dnode)}" if leftover
                            else f"Xrayِ بدون والد روی {o['server_alias']} (مالکیت نامشخص؛ دستی بررسی کنید)"),
                           f"pid={o['pid']} ppid={o['ppid']} unit={o['unit'] or '?'} ports={o['ports']}",
                           server=o["server_alias"], target=str(o["pid"]), fixable=leftover,
                           fix_kind="orphans" if leftover else None))
    for alias, probe in all_probes.items():
        for unit in probe.get("node_units_enabled") or []:
            unit = str(unit)
            if unit in active_units or unit in orphan_agent_units or not unit.startswith("rebecca-node"):
                continue
            report.add(Finding("warn", "orphan_unit",
                               f"سرویس یتیم {unit} روی {alias} هنوز enable است (فرایندی اجرا نیست)",
                               f"unit={unit} state=enabled", server=alias, target=unit,
                               fixable=True, fix_kind="orphans"))

    # ---- active nodes: config + runtime ---------------------------------
    node_configs: dict[int, dict[str, Any]] = {}
    for n in active_nodes:
        nid = n["id"]
        info = runtime_map.get(nid, {})
        if info.get("server_alias") in down:
            pass
        elif not info.get("server"):
            report.add(Finding("critical", "node_server_unknown", f"نود {nid}: سرور متناظر در کانفیگ ربات پیدا نشد",
                               f"address={n['address']}", node_id=nid))
        else:
            if not info.get("agent"):
                report.add(Finding("critical", "node_agent_missing", f"نود {nid}: ایجنت روی {info['server_alias']} پیدا نشد",
                                   info.get("error") or "", server=info["server_alias"], node_id=nid))
            elif not info.get("xray"):
                report.add(Finding("critical", "node_xray_missing", f"نود {nid}: پردازش Xray پیدا نشد",
                                   info.get("error") or "", server=info["server_alias"], node_id=nid))
        try:
            if nid not in snap_configs:
                raise PanelError(f"node {nid} has no xray_config in snapshot")
            node_cfg = copy.deepcopy(snap_configs[nid])
        except Exception as exc:  # noqa: BLE001
            report.add(Finding("critical", "node_config_invalid", f"نود {nid}: کانفیگ Xray خوانده نشد", str(exc), node_id=nid))
            continue
        node_configs[nid] = node_cfg
        for issue in wg.config_link_issues(node_cfg):
            # Dangling routing references are reported (with a real fix) by the orphan check below.
            if issue.startswith("routing rule references missing"):
                continue
            report.add(Finding("warn", "config_issue", f"نود {nid}: مشکل در کانفیگ Xray", issue, node_id=nid))

        if not check_runtime:
            continue
        server = info.get("server")
        xray_bin = info.get("xray_bin")
        api_port = info.get("api_port") or xray.api_port_from_config(node_cfg)
        if not server or not xray_bin or not api_port:
            continue
        try:
            rs = xray.runtime_summary(ssh, server, xray_bin, api_port)
        except Exception as exc:  # noqa: BLE001
            report.add(Finding("warn", "xray_api_failed", f"نود {nid}: API زنده Xray پاسخ نداد", str(exc), node_id=nid))
            continue
        for err in rs.get("errors", []):
            report.add(Finding("warn", "xray_api_error", f"نود {nid}: خطای API زنده", err, node_id=nid))
        lsi = rs.get("lsi")
        if lsi is not None:
            live_by_tag = {x["tag"]: x["ports"] for x in lsi}
            cfg_tags = set()
            for inb in node_cfg.get("inbounds", []) or []:
                tag = str(inb.get("tag", ""))
                if not tag:
                    continue
                cfg_tags.add(tag)
                port = inb.get("port")
                if isinstance(port, str) and port.isdigit():
                    port = int(port)
                if tag not in live_by_tag:
                    report.add(Finding("critical", "inbound_not_live", f"نود {nid}: اینباند {tag} (پورت {port}) در Xray زنده نیست",
                                       "handler در runtime وجود ندارد", node_id=nid))
                elif isinstance(port, int) and port not in live_by_tag[tag]:
                    report.add(Finding("warn", "inbound_port_mismatch", f"نود {nid}: پورت اینباند {tag} با runtime نمی‌خواند",
                                       f"config={port} live={live_by_tag[tag]}", node_id=nid))
            for tag in sorted(set(live_by_tag) - cfg_tags - {"API_INBOUND"}):
                report.add(Finding("info", "extra_live_inbound", f"نود {nid}: اینباند اضافه در runtime", f"tag={tag}", node_id=nid))
        lso = rs.get("lso")
        if lso is not None:
            live_out = set(lso)
            for ob in node_cfg.get("outbounds", []) or []:
                tag = str(ob.get("tag", ""))
                if tag and tag not in live_out:
                    report.add(Finding("warn", "outbound_not_live", f"نود {nid}: اوتباند {tag} در runtime زنده نیست",
                                       f"protocol={ob.get('protocol')}", node_id=nid))

    # ---- orphan nodes / xray / dangling config references ---------------
    unreadable = [n["id"] for n in active_nodes if n["id"] not in node_configs]
    orphan_complete = bool(active_nodes) and not unreadable
    orphan_state = orph.analyze({**snap, "deleted_configs": snap_deleted_configs}, node_configs, complete=orphan_complete)
    report.orphans = orphan_state.as_dict()
    for ob in orphan_state.orphan_inbounds:
        owner = ", ".join(f"#{o['id']} ({o['name'] or '-'})" for o in ob["deleted_nodes"])
        title = f"اینباند یتیم «{ob['tag']}» در پنل"
        title += f" — متعلق به نود حذف‌شده {owner}" if owner else " — روی هیچ نود فعالی سرو نمی‌شود"
        detail = f"inbound_id={ob['id']} tag={ob['tag']} hosts={ob['hosts']} reason={ob['reason']}"
        report.add(Finding("critical" if ob["hosts"] else "warn", "orphan_inbound", title, detail,
                           target=str(ob["id"]), fixable=True, fix_kind="panel_orphans"))
    for oh in orphan_state.orphan_hosts:
        owner = ", ".join(f"#{o['id']} ({o['name'] or '-'})" for o in oh["deleted_nodes"])
        title = f"هاست یتیم #{oh['id']}" + (f" ({oh['remark']})" if oh["remark"] else "") + \
            f" به اینباند ناموجود «{oh['inbound_tag']}» وصل است"
        if owner:
            title += f" — متعلق به نود حذف‌شده {owner}"
        detail = (f"address={oh['address']}:{oh['port']} tag={oh['inbound_tag']} reason={oh['reason']}"
                  + (f" deleted_node={owner}" if owner else ""))
        report.add(Finding("critical", "orphan_host", title, detail, target=str(oh["id"]),
                           fixable=True, fix_kind="panel_orphans"))
    for orl in orphan_state.orphan_rules:
        nid = int(orl["node_id"])
        missing = []
        if orl["missing_inbounds"]:
            missing.append("اینباند " + "، ".join(f"«{t}»" for t in orl["missing_inbounds"]))
        if orl["missing_outbound"]:
            missing.append(f"اوتباند «{orl['missing_outbound']}»")
        detail = (f"rule#{orl['index']} inboundTag={orl['inbound_tags']} outboundTag={orl['outbound_tag']} "
                  f"missing_in={orl['missing_inbounds']} missing_out={orl['missing_outbound'] or '-'}")
        report.add(Finding("warn", "orphan_routing",
                           f"نود {nid}: قانون روتینگ به {' و '.join(missing)} ناموجود وصل است",
                           detail, node_id=nid, target=f"rule-{orl['index']}", fixable=True,
                           fix_kind="routing_orphans"))

    # ---- tunnels ---------------------------------------------------------
    ignored = settings["ignored_forward_ports"]
    for alias, srv in cfg["servers"].items():
        if srv["role"] != "iran" or alias in down:
            continue
        probe = probes.get(alias, {})
        unit = srv.get("tunnel_unit")
        unit_info = (probe.get("units") or {}).get(unit or "", {})
        active_state = unit_info.get("ActiveState")
        if active_state != "active":
            report.add(Finding("critical", "tunnel_not_active", f"تونل {alias} ({unit}) فعال نیست",
                               f"state={active_state or 'unknown'}", server=alias))
        cfg_entry = next((b for b in probe.get("backpack_configs", []) if b.get("path") == srv.get("tunnel_config")), None)
        if not cfg_entry:
            report.add(Finding("warn", "tunnel_config_missing", f"کانفیگ تونل {alias} پیدا نشد", str(srv.get("tunnel_config")), server=alias))
            continue
        if cfg_entry.get("error"):
            report.add(Finding("warn", "tunnel_config_parse_error", f"کانفیگ تونل {alias} قابل پارس نیست", cfg_entry["error"], server=alias))
        raw_ports = _ports_from_l3(cfg_entry)
        unique_ports: list[int] = []
        for p in raw_ports:
            if p not in unique_ports:
                unique_ports.append(p)
        dups = sorted({p for p in raw_ports if raw_ports.count(p) > 1})
        if dups:
            report.add(Finding("warn", "tunnel_duplicate_ports", f"پورت تکراری در کانفیگ تونل {alias}",
                               f"duplicates={dups}", server=alias, fixable=True, fix_kind="dedupe_tunnel"))

        tunnel_proc = next((p for p in probe.get("interesting_procs", []) if rt.proc_basename(p) == "backpack" and p.get("unit") == unit), None)
        listening: set[int] = set()
        if tunnel_proc:
            listening = {int(l["port"]) for l in probe.get("listeners", []) if int(l.get("pid", 0)) == int(tunnel_proc.get("pid", 0))}
        missing_listen = sorted(set(unique_ports) - listening)
        if missing_listen:
            report.add(Finding("critical", "tunnel_port_not_listening", f"تونل {alias}: پورت‌های کانفیگ شنود نمی‌شوند",
                               f"missing={missing_listen}", server=alias))

        pair_alias = srv.get("pair")
        pair_probe = probes.get(pair_alias, {}) if pair_alias else {}
        foreign_xray_ports = {
            int(l["port"]) for l in pair_probe.get("listeners", [])
            if l.get("process") == "xray" and not str(l.get("addr", "")).startswith("127.0.0.1")
        }
        pair_all_ports = {int(l["port"]) for l in pair_probe.get("listeners", [])}
        if foreign_xray_ports:
            dead_forward = sorted(p for p in unique_ports if p not in pair_all_ports and p not in ignored)
            if dead_forward:
                report.add(Finding("warn", "tunnel_forward_dead_port", f"تونل {alias}: پورت‌هایی که سمت خارج شنود ندارند",
                                   f"ports={dead_forward} pair={pair_alias}", server=alias))
            not_forwarded = sorted(p for p in foreign_xray_ports if p not in unique_ports and p not in ignored)
            if not_forwarded:
                report.add(Finding("warn", "foreign_port_not_forwarded", f"سرور {pair_alias}: پورت‌های Xray که از {alias} فوروارد نمی‌شوند",
                                   f"ports={not_forwarded}", server=pair_alias))
        logs = (probe.get("backpack_logs") or {}).get(unit or "", {})
        if logs.get("bind_errors", 0) > 0:
            report.add(Finding("warn", "tunnel_bind_errors", f"تونل {alias}: خطای bind در لاگ",
                               f"count={logs.get('bind_errors')} (ناشی از پورت تکراری در کانفیگ)", server=alias,
                               fixable=True, fix_kind="dedupe_tunnel"))
        if logs.get("still_not_answering", 0) > 0:
            last_lines = logs.get("last_lines") or []
            last_line = last_lines[-1] if last_lines else ""
            active_outage = False
            if last_line and ("still not answering" in last_line or "nothing is answering" in last_line):
                try:
                    parsed = dt.datetime.strptime(dt.datetime.utcnow().strftime("%Y ") + last_line[:15], "%Y %b %d %H:%M:%S")
                    active_outage = (dt.datetime.utcnow() - parsed).total_seconds() <= 600
                except Exception:  # noqa: BLE001
                    active_outage = False
            report.add(Finding("critical" if active_outage else "warn", "tunnel_not_answering",
                               f"تونل {alias}: رویداد پاسخ ندادن سمت خارج",
                               f"count={logs.get('still_not_answering')} last={last_line[:160]}",
                               server=alias))
        if logs.get("handshake_failures", 0) > 0 or logs.get("not_up_warnings", 0) > 0:
            last_lines = logs.get("last_lines") or []
            last_hs = next((l for l in reversed(last_lines) if "handshake" in l or "not up yet" in l or "did not answer" in l), last_lines[-1] if last_lines else "")
            report.add(Finding("critical", "tunnel_handshake_failed", f"تونل {alias}: هندشیک با سرور خارج برقرار نمی‌شود",
                               f"handshake_failures={logs.get('handshake_failures', 0)} not_up={logs.get('not_up_warnings', 0)} last={last_hs[:170]}",
                               server=alias))

        # Cross-check dial side config against the paired foreign server's listen config.
        dial_l3 = cfg_entry.get("l3") or {}
        pair_cfgs = (pair_probe.get("backpack_configs") or []) if pair_alias else []
        listen_cfgs = [b for b in pair_cfgs if (b.get("l3") or {}).get("mode") == "listen"]
        if dial_l3.get("mode") == "dial" and pair_cfgs:
            addr = str(dial_l3.get("addr") or "")
            dial_port = addr.rsplit(":", 1)[-1] if ":" in addr else ""
            token = dial_l3.get("token") or ""
            matched = False
            for lc in listen_cfgs:
                ll3 = lc.get("l3") or {}
                laddr = str(ll3.get("addr") or "")
                lport = laddr.rsplit(":", 1)[-1] if ":" in laddr else ""
                if lport == dial_port and (not token or ll3.get("token") == token):
                    matched = True
                    break
            if not matched:
                peer_desc = ", ".join(
                    f"{lc.get('path')}:port={(lc.get('l3') or {}).get('addr')},token={(str((lc.get('l3') or {}).get('token') or ''))[:8]}…"
                    for lc in listen_cfgs
                ) or "no listen config found"
                report.add(Finding("critical", "tunnel_peer_mismatch",
                                   f"تونل {alias}: کانفیگ سمت خارج ({pair_alias}) با dial هم‌خوانی ندارد",
                                   f"dial={addr} token={token[:8]}… | peer: {peer_desc}", server=alias))

    # ---- panel-level operations / inbounds / hosts ----------------------
    active_ids = [n["id"] for n in active_nodes]
    all_ops = snap_ops
    cutoff = dt.datetime.utcnow() - dt.timedelta(minutes=settings["stuck_op_minutes"])
    stuck = []
    for op in all_ops:
        if op["node_id"] not in active_ids or op["status"] not in ("pending", "retrying"):
            continue
        t = _parse_dt(op.get("updated_at") or op.get("created_at"))
        if t is not None and t <= cutoff:
            stuck.append(op)
    for op in stuck:
        report.add(Finding("warn", "stuck_operation", f"عملیات گیرکرده روی نود {op['node_id']} (id={op['id']})",
                           f"type={op['operation_type']} status={op['status']} attempts={op['attempts']} err={op['last_error'][:140]}",
                           node_id=op["node_id"], fixable=True, fix_kind="stuck_ops"))

    for op in all_ops[:80]:
        if op["status"] == "failed" and op["node_id"] in active_ids:
            report.add(Finding("warn", "failed_operation", f"عملیات ناموفق روی نود {op['node_id']} (id={op['id']})",
                               f"type={op['operation_type']} err={op['last_error'][:140]}", node_id=op["node_id"]))

    panel_tags = {i["tag"] for i in snap_inbounds}
    all_cfg_tags = set(orphan_state.active_tags)
    extra_tags = sorted(all_cfg_tags - panel_tags - {"API_INBOUND"})
    if extra_tags:
        report.add(Finding("info", "config_inbound_extra",
                           f"{len(extra_tags)} اینباند در کانفیگ نود هست ولی در جدول inbounds پنل نیست",
                           ", ".join(extra_tags[:12])))

    actions = snap_actions
    for act in actions:
        if act["action_type"] in ("inbound.delete", "inbound.create", "inbound.update", "xray.config.update"):
            sev = "info"
            if act["action_type"] == "inbound.delete":
                sev = "warn"
            report.add(Finding(sev, "recent_action", f"تغییر اخیر پنل: {act['action_type']} روی {act['resource_key']}",
                               f"by={act['actor']} at={act['created_at']} id={act['id']}"))

    # ---- log-based error scan (panel, node agents, xray, tunnels) --------
    try:
        events = errs.scan_errors(host_probes, panel, ops=all_ops)
    except Exception as exc:  # noqa: BLE001
        events = []
        report.add(Finding("warn", "log_scan_failed", "اسکن خطاهای لاگ ناموفق بود", str(exc)))
    report.errors = events
    unit_to_node: dict[tuple[str, str], int] = {}
    for nid, info in report.runtime.items():
        if info.get("server_alias") and info.get("unit"):
            unit_to_node[(info["server_alias"], info["unit"])] = int(nid)
    for ev in events:
        if ev.code in ("tunnel_handshake", "tunnel_not_answering", "tunnel_bind"):
            if any(f.code.startswith("tunnel_") and f.server == ev.server for f in report.findings):
                continue
        report.add(
            Finding(
                ev.severity,
                f"{'oldlog' if ev.stale else 'log'}_{ev.code}",
                f"[{ev.server}/{ev.unit}] {ev.title}" + (" (قدیمی‌تر از یک ساعت)" if ev.stale else ""),
                f"count={ev.count} last={ev.last_line[:200]}",
                server=ev.server,
                node_id=unit_to_node.get((ev.server, ev.unit)),
                fixable=bool(ev.fix_kind),
                fix_kind=ev.fix_kind,
            )
        )

    report.matrix = build_port_matrix(cfg, probes, nodes)
    diagnose.correlate(cfg, report)
    return report
