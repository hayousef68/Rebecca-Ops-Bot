from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import fullcheck
from . import deepdiag, fixer, formatting, heal, ops, phpmyadmin, wireguard
from .config import audit_settings, load_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rebecca-ops", description="Rebecca panel/server/tunnel operations CLI")
    parser.add_argument("--config", default=None, help="path to config.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="run full audit")
    p_audit.add_argument("--json", action="store_true")
    p_audit.add_argument("--no-runtime", action="store_true")

    sub.add_parser("nodes", help="list panel nodes")
    sub.add_parser("ports", help="show port matrix")
    sub.add_parser("phpmyadmin", help="check embedded phpMyAdmin health")
    p_ob = sub.add_parser("outbounds", help="show node outbounds and routing")
    p_ob.add_argument("node_id", type=int)

    p_check = sub.add_parser("check", help="full check; --fix KEY applies one fix")
    p_check.add_argument("--fix", action="append", metavar="KEY")
    p_srv = sub.add_parser("server", help="deep diagnosis of one server")
    p_srv.add_argument("server_alias", help="alias from config.json, or panel")
    sub.add_parser("panel", help="deep diagnosis of the panel and its database")
    p_port = sub.add_parser("port", help="trace one port from the panel to the node and tunnel")
    p_port.add_argument("port", type=int)
    sub.add_parser("net", help="ping and packet loss between servers")
    p_rep = sub.add_parser("report", help="write every diagnosis to one text file")
    p_rep.add_argument("--out", default="rebecca-report.txt")
    sub.add_parser("fix-safe", help="apply safe automatic fixes")
    p_err = sub.add_parser("errors", help="show recent panel/xray/tunnel errors from logs")
    p_err.add_argument("--json", action="store_true")
    p_heal = sub.add_parser("heal", help="scan and auto-fix all known errors")
    p_heal.add_argument("--json", action="store_true")
    p_dedupe = sub.add_parser("dedupe-tunnel", help="remove duplicate ports from tunnel config")
    p_dedupe.add_argument("server_alias")

    p_wg = sub.add_parser("wg", help="apply WireGuard note as outbound (and route a port)")
    p_wg.add_argument("--node", type=int, required=True)
    p_wg.add_argument("--port", type=int, default=None)
    p_wg.add_argument("--tag", default=None)
    p_wg.add_argument("--file", required=True)

    p_val = sub.add_parser("validate-note", help="parse and validate a WireGuard note")
    p_val.add_argument("--file", required=True)
    p_val.add_argument("--tag", default=None)

    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    ssh = ops.make_ssh(cfg)
    panel = ops.make_panel(cfg, ssh)

    if args.cmd == "check":
        if args.fix:
            print("\n".join(fullcheck.apply(cfg, ssh, panel, args.fix)))
        else:
            result = fullcheck.run(cfg, ssh, panel)
            print(fullcheck.format_result(result))
            for i in result["issues"]:
                if i["fix"]:
                    print(f"--fix {i['key']}  {i['fix']}")
        return 0

    if args.cmd == "server":
        print(deepdiag._plain(deepdiag.format_server(deepdiag.server_deep(cfg, ssh, args.server_alias))))
        return 0
    if args.cmd == "panel":
        print(deepdiag._plain(deepdiag.format_panel(deepdiag.panel_deep(cfg, ssh, panel))))
        return 0
    if args.cmd == "port":
        trace = deepdiag.trace_port(cfg, ssh, panel, args.port)
        print(deepdiag._plain(deepdiag.format_trace(trace)))
        return 0 if trace["ok"] else 1
    if args.cmd == "net":
        print(deepdiag._plain(deepdiag.format_net(deepdiag.net_matrix(cfg, ssh))))
        return 0
    if args.cmd == "report":
        Path(args.out).write_text(deepdiag.build_report(cfg, ssh, panel), encoding="utf-8")
        print(args.out)
        return 0

    if args.cmd == "validate-note":
        text = Path(args.file).read_text(encoding="utf-8")
        note = wireguard.parse_wireguard_note(text)
        out = wireguard.build_wireguard_outbound(note, args.tag or "wg_test")
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "wg":
        text = Path(args.file).read_text(encoding="utf-8")
        res = ops.apply_wireguard_outbound(cfg, ssh, panel, args.node, text, port=args.port, tag=args.tag)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 2

    if args.cmd == "dedupe-tunnel":
        print("\n".join(fixer.dedupe_tunnel_ports(cfg, ssh, args.server_alias)))
        return 0

    if args.cmd == "phpmyadmin":
        snap = panel.snapshot()
        data = phpmyadmin.probe(cfg, ssh, snap.get("settings") or {})
        print(formatting.format_phpmyadmin(data))
        return 0

    if args.cmd == "outbounds":
        print(formatting.format_outbounds(panel.node_config(args.node_id), args.node_id))
        return 0

    report = ops.get_report(cfg, ssh, panel, check_runtime=not getattr(args, "no_runtime", False))

    if args.cmd == "audit":
        if args.json:
            print(json.dumps({
                "counts": report.counts(),
                "findings": [f.__dict__ for f in report.findings],
                "errors": [e.__dict__ for e in report.errors],
                "matrix": report.matrix,
            }, ensure_ascii=False, indent=2))
        else:
            print(formatting.format_audit(report))
        return 0 if report.counts().get("critical", 0) == 0 else 1

    if args.cmd == "errors":
        if args.json:
            print(json.dumps([e.__dict__ for e in report.errors], ensure_ascii=False, indent=2))
        else:
            print(formatting.format_errors(report.errors, report.findings))
        return 0

    if args.cmd == "heal":
        res = heal.heal_all(cfg, ssh, panel, report)
        after = ops.get_report(cfg, ssh, panel, check_runtime=True)
        if args.json:
            print(json.dumps({"actions": res["actions"], "manual": res["manual"], "before": report.counts(), "after": after.counts()}, ensure_ascii=False, indent=2))
        else:
            print(formatting.format_heal(res, after))
        return 0 if after.counts().get("critical", 0) == 0 else 1

    if args.cmd == "nodes":
        print(formatting.format_nodes(report.nodes, report.runtime))
        return 0

    if args.cmd == "ports":
        print(formatting.format_ports(report.matrix, audit_settings(cfg)["ignored_forward_ports"]))
        return 0

    if args.cmd == "fix-safe":
        for line in ops.fix_safe(cfg, ssh, panel, report):
            print(line)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
