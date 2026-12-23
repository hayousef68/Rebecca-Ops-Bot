"""Orphan detection: deleted nodes, dead inbounds/hosts and dangling routing references.

The panel keeps rows for deleted nodes (status='deleted'). Their inbounds can remain in the
``inbounds`` table and hosts can keep pointing at those inbound tags. Clients then receive
configs whose inbound no longer exists on any active node and show them as unavailable.

This module compares the panel database with the *real* active node configs (the source of
truth) and reports every dangling reference, together with the deleted node it came from.
It is pure/read-only; the cleanup lives in ``fixer``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Outbound tags that Xray always knows even when they are not listed in "outbounds".
_BUILTIN_OUTBOUNDS = {"DIRECT", "BLOCK"}
# Keys that select traffic in a routing rule besides inboundTag.
_OTHER_SELECTORS = {
    "port", "network", "protocol", "domain", "domains", "ip", "source",
    "sourcePort", "user", "attrs", "localIP", "localPort",
}


def inbound_tags(cfg: dict[str, Any]) -> set[str]:
    return {str(i.get("tag")) for i in (cfg.get("inbounds") or []) if isinstance(i, dict) and i.get("tag")}


def outbound_tags(cfg: dict[str, Any]) -> set[str]:
    tags = {str(o.get("tag")) for o in (cfg.get("outbounds") or []) if isinstance(o, dict) and o.get("tag")}
    return tags | _BUILTIN_OUTBOUNDS


def config_ports(cfg: dict[str, Any]) -> set[int]:
    ports: set[int] = set()
    for inb in cfg.get("inbounds") or []:
        if not isinstance(inb, dict):
            continue
        p = inb.get("port")
        if isinstance(p, str) and p.isdigit():
            p = int(p)
        if isinstance(p, int) and 0 < p < 65536:
            ports.add(p)
    return ports


def _rule_inbounds(rule: dict[str, Any]) -> list[str]:
    it = rule.get("inboundTag")
    if isinstance(it, str):
        return [it]
    if isinstance(it, list):
        return [str(t) for t in it]
    return []


def dangling_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Routing rules that reference inbound/outbound tags absent from this node config."""
    in_tags = inbound_tags(cfg)
    out_tags = outbound_tags(cfg)
    out: list[dict[str, Any]] = []
    rules = (cfg.get("routing") or {}).get("rules") or []
    if not isinstance(rules, list):
        return out
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        tags = _rule_inbounds(rule)
        missing_in = [t for t in tags if t not in in_tags]
        out_tag = rule.get("outboundTag")
        missing_out = str(out_tag) if out_tag and str(out_tag) not in out_tags else ""
        if missing_in or missing_out:
            out.append({
                "index": idx,
                "inbound_tags": tags,
                "outbound_tag": out_tag,
                "missing_inbounds": missing_in,
                "missing_outbound": missing_out,
            })
    return out


def clean_rules(cfg: dict[str, Any]) -> tuple[int, list[str]]:
    """Remove dangling inbound/outbound references from routing rules in-place.

    Returns (number of rules dropped, human readable changes). A rule pointing at a missing
    outbound is dropped; missing inbound tags are pruned and the rule is dropped only when
    it selected traffic solely by those tags.
    """
    routing = cfg.get("routing")
    if not isinstance(routing, dict) or not isinstance(routing.get("rules"), list):
        return 0, []
    in_tags = inbound_tags(cfg)
    out_tags = outbound_tags(cfg)
    new_rules: list[Any] = []
    dropped = 0
    changes: list[str] = []
    for rule in routing["rules"]:
        if not isinstance(rule, dict):
            new_rules.append(rule)
            continue
        out_tag = rule.get("outboundTag")
        if out_tag and str(out_tag) not in out_tags:
            dropped += 1
            changes.append(f"قانون روتینگ با اوتباند ناموجود «{out_tag}» حذف شد")
            continue
        tags = _rule_inbounds(rule)
        missing = [t for t in tags if t not in in_tags]
        if not missing:
            new_rules.append(rule)
            continue
        remaining = [t for t in tags if t in in_tags]
        if remaining:
            nr = dict(rule)
            nr["inboundTag"] = remaining
            new_rules.append(nr)
            changes.append("اینباند ناموجود " + "، ".join(f"«{t}»" for t in missing) + " از قانون روتینگ حذف شد")
            continue
        if any(k in rule for k in _OTHER_SELECTORS):
            nr = dict(rule)
            nr.pop("inboundTag", None)
            new_rules.append(nr)
            changes.append("اینباند ناموجود " + "، ".join(f"«{t}»" for t in missing) + " از قانون روتینگ حذف شد")
        else:
            dropped += 1
            changes.append("قانون روتینگ اینباند ناموجود " + "، ".join(f"«{t}»" for t in missing) + " حذف شد")
    if changes:
        routing["rules"] = new_rules
    return dropped, changes


@dataclass
class OrphanState:
    complete: bool = True
    active_tags: list[str] = field(default_factory=list)
    inbounds_total: int = 0
    hosts_total: int = 0
    deleted_nodes: list[dict[str, Any]] = field(default_factory=list)
    orphan_inbounds: list[dict[str, Any]] = field(default_factory=list)
    orphan_hosts: list[dict[str, Any]] = field(default_factory=list)
    orphan_rules: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "complete": self.complete,
            "active_tags": list(self.active_tags),
            "inbounds_total": self.inbounds_total,
            "hosts_total": self.hosts_total,
            "deleted_nodes": list(self.deleted_nodes),
            "orphan_inbounds": list(self.orphan_inbounds),
            "orphan_hosts": list(self.orphan_hosts),
            "orphan_rules": list(self.orphan_rules),
        }

    def counts(self) -> dict[str, int]:
        return {
            "hosts": len(self.orphan_hosts),
            "inbounds": len(self.orphan_inbounds),
            "rules": len(self.orphan_rules),
            "deleted_nodes": len(self.deleted_nodes),
        }


def _deleted_node_brief(node: dict[str, Any], cfg: dict[str, Any] | None) -> dict[str, Any]:
    tags = sorted(inbound_tags(cfg)) if cfg else []
    ports = sorted(config_ports(cfg)) if cfg else []
    return {
        "id": int(node.get("id") or 0),
        "name": node.get("name") or "",
        "address": node.get("address") or "",
        "status": node.get("xray_status") or "",
        "tags": tags,
        "ports": ports,
        "has_config": bool(cfg),
    }


def analyze(snap: dict[str, Any], node_configs: dict[int, dict[str, Any]], complete: bool = True) -> OrphanState:
    """Compare panel tables with the active node configs and list every dangling reference.

    ``complete=False`` means at least one active node's config could not be read (or there is
    no active node at all). In that case we cannot know which tags are really served, so
    panel-side orphan hosts/inbounds are not reported; only routing rules of loaded configs are.
    """
    state = OrphanState(complete=bool(complete))
    active_tags: set[str] = set()
    for cfg in node_configs.values():
        active_tags |= inbound_tags(cfg)
    state.active_tags = sorted(active_tags)

    nodes = snap.get("nodes") or []
    deleted_rows = [n for n in nodes if n.get("status") == "deleted"]
    deleted_cfgs: dict[int, dict[str, Any]] = snap.get("deleted_configs") or {}
    tag_owner: dict[str, list[dict[str, Any]]] = {}
    for n in deleted_rows:
        nid = int(n.get("id") or 0)
        brief = _deleted_node_brief(n, deleted_cfgs.get(nid))
        state.deleted_nodes.append(brief)
        for tag in brief["tags"]:
            tag_owner.setdefault(tag, []).append(brief)

    def owners_of(tag: str) -> list[dict[str, Any]]:
        return [{"id": o["id"], "name": o["name"]} for o in tag_owner.get(tag, [])]

    inbounds = snap.get("inbounds") or []
    hosts = snap.get("hosts") or []
    state.inbounds_total = len(inbounds)
    state.hosts_total = len(hosts)

    hosts_per_tag: dict[str, int] = {}
    for h in hosts:
        tag = str(h.get("inbound_tag") or "")
        if tag:
            hosts_per_tag[tag] = hosts_per_tag.get(tag, 0) + 1

    for row in inbounds:
        tag = str(row.get("tag") or "")
        if not complete or not tag or tag in active_tags:
            continue
        owners = owners_of(tag)
        state.orphan_inbounds.append({
            "id": int(row.get("id") or 0),
            "tag": tag,
            "reason": "deleted_node" if owners else "missing",
            "deleted_nodes": owners,
            "hosts": hosts_per_tag.get(tag, 0),
        })

    for h in hosts:
        tag = str(h.get("inbound_tag") or "")
        if not complete or not tag or tag in active_tags:
            continue
        owners = owners_of(tag)
        state.orphan_hosts.append({
            "id": int(h.get("id") or 0),
            "remark": h.get("remark") or "",
            "address": h.get("address") or "",
            "port": h.get("port"),
            "inbound_tag": tag,
            "is_disabled": bool(h.get("is_disabled")),
            "reason": "deleted_node" if owners else "missing",
            "deleted_nodes": owners,
        })

    for nid, cfg in node_configs.items():
        for d in dangling_rules(cfg):
            state.orphan_rules.append({"node_id": int(nid), **d})
    return state
