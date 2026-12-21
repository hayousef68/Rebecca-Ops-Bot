from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Any


class WireGuardNoteError(ValueError):
    pass


_TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def validate_wg_key(raw: str, field: str = "key") -> str:
    key = (raw or "").strip()
    if not key:
        raise WireGuardNoteError(f"{field} is empty")
    if any(ch.isspace() for ch in key):
        raise WireGuardNoteError(f"{field} contains whitespace: {key!r}")
    try:
        decoded = base64.b64decode(key.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        # Common mistake: putting an address such as 100.108.111.60/32 here.
        raise WireGuardNoteError(f"{field} is not a valid base64 WireGuard key: {key!r}") from exc
    if len(decoded) != 32:
        raise WireGuardNoteError(f"{field} must decode to 32 bytes, got {len(decoded)}: {key!r}")
    return key


def _parse_sections(text: str) -> dict[str, list[dict[str, str]]]:
    sections: dict[str, list[dict[str, str]]] = {}
    current: dict[str, str] | None = None
    current_name: str | None = None
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name not in ("interface", "peer"):
                current = None
                current_name = None
                continue
            current_name = name
            current = {}
            sections.setdefault(name, []).append(current)
            continue
        if current is None or "=" not in line:
            continue
        k, v = line.split("=", 1)
        current[k.strip().lower()] = v.strip()
    return sections


def _split_list(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


def _ensure_cidr(value: str) -> str:
    if "/" in value:
        # validate
        ipaddress.ip_network(value, strict=False)
        return value
    ip = ipaddress.ip_address(value)
    return f"{value}/32" if ip.version == 4 else f"{value}/128"


def _validate_endpoint(endpoint: str) -> str:
    endpoint = endpoint.strip()
    if not endpoint:
        raise WireGuardNoteError("Endpoint is empty")
    if endpoint.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", endpoint)
        if not m:
            raise WireGuardNoteError(f"invalid IPv6 Endpoint: {endpoint!r}")
        host, port_s = m.groups()
    else:
        if ":" not in endpoint:
            raise WireGuardNoteError(f"Endpoint must be host:port, got {endpoint!r}")
        host, port_s = endpoint.rsplit(":", 1)
        if ":" in host:
            raise WireGuardNoteError(f"IPv6 Endpoint must use [addr]:port form: {endpoint!r}")
    if not host:
        raise WireGuardNoteError("Endpoint host is empty")
    if not port_s.isdigit():
        raise WireGuardNoteError(f"Endpoint port is not numeric: {endpoint!r}")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise WireGuardNoteError(f"Endpoint port out of range: {port}")
    return f"{host}:{port}" if not endpoint.startswith("[") else f"[{host}]:{port}"


def parse_wireguard_note(text: str) -> dict[str, Any]:
    """Parse a standard WireGuard client config/note.

    Supports one or more [Peer] sections. Raises WireGuardNoteError with a
    clear message on invalid or missing values.
    """
    if not text or "[interface]" not in text.lower():
        raise WireGuardNoteError("note does not contain an [Interface] section")
    sections = _parse_sections(text)
    ifaces = sections.get("interface") or []
    if not ifaces:
        raise WireGuardNoteError("note does not contain an [Interface] section")
    iface = ifaces[0]
    if "privatekey" not in iface:
        raise WireGuardNoteError("Interface.PrivateKey is missing")
    private_key = validate_wg_key(iface["privatekey"], "Interface.PrivateKey")
    if "address" not in iface:
        raise WireGuardNoteError("Interface.Address is missing")
    addresses = [_ensure_cidr(a) for a in _split_list(iface["address"])]
    if not addresses:
        raise WireGuardNoteError("Interface.Address is empty")
    mtu = 1420
    if "mtu" in iface and iface["mtu"].strip():
        if not iface["mtu"].strip().isdigit():
            raise WireGuardNoteError(f"Interface.MTU is not numeric: {iface['mtu']!r}")
        mtu = int(iface["mtu"].strip())
        if not (576 <= mtu <= 65535):
            raise WireGuardNoteError(f"Interface.MTU out of range: {mtu}")

    peers: list[dict[str, Any]] = []
    for idx, peer in enumerate(sections.get("peer") or [], start=1):
        if "publickey" not in peer:
            raise WireGuardNoteError(f"Peer #{idx}: PublicKey is missing")
        pub = validate_wg_key(peer["publickey"], f"Peer #{idx}.PublicKey")
        if "endpoint" not in peer:
            raise WireGuardNoteError(f"Peer #{idx}: Endpoint is missing")
        endpoint = _validate_endpoint(peer["endpoint"])
        allowed = [_ensure_cidr(x) for x in _split_list(peer.get("allowedips", ""))]
        if not allowed:
            allowed = ["0.0.0.0/0", "::/0"]
        p: dict[str, Any] = {
            "publicKey": pub,
            "endpoint": endpoint,
            "allowedIPs": allowed,
        }
        if peer.get("presharedkey"):
            p["preSharedKey"] = validate_wg_key(peer["presharedkey"], f"Peer #{idx}.PresharedKey")
        ka = peer.get("persistentkeepalive", "").strip()
        if ka:
            if not ka.isdigit() or not (0 <= int(ka) <= 65535):
                raise WireGuardNoteError(f"Peer #{idx}.PersistentKeepalive is invalid: {ka!r}")
            if int(ka) > 0:
                p["keepAlive"] = int(ka)
        peers.append(p)
    if not peers:
        raise WireGuardNoteError("note does not contain a [Peer] section")

    return {
        "private_key": private_key,
        "addresses": addresses,
        "mtu": mtu,
        "peers": peers,
    }


def build_wireguard_outbound(
    note: dict[str, Any],
    tag: str,
    workers: int = 2,
    no_kernel_tun: bool = False,
) -> dict[str, Any]:
    tag = (tag or "").strip()
    if not _TAG_RE.match(tag):
        raise WireGuardNoteError("outbound tag must match [A-Za-z0-9_.-]{1,64}")
    if tag.upper() in ("DIRECT", "BLOCK"):
        raise WireGuardNoteError("outbound tag cannot be DIRECT or BLOCK")
    return {
        "tag": tag,
        "protocol": "wireguard",
        "settings": {
            "secretKey": note["private_key"],
            "address": list(note["addresses"]),
            "peers": [dict(p) for p in note["peers"]],
            "mtu": int(note.get("mtu", 1420)),
            "workers": int(workers),
            "noKernelTun": bool(no_kernel_tun),
        },
    }


def upsert_outbound(cfg: dict[str, Any], outbound: dict[str, Any]) -> str:
    """Insert or replace an outbound by tag. Returns 'replaced' or 'added'."""
    outbounds = cfg.setdefault("outbounds", [])
    tag = outbound["tag"]
    for i, existing in enumerate(outbounds):
        if existing.get("tag") == tag:
            outbounds[i] = outbound
            return "replaced"
    outbounds.append(outbound)
    return "added"


_SELECTOR_KEYS = {
    "inboundTag", "port", "network", "protocol", "domain", "domains", "ip",
    "source", "sourcePort", "user", "attrs", "localIP", "localPort",
}


def _is_catch_all(rule: dict[str, Any]) -> bool:
    return not any(k in rule for k in _SELECTOR_KEYS)


def inbound_tags_for_port(cfg: dict[str, Any], port: int) -> list[str]:
    tags: list[str] = []
    for inb in cfg.get("inbounds", []) or []:
        p = inb.get("port")
        if isinstance(p, str) and p.isdigit():
            p = int(p)
        if p == int(port):
            tag = inb.get("tag")
            if tag:
                tags.append(str(tag))
    return tags


def upsert_routing_rule(cfg: dict[str, Any], inbound_tags: list[str], outbound_tag: str) -> None:
    """Route the given inbound tags to outbound_tag, replacing conflicting rules.

    Removes those inbound tags from older rules, drops rules that become empty,
    and inserts a dedicated rule before any catch-all rule.
    """
    tags = []
    for t in inbound_tags:
        if t and t not in tags:
            tags.append(t)
    if not tags:
        raise WireGuardNoteError("no inbound tags to route")
    routing = cfg.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    new_rules: list[dict[str, Any]] = []
    tagset = set(tags)
    for rule in rules:
        if "inboundTag" not in rule:
            new_rules.append(rule)
            continue
        old_tags = rule.get("inboundTag")
        if isinstance(old_tags, str):
            old_tags = [old_tags]
        remaining = [t for t in old_tags if t not in tagset]
        if remaining == old_tags:
            new_rules.append(rule)
            continue
        if remaining:
            nr = dict(rule)
            nr["inboundTag"] = remaining
            new_rules.append(nr)
        else:
            # If the rule only selected by inboundTag, it is now empty -> drop it.
            if not any(k in rule for k in (_SELECTOR_KEYS - {"inboundTag"})):
                continue
            nr = dict(rule)
            nr.pop("inboundTag", None)
            new_rules.append(nr)
    new_rule = {"type": "field", "inboundTag": tags, "outboundTag": outbound_tag}
    insert_at = len(new_rules)
    for i, rule in enumerate(new_rules):
        if _is_catch_all(rule):
            insert_at = i
            break
    new_rules.insert(insert_at, new_rule)
    routing["rules"] = new_rules


def route_for_inbound(cfg: dict[str, Any], inbound_tag: str) -> str | None:
    for rule in (cfg.get("routing") or {}).get("rules", []) or []:
        it = rule.get("inboundTag")
        if isinstance(it, str):
            it = [it]
        if it and inbound_tag in it:
            return rule.get("outboundTag")
    return None


def config_link_issues(cfg: dict[str, Any]) -> list[str]:
    """Static checks: invalid WG keys, orphan routing references, duplicate routes."""
    issues: list[str] = []
    out_tags = {str(o.get("tag")) for o in cfg.get("outbounds", []) or [] if o.get("tag")}
    in_tags = {str(i.get("tag")) for i in cfg.get("inbounds", []) or [] if i.get("tag")}
    for ob in cfg.get("outbounds", []) or []:
        if ob.get("protocol") != "wireguard":
            continue
        tag = ob.get("tag", "?")
        s = ob.get("settings") or {}
        try:
            validate_wg_key(s.get("secretKey", ""), f"outbound {tag}.secretKey")
        except WireGuardNoteError as exc:
            issues.append(str(exc))
        for idx, peer in enumerate(s.get("peers") or [], start=1):
            try:
                validate_wg_key(peer.get("publicKey", ""), f"outbound {tag}.peer{idx}.publicKey")
            except WireGuardNoteError as exc:
                issues.append(str(exc))
            if peer.get("preSharedKey"):
                try:
                    validate_wg_key(peer["preSharedKey"], f"outbound {tag}.peer{idx}.preSharedKey")
                except WireGuardNoteError as exc:
                    issues.append(str(exc))
            if not peer.get("endpoint"):
                issues.append(f"outbound {tag}.peer{idx} has no endpoint")
    seen: dict[str, str] = {}
    for rule in (cfg.get("routing") or {}).get("rules", []) or []:
        out = rule.get("outboundTag")
        if out and out not in out_tags:
            issues.append(f"routing rule references missing outbound: {out}")
        it = rule.get("inboundTag")
        if isinstance(it, str):
            it = [it]
        for t in it or []:
            if t not in in_tags:
                issues.append(f"routing rule references missing inbound: {t}")
            if t in seen:
                issues.append(f"inbound {t} is routed by multiple rules ({seen[t]} and {out})")
            else:
                seen[t] = out or "?"
    return issues
