"""Diagnostics that mirror the Rebecca panel's own checks (Go master).

Sources in the panel repository:
  * internal/app/xrayconfig/diagnostics.go  (ConfigIssues: inbound/outbound/routing/host checks)
  * internal/app/xrayconfig/config.go      (validate, validateExecutableInbound, validateRealitySettings)
  * internal/app/xrayconfig/certificates.go (TLS certificate file inlining / expiry)
  * internal/app/xrayconfig/outbound_diagnostics.go (managed outbound checks)
  * internal/app/system/diagnostics.go     (required tables, node operations, telegram, webhook,
                                             outbound subscriptions, backup destination)
  * internal/app/nodecontroller/connection_diagnostics.go (transport identity/error states)

Everything here is read-only and returns plain dicts so ``audit`` can turn them into Finding rows.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any

from .config import panel_server
from .ssh import SSHManager

PROXY_PROTOCOLS = {"vmess", "vless", "trojan", "shadowsocks", "hysteria", "masque"}
AUXILIARY_PROTOCOLS = {"ssh", "mtproto", "web"}
VIRTUAL_TUNNEL_PROTOCOLS = {"openvpn", "wireguard", "l2tp", "pptp", "ikev2", "anyconnect", "sstp", "awg", "gre"}
VALID_NETWORKS = {"tcp", "raw", "ws", "grpc", "gun", "kcp", "quic", "http", "h2", "h3", "httpupgrade", "splithttp", "xhttp", "hysteria", "xdrive", "masque"}
_REALITY_SHORT_ID = re.compile(r"^[0-9a-fA-F]{2,16}$")
_BUILTIN_OUTBOUNDS = {"DIRECT", "BLOCK", "API"}


def _finding(severity: str, code: str, title: str, detail: str, *, target: str = "",
             node_id: int | None = None, server: str | None = None,
             fixable: bool = False, fix_kind: str | None = None) -> dict[str, Any]:
    return {"severity": severity, "code": code, "title": title, "detail": detail, "target": target,
            "node_id": node_id, "server": server, "fixable": fixable, "fix_kind": fix_kind}


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value == int(value) else None
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _parse_ports(value: Any) -> list[int]:
    """Port or comma-separated port list, same rules as panel parseConfigPortList."""
    if isinstance(value, bool):
        raise ValueError("port must be a number")
    if isinstance(value, (int, float)):
        p = _as_int(value)
        if p is None:
            raise ValueError("port must be an integer")
        ports = [p]
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("port is required")
        ports = []
        for part in text.split(","):
            part = part.strip()
            if not part.isdigit():
                raise ValueError("port must be a number")
            ports.append(int(part))
        if len(set(ports)) != len(ports):
            raise ValueError("port is listed more than once")
    else:
        raise ValueError("port must be a number")
    for p in ports:
        if p < 1 or p > 65535:
            raise ValueError("port must be between 1 and 65535")
    return ports


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in value.replace(",", " ").split() if v.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def _first_non_empty(*values: Any) -> str:
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _vless_flow_supported(inbound: dict[str, Any]) -> bool:
    stream = inbound.get("streamSettings") or {}
    network = str(stream.get("network") or "tcp").lower()
    if network not in ("tcp", "raw"):
        return False
    security = str(stream.get("security") or "").lower()
    if security not in ("tls", "reality"):
        return bool((inbound.get("settings") or {}).get("encryption"))
    ns = stream.get("tcpSettings") or stream.get("rawSettings") or {}
    header = ns.get("header") if isinstance(ns, dict) else {}
    header_type = str((header or {}).get("type") or "none").lower()
    return header_type != "http"


def _valid_reality_key(value: str) -> bool:
    stripped = re.sub(r"\s+", "", value or "")
    if not stripped:
        return False
    if len(stripped) == 64:
        try:
            return len(bytes.fromhex(stripped)) == 32
        except ValueError:
            return False
    for enc in ("rawurl", "url", "rawstd", "std"):
        try:
            if enc == "rawurl":
                raw = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
            elif enc == "url":
                raw = base64.urlsafe_b64decode(stripped)
            elif enc == "rawstd":
                raw = base64.b64decode(stripped + "=" * (-len(stripped) % 4))
            else:
                raw = base64.b64decode(stripped)
            if len(raw) == 32:
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _inbound_errors(inbound: dict[str, Any]) -> list[str]:
    """Subset of panel validateExecutableInbound that catches real runtime failures."""
    tag = str(inbound.get("tag") or "")
    protocol = str(inbound.get("protocol") or "").lower()
    errors: list[str] = []
    if protocol in PROXY_PROTOCOLS or protocol in AUXILIARY_PROTOCOLS or protocol in VIRTUAL_TUNNEL_PROTOCOLS:
        if "port" not in inbound:
            errors.append(f"invalid inbound {tag!r}: port is required")
        else:
            try:
                _parse_ports(inbound.get("port"))
            except ValueError as exc:
                errors.append(f"invalid inbound {tag!r}: {exc}")
    if protocol == "vless":
        settings = inbound.get("settings") or {}
        flow = _first_non_empty(settings.get("flow"))
        if flow:
            if flow != "xtls-rprx-vision":
                errors.append(f"invalid inbound {tag!r}: VLESS flow must be xtls-rprx-vision")
            elif not _vless_flow_supported(inbound):
                errors.append(f"invalid inbound {tag!r}: VLESS flow requires TCP with TLS/REALITY (without HTTP header) or VLESS Encryption")
    if protocol == "shadowsocks":
        settings = inbound.get("settings") or {}
        method = str(settings.get("method") or "")
        if method.startswith("2022-"):
            key_len = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
                       "2022-blake3-chacha20-poly1305": 32}.get(method)
            if not key_len:
                errors.append(f"invalid inbound {tag!r}: unsupported multi-user Shadowsocks 2022 method {method!r}")
            else:
                try:
                    raw = base64.b64decode(str(settings.get("password") or ""))
                except Exception:  # noqa: BLE001
                    raw = b""
                if len(raw) != key_len:
                    errors.append(f"invalid inbound {tag!r}: Shadowsocks 2022 server password must be a base64-encoded {key_len}-byte key")
                if settings.get("clients") and "chacha" in method:
                    errors.append(f"invalid inbound {tag!r}: Shadowsocks 2022 chacha20-poly1305 does not support clients")
    stream = inbound.get("streamSettings") or {}
    if not isinstance(stream, dict) or not stream:
        return errors
    network = str(stream.get("network") or "tcp").lower()
    if network not in VALID_NETWORKS:
        errors.append(f"invalid inbound {tag!r}: unsupported stream network {network!r}")
    if protocol == "hysteria" and network != "hysteria":
        errors.append(f"invalid inbound {tag!r}: hysteria protocol requires hysteria stream network")
    security = str(stream.get("security") or "").lower()
    if security not in ("", "none", "tls", "reality"):
        errors.append(f"invalid inbound {tag!r}: unsupported stream security {security!r}")
    if security == "reality":
        reality = stream.get("realitySettings") or {}
        if protocol not in ("vless", "trojan"):
            errors.append(f"invalid inbound {tag!r}: REALITY is only supported for vless or trojan")
        elif network not in ("tcp", "raw", "grpc", "gun", "http", "h2", "xhttp", "splithttp"):
            errors.append(f"invalid inbound {tag!r}: REALITY is not supported on {network} network")
        if not isinstance(reality, dict) or not reality:
            errors.append(f"invalid inbound {tag!r}: realitySettings is required")
        else:
            settings = reality.get("settings") if isinstance(reality.get("settings"), dict) else {}
            target = _first_non_empty(reality.get("target"), reality.get("dest"), settings.get("target"), settings.get("dest"))
            if not target:
                errors.append(f"invalid inbound {tag!r}: realitySettings target is required")
            private_key = _first_non_empty(reality.get("privateKey"), settings.get("privateKey"))
            if not private_key:
                errors.append(f"invalid inbound {tag!r}: realitySettings privateKey is required")
            elif not _valid_reality_key(private_key):
                errors.append(f"invalid inbound {tag!r}: invalid REALITY private key")
            names = _str_list(reality.get("serverNames")) or _str_list(reality.get("serverName")) or _str_list(settings.get("serverName")) or _str_list(settings.get("sni"))
            if not names:
                errors.append(f"invalid inbound {tag!r}: realitySettings serverNames is required")
            for name in names:
                if "://" in name or "/" in name or (":" in name and not name.startswith("[")):
                    errors.append(f"invalid inbound {tag!r}: realitySettings serverName must not include scheme, path or port")
                    break
            short_ids = _str_list(reality.get("shortIds")) or _str_list(reality.get("shortId")) or _str_list(settings.get("shortIds")) or _str_list(settings.get("shortId"))
            if not short_ids:
                errors.append(f"invalid inbound {tag!r}: realitySettings shortIds is required")
            for sid in short_ids:
                if not _REALITY_SHORT_ID.match(sid) or len(sid) % 2:
                    errors.append(f"invalid inbound {tag!r}: realitySettings shortId must be even-length hex with 2-16 characters")
                    break
    return errors


def _managed_outbound_provider(outbound: dict[str, Any]) -> str:
    provider = str(outbound.get("rebecca_proxy") or "").strip().lower()
    if provider in ("tor", "windscribe", "psiphon"):
        return provider
    tag = str(outbound.get("tag") or "").strip().lower()
    for name in ("tor", "windscribe", "psiphon"):
        if tag == name or tag.startswith(name + "-"):
            return name
    return ""


def _managed_outbound_errors(outbound: dict[str, Any], provider: str) -> list[str]:
    tag = str(outbound.get("tag") or "")
    servers = ((outbound.get("settings") or {}).get("servers")) or []
    if str(outbound.get("protocol") or "").lower() != "socks" or not isinstance(servers, list) or not servers:
        return [f"Outbound {tag!r} is classified as {provider} but uses protocol {outbound.get('protocol')!r}; the managed service requires a local SOCKS server"]
    server = servers[0] if isinstance(servers[0], dict) else {}
    address = str(server.get("address") or "").strip().strip("[]")
    port = _as_int(server.get("port"))
    errs: list[str] = []
    if address not in ("127.0.0.1", "::1", "localhost") or port is None or not (1024 <= port <= 65535):
        errs.append(f"Managed {provider} outbound {tag!r} requires a loopback SOCKS address and port 1024-65535")
    if provider == "windscribe":
        users = server.get("users") or []
        first = users[0] if isinstance(users, list) and users and isinstance(users[0], dict) else {}
        if not first.get("user") or not first.get("pass"):
            errs.append(f"Windscribe outbound {tag!r} is missing SOCKS proxy credentials")
    return errs


def _certificate_entries(item: dict[str, Any]) -> list[dict[str, str]]:
    """TLS certificate/key file pairs referenced by an inbound or outbound."""
    stream = item.get("streamSettings") or {}
    if not isinstance(stream, dict):
        return []
    tls = stream.get("tlsSettings") or {}
    if not isinstance(tls, dict):
        return []
    certs = tls.get("certificates") or []
    out: list[dict[str, str]] = []
    if not isinstance(certs, list):
        return out
    for cert in certs:
        if not isinstance(cert, dict):
            continue
        usage = str(cert.get("usage") or "")
        if usage and usage != "encipherment":
            continue
        cpath = _first_non_empty(cert.get("certificateFile"), cert.get("certFile"), cert.get("certfile"))
        kpath = _first_non_empty(cert.get("keyFile"), cert.get("keyfile"))
        if cpath or kpath:
            out.append({"cert": cpath, "key": kpath})
    return out


def config_issues(target: str, label: str, config: dict[str, Any], extra_outbound_tags: set[str] | None = None,
                  outbound_tags_incomplete: bool = False) -> list[tuple[str, str, str, str, str]]:
    """Port of panel xrayconfig.ConfigIssues. Returns (severity, code, title, detail, resource)."""
    out: list[tuple[str, str, str, str, str]] = []
    if not isinstance(config, dict) or not config:
        return [("critical", "cfg_invalid_structure", f"{label}: کانفیگ Xray خالی یا نامعتبر است",
                 "config is empty", target)]
    inbounds = config.get("inbounds")
    outbounds = config.get("outbounds")
    if not isinstance(inbounds, list) or not inbounds:
        out.append(("critical", "cfg_invalid_structure", f"{label}: کانفیگ هیچ اینباندی ندارد",
                    "config doesn't have inbounds", target))
        inbounds = []
    if not isinstance(outbounds, list) or not outbounds:
        out.append(("critical", "cfg_invalid_structure", f"{label}: کانفیگ هیچ اوتباندی ندارد",
                    "config doesn't have outbounds", target))
        outbounds = []

    seen_in_tags: set[str] = set()
    in_tags: set[str] = set()
    port_owner: dict[int, str] = {}
    for idx, inbound in enumerate(inbounds):
        if not isinstance(inbound, dict):
            continue
        tag = str(inbound.get("tag") or "")
        if not tag:
            out.append(("critical", "cfg_inbound_tag_missing", f"{label}: اینباند شماره {idx + 1} تگ ندارد",
                        "all inbounds must have a unique tag", target))
            continue
        in_tags.add(tag)
        if "," in tag:
            out.append(("critical", "cfg_inbound_tag_invalid", f"{label}: تگ اینباند «{tag}» کاراکتر کاما دارد",
                        "character «,» is not allowed in inbound tag", target))
        if tag in seen_in_tags:
            out.append(("critical", "cfg_duplicate_inbound_tag", f"{label}: تگ اینباند «{tag}» تکراری است",
                        f"duplicate inbound tag: {tag}", tag))
        seen_in_tags.add(tag)
        for msg in _inbound_errors(inbound):
            out.append(("critical", "cfg_inbound_invalid", f"{label}: اینباند «{tag}» نامعتبر است", msg, tag))
        protocol = str(inbound.get("protocol") or "").lower()
        if protocol not in VIRTUAL_TUNNEL_PROTOCOLS and protocol in (PROXY_PROTOCOLS | AUXILIARY_PROTOCOLS):
            try:
                ports = _parse_ports(inbound.get("port"))
            except ValueError:
                ports = []
            for p in ports:
                if p in port_owner and port_owner[p] != tag:
                    out.append(("critical", "cfg_duplicate_port", f"{label}: پورت {p} در دو اینباند «{port_owner[p]}» و «{tag}» تکراری است",
                                f"duplicate inbound port: port {p} is already used in target", tag))
                port_owner.setdefault(p, tag)

    seen_out_tags: set[str] = set()
    out_tags: set[str] = set()
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or "")
        if not tag:
            out.append(("warn", "cfg_outbound_tag_missing", f"{label}: اوتباند بدون تگ وجود دارد",
                        "all outbounds must have a unique tag", target))
            continue
        out_tags.add(tag)
        if tag in seen_out_tags:
            out.append(("critical", "cfg_duplicate_outbound_tag", f"{label}: تگ اوتباند «{tag}» تکراری است",
                        f"duplicate outbound tag: {tag}", tag))
        seen_out_tags.add(tag)

    # Managed (tor/windscribe/psiphon) outbound rules from outbound_diagnostics.go.
    socks_ports: dict[int, str] = {}
    locations: dict[str, str] = {}
    windscribe_tag = ""
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or "")
        provider = _managed_outbound_provider(ob)
        if not provider:
            continue
        errs = _managed_outbound_errors(ob, provider)
        for msg in errs:
            out.append(("warn", "cfg_outbound_invalid", f"{label}: اوتباند مدیریت‌شده «{tag}» نامعتبر است", msg, tag))
        if errs:
            continue
        server = (ob.get("settings") or {}).get("servers", [{}])[0]
        port = _as_int(server.get("port"))
        if port in socks_ports:
            out.append(("warn", "cfg_outbound_invalid", f"{label}: دو اوتباند مدیریت‌شده از یک پورت SOCKS محلی استفاده می‌کنند",
                        f"managed outbounds {socks_ports[port]!r} and {tag!r} both use local SOCKS port {port}", tag))
        elif port is not None:
            socks_ports[port] = tag
        if provider == "windscribe":
            if windscribe_tag:
                out.append(("warn", "cfg_outbound_invalid", f"{label}: بیش از یک حساب Windscribe روی یک نود",
                            f"only one Windscribe account can run per node; outbounds {windscribe_tag!r} and {tag!r} conflict", tag))
            windscribe_tag = windscribe_tag or tag
        location = str(ob.get("rebecca_proxy_location") or "").strip().lower()
        if not location:
            parts = tag.lower().split("-")
            if len(parts) > 1 and len(parts[-1]) == 2:
                location = parts[-1]
        if location:
            key = f"{provider}:{location}"
            if key in locations:
                out.append(("warn", "cfg_outbound_invalid", f"{label}: لوکیشن تکراری در اوتباندهای مدیریت‌شده",
                            f"managed {provider} location {location!r} is used by both {locations[key]!r} and {tag!r}", tag))
            else:
                locations[key] = tag

    # Routing rules: panel routingIssues checks outboundTag against API/outbound/subscription tags.
    api = config.get("api") if isinstance(config.get("api"), dict) else {}
    known_out = set(out_tags) | _BUILTIN_OUTBOUNDS | set(extra_outbound_tags or set())
    if api.get("tag"):
        known_out.add(str(api["tag"]))
    rules = ((config.get("routing") or {}).get("rules")) if isinstance(config.get("routing"), dict) else []
    if isinstance(rules, list):
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            tag = str(rule.get("outboundTag") or "")
            if tag and tag not in known_out:
                if outbound_tags_incomplete and tag not in out_tags and tag not in _BUILTIN_OUTBOUNDS:
                    continue  # subscription outbounds could not be parsed; never guess
                out.append(("critical", "cfg_routing_missing_outbound",
                            f"{label}: قانون روتینگ {index + 1} به اوتباند ناموجود «{tag}» اشاره می‌کند",
                            f"Routing rule {index + 1} references missing outbound {tag!r}; matching traffic cannot reach its configured outbound",
                            tag))
            it = rule.get("inboundTag")
            if isinstance(it, str):
                it = [it]
            for t in it or []:
                if t not in in_tags:
                    out.append(("warn", "cfg_routing_missing_inbound",
                                f"{label}: قانون روتینگ {index + 1} به اینباند ناموجود «{t}» اشاره می‌کند",
                                f"Routing rule {index + 1} references missing inbound {t!r}", str(t)))
    return out


def collect_cert_refs(targets: list[tuple[str, str, dict[str, Any], int | None]]) -> list[dict[str, Any]]:
    """All certificate/key file pairs across targets: [{target,label,item,role,cert,key}]."""
    refs: list[dict[str, Any]] = []
    for target, label, config, _node_id in targets:
        if not isinstance(config, dict):
            continue
        for section in ("inbounds", "outbounds"):
            for item in config.get(section) or []:
                if not isinstance(item, dict):
                    continue
                for pair in _certificate_entries(item):
                    refs.append({"target": target, "label": label, "section": section,
                                 "tag": str(item.get("tag") or "?"), **pair})
    return refs


_CERT_SCRIPT = r'''
import json, os, subprocess
entries = json.loads(__ENTRIES__)
def run(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return 127, str(e)
files = {}
pairs = []
def check_file(path, role):
    if path in files:
        return files[path]
    r = {"exists": False, "error": "", "days_left": None}
    if not path:
        r["error"] = "empty path"
    elif ".." in path:
        r["error"] = "path must not contain '..'"
    else:
        try:
            st = os.stat(path)
            r["exists"] = True
            if not os.path.isfile(path):
                r["error"] = "not a regular file"
            elif st.st_size == 0:
                r["error"] = "file is empty"
            elif st.st_size > (1 << 20):
                r["error"] = "file exceeds 1 MiB"
        except FileNotFoundError:
            r["error"] = "file not found"
        except Exception as e:
            r["error"] = str(e)[:120]
    if r["exists"] and not r["error"] and role == "cert":
        rc, txt = run(["openssl", "x509", "-enddate", "-noout", "-in", path])
        if rc == 0 and "notAfter=" in txt:
            line = [l for l in txt.splitlines() if l.startswith("notAfter=")][0]
            try:
                import ssl, time
                r["days_left"] = int((ssl.cert_time_to_seconds(line[9:]) - time.time()) // 86400)
            except Exception as e:
                r["error"] = "certificate parse failed: " + str(e)[:80]
        elif rc == 127:
            r["no_openssl"] = True
        else:
            r["error"] = "certificate parse failed: " + txt.strip()[:120]
    files[path] = r
    return r
for e in entries:
    c, k = e.get("cert", ""), e.get("key", "")
    cr = check_file(c, "cert") if c else None
    kr = check_file(k, "key") if k else None
    match = None
    pair_error = ""
    if cr and kr and cr["exists"] and not cr["error"] and kr["exists"] and not kr["error"] and not cr.get("no_openssl"):
        rc1, cert_pub = run(["openssl", "x509", "-in", c, "-pubkey", "-noout"])
        rc2, key_pub = run(["openssl", "pkey", "-in", k, "-pubout"])
        if rc1 == 127 or rc2 == 127:
            match = None
        elif rc1 == 0 and rc2 == 0:
            def norm(s):
                return "".join(l.strip() for l in s.splitlines() if l.strip() and not l.startswith("-----"))
            match = norm(cert_pub) == norm(key_pub)
            if not match:
                pair_error = "TLS certificate/private key is missing, invalid or mismatched"
        else:
            pair_error = "TLS certificate/private key is missing, invalid or mismatched"
    pairs.append({"cert": c, "key": k, "cert_info": cr, "key_info": kr, "match": match, "pair_error": pair_error})
print(json.dumps({"files": files, "pairs": pairs}))
'''


def cert_findings(cfg: dict[str, Any], ssh: SSHManager, refs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate certificate files on the panel host (the panel inlines them before pushing to nodes)."""
    if not refs:
        return []
    entries = [{"cert": r["cert"], "key": r["key"]} for r in refs]
    script = _CERT_SCRIPT.replace("__ENTRIES__", repr(json.dumps(entries)))
    try:
        data = ssh.run_python_json(panel_server(cfg), script, timeout=45)
    except Exception:  # noqa: BLE001 - panel host problems are reported elsewhere
        return []
    if not isinstance(data, dict) or not data.get("pairs"):
        return []
    findings: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for ref, res in zip(refs, data["pairs"]):
        label, target, tag = ref["label"], ref["target"], ref["tag"]
        node_id = int(target.split(":", 1)[1]) if target.startswith("node:") and target.split(":", 1)[1].isdigit() else None
        for role, info in (("cert", res.get("cert_info")), ("key", res.get("key_info"))):
            if not info:
                continue
            path = ref[role]
            key = (target, path, role)
            if key in seen:
                continue
            seen.add(key)
            if info.get("error") and not info.get("no_openssl"):
                findings.append(_finding(
                    "critical", "cfg_cert_file",
                    f"{label}: فایل {('گواهی' if role == 'cert' else 'کلید')} TLS اینباند/اوتباند «{tag}» مشکل دارد",
                    f"{path}: {info['error']}", target=target, node_id=node_id))
            if role == "cert" and info.get("days_left") is not None:
                days = int(info["days_left"])
                if days < 0:
                    findings.append(_finding(
                        "critical", "cfg_cert_expired",
                        f"{label}: گواهی TLS «{tag}» منقضی شده است", f"{path}: {days} روز", target=target, node_id=node_id))
                elif days < 14:
                    findings.append(_finding(
                        "warn", "cfg_cert_expiring",
                        f"{label}: گواهی TLS «{tag}» تا {days} روز دیگر منقضی می‌شود", path, target=target, node_id=node_id))
        if res.get("match") is False or res.get("pair_error"):
            findings.append(_finding(
                "critical", "cfg_cert_mismatch",
                f"{label}: گواهی و کلید TLS «{tag}» با هم نمی‌خوانند",
                res.get("pair_error") or "certificate/private key mismatch",
                target=target, node_id=node_id))
    return findings


def config_targets(snap: dict[str, Any], node_configs: dict[int, dict[str, Any]]) -> list[tuple[str, str, dict[str, Any], int | None]]:
    """(target_id, label, config, node_id) for the master config and each custom node config."""
    targets: list[tuple[str, str, dict[str, Any], int | None]] = []
    master = snap.get("master_config")
    if isinstance(master, dict) and master:
        targets.append(("master", "کانفیگ اصلی (master)", master, None))
    custom = snap.get("custom_configs")
    if custom is None:
        # Legacy snapshot/tests: per-node configs are custom configs.
        custom = snap.get("configs") or {}
    nodes = {int(n["id"]): n for n in snap.get("nodes") or []}
    for nid in sorted(int(k) for k in custom):
        cfg = custom.get(nid) if nid in custom else custom.get(str(nid))
        if not isinstance(cfg, dict) or nid not in node_configs:
            continue
        name = (nodes.get(nid) or {}).get("name") or ""
        label = f"نود {nid}" + (f" ({name})" if name else "")
        targets.append((f"node:{nid}", label, cfg, nid))
    return targets


def _subscription_tags(snap: dict[str, Any]) -> tuple[set[str], bool]:
    tags: set[str] = set()
    incomplete = False
    for sub in snap.get("outbound_subs") or []:
        if not sub.get("enabled"):
            continue
        raw = str(sub.get("fetched") or "").strip()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except Exception:  # noqa: BLE001
            incomplete = True
            continue
        items = data if isinstance(data, list) else (data.get("outbounds") if isinstance(data, dict) else [])
        if not isinstance(items, list):
            incomplete = True
            continue
        for ob in items:
            if isinstance(ob, dict) and ob.get("tag"):
                tags.add(str(ob["tag"]))
    return tags, incomplete


def panel_findings(cfg: dict[str, Any], ssh: SSHManager, snap: dict[str, Any],
                   node_configs: dict[int, dict[str, Any]], active_nodes: list[dict[str, Any]],
                   ghost_ids: set[int] | None = None, configs_complete: bool = True,
                   stuck_minutes: int = 10, now_utc: Any = None) -> list[dict[str, Any]]:
    """All panel-code based findings for one audit."""
    import datetime as dt

    out: list[dict[str, Any]] = []
    ghost_ids = ghost_ids or set()
    schema = snap.get("schema") or {}

    # ---- database structure (system.Diagnostics required tables) ----------
    for table in schema.get("missing_required") or []:
        out.append(_finding("critical", "db_table_missing",
                            f"جدول ضروری «{table}» در دیتابیس پنل وجود ندارد",
                            "Required database table is missing; the database restore or migration is incomplete",
                            target=table))
    for table in schema.get("missing_core") or []:
        out.append(_finding("warn", "db_table_missing",
                            f"جدول «{table}» در دیتابیس پنل پیدا نشد", "بررسی‌های وابسته به این جدول انجام نشد", target=table))
    if "settings" in (schema.get("tables") or []) and snap.get("settings") and not snap["settings"].get("row_present", True):
        out.append(_finding("warn", "db_settings_missing", "ردیف تنظیمات پنل (settings id=1) وجود ندارد",
                            "settings table is empty; panel settings may be incomplete", target="settings"))

    # ---- Xray configs: master + custom node configs ------------------------
    extra_tags, subs_incomplete = _subscription_tags(snap)
    targets = config_targets(snap, node_configs)
    for target, label, config, node_id in targets:
        for sev, code, title, detail, resource in config_issues(target, label, config, extra_tags, subs_incomplete):
            out.append(_finding(sev, code, title, detail, target=target, node_id=node_id))
    out += cert_findings(cfg, ssh, collect_cert_refs(targets))

    # ---- hosts: tags that exist in no saved config (panel ConfigIssues) ----
    if configs_complete and targets:
        known_tags: set[str] = set()
        for _target, _label, config, _nid in targets:
            for inb in config.get("inbounds") or []:
                if isinstance(inb, dict) and inb.get("tag"):
                    known_tags.add(str(inb["tag"]))
        for h in snap.get("hosts") or []:
            tag = str(h.get("inbound_tag") or "")
            if not tag or tag in known_tags or int(h.get("id") or 0) in ghost_ids:
                continue
            out.append(_finding(
                "warn", "host_unknown_inbound",
                f"هاست {h.get('id')} ({h.get('remark') or h.get('address')}) به اینباند «{tag}» اشاره می‌کند که در هیچ کانفیگ ذخیره‌شده‌ای نیست",
                f"Host references inbound {tag!r}, but this inbound does not exist in any saved Xray configuration"
                + (" (هاست غیرفعال است)" if h.get("is_disabled") else ""),
                target=str(h.get("id") or "")))
    for h in snap.get("hosts") or []:
        addr = str(h.get("address") or "").strip()
        port = h.get("port")
        if not addr:
            out.append(_finding("warn", "host_invalid", f"هاست {h.get('id')} آدرس ندارد",
                                f"remark={h.get('remark') or '-'} tag={h.get('inbound_tag') or '-'}", target=str(h.get("id") or "")))
        elif port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
            out.append(_finding("warn", "host_invalid", f"هاست {h.get('id')} پورت نامعتبر دارد",
                                f"address={addr} port={port}", target=str(h.get("id") or "")))
        if not str(h.get("inbound_tag") or "").strip():
            out.append(_finding("warn", "host_invalid", f"هاست {h.get('id')} به هیچ اینباندی وصل نیست",
                                f"address={addr} inbound_tag empty", target=str(h.get("id") or "")))

    # ---- services / service_hosts integrity ---------------------------------
    services = snap.get("services") or []
    if services or snap.get("service_hosts"):
        host_ids = {int(h.get("id") or 0) for h in snap.get("hosts") or []}
        links = snap.get("service_hosts") or []
        by_service: dict[int, int] = {}
        for link in links:
            sid, hid = int(link.get("service_id") or 0), int(link.get("host_id") or 0)
            by_service[sid] = by_service.get(sid, 0) + 1
            if hid not in host_ids:
                out.append(_finding("warn", "service_host_dangling",
                                    f"سرویس {sid}: اتصال به هاست حذف‌شده #{hid} باقی مانده",
                                    f"service_hosts row references missing host_id={hid}", target=f"{sid}:{hid}"))
        for s in services:
            sid = int(s.get("id") or 0)
            if by_service.get(sid, 0) == 0:
                out.append(_finding("warn", "service_empty",
                                    f"سرویس «{s.get('name') or sid}» هیچ هاستی ندارد",
                                    f"service id={sid} has no hosts; users of this service receive an empty subscription",
                                    target=str(sid)))

    # ---- node operations (system.Diagnostics + coordinator maintenance) ----
    now = now_utc or dt.datetime.utcnow()
    cutoff = now - dt.timedelta(minutes=max(1, int(stuck_minutes)))
    active_ids = {int(n["id"]) for n in active_nodes}
    deleted_ids = {int(n["id"]) for n in snap.get("nodes") or [] if n.get("status") == "deleted"}
    connected = any(n.get("status") == "connected" for n in active_nodes)
    for op in snap.get("ops") or []:
        nid = op.get("node_id")
        status = op.get("status") or ""
        err = (op.get("last_error") or "").strip()
        updated = _parse_dt(op.get("updated_at") or op.get("created_at"))
        if nid in active_ids:
            if status == "retrying" and err:
                out.append(_finding("critical", "panel_operation_error",
                                    f"عملیات پنل روی نود {nid} در حال retry با خطاست (id={op.get('id')})",
                                    f"type={op.get('operation_type')} attempts={op.get('attempts')} err={err[:160]}",
                                    node_id=nid, target=f"op:{op.get('id')}"))
        elif nid in deleted_ids and status in ("pending", "retrying", "running") and updated and updated <= cutoff:
            out.append(_finding("warn", "deleted_node_operation",
                                f"عملیات باز برای نود حذف‌شده {nid} مانده است (id={op.get('id')})",
                                f"type={op.get('operation_type')} status={status} updated={op.get('updated_at')}",
                                node_id=nid, target=f"op:{op.get('id')}", fixable=True, fix_kind="stuck_ops"))
        elif nid is None and status in ("pending", "retrying") and updated and updated <= cutoff and connected:
            out.append(_finding("warn", "panel_global_op_stuck",
                                f"عملیات سراسری پنل (id={op.get('id')}) بیش از {stuck_minutes} دقیقه در صف مانده",
                                f"type={op.get('operation_type')} status={status} attempts={op.get('attempts')} updated={op.get('updated_at')}",
                                target=f"op:{op.get('id')}"))

    # ---- outbound subscriptions, telegram, webhook, backup, transports -----
    for sub in snap.get("outbound_subs") or []:
        if sub.get("enabled") and (sub.get("last_error") or "").strip():
            out.append(_finding("warn", "outbound_sub_error",
                                f"اشتراک اوتباند «{sub.get('remark') or sub.get('id')}» خطا دارد",
                                str(sub["last_error"])[:200], target=str(sub.get("id") or "")))
    for tg in snap.get("telegram") or []:
        if (tg.get("last_error") or "").strip():
            out.append(_finding("warn", "panel_telegram_error", "ربات تلگرام پنل خطا دارد", str(tg["last_error"])[:200], target="telegram"))
        if (tg.get("backup_last_error") or "").strip():
            out.append(_finding("warn", "panel_backup_error", "بکاپ تلگرامی پنل خطا دارد", str(tg["backup_last_error"])[:200], target="telegram"))
        if (tg.get("use_telegram") or tg.get("backup_enabled")) and not tg.get("token_present"):
            out.append(_finding("warn", "panel_telegram_token_missing",
                                "تلگرام/بکاپ پنل فعال است ولی توکن ربات تنظیم نشده",
                                "Telegram or backup delivery is enabled but the bot API token is missing", target="telegram"))
        if tg.get("backup_enabled"):
            chats: list[int] = []
            try:
                raw_chats = json.loads(tg.get("admin_chat_ids") or "[]")
                if isinstance(raw_chats, list):
                    chats = [int(c) for c in raw_chats if str(c).lstrip("-").isdigit()]
            except Exception:  # noqa: BLE001
                chats = []
            if not tg.get("backup_chat_id") and not tg.get("logs_chat_id") and not any(chats):
                out.append(_finding("warn", "panel_backup_destination_missing",
                                    "بکاپ زمان‌بندی‌شده تلگرام فعال است ولی مقصدی (چت بکاپ/لاگ/ادمین) تنظیم نشده",
                                    "Scheduled Telegram backup is enabled but no backup chat, logs chat or admin recipient is configured",
                                    target="telegram"))
    for wh in snap.get("webhooks") or []:
        if wh.get("status") != "done" and (wh.get("last_error") or "").strip():
            out.append(_finding("warn", "webhook_error",
                                f"وبهوک پنل برای رویداد {wh.get('action')} خطا دارد",
                                f"status={wh.get('status')} attempts={wh.get('attempts')} err={str(wh.get('last_error'))[:180]}",
                                target=str(wh.get("id") or "")))
    for tr in snap.get("transports") or []:
        nid = int(tr.get("node_id") or 0)
        if tr.get("identity_revoked"):
            out.append(_finding("critical", "node_transport_revoked",
                                f"هویت مدیریتی نود {nid} باطل (revoked) شده است",
                                f"active_direction={tr.get('active_direction')} desired={tr.get('desired_direction')}",
                                node_id=nid, target=f"transport:{nid}"))
        if (tr.get("last_error") or "").strip():
            out.append(_finding("warn", "node_transport_error",
                                f"اتصال مدیریتی نود {nid} خطا دارد",
                                f"desired={tr.get('desired_direction')} active={tr.get('active_direction')} err={str(tr.get('last_error'))[:180]}",
                                node_id=nid, target=f"transport:{nid}"))
    return out


def _parse_dt(value: Any) -> Any:
    import datetime as dt
    if not value:
        return None
    text = str(value)[:19]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None
