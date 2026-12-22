#!/usr/bin/env python3
"""Build a bounded Iran routing table for an existing, isolated SERMAKE relay.

This module never edits the main Xray installation, system routes, DNS, NPM or
firewall. The caller validates and activates each candidate separately.
"""
import copy
import ipaddress
import json
import re

RIPE_URL = "https://stat.ripe.net/data/country-resource-list/data.json?resource=ir&v4_format=prefix"
SUFFIXES = ["domain:ir", "domain:xn--mgba3a4f16a", r"regexp:(?i)(^|\.)(ir|xn--mgba3a4f16a)\.$"]
DENY = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/96",
    "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "ff00::/8",
]


def canonical(items):
    if not isinstance(items, list) or not 1 <= len(items) <= 20000:
        raise ValueError("Invalid address list")
    nets = {4: set(), 6: set()}
    for item in items:
        if not isinstance(item, str):
            raise ValueError("Expected a CIDR string")
        net = ipaddress.ip_network(item)
        if (str(net) != item or not net.is_global or net.is_multicast or
                net.prefixlen < (12 if net.version == 4 else 20)):
            raise ValueError("Non-public, noncanonical or overbroad prefix")
        nets[net.version].add(net)
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(nets[v])]


def validate_ranges(items, previous=()):
    result = canonical(items)
    for version, minimum, limit in ((4, 1000, 16000000), (6, 100, 2**110)):
        subset = [ipaddress.ip_network(x) for x in result if (":" in x) == (version == 6)]
        if len(subset) < minimum or sum(n.num_addresses for n in subset) > limit:
            raise ValueError("Incomplete or unexpected country data")
    if previous and len(set(result) ^ set(previous)) > max(100, len(previous) // 10):
        raise ValueError("Unexpectedly large change to country data")
    return result


def ripe_ranges(response, baseline, previous=()):
    doc = json.loads(response)
    if doc.get("status") != "ok" or doc.get("data_call_name") != "country-resource-list":
        raise ValueError("RIPEstat lookup failed")
    resource = doc.get("parameters", {}).get("resource", "ir")
    if not isinstance(resource, str) or resource.lower() != "ir":
        raise ValueError("Expected IR resource")
    data = doc["data"]["resources"]
    allocated = validate_ranges(data["ipv4"] + data["ipv6"])
    return validate_ranges(allocated + baseline, previous)


def rule(tag, **fields):
    return {"type": "field", "inboundTag": ["profile"], **fields, "outboundTag": tag}


def iran_gateway(row, peer, networks, protected, domains):
    """The first outbound handles only unmatched traffic after both routing passes."""
    if not ipaddress.ip_address(peer).is_private or ipaddress.ip_address(peer).is_loopback:
        raise ValueError("A private tunnel peer is required")
    protected = [str(ipaddress.ip_network(n)) for n in protected]
    deny = DENY + protected
    names = SUFFIXES + domains
    inbound = {
        "tag": "profile", "listen": "127.0.0.1", "port": 24445, "protocol": "vless",
        "settings": {"decryption": "none", "clients": [{"id": row["client_id"], "email": "relay-user"}]},
        "streamSettings": {"network": "ws", "wsSettings": {"path": row["path"]}},
        "sniffing": {"enabled": True, "destOverride": ["tls", "http", "quic"], "routeOnly": True},
    }
    remote = {
        "protocol": "vless", "tag": "to-de",
        "settings": {"vnext": [{"address": peer, "port": 18443,
                                 "users": [{"id": row["client_id"], "encryption": "none"}]}]},
        "streamSettings": {
            "network": "ws", "security": "tls",
            "tlsSettings": {"serverName": row["sni"], "alpn": ["http/1.1"], "allowInsecure": False},
            "wsSettings": {"host": row["sni"], "path": row["path"]},
        },
        "mux": {"enabled": False},
    }
    direct = {"protocol": "freedom", "tag": "direct-ir",
              "settings": {"targetStrategy": "ForceIPv4",
                           "finalRules": [{"action": "block", "ip": deny}, {"action": "allow"}]}}
    # No catch-all field rule. IPIfNonMatch needs the second DNS pass for
    # non-Iranian names that resolve to an Iranian address.
    return {
        "log": {"loglevel": "none", "access": "none", "error": "none"},
        "inbounds": [inbound],
        "outbounds": [remote, direct, {"protocol": "blackhole", "tag": "reject"}],
        "api": {"tag": "api", "listen": "127.0.0.1:24446", "services": ["StatsService"]},
        "stats": {},
        "policy": {"levels": {"0": {"handshake": 6, "connIdle": 240, "statsUserUplink": True,
                                     "statsUserDownlink": True}},
                   "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "dns": {"servers": [
            {"address": "localhost", "domains": names, "skipFallback": True},
            {"address": "https+local://8.8.8.8/dns-query", "unexpectedIPs": DENY},
            {"address": "https+local://8.8.4.4/dns-query", "unexpectedIPs": DENY},
        ], "queryStrategy": "UseIP"},
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            rule("reject", port="25,465,587"), rule("direct-ir", domain=names),
            rule("direct-ir", ip=networks), rule("reject", ip=deny),
        ]},
    }


def german_guard(original, networks, domains):
    """Protect the dedicated German egress even if a DNS answer changes."""
    out = copy.deepcopy(original)
    if [x["tag"] for x in out["inbounds"]] != ["profile"]:
        raise ValueError("Not the isolated relay")
    freedom = out["outbounds"][0]
    if freedom["tag"] != "direct-de" or freedom["protocol"] != "freedom":
        raise ValueError("Expected direct German exit")
    rules = freedom["settings"]["finalRules"]
    if rules[0]["action"] != "block" or rules[-1]["action"] != "allow":
        raise ValueError("Missing address restrictions")
    rules[0]["ip"].extend(networks)
    out["routing"]["rules"][:0] = [
        rule("reject", domain=SUFFIXES + domains), rule("reject", ip=networks)]
    return out


def domain_asset(domains):
    """Encode the domain suffixes as an Xray GeoSiteList without private settings."""
    def varint(n):
        buf = bytearray()
        while n >= 128:
            buf.append(128 | (n & 127))
            n >>= 7
        return bytes(buf) + bytes([n])

    def field(key, value):
        return bytes([key]) + varint(len(value)) + value

    group = bytearray(field(10, b"IR"))
    for name in sorted(set(domains)):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}[a-z0-9]", name) or "." not in name:
            raise ValueError("Invalid domain suffix")
        group.extend(field(18, b"\x08\x02" + field(18, name.encode("ascii"))))
    return field(10, bytes(group))
