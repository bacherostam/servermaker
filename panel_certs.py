"""Independent TLS lifecycle for native 3x-ui nodes, including a short-lived IPv4 SAN."""

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile
import urllib.parse

import pairing as p
import panel_node as node
import panel_direct as direct

ROOT = Path("/etc/sermake-split/v4")
CACHE = Path("/opt/servermaker/security/cloudflare-ranges.json")
IMAGE = "certbot/dns-cloudflare@sha256:587d1d445ab308fb897af923f8ea570ba278445fd64a335303a65fe2a81d209c"
TABLE = "sermake_acme4"


def direct_input(sm, address):
    state = sm.read_state()
    zone = sm.fqdn(sm.ask("Cloudflare zone for Direct", state["zone"]))
    raw = sm.ask("Direct candidates you control, comma separated. Outside this zone use existing VPS names",
                 "direct." + zone + ", direct2." + zone)
    names = [sm.fqdn(n) for n in raw.split(",")]
    direct.validate(names)
    p.check(not set(names).intersection((state["panel"], state["proxy"])),
            "The panel and proxy names are reserved.")
    choices = {}
    token = None
    for name in names:
        if name == zone or name.endswith("." + zone):
            if token is None:
                token, zid = sm.dns_token_for(zone)
                p.check(re.fullmatch(r"[a-zA-Z0-9._-]{24,256}", token) and re.fullmatch("[a-f0-9]{32}", zid))
            existing = records(sm, token, zid, name)
            if existing and not exact(existing, name, address):
                print("  Skipping occupied or proxied name", name)
                continue
            choices[name] = dict(name=name, zone=zone, zone_id=zid, existing=bool(existing))
        else:
            try:
                provider_addresses(name, address)
            except (OSError, p.PairError):
                print("  Skipping VPS name with missing or unrelated DNS", name)
                continue
            choices[name] = dict(name=name, zone=None, zone_id=None, provider=True)
    p.check(choices, "No usable Direct names.")
    print("  Testing from the Iran entry on TCP 31504:", ", ".join(choices))
    p.check(
        sm.yes(
            "Test these names, publish the winner DNS-only if needed (reveals IPv4), "
            "and accept Let's Encrypt terms for the winning name and IP?"
        ),
        "No Direct DNS change made.",
    )
    return choices


def provider_addresses(name, address):
    """Unmanaged DNS is read-only. Never validate a name pointing at a different server."""
    direct.resolve4(name, address)
    v6 = {ipaddress.IPv6Address(a[4][0]) for a in socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)
          if a[0] == socket.AF_INET6}
    if v6:
        local = {ipaddress.IPv6Address(a["local"]) for dev in json.loads(p.out("ip", "-j", "-6", "address", "show"))
                 for a in dev["addr_info"] if a.get("family") == "inet6" and "local" in a}
        p.check(v6 <= local and all(ip.is_global and not ip.is_multicast for ip in v6),
                "Provider AAAA record does not match this host.")
    return sorted(map(str, v6))


def records(sm, token, zid, name):
    return sm.cf(
        token, "/zones/" + zid + "/dns_records?" + urllib.parse.urlencode(dict(name=name, per_page=100))
    )


def exact(items, name, address):
    return len(items) == 1 and all(
        items[0].get(k) == v for k, v in dict(name=name, type="A", content=address, proxied=False).items()
    )


def publish(sm, s, token):
    d = s["direct"]
    if d.get("provider"):
        provider_addresses(d["name"], s["ip"])
        return
    before = records(sm, token, d["zone_id"], d["name"])
    if not before:
        marker = "SERMAKE-4-" + os.urandom(12).hex()
        d["marker"] = marker
        p.save(s)
        payload = dict(type="A", name=d["name"], content=s["ip"], proxied=False, ttl=1, comment=marker)
        record = sm.cf(token, "/zones/" + d["zone_id"] + "/dns_records", "POST", payload)
        d["id"] = record["id"]
        p.save(s)
    p.check(
        exact(records(sm, token, d["zone_id"], d["name"]), d["name"], s["ip"]),
        "Direct DNS does not match the foreign server",
    )


def unpublish(sm, s):
    d = s.get("direct", {})
    if "marker" not in d:
        return
    token, zid = sm.dns_token_for(d["zone"], allow_prompt=False, expected_zone_id=d["zone_id"])
    p.check(token and zid == d["zone_id"], "Restore DNS access for cleanup of the Direct record.")
    items = records(sm, token, zid, d["name"])
    if items:
        p.check(
            exact(items, d["name"], s["ip"])
            and items[0].get("comment") == d["marker"]
            and d.get("id", items[0]["id"]) == items[0]["id"]
            and re.fullmatch("[a-f0-9]{32}", items[0]["id"]),
            "Changed Direct record. Refusing deletion.",
        )
        sm.cf(token, "/zones/" + zid + "/dns_records/" + items[0]["id"], "DELETE")
    d.pop("marker")
    p.save(s)


def ip_rules(address, ranges):
    p.check(p.public(address) and ranges)
    networks = [ipaddress.IPv4Network(x) for x in ranges]
    p.check(all(n.is_global and n.prefixlen >= 8 for n in networks))
    # After conntrack, before the mangle origin filter and Docker DNAT.
    # Only non-Cloudflare IPv4 port 80 reaches Certbot's standalone HTTP responder.
    return (
        f"create table ip {TABLE}\n"
        f"add chain ip {TABLE} challenge {{ type nat hook prerouting priority -165; policy accept; }}\n"
        f"add rule ip {TABLE} challenge ip daddr {address} ip saddr != {{ "
        + ", ".join(map(str, networks))
        + " } tcp dport 80 dnat to "
        + address
        + ":31580\n"
    ).encode()


def challenge_rule(address):
    return ["-d", address, "-p", "tcp", "--dport", "31580", "-m", "conntrack", "--ctorigdstport", "80"]


def v6_rules(addresses, ranges):
    dest = [ipaddress.IPv6Address(a) for a in addresses]
    nets = [ipaddress.IPv6Network(a) for a in ranges]
    p.check(0 < len(dest) <= 8 and all(a.is_global and not a.is_multicast for a in dest))
    p.check(nets and all(n.is_global and n.prefixlen >= 8 for n in nets))
    return (
        f"create table ip6 {TABLE}\n"
        f"add chain ip6 {TABLE} challenge {{ type nat hook prerouting priority -165; policy accept; }}\n"
        + "".join(f"add rule ip6 {TABLE} challenge ip6 daddr {ip} ip6 saddr != {{ "
                  + ", ".join(map(str, nets)) + f" }} tcp dport 80 dnat to [{ip}]:31580\n"
                  for ip in dest)
    ).encode()


def allow6(address, up):
    p.check(ipaddress.IPv6Address(address).is_global)
    args = ["INPUT", *challenge_rule(address), "-m", "comment", "--comment", "sermake-acme6", "-j", "ACCEPT"]
    present = p.cmd("ip6tables", "-w", "8", "-C", *args, optional=True).returncode == 0
    if present != up:
        p.cmd("ip6tables", "-w", "8", "-I" if up else "-D", *args)


def clear_challenge():
    marker = ROOT / "http-active"
    if marker.is_file():
        addr, *v6 = marker.read_text().splitlines()
        p.check(p.public(addr))
        if v6 and p.cmd("nft", "list", "table", "ip6", TABLE, optional=True).returncode == 0:
            p.cmd("nft", "delete", "table", "ip6", TABLE)
        for item in v6:
            allow6(item, False)
        if p.cmd("nft", "list", "table", "ip", TABLE, optional=True).returncode == 0:
            p.cmd("nft", "delete", "table", "ip", TABLE)
        p.allow(challenge_rule(addr), False)
        marker.unlink()


@contextlib.contextmanager
def http_validation(address, v6=()):
    clear_challenge()
    p.check(not p.out("ss", "-Hltn", "sport", "=", "31580"))
    p.check(p.cmd("nft", "list", "table", "ip", TABLE, optional=True).returncode != 0)
    ranges = json.loads(CACHE.read_bytes())
    rules = ip_rules(address, ranges["ipv4_cidrs"])
    if v6:
        p.check(p.cmd("nft", "list", "table", "ip6", TABLE, optional=True).returncode != 0)
        rules += v6_rules(v6, ranges["ipv6_cidrs"])
    p.cmd("nft", "-c", "-f", "-", data=rules)
    p.put(ROOT / "http-active", "\n".join([address, *v6]))
    try:
        p.allow(challenge_rule(address), True)
        for item in v6:
            allow6(item, True)
        p.cmd("nft", "-f", "-", data=rules)
        yield
    finally:
        clear_challenge()


def acme_args(kind, cfg, directory, dual=False):
    p.check(kind in ("ip", "domain"))
    standalone = kind == "ip" or cfg.get("provider")
    mount = str(ROOT / "letsencrypt") + ":/etc/letsencrypt"
    base = [
        "docker",
        "run",
        "--rm",
        "--log-driver=none",
        "--network",
        "host" if standalone else "bridge",
        "-v",
        mount,
    ]
    if not standalone:
        base += ["-v", str(directory) + ":/run/dns:ro"]
    args = base + [
        IMAGE,
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "-m",
        cfg["email"],
        "--cert-name",
        "sermake-" + kind,
        "--force-renewal",
        "--key-type",
        "ecdsa",
    ]
    if kind == "ip":
        return args + [
            "--preferred-profile",
            "shortlived",
            "--ip-address",
            cfg["public"],
            "--standalone",
            "--http-01-address",
            cfg["public"],
            "--http-01-port",
            "31580",
        ]
    if standalone:
        bind = [] if dual else ["--http-01-address", cfg["public"]]
        return args + ["-d", cfg["name"], "--standalone", *bind, "--http-01-port", "31580"]
    return args + [
        "--dns-cloudflare",
        "--dns-cloudflare-credentials",
        "/run/dns/cloudflare.ini",
        "--dns-cloudflare-propagation-seconds",
        "45",
        "-d",
        cfg["name"],
    ]


def bundle(cfg, kind):
    import sermake_profiles as pf

    if cfg["role"] == "iran":
        cert = ROOT.parent / "chain.pem"
        key = ROOT.parent / "key.pem"
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
        p.cmd(
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            cfg["name"],
            "-untrusted",
            cert,
            cert,
        )
    else:
        directory = ROOT / "letsencrypt/live" / ("sermake-" + kind)
        cert, key = directory / "fullchain.pem", directory / "privkey.pem"
        for item in (cert, key):
            p.check(item.resolve().is_relative_to(ROOT / "letsencrypt"))
        margin = 72 * 3600 if kind == "ip" else 21 * 86400
        if (
            not cert.exists()
            or p.cmd("openssl", "x509", "-noout", "-in", cert, "-checkend", margin, optional=True).returncode
        ):
            with tempfile.TemporaryDirectory(dir="/run") as tmp:
                provider = kind == "domain" and cfg.get("provider")
                v6 = provider_addresses(cfg["name"], cfg["public"]) if provider else []
                if kind == "domain" and not provider:
                    import servermaker as sm

                    token, zid = sm.dns_token_for(
                        cfg["zone"], allow_prompt=False, expected_zone_id=cfg["zone_id"]
                    )
                    p.check(token and re.fullmatch("[a-zA-Z0-9._-]{24,256}", token))
                    p.put(Path(tmp) / "cloudflare.ini", "dns_cloudflare_api_token = " + token + "\n")
                guard = http_validation(cfg["public"], v6) if kind == "ip" or provider else contextlib.nullcontext()
                with guard:
                    p.cmd(*acme_args(kind, cfg, tmp, dual=bool(v6)), timeout=280)
        pf.certificate(directory, cfg["public"] if kind == "ip" else cfg["name"], kind == "ip")
    return {kind + ".pem": cert.read_bytes(), kind + ".key": key.read_bytes()}


def check_listener(cfg, n):
    dest = cfg["public"]
    with socket.create_connection((dest, 31500 + n), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=node.sni(cfg, n)) as tls:
            pem = (ROOT / ("ip.pem" if n == 2 else "domain.pem")).read_text()
            leaf = pem.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
            p.check(tls.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(leaf))


def refresh(cfg, initial=False):
    import fcntl

    with (ROOT / "cert.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        errors = []
        for kind in ("ip", "domain") if cfg["role"] == "exit" else ("domain",):
            try:
                deploy(cfg, kind, initial)
            except Exception:
                if initial:
                    raise
                errors.append(kind)
        p.check(not errors, "Certificate refresh failed for " + ", ".join(errors))


def deploy(cfg, kind, initial):
    material = bundle(cfg, kind)
    if all((ROOT / name).is_file() and (ROOT / name).read_bytes() == data for name, data in material.items()):
        return
    old = {} if initial else {name: (ROOT / name).read_bytes() for name in material}
    if old:
        for name, data in old.items():
            p.put(ROOT / ("previous-" + name), data)
    try:
        for name, data in material.items():
            p.put(ROOT / name, data)
        if old:
            p.cmd("systemctl", "restart", "sermake-node.service", timeout=75)
            node.retry(lambda: node.rows(node.api(cfg)), 30)
            for row in node.rows(node.api(cfg)):
                n = row["port"] - 31500
                if row["enable"] and n in node.ROLES[cfg["role"]] and (n == 2) == (kind == "ip"):
                    node.retry(lambda: check_listener(cfg, n), 30)
    except Exception:
        for name, data in old.items():
            p.put(ROOT / name, data)
        if old:
            p.cmd("systemctl", "restart", "sermake-node.service", timeout=75)
        raise
