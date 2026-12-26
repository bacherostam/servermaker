"""Local resources for standalone SERMAKE panels. No changes to the host default route."""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import pairing as p
import pair_route as route
import panel_certs as cert
import panel_node as node
import relay_warp as w
import relay_policy as policy
import sermake_profiles as profiles

IMAGE = "ghcr.io/mhsanaei/3x-ui@sha256:5c7afa4188dcc2220b3f8a19993b0a8c8f9ff1804803259d3dad2595bc7c9ed5"
ROOT = Path("/var/lib/sermake-panels")
CODE = Path(__file__).resolve().parent
WPORT = 19478
LABEL = "org.sermake.fleet"
LIMIT = ["--memory=368m", "--pids-limit=170", "--cap-drop=ALL",
         "--security-opt=no-new-privileges:true", "--log-driver=none"]


def configure():
    # Separate from both the pair installer and independently deployed WARP clients.
    w.ROOT = ROOT / "warp"
    w.TUNNEL, w.CLIENT = "sermake-panels-warp", "sermake-panels-egress"
    route.BIN, route.HOME = ROOT / "bin", CODE


def docker(*args, **kw):
    return p.cmd("docker", *args, **kw)


def public_certificate(folder, name, address, email):
    """Existing provider DNS only. Never change DNS or take port 80 from a running service."""
    cert.provider_addresses(name, address)
    acme = folder / "acme"
    acme.mkdir(mode=0o700, exist_ok=True)
    live = acme / "live" / "panel"
    chain = live / "fullchain.pem"
    for f in (chain, live / "privkey.pem"):
        p.check(f.resolve().is_relative_to(acme))
    if not chain.exists() or p.cmd("openssl", "x509", "-noout", "-in", chain, "-checkend",
                                  "259200", optional=True).returncode:
        p.check(not p.out("ss", "-Hltn", "sport", "=", "80"), "TCP 80 is busy. No service stopped.")
        contact = ["-m", email] if email else ["--register-unsafely-without-email"]
        docker("run", "--rm", "--network=host", "--log-driver=none", "-v", str(acme)+":/etc/letsencrypt",
               cert.IMAGE, "certonly", "--non-interactive", "--agree-tos", *contact, "--cert-name",
               "panel", "--preferred-profile", "shortlived", "--key-type", "ecdsa", "--force-renewal",
               "--standalone", "-d", name, timeout=220)
    material = profiles.certificate(live, name)
    tls = folder / "tls"
    tls.mkdir(mode=0o700, exist_ok=True)
    changed = False
    for target, key in (("domain.key", "key"), ("domain.pem", "certificate")):
        path = tls / target
        raw = ("\n".join(material[key]) + "\n").encode()
        if not path.exists() or path.read_bytes() != raw:
            p.put(path, raw)
            changed = True
    return changed


def resources():
    configure()
    route.BIN.mkdir(mode=0o700, exist_ok=True)
    if docker("image", "inspect", IMAGE, optional=True).returncode:
        docker("pull", IMAGE, timeout=420)
    core = route.BIN / "xray"
    if not core.exists():
        data = docker("run", "--network=none", "--rm", "--log-driver=none", "--entrypoint=/bin/cat",
                      IMAGE, "/app/bin/xray-linux-amd64", timeout=90).stdout
        p.check(hashlib.sha256(data).hexdigest() == route.XRAY_SHA, "Unverified container Xray binary.")
        p.put(core, data, 0o755)
    p.check(hashlib.sha256(core.read_bytes()).hexdigest() == route.XRAY_SHA)
    # Use the release-pinned IR lists just as on the paired gateway.
    if not (route.BIN / "sermake-domain.dat").is_file() or not (ROOT / "baseline.json").is_file():
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            path = Path(temp)
            p.put(path / "sb", p.binary_tar(p.fetch(route.SB, route.SB_SHA, 60000000), "sing-box"), 0o700)
            for name, digest in route.DATA.items():
                p.put(path / name, p.fetch(route.SOURCES + name + ".srs", digest, 2000000))
                output = path / (name + ".json")
                p.cmd(path / "sb", "rule-set", "decompile", path / name, "-o", output)
                items = json.loads(output.read_bytes())["rules"][0]
                if name == "geoip-ir":
                    base = policy.validate_ranges([x for x in items["ip_cidr"] if ipaddress.ip_network(x).is_global])
                    p.put(ROOT / "baseline.json", json.dumps(base))
                else:
                    names = [x.lower().lstrip(".") for x in items["domain_suffix"] if "." in x.lstrip(".")]
                    p.check(len(names) > 50000)
                    p.put(route.BIN / "sermake-domain.dat", policy.domain_asset(names), 0o644)
    if not (ROOT / "ranges.json").exists():
        data = p.cmd("curl", "-q", "--proto", "=https", "-fsS", "--max-time", "40", "--max-filesize",
                     "2000000", policy.RIPE_URL, timeout=46).stdout
        networks = policy.ripe_ranges(data, json.loads((ROOT / "baseline.json").read_bytes()))
        p.put(ROOT / "ranges.json", json.dumps(networks))


def restrictions(address):
    ips = policy.validate_ranges(json.loads((ROOT / "ranges.json").read_bytes()))
    protected = [address + "/32"]
    for dev in json.loads(p.out("ip", "-j", "address", "show", "scope", "global")):
        for record in dev.get("addr_info", []):
            value = record.get("local")
            if value and ipaddress.ip_address(value).is_global:
                protected.append(str(ipaddress.ip_network(value)))
    return policy.DENY + list(dict.fromkeys(protected)) + ips


def warp_start(address):
    configure()
    if not w.ROOT.exists():
        route.warp_image()
    if not (w.ROOT / "data/reg.json").is_file():
        raise p.PairError("Incomplete WARP enrollment. Check the private WARP directory before retrying.")
    tunnel = w.inspect(w.TUNNEL)
    if not tunnel or not tunnel["State"]["Running"] or not w.connected():
        w.remove(w.CLIENT)
        w.remove(w.TUNNEL)
        w.start_tunnel()
    w.guarded()
    w.trace()
    key = w.ROOT / "inbound"
    if not key.is_file():
        p.put(key, node.secret())
    ident = key.read_text()
    client = w.inspect(w.CLIENT)
    if client and client["State"]["Running"]:
        p.check(client["HostConfig"]["NetworkMode"] == "container:" + w.inspect(w.TUNNEL)["Id"])
        return ident
    w.remove(w.CLIENT)
    networks = json.loads((ROOT / "ranges.json").read_bytes())
    config = route.exit_config(dict(client_id=ident, path="/internal", sni="localhost"), networks, [address+"/32"])
    config.pop("api", None)
    config["inbounds"][0]["streamSettings"] = dict(network="tcp", security="none")
    config["outbounds"][0]["settings"]["finalRules"][0]["ip"] = restrictions(address)
    path = w.ROOT / "client/route.json"
    p.put(path, json.dumps(config), 0o400)
    os.chown(path, w.UID, w.UID)
    command = [w.image(), "run", "-config", "/relay/route.json"]
    w.docker(*w.client_args(), "--rm", w.image(), "run", "-test", "-config", "/relay/route.json")
    w.docker(*w.client_args(), "-d", "--init", "--name", w.CLIENT, "--label", w.LABEL+"="+w.CLIENT, *command)
    node.retry(lambda: node.check(b"127.0.0.1:19478" in w.inside("ss", "-Hltn", "sport", "=", "19478").stdout), 10)
    return ident


def via_warp(ident, port=WPORT):
    return dict(tag="warp", protocol="vless", settings=dict(vnext=[dict(address="127.0.0.1", port=port,
                users=[dict(id=ident, encryption="none")])]), mux=dict(enabled=False),
                streamSettings=dict(network="tcp", security="none"))


def direct(denied):
    # Match the IPv4-only Docker bridge during preflight, even on a dual-stack host.
    # A STUN hostname can otherwise resolve to an unreachable IPv6 address.
    return dict(tag="direct", protocol="freedom", settings=dict(targetStrategy="ForceIPv4",
                finalRules=[dict(action="block", ip=denied), dict(action="allow")]))


class Adapter(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.socket(socket.AF_UNIX) as upstream:
                upstream.settimeout(12)
                upstream.connect(str(w.ROOT / "io/relay.sock"))
                both = [self.request, upstream]
                while True:
                    readable, _, _ = select.select(both, [], [], 30)
                    if not readable:
                        break
                    for src in readable:
                        chunk = src.recv(65536)
                        if not chunk:
                            return
                        (upstream if src is self.request else self.request).sendall(chunk)
        except OSError:
            pass


@contextlib.contextmanager
def bridge():
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Adapter) as srv:
        srv.daemon_threads = True
        thread = threading.Thread(target=srv.serve_forever, args=(0.1,), daemon=True)
        thread.start()
        try:
            yield srv.server_address[1]
        finally:
            srv.shutdown()
            thread.join()


@contextlib.contextmanager
def local_client(outbound):
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    model = dict(log=dict(loglevel="none"), inbounds=[dict(listen="127.0.0.1", port=port,
                 protocol="socks", settings=dict(udp=True))], outbounds=[outbound])
    child = subprocess.Popen([route.BIN / "xray", "run", "-c", "stdin:"], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        child.stdin.write(json.dumps(model).encode())
        child.stdin.close()
        time.sleep(0.65)
        p.check(child.poll() is None, "Xray probe did not start.")
        yield port
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=8)
