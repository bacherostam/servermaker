#!/usr/bin/env python3
"""Windows operator for the four opt-in SERMAKE profiles. All secrets travel over SSH stdin/stdout."""
import argparse
import base64
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import runpy
import secrets
import socket
import ssl
import subprocess
import sys
import urllib.parse
import uuid

import route_lab_windows as transport
import sermake_profiles as pf

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "profile_cards.pyw"


def destination_mode(cfg, role):
    mode = cfg.get("mode", "sni")
    pf.require(role in ("ir", "de") and mode in ("sni", "dns", "direct-dns"), "unknown destination mode")
    if mode == "direct-dns":
        return "dns" if role == "de" else "sni"
    return mode


SERVER = r"""
import base64, hashlib, json, os, sys
from pathlib import Path
ns = {"__name__": "sermake_profiles"}
exec(source, ns)
root = ns["ROOT"]
require = ns["require"]
require(os.geteuid() == 0, "root only")
if operation in ("check", "install"):
    local, peer = ns["network"]()
    options.update(local=local, peer=peer)
    for chain in (["sermake_pair", "in_pair"], ["sm_autopair", "input"]):
        if ns["run"]("nft", "list", "chain", "inet", *chain, soft=True).returncode == 0:
            options["chain"] = chain
            break
    if operation == "install":
        ns["install"](options, source)
    else:
        ns["plan"](options)
    reply = {"local":local,"peer":peer}
else:
    state = json.loads((root / "state.json").read_bytes())
    ns["validate"](state)
    require(all(state[k] == options[k] for k in ("role", "name", "public", "digest")),
            "unexpected target")
    require(ns["network"]() == (state["local"], state["peer"]), "wrong peer")
    require(all(ns["listening"](n) for n in ns["ids"](state["role"])), "inactive service")
    if operation == "direct-address":
        require(state["role"] == "de" and (root / "confirmed").is_file()
                and state["cert"] == options["cert"] and options["mode"] in ("dns", "sni"),
                "expected a confirmed foreign server")
        require(hashlib.sha256(ns["PROGRAM"].read_bytes()).hexdigest() == state["digest"],
                "installed tool mismatch")
        path = root / "state.json"
        ns["owned"](state)
        require(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o077,
                "unsafe state")
        if options["mode"] != state["mode"]:
            updated = dict(state, mode=options["mode"])
            require(ns["profile_uri"](updated, 2) == ns["profile_uri"](state, 2), "Direct IP changed")
            backup = Path("/var/backups/sermake-profiles")
            backup.mkdir(mode=0o700, exist_ok=True)
            require(backup.is_dir() and not backup.is_symlink() and backup.stat().st_uid == 0
                    and not backup.stat().st_mode & 0o077, "unsafe backup folder")
            original = path.read_bytes()
            require(json.loads(original) == state, "state changed")
            saved = backup / ("before-address-" + hashlib.sha256(original).hexdigest() + ".json")
            if not saved.exists():
                ns["write"](saved, original)
            require(not saved.is_symlink() and saved.read_bytes() == original, "backup mismatch")
            require(path.read_bytes() == original, "state changed")
            ns["write"](path, json.dumps(updated).encode())
            state = json.loads(path.read_bytes())
            require(state == updated, "address update failed")
    require(state["mode"] == options["mode"], "unexpected destination mode")
    if operation == "confirm":
        require(state["run"] == options["run"], "wrong deployment")
        ns["confirm"](state)
    reply = {"run":state["run"], "ready":(root / "confirmed").is_file(),
             "cards":{str(n):ns["profile_uri"](state,n) for n in ns["ids"](state["role"])
                      if n in ns["MAIN"]}}
print("SMCARDS " + base64.b64encode(json.dumps(reply).encode()).decode())
"""


def remote(cfg, role, action, run=None, keys=None):
    target = cfg[role]
    pf.require(re.fullmatch(r"SHA256:[+/0-9A-Za-z]{43}", target["pin"]), "missing host pin")
    src = Path(pf.__file__).read_text(encoding="utf-8").replace("\r\n", "\n").encode()
    options = dict(public=target["ip"], role=role, run=run, cert=target["cert_dir"],
                   name=target["name"], mode=destination_mode(cfg, role), digest=hashlib.sha256(src).hexdigest())
    if keys:
        options["keys"] = {str(n): keys[str(n)] for n in set(pf.ids(role) + [9])}
    body = "source=" + repr(src) + "\noptions=" + repr(options) + "\noperation=" + repr(action) + "\n" + SERVER
    cmd = ["plink.exe", "-batch", "-noshare", "-load", target["session"], "-l", "root",
           "-hostkey", target["pin"], "-a", "-x", "-T", "python3 -B -"]
    r = subprocess.run(cmd, input=body.encode(), capture_output=True, timeout=100)
    pf.require(r.returncode == 0, role + " " + action + " failed")
    line, = [l[8:] for l in r.stdout.splitlines() if l.startswith(b"SMCARDS ")]
    return json.loads(base64.b64decode(line))


def direct_address(cfg):
    """Only change the foreign server's export preference. No service reload or key rotation."""
    pf.require(cfg.get("mode") in ("direct-dns", "sni"), "choose direct-dns or sni explicitly")
    target = cfg["de"]
    if destination_mode(cfg, "de") == "dns":
        transport.resolve(target["name"], target["ip"])
    with socket.create_connection((target["ip"], pf.port(4)), timeout=10) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname=target["name"]):
            pass
    result = remote(cfg, "de", "direct-address")
    pf.require(result["ready"] and set(result["cards"]) == {"2", "4"}, "unexpected profiles")
    for n in (2, 4):
        outbound(cfg, n, result["cards"][str(n)])
    return result["cards"]


def check_or_install(cfg, install):
    run, keys = secrets.token_hex(12), pf.new_keys()
    for role in ("ir", "de"):
        if destination_mode(cfg, role) == "dns":
            transport.resolve(cfg[role]["name"], cfg[role]["ip"])
    a, b = [remote(cfg, r, "check", run, keys) for r in ("de", "ir")]
    pf.require(a["peer"] == b["local"] and b["peer"] == a["local"], "unpaired hosts")
    if install:
        for role in ("de", "ir"):
            remote(cfg, role, "install", run, keys)
        print("Staged. Run confirm within 18 minutes. Unconfirmed services roll back automatically.")


def packet(cfg):
    profiles = {}
    de, ir = [remote(cfg, r, "read") for r in ("de", "ir")]
    pf.require(de["run"] == ir["run"], "different deployments")
    for item in (de, ir):
        profiles.update(item["cards"])
    pf.require(set(profiles) == {str(n) for n in pf.MAIN}, "incomplete profiles")
    pf.require(len({urllib.parse.urlsplit(v).username for v in profiles.values()}) == 4, "shared user")
    return profiles, de["run"], de["ready"] and ir["ready"]


def outbound(cfg, n, value):
    u = urllib.parse.urlsplit(value)
    role = "de" if n in (2, 4) else "ir"
    target = cfg[role]
    sni = target["ip"] if n == 2 else target["name"]
    dest = target["ip"] if destination_mode(cfg, role) == "sni" else sni
    if dest != target["ip"]:
        transport.resolve(dest, target["ip"])
    q = urllib.parse.parse_qsl(u.query, strict_parsing=True)
    pf.require(u.scheme == "vless" and not u.password and not u.path and u.hostname == dest and
               u.port == pf.port(n) and str(uuid.UUID(u.username, version=4)) == u.username and
               urllib.parse.unquote(u.fragment) == "SERMAKE " + pf.MAIN[n] and len(q) == 6 and
               dict(q) == dict(encryption="none", security="tls", type="tcp", headerType="none",
                               sni=sni, allowInsecure="0"), "unexpected link")
    return dict(protocol="vless", settings=dict(vnext=[dict(address=dest, port=u.port,
                users=[dict(id=u.username, encryption="none")])]), mux=dict(enabled=False),
                streamSettings=dict(network="tcp", security="tls",
                                    tlsSettings=dict(serverName=sni, allowInsecure=False)))


def verify(cfg, cards):
    binary = Path(cfg["v2ray"]).resolve(strict=True)
    pf.require(hashlib.sha256(binary.read_bytes()).hexdigest() == cfg["sha256"], "binary checksum")
    direct = {str(ipaddress.ip_address(a)) for a in [cfg["de"]["ip"], *cfg["de"].get("egress", [])]}
    for n, label in pf.MAIN.items():
        with transport.client(binary, outbound(cfg, n, cards[str(n)])) as port:
            warp, addr = transport.https(port, transport.TRACE, 20)
            ok = (warp in {"on", "plus"} and addr not in direct and addr != cfg["ir"]["ip"]
                  if n == 8 else warp == "off" and addr in direct)
            pf.require(ok, "unexpected exit")
            elapsed = transport.https(port, transport.INSTAGRAM, 30)
            print(label, "verified", round(elapsed, 2), "s")


def export(cfg, cards, dest, direct_only=False):
    import zxingcpp as z
    from PIL import Image
    payload = {}
    for n in ((4,) if direct_only else pf.MAIN):
        value = cards[str(n)]
        outbound(cfg, n, value)
        code = z.create_barcode(value, z.BarcodeFormat.QRCode, ec_level="M")
        side = memoryview(z.write_barcode_to_image(code, scale=1)).shape[0]
        pixels = memoryview(z.write_barcode_to_image(code, scale=max(5, 398 // side)))
        png = Image.frombytes("L", (pixels.shape[1], pixels.shape[0]), pixels.tobytes())
        buf = io.BytesIO()
        png.save(buf, format="PNG")
        checked, = z.read_barcodes(Image.open(io.BytesIO(buf.getvalue())))
        pf.require(checked.text == value, "QR check failed")
        payload[str(n)] = dict(value=value, image=base64.b64encode(buf.getvalue()).decode())
    tmpl = TEMPLATE.read_text(encoding="utf-8")
    pf.require(tmpl.count("__CARDS__") == 1 and dest.suffix.lower() == ".pyw", "wrong viewer")
    protect = runpy.run_path(str(TEMPLATE))["protect"]
    sealed = protect(json.dumps(payload).encode(), True)
    pf.require(json.loads(protect(sealed)) == payload, "DPAPI validation")
    with dest.open("x", encoding="utf-8") as file:
        file.write(tmpl.replace("__CARDS__", base64.b64encode(sealed).decode()))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("settings", type=Path)
    args.add_argument("operation", choices=["check", "install", "verify", "confirm", "cards", "direct-address"])
    args.add_argument("--direct-only", action="store_true", help="export just the Direct QR with cards")
    args.add_argument("--out", type=Path)
    opt = args.parse_args()
    if opt.direct_only and opt.operation != "cards":
        args.error("--direct-only requires cards")
    cfg = json.loads(opt.settings.read_text(encoding="utf-8-sig"))
    if opt.operation == "direct-address":
        direct_address(cfg)
        print("Direct address mode verified. Export the new QR using cards --direct-only.")
        return
    if opt.direct_only:
        pf.require(opt.out is not None, "provide --out")
        result = remote(cfg, "de", "read")
        pf.require(result["ready"], "unconfirmed profiles")
        export(cfg, result["cards"], opt.out, direct_only=True)
        return
    if opt.operation in ("check", "install"):
        check_or_install(cfg, opt.operation == "install")
        return
    cards, stamp, ready = packet(cfg)
    if opt.operation == "cards":
        pf.require(opt.out is not None, "provide --out")
        export(cfg, cards, opt.out)
        return
    verify(cfg, cards)
    if opt.operation == "confirm" and not ready:
        for role in ("de", "ir"):
            remote(cfg, role, "confirm", stamp)
        pf.require(packet(cfg)[2], "incomplete confirmation")
        print("Both hosts confirmed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(str(exc) if type(exc) is RuntimeError else type(exc).__name__)
