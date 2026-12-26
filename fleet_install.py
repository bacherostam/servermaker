"""Standalone multi-panel installer and supervisor for SERMAKE."""
import json
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

import fleet_panels as fp
import fleet_runtime as rt
import panel_node as node
import panel_quality as quality
import pairing as p
import servermaker as sm

UNIT = "sermake-panels"
UNITS = Path("/etc/systemd/system")


def save(state):
    p.put(rt.ROOT / "state.json", json.dumps(state, indent=2) + "\n")


def preflight(address, existing, additions):
    fp.validate(existing + additions)
    local = json.loads(p.out("ip", "-j", "-4", "address", "show"))
    p.check(p.public(address) and any(x.get("local") == address for i in local for x in i["addr_info"]),
            "A directly assigned public IPv4 is required.")
    p.check(not p.out("ss", "-Hltn", "sport", "=", "80"), "TCP 80 must be free for standalone TLS renewal.")
    for row in additions:
        directory = fp.folder(row)
        p.check(not directory.exists(), "Panel folder already exists. Use a new ID.")
        rt.cert.provider_addresses(row["name"], address)
        for port in (row["web"], row["vpn"]):
            p.check(not p.out("ss", "-Hltn", "sport", "=", str(port)), "Occupied TCP port " + str(port))
        name = fp.container(row)
        p.check(not fp.owned(name, row["owner"]) and not fp.owned(name + "-socket", row["owner"])
                and not fp.owned(name, row["owner"], "network"), "Panel already exists.")


def inspect_routes(state, allow_warp):
    rt.resources()
    address = state["ip"]
    reports = {}
    print("  Testing direct traffic from this server...", flush=True)
    with rt.local_client(rt.direct(rt.restrictions(address))) as port:
        reports["direct"] = quality.diagnose(port, False)
    quality.display("Direct", reports["direct"])
    if allow_warp:
        print("  Testing isolated WARP traffic...", flush=True)
        try:
            key = rt.warp_start(address)
            with rt.bridge() as local, rt.local_client(rt.via_warp(key, local)) as port:
                reports["warp"] = quality.diagnose(port, True)
        except (p.PairError, RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
            print("  WARP initialization failed:", type(exc).__name__)
            reports["warp"] = dict(verified=False, checked=int(time.time()), warp=True)
        quality.display("WARP", reports["warp"])
    state["reports"] = reports
    save(state)
    if any(quality.usable(r) for r in reports.values()):
        print("  Automatic plan:", json.dumps(quality.choose("auto", reports)), flush=True)
    else:
        print("  No verified route with UDP and platform access.")
    return reports


def show(state):
    for name, result in state.get("reports", {}).items():
        print("  Last check UTC", time.strftime("%Y-%m-%d %H:%M", time.gmtime(result["checked"])))
        quality.display(name, result)
    for row in state["panels"]:
        obj = fp.owned(fp.container(row), row["owner"])
        print(" ", row["id"], row["name"], "admin", row["web"], "client", row["vpn"],
              row["mode"], json.dumps(row["plan"]), "running" if obj and obj["State"]["Running"] else "stopped")
        if fp.needs_warp(row["plan"]):
            side = fp.owned(fp.container(row)+"-socket", row["owner"])
            print("    WARP", "connected" if side and side["State"]["Running"] and rt.w.connected() else "unavailable")
    if state.get("pending"):
        print("  Interrupted batch. Choose recovery to remove its containers and keep files for inspection.")


def activate(state, additions):
    address = state["ip"]
    p.check(not state.get("pending") and additions, "Another batch is pending.")
    fp.validate(state["panels"] + additions)
    for row in additions:
        row["plan"] = quality.choose(row["mode"], state["reports"])
    state["pending"] = additions
    save(state)
    try:
        for row in additions:
            folder = fp.folder(row)
            folder.mkdir(mode=0o700)
            p.put(folder / "owner", row["owner"])
            rt.public_certificate(folder, row["name"], address, state["email"])
            key = rt.warp_start(address) if fp.needs_warp(row["plan"]) else None
            fp.seed(row, rt.restrictions(address), key)
            fp.start(row, address)
            client = fp.provision(row, address)
            fp.verify_user(row, address, client)
            print("  Verified TLS, panel login, native link, exit and UDP for", row["id"], flush=True)
    except BaseException:
        recover(state)
        raise
    committed = dict(state, panels=state["panels"] + additions)
    del committed["pending"]
    save(committed)
    state.update(committed)
    del state["pending"]


def recover(state):
    p.check(state.get("pending"), "No pending batch.")
    fp.validate(state["panels"] + state["pending"])
    for row in reversed(state["pending"]):
        folder = fp.folder(row)
        if folder.is_dir():
            p.check((folder/"owner").read_text() == row["owner"], "Unrecognized deployment folder.")
            fp.stop(row, network=True)
            folder.rename(rt.ROOT / ("failed-" + row["id"] + "-" + secrets.token_hex(4)))
    del state["pending"]
    save(state)


def connector_stop(row):
    name = fp.container(row) + "-socket"
    if fp.owned(name, row["owner"]):
        rt.docker("rm", "-f", "-v", name)


def reload_panel(row, address):
    name = fp.container(row)
    p.check(fp.owned(name, row["owner"]))
    connector_stop(row)
    rt.docker("restart", name, timeout=70)
    if fp.needs_warp(row["plan"]):
        fp.adapter(row)
    for port in (row["web"], row["vpn"]):
        node.retry(lambda: fp.verify_tls(row, address, port), 45)


def change_mode(state, row, mode):
    """Edit only the managed template on a stopped panel. Never reset client state."""
    new = quality.choose(mode, state["reports"])
    address = state["ip"]
    key = rt.warp_start(address) if fp.needs_warp(new) else None
    content = json.dumps(fp.template(new, rt.restrictions(address), key), separators=(",", ":"))
    old = dict(row)
    db = fp.folder(row)/"db/x-ui.db"
    name = fp.container(row)
    p.check(db.is_file() and not db.is_symlink() and fp.owned(name, row["owner"]))
    def set_template(raw):
        with sqlite3.connect("file:"+str(db)+"?mode=rw", uri=True) as con:
            prev, = con.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchall()
            con.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (raw,))
            return prev[0]
    previous = None
    connector_stop(row)
    try:
        rt.docker("stop", name, timeout=45)
        previous = set_template(content)
        row.update(plan=new, mode=mode)
        reload_panel(row, address)
        save(state)
    except BaseException:
        row.update(old)
        if previous is not None:
            rt.docker("stop", name, timeout=45)
            set_template(previous)
        reload_panel(row, address)
        raise


def reconcile(state):
    """A WARP failure must not stop certificate maintenance on unrelated panels."""
    errors = []
    if any(fp.needs_warp(row["plan"]) for row in state["panels"]):
        try:
            rt.warp_start(state["ip"])
        except Exception:
            errors.append("WARP")
    for row in state["panels"]:
        try:
            obj = fp.owned(fp.container(row), row["owner"])
            p.check(obj and obj["State"]["Running"])
            folder = fp.folder(row)
            p.check((folder/"owner").read_text() == row["owner"])
            # Resume interrupted renewal even if the new files are already on disk.
            if rt.public_certificate(folder, row["name"], state["ip"], state["email"]):
                reload_panel(row, state["ip"])
            else:
                try:
                    for port in (row["web"], row["vpn"]):
                        fp.verify_tls(row, state["ip"], port)
                except (p.PairError, OSError):
                    reload_panel(row, state["ip"])
                if fp.needs_warp(row["plan"]):
                    fp.adapter(row)
        except Exception:
            errors.append(row["id"])
    p.check(not errors, "Panel maintenance failed for " + ", ".join(errors))


def timer():
    files = {"service": """[Unit]
Description=SERMAKE independent panel checks and certificates
After=docker.service network-online.target
Requires=docker.service
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=1800
ExecStart=/usr/local/sbin/sermake --panels-sync
""", "timer": """[Unit]
Description=Check independent SERMAKE panels
[Timer]
OnBootSec=45s
OnUnitInactiveSec=5min
[Install]
WantedBy=timers.target
"""}
    for ext, raw in files.items():
        path = UNITS/(UNIT+"."+ext)
        p.check(not path.is_symlink() and (not path.exists() or path.read_text()==raw), "Unmanaged timer conflict.")
    for ext, raw in files.items():
        p.put(UNITS/(UNIT+"."+ext), raw, 0o644)
    p.cmd("systemctl", "daemon-reload", timeout=60)
    p.cmd("systemctl", "enable", "--now", UNIT+".timer")


def new_rows(state):
    rows = []
    while True:
        index = 1 + len(rows) + len(state["panels"])
        key = sm.ask("Panel ID (lowercase letters and digits)", "panel"+str(index))
        name = sm.fqdn(sm.ask("Dedicated domain for admin and VLESS, already pointing to this IPv4"))
        web = int(sm.ask("Admin HTTPS port", str(32500+10*index)))
        vpn = int(sm.ask("VLESS TLS port", str(web+1)))
        mode = sm.ask("Route: auto / direct / warp", "auto").lower()
        rows.append(dict(id=key, name=name, web=web, vpn=vpn, mode=mode, owner=secrets.token_hex(16)))
        fp.validate(state["panels"] + rows)
        if not sm.yes("Add another panel in this batch?"):
            return rows


def warp_allowed(state):
    return (rt.w.ROOT/"data/reg.json").is_file() or sm.yes(
        "Compare WARP? Accept https://www.cloudflare.com/application/terms/ for a separate personal client?")


def interactive(release, address):
    sm.require(sm.live_terminal() and sys.stdin.isatty(), "Use a private terminal for panel setup.")
    path = rt.ROOT / "state.json"
    if path.exists():
        state = load()
    else:
        p.check(not sm.STATE.exists() and not p.STATE.exists(),
                "Use a fresh standalone server for the independent panel installer.")
        email = sm.ask("Email for Let's Encrypt (optional)")
        p.check(not email or re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email))
        state = dict(version=1, ip=address, panels=[], email=email)
    try:
        menu(state, release)
    finally:
        # A comparison alone should not leave a running WARP daemon.
        if (rt.w.ROOT / "image-id").is_file() and not any(
                fp.needs_warp(r["plan"]) for r in state["panels"] + state.get("pending", [])):
            rt.w.remove(rt.w.CLIENT)
            rt.w.remove(rt.w.TUNNEL)


def menu(state, release):
    while True:
        print("\n  Independent 3x-ui panels")
        if state.get("pending"):
            if sm.yes("Recover interrupted batch? Only its containers will be removed. Databases stay archived."):
                recover(state)
            else:
                return
        action = sm.choose([("1", "Add panels and test routes"), ("2", "Status and last route tests"),
                            ("3", "Initial login details"), ("4", "Test routes again"),
                            ("5", "Re-evaluate and set one panel's mode"), ("0", "Exit")],
                           default="1" if not state["panels"] else "2")
        if action == "0":
            return
        if action == "2":
            show(state)
            continue
        if action in ("3", "5"):
            key = sm.ask("Panel ID")
            row = next((r for r in state["panels"] if r["id"] == key), None)
            p.check(row, "Unknown panel ID.")
            if action == "3":
                account = fp.credentials(row)
                print("  Initial credentials. Owner changes in 3x-ui take precedence.")
                print(f"  https://{row['name']}:{row['web']}" + account["panel_path"])
                print("  User", account["panel_user"], " Initial password", account["panel_password"])
                continue
        if action == "1":
            additions = new_rows(state)
            sm.check_launcher_paths()
            p.check(sm.yes("Provision Docker if missing and test public sites (about 20 MB plus pages per route)?"), "Canceled.")
            if not all(shutil.which(name) for name in ("ip", "ss", "openssl")):
                sm.run("apt-get", "update")
                sm.run("apt-get", "install", "-y", "iproute2", "openssl", "ca-certificates")
            sm.install_docker(release)
            preflight(state["ip"], state["panels"], additions)
        else:
            p.check(state["panels"], "Create a panel first.")
        reports = inspect_routes(state, warp_allowed(state))
        if action == "1":
            for item in additions:
                print(item["id"], item["name"], quality.choose(item["mode"], reports))
            print("  Auto may use Direct for some sites. Direct reveals the server IP to destinations.")
            print("  Fixed WARP never switches to Direct. Restrict admin ports in your provider firewall.")
            if sm.yes("Expose the listed HTTPS and VLESS ports and accept Let's Encrypt terms for these public names?"):
                sm.check_launcher_paths()
                sm.install_local_command()
                timer()
                activate(state, additions)
                print("  Use option 3 for each private login. Open Inbounds to manage clients and QR codes.")
        elif action == "5":
            mode = sm.ask("Route: auto / direct / warp", row["mode"])
            print(row["id"], quality.choose(mode, reports))
            print("  Direct and auto can expose the server IP to destinations.")
            if sm.yes("Replace only this panel's Xray routing template and restart it?"):
                change_mode(state, row, mode)


def load():
    path = rt.ROOT / "state.json"
    p.check(path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o077)
    state = json.loads(path.read_bytes())
    p.check(state["version"] == 1 and p.public(state["ip"]))
    if state["panels"]:
        fp.validate(state["panels"])
        for row in state["panels"]:
            p.check((fp.folder(row)/"owner").read_text() == row["owner"], "Panel owner mismatch.")
    return state
