#!/usr/bin/env python3
"""Root-only installer for isolated certificate maintenance on an existing SERMAKE pair."""
import argparse
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import warnings

ROOT = Path("/opt/sermake-renew")
PRIVATE = Path("/etc/sermake-renew")
HOME = Path("/var/lib/sermake-renew")
SYSTEM = Path("/etc/systemd/system")
PROFILE = Path("/etc/sermake-profiles/state.json")
PACKAGES = ["python3-acme", "python3-josepy", "python3-rfc3339", "python3-pytz"]
TIMER = "sermake-renew.timer"


def require(x, reason):
    if not x:
        raise RuntimeError(reason)


def run(*a, data=None, cwd=None, timeout=30):
    r = subprocess.run(list(map(str, a)), cwd=cwd, input=data, capture_output=True, timeout=timeout)
    require(r.returncode == 0, "failed: " + str(a[0]))
    return r.stdout


def put(path, data, mode=0o600):
    with path.open("xb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def service(cert, action):
    require(action in ("renew", "staging", "clean"), "bad action")
    require(re.fullmatch(r"/var/lib/sermake-route-lab/[a-zA-Z0-9_-]+", cert), "cert path")
    allow = " " + cert if action == "renew" else ""
    return f"""[Unit]
Description=SERMAKE certificate {action}
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
UMask=0077
LoadCredentialEncrypted=dns.token:/etc/sermake-renew/dns.cred
ExecStart=/usr/bin/python3 -I -B -u /opt/sermake-renew/sermake_renew.py {action}
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/sermake-renew{allow}
LimitCORE=0
MemoryMax=170M
CPUQuota=50%
TimeoutStartSec=12min
"""


def units(cert):
    return {"sermake-renew.service": service(cert, "renew"),
            "sermake-renew-staging.service": service(cert, "staging"),
            "sermake-renew-clean.service": service(cert, "clean"),
            TIMER: """[Unit]
Description=Recheck SERMAKE certificates every six hours
[Timer]
OnCalendar=*-*-* 01,07,13,19:42:00 UTC
AccuracySec=1min
Persistent=true
RandomizedDelaySec=180
[Install]
WantedBy=timers.target
"""}


def dependencies(vendor):
    with tempfile.TemporaryDirectory(prefix="sermake-acme-") as tmp:
        d = Path(tmp)
        run("apt-get", "-o", "Acquire::Retries=1", "-o", "Acquire::http::Timeout=15",
            "download", *PACKAGES, cwd=d, timeout=120)
        files = list(d.glob("*.deb"))
        require(sorted(x.name.split("_")[0] for x in files) == sorted(PACKAGES), "package set")
        for f in files:
            run("dpkg-deb", "-x", f, vendor)
    run("/usr/bin/python3", "-I", "-B", "-c",
        "import sys; sys.path.insert(0,sys.argv[1]); from acme import client, messages, challenges;"
        "import josepy, pyrfc3339, cryptography, pytz, requests, OpenSSL;"
        "from cryptography import x509; x509.Certificate.not_valid_after_utc",
        vendor / "usr/lib/python3/dist-packages")


def encrypt(secret):
    require(re.fullmatch(r"[a-zA-Z0-9._-]{24,256}", secret), "token format")
    data = run("systemd-creds", "encrypt", "--with-key=host", "--name=dns.token",
               "-", "-", data=secret.encode())
    require(len(data) > 40 and secret.encode() not in data, "credential encryption")
    return data


def prepare(named, zone, secret, program):
    os.umask(0o077)
    require(os.geteuid() == 0, "root only")
    state = json.loads(PROFILE.read_bytes())
    require(state["name"] == named and re.fullmatch(r"[0-9a-f]{32}", zone), "scope mismatch")
    definitions = units(state["cert"])
    for f in (ROOT, PRIVATE, HOME, *(SYSTEM / n for n in definitions)):
        require(not f.is_symlink() and not f.exists(), "existing path")
    require(b"def issue(" in program and b"def activate(" in program, "invalid source")
    compile(program, "sermake_renew.py", "exec")
    encrypted = encrypt(secret)
    # Validate the local Python stack before claiming any persistent install paths.
    with tempfile.TemporaryDirectory(prefix=".sermake-acme-", dir=ROOT.parent) as tmp:
        vendor = Path(tmp) / "vendor"
        dependencies(vendor)
        for d in (ROOT, PRIVATE, HOME):
            d.mkdir(mode=0o700)
        vendor.rename(ROOT / "vendor")
    put(ROOT / "sermake_renew.py", program, 0o700)
    cfg = {k: state[k] for k in ("name", "role", "run", "cert")}
    cfg.update(zone=zone, digest=hashlib.sha256(program).hexdigest())
    put(PRIVATE / "scope.json", json.dumps(cfg).encode())
    put(PRIVATE / "dns.cred", encrypted)
    for k, unit in definitions.items():
        put(SYSTEM / k, unit.encode(), 0o644)
    run("systemctl", "daemon-reload")
    run("/usr/bin/python3", "-I", "-B", ROOT / "sermake_renew.py", "status")


def activate():
    require(os.geteuid() == 0, "root only")
    require(not (HOME / "pending-txt.json").exists(), "cleanup needed")
    run("systemctl", "start", "sermake-renew.service", timeout=750)
    run("systemctl", "enable", "--now", TIMER)
    run("systemctl", "is-active", "--quiet", TIMER)


def verify_token(cfg, token):
    """Verify local enrollment and read access before replacing a stored credential."""
    program = ROOT / "sermake_renew.py"
    for path in (ROOT, PRIVATE, program):
        require(not path.is_symlink() and path.stat().st_uid == 0
                and not path.stat().st_mode & 0o077, "unsafe installation")
    require(hashlib.sha256(program.read_bytes()).hexdigest() == cfg["digest"], "digest mismatch")
    spec = importlib.util.spec_from_file_location("renewal", program)
    runtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runtime)
    live = runtime.settings()
    runtime.DNS(live, token).records()
    return runtime


def rotate(secret):
    require(os.geteuid() == 0, "root only")
    cfg = json.loads((PRIVATE / "scope.json").read_bytes())
    runtime = verify_token(cfg, secret)
    encrypted = encrypt(secret)
    # Serialize credential changes with all issuance and cleanup operations.
    import fcntl
    with (HOME / "renew.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not (HOME / "pending-txt.json").exists(), "cleanup needed")
        runtime.atomic(PRIVATE / "dns.cred", encrypted)


def hidden(prompt):
    require(sys.stdin.isatty(), "interactive terminal required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "activate", "rotate"))
    opt = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() == 0, "root only")
    if opt.action == "prepare":
        state = json.loads(PROFILE.read_bytes())
        require((PROFILE.parent / "confirmed").is_file(), "unconfirmed profiles")
        program = Path(__file__).resolve().with_name("sermake_renew.py").read_bytes()
        zone = hidden("Cloudflare zone ID for " + state["name"] + " (hidden) ")
        secret = hidden("Cloudflare DNS token (hidden) ")
        prepare(state["name"], zone, secret, program)
        print("Prepared. Run activate for a staging check before scheduling.")
    elif opt.action == "activate":
        run("systemctl", "start", "sermake-renew-staging.service", timeout=750)
        activate()
        print("Staging and live checks passed. Timer active.")
    else:
        rotate(hidden("Replacement Cloudflare DNS token (hidden) "))
        print("Read access verified. Check writes with the staging service.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("SERMAKE installer failed", str(exc) if type(exc) is RuntimeError else type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
