#!/usr/bin/env python3
"""Renew only the independent public chain for the pre-provisioned relay CSR."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

BASE = Path("/etc/sermake-split")
PUBLIC = Path("/opt/sermake-relay/publish")
CSR = BASE / "request.pem"
CERT = PUBLIC / "chain.pem"


def check(ok):
    if not ok:
        raise ValueError("Invalid relay certificate or signing request")


def call(*args, timeout=30):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout).stdout


def request_chain():
    container = "servermaker-npm-1"
    cmd = ["docker", "exec", container]
    tmp = call(*cmd, "mktemp", "-d", "/tmp/sermake-issue.XXXXXXXX").decode().strip()
    check(re.fullmatch(r"/tmp/sermake-issue\.[a-zA-Z0-9]{8}", tmp))
    try:
        call("docker", "cp", str(CSR), container + ":" + tmp + "/request.pem")
        call(*cmd, "certbot", "certonly", "--config", "/dev/null", "--non-interactive",
             "--webroot", "-w", "/data/letsencrypt-acme-challenge", "--work-dir", tmp + "/work",
             "--logs-dir", tmp + "/logs", "--no-directory-hooks", "--csr", tmp + "/request.pem",
             "--cert-path", tmp + "/leaf.pem", "--chain-path", tmp + "/issuer.pem",
             "--fullchain-path", tmp + "/full.pem", timeout=170)
        return call(*cmd, "cat", tmp + "/full.pem")
    finally:
        call(*cmd, "rm", "-rf", "--", tmp)


def issue(host=None):
    os.umask(0o077)
    check(os.geteuid() == 0 and not BASE.is_symlink() and BASE.stat().st_mode & 0o077 == 0)
    with (BASE / "issue.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if host is None:
            host = json.loads(Path("/etc/sermake/relay.json").read_text())["sni"]
        check(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]", host))
        check(CSR.is_file() and CSR.stat().st_uid == 0 and not CSR.is_symlink())
        call("openssl", "req", "-in", str(CSR), "-noout", "-verify")
        expected = call("openssl", "req", "-in", str(CSR), "-noout", "-pubkey")
        if CERT.exists() and subprocess.run(
                ["openssl", "x509", "-noout", "-checkend", "1814400", "-in", str(CERT)],
                capture_output=True).returncode == 0:
            return
        data = request_chain()
        check(1500 < len(data) < 30000 and b"PRIVATE KEY" not in data and data.count(b"BEGIN CERTIFICATE") >= 2)
        with tempfile.TemporaryDirectory(dir=BASE) as folder:
            part = Path(folder) / "cert.pem"
            part.write_bytes(data)
            call("openssl", "verify", "-purpose", "sslserver", "-untrusted", str(part),
                 "-verify_hostname", host, str(part))
            call("openssl", "x509", "-noout", "-checkend", "1209600", "-in", str(part))
            check(call("openssl", "x509", "-in", str(part), "-noout", "-pubkey") == expected)
            san = call("openssl", "x509", "-noout", "-in", str(part), "-ext", "subjectAltName")
            check(san.decode().splitlines()[-1].strip() == "DNS:" + host)
            new = PUBLIC / "chain.new"
            new.write_bytes(data)
            new.chmod(0o644)
            new.replace(CERT)


if __name__ == "__main__":
    issue()
