#!/usr/bin/env python3
"""Certificate lifecycle for the isolated SERMAKE profiles. Never edits the panel or its ACME data."""
import contextlib
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

APP = Path("/opt/sermake-renew")
PRIVATE = Path("/etc/sermake-renew")
HOME = Path("/var/lib/sermake-renew")
PROFILE = Path("/etc/sermake-profiles/state.json")
VENDOR = APP / "vendor/usr/lib/python3/dist-packages"
PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
REFRESH = "sermake-profiles-refresh.service"
PENDING = HOME / "pending-txt.json"
DOMAIN_MARGIN = 30 * 86400
IP_MARGIN = 48 * 3600


class CheckError(Exception):
    """Fixed diagnostic codes only. No raw API or ACME errors in the journal."""


def need(ok, code):
    if not ok:
        raise CheckError(code)


def cmd(*args, timeout=25):
    r = subprocess.run(list(map(str, args)), capture_output=True, stdin=subprocess.DEVNULL,
                       timeout=timeout)
    need(r.returncode == 0, "subprocess-" + str(args[0]).rsplit("/", 1)[-1])
    return r.stdout


def safe_directory(p):
    need(p.is_dir() and not p.is_symlink() and p.stat().st_uid == 0
         and p.stat().st_mode & 0o077 == 0, "unsafe-private-directory")


def atomic(path, content):
    temp = path.with_name("." + path.name + "-" + secrets.token_hex(8))
    try:
        with temp.open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        temp.replace(path)
        parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        temp.unlink(missing_ok=True)


def save(path, data):
    atomic(path, json.dumps(data, sort_keys=True).encode())


def read(path):
    return json.loads(path.read_bytes())


def settings():
    for path in (PRIVATE, HOME, PROFILE.parent):
        safe_directory(path)
    s = read(PROFILE)
    cfg = read(PRIVATE / "scope.json")
    need(s["role"] in ("ir", "de") and
         all(s[k] == cfg[k] for k in ("name", "cert", "role", "run")), "profile-mismatch")
    need(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,63}", s["name"]) and
         re.fullmatch(r"[a-f0-9]{32}", cfg["zone"]), "invalid-scope")
    d = Path(s["cert"])
    safe_directory(d)
    need(d.resolve() == d and d.is_relative_to("/var/lib/sermake-route-lab"), "unexpected-cert-root")
    for item in (d / "privkey.pem", d / "fullchain.pem"):
        need(item.is_file() and not item.is_symlink() and item.stat().st_uid == 0
             and item.stat().st_mode & 0o077 == 0, "unsafe-certificate")
    return dict(cfg, public=s["public"])


def module_init():
    if str(VENDOR) not in sys.path:
        sys.path.insert(0, str(VENDOR))
    from acme import challenges, client, messages
    import josepy
    return challenges, client, messages, josepy


def need_renewal(left, lifetime):
    need(lifetime > 0, "bad-certificate-dates")
    return left <= min(DOMAIN_MARGIN, lifetime // 3)


def local_cert(s):
    from cryptography import x509
    return x509.load_pem_x509_certificate((Path(s["cert"]) / "fullchain.pem").read_bytes())


def live(s, n):
    from cryptography import x509
    ctx = ssl.create_default_context()
    with socket.create_connection((s["public"], 31500 + n), timeout=6) as tcp:
        with ctx.wrap_socket(tcp, server_hostname=s["public"] if n == 2 else s["name"]) as tls:
            return x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))


def seconds(cert):
    return int(cert.not_valid_after_utc.timestamp() - time.time())


def public_key(obj):
    from cryptography.hazmat.primitives import serialization as se
    return obj.public_key().public_bytes(se.Encoding.DER, se.PublicFormat.SubjectPublicKeyInfo)


def check_bundle(s, pem, staging):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as se
    cert = x509.load_pem_x509_certificate(pem)
    key = se.load_pem_private_key((Path(s["cert"]) / "privkey.pem").read_bytes(), password=None)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    need(len(names) == 1 and names.get_values_for_type(x509.DNSName) == [s["name"]], "san")
    need(public_key(cert) == public_key(key), "public-key")
    need(seconds(cert) > 86400 and cert.not_valid_before_utc.timestamp() <= time.time(), "validity")
    need(("staging" in cert.issuer.rfc4514_string().lower()) == staging, "wrong-ca")
    return cert


def ensure_served(s, expected):
    for n in ((4,) if s["role"] == "de" else (6, 8)):
        need(live(s, n) == expected, "different-leaf-" + str(n))


class DNS:
    """Only _acme-challenge for the one locally enrolled name. No update API."""
    def __init__(self, cfg, token):
        need(re.fullmatch(r"[A-Za-z0-9._-]{24,256}", token), "bad-credential")
        need(re.fullmatch(r"[a-f0-9]{32}", cfg["zone"]), "bad-zone")
        self.base = "/client/v4/zones/" + cfg["zone"] + "/dns_records"
        self.owner = "_acme-challenge." + cfg["name"]
        self.token = token

    def request(self, method, ident="", payload=None):
        path = self.base
        if method == "GET":
            path += "?" + urllib.parse.urlencode(dict(name=self.owner, per_page=100))
        elif method == "POST":
            need(payload["type"] == "TXT" and payload["name"] == self.owner and
                 set(payload) == {"type", "name", "ttl", "content", "comment"}, "unsafe-add")
        elif method == "DELETE":
            need(re.fullmatch(r"[a-f0-9]{32}", ident), "unsafe-delete")
            path += "/" + ident
        else:
            raise CheckError("unknown-dns-action")
        conn = http.client.HTTPSConnection("api.cloudflare.com", timeout=15)
        try:
            conn.request(method, path, body=json.dumps(payload).encode() if payload else None,
                         headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
            resp = conn.getresponse()
            need(200 <= resp.status < 300, "dns-http-" + str(resp.status))
            obj = json.loads(resp.read(1_000_000))
            need(obj.get("success") is True and obj.get("result_info", {}).get("total_pages", 1) <= 1,
                 "dns-response")
            return obj["result"]
        finally:
            conn.close()

    def records(self):
        items = self.request("GET")
        need(isinstance(items, list) and all(t["name"] == self.owner for t in items), "dns-scope")
        return items

    def cleanup(self):
        if not PENDING.exists():
            return
        txn = read(PENDING)
        need(txn["owner"] == self.owner and
             re.fullmatch("sermake-acme-[a-f0-9]{24}", txn["marker"]), "pending-scope")
        items = self.records()
        same = [x for x in items if x["type"] == "TXT" and x.get("comment") == txn["marker"]
                and x["content"].strip('"') == txn["value"]]
        need(len(same) <= 1, "ambiguous-txt")
        if same:
            ident = same[0]["id"]
            need(txn.get("id", ident) == ident, "changed-txt-id")
            self.request("DELETE", ident)
            items = self.records()
        need(not any(x["id"] == txn.get("id") or x.get("comment") == txn["marker"]
                     for x in items), "pending-txt-not-cleared")
        PENDING.unlink()

    @contextlib.contextmanager
    def challenge(self, value):
        need(re.fullmatch(r"[a-zA-Z0-9_-]{43}", value) and not PENDING.exists(), "transaction")
        records = self.records()
        need(not any(x["type"] in ("CNAME", "NS") or x["content"].strip('"') == value
                     for x in records), "existing-challenge")
        txn = dict(marker="sermake-acme-" + secrets.token_hex(12), value=value, owner=self.owner)
        save(PENDING, txn)
        try:
            result = self.request("POST", payload=dict(type="TXT", ttl=60, comment=txn["marker"],
                                                        name=self.owner, content='"' + value + '"'))
            txn["id"] = result["id"]
            save(PENDING, txn)
            need(result.get("comment") == txn["marker"] and result.get("type") == "TXT"
                 and result.get("name") == self.owner and result["content"].strip('"') == value,
                 "unexpected-txt")
            self.wait(value)
            yield
        finally:
            for i in range(3):
                try:
                    self.cleanup()
                    break
                except Exception:
                    if i == 2:
                        raise
                    time.sleep(3)

    def wait(self, value):
        for i in range(18):
            time.sleep(4)
            if Path("/usr/bin/dig").is_file():
                # The local recursive resolver can be reachable when both HTTPS
                # resolvers are unavailable. The CA also checks independently.
                try:
                    reply = cmd("/usr/bin/dig", "+timeout=3", "+tries=1", "+short",
                                "TXT", self.owner + ".", timeout=6)
                    if any(line.strip().strip(b'"') == value.encode() for line in reply.splitlines()):
                        return
                except (CheckError, subprocess.TimeoutExpired):
                    pass
                if i % 4 != 3:
                    continue
            google = (i // 4 if Path("/usr/bin/dig").is_file() else i) % 2 == 0
            conn = http.client.HTTPSConnection("dns.google" if google else "cloudflare-dns.com", timeout=5)
            try:
                path = ("/resolve" if google else "/dns-query") + "?" + urllib.parse.urlencode(
                    {"name": self.owner, "type": "TXT"})
                conn.request("GET", path, headers={"accept": "application/dns-json"})
                obj = json.loads(conn.getresponse().read(50000))
                if any(x.get("type") == 16 and x.get("data", "").strip('"') == value
                       for x in obj.get("Answer", [])):
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            finally:
                conn.close()
        raise CheckError("dns-propagation")


def account(directory, staging):
    from cryptography.hazmat.primitives import serialization as se
    from cryptography.hazmat.primitives.asymmetric import rsa
    _, client, messages, jose = module_init()
    need(directory in (PRODUCTION, STAGING) and (directory == STAGING) == staging, "ca")
    folder = HOME / ("stage" if staging else "production")
    folder.mkdir(mode=0o700, exist_ok=True)
    safe_directory(folder)
    f = folder / "account.pem"
    registration = folder / "registration.json"
    if not f.exists():
        need(not registration.exists(), "missing-account-key")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        atomic(f, key.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()))
    obj = jose.JWKRSA(key=se.load_pem_private_key(f.read_bytes(), password=None))
    net = client.ClientNetwork(obj, user_agent="SERMAKE-autorenew/1", timeout=20)
    ca = client.ClientV2(client.ClientV2.get_directory(directory, net), net)
    if registration.exists():
        net.account = messages.RegistrationResource.json_loads(registration.read_text())
    else:
        try:
            reg = ca.new_account(messages.NewRegistration.from_data(terms_of_service_agreed=True))
        except client.errors.ConflictError as exc:
            reg = ca.query_registration(messages.RegistrationResource(uri=exc.location))
        atomic(registration, reg.json_dumps().encode())
    return ca, obj


def issue(s, dns, staging):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as se
    challenges, _, messages, _ = module_init()
    ca, signing = account(STAGING if staging else PRODUCTION, staging)
    name = s["name"]
    key = se.load_pem_private_key((Path(s["cert"]) / "privkey.pem").read_bytes(), password=None)
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    ).add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    request = csr.sign(key, hashes.SHA256()).public_bytes(se.Encoding.PEM)
    order = ca.new_order(request)
    need(len(order.authorizations) == 1, "unexpected-authorization")
    auth, = order.authorizations
    need(auth.body.identifier.value == name, "wrong-identifier")
    use_txt = auth.body.status != messages.STATUS_VALID
    if use_txt:
        challenge = next(x for x in auth.body.challenges if isinstance(x.chall, challenges.DNS01))
        response, proof = challenge.response_and_validation(signing)
    with dns.challenge(proof) if use_txt else contextlib.nullcontext():
        if use_txt:
            ca.answer_challenge(challenge, response)
        order = ca.poll_and_finalize(order, deadline=dt.datetime.now() + dt.timedelta(seconds=120))
    pem = order.fullchain_pem.encode("ascii")
    validated = check_bundle(s, pem, staging)
    print("SERMAKE", "staging" if staging else "production", "dns-01" if use_txt else "valid-auth",
          "SAN + key verified", validated.not_valid_after_utc.date(), "clean", not PENDING.exists(), flush=True)
    return pem


def refresh():
    cmd("systemctl", "start", REFRESH, timeout=130)


def trust(path, s):
    cmd("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", s["name"],
        "-untrusted", path, path)


def verify_install(s, pem, previous):
    replacement = check_bundle(s, pem, False)
    need(replacement.not_valid_after_utc > previous.not_valid_after_utc, "no-extension")
    candidate = HOME / "candidate.pem"
    atomic(candidate, pem)
    try:
        trust(candidate, s)
    finally:
        candidate.unlink(missing_ok=True)
    return replacement


def activate(s, pem):
    target = Path(s["cert"]) / "fullchain.pem"
    prev = target.read_bytes()
    old_cert = local_cert(s)
    new_cert = verify_install(s, pem, old_cert)
    need(not (HOME / "rolling").exists(), "unfinished-change")
    atomic(HOME / "previous.pem", prev)
    atomic(HOME / "rolling", b"1")
    try:
        atomic(target, pem)
        refresh()
        ensure_served(s, new_cert)
    except Exception:
        atomic(target, prev)
        refresh()
        ensure_served(s, old_cert)
        (HOME / "rolling").unlink()
        raise
    (HOME / "rolling").unlink()


def recover(s):
    if not (HOME / "rolling").exists():
        return
    target = Path(s["cert"]) / "fullchain.pem"
    old = (HOME / "previous.pem").read_bytes()
    current = target.read_bytes()
    if current != old:
        try:
            from cryptography import x509
            cert = verify_install(s, current, x509.load_pem_x509_certificate(old))
            refresh()
            ensure_served(s, cert)
            (HOME / "rolling").unlink()
            return
        except Exception:
            atomic(target, old)
    refresh()
    ensure_served(s, local_cert(s))
    (HOME / "rolling").unlink()


def audit(s):
    cert = local_cert(s)
    left = seconds(cert)
    ensure_served(s, cert)
    print("SERMAKE", s["role"], "domain active until UTC", cert.not_valid_after_utc.isoformat(),
          "days left", left // 86400, flush=True)
    if s["role"] == "de":
        ipcert = live(s, 2)
        remain = seconds(ipcert)
        print("SERMAKE direct IP active until UTC", ipcert.not_valid_after_utc.isoformat(),
              "hours left", remain // 3600, flush=True)
        need(remain > IP_MARGIN, "ip-renewal-under-48h")
    return cert


def main(action):
    os.umask(0o077)
    need(os.geteuid() == 0 and action in ("renew", "staging", "status", "clean"), "usage")
    s = settings()
    with (HOME / "renew.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "status":
            audit(s)
            return
        credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "dns.token"
        dns = DNS(s, credential.read_text().strip())
        dns.cleanup()
        if action == "clean":
            return
        if action == "staging":
            old = (Path(s["cert"]) / "fullchain.pem").read_bytes()
            issue(s, dns, True)
            need(old == (Path(s["cert"]) / "fullchain.pem").read_bytes(), "staging-modification")
            audit(s)
            return
        recover(s)
        cert = local_cert(s)
        period = int((cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds())
        if need_renewal(seconds(cert), period):
            activate(s, issue(s, dns, False))
        else:
            print("SERMAKE domain not due", flush=True)
        audit(s)
        # Read-only credential check. No challenge or write until renewal is due.
        dns.records()
        save(HOME / "healthy.json", {"time": int(time.time()), "role": s["role"]})


if __name__ == "__main__":
    try:
        main(sys.argv[1] if len(sys.argv) == 2 else "status")
    except Exception as exc:
        print("SERMAKE certificate check failed", str(exc) if type(exc) is CheckError
              else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
