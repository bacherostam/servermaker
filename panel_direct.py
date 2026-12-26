"""Measure Direct from the enrolled entry, before publishing any Direct record."""
import contextlib
import hashlib
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import statistics
import tempfile
import threading
import time

import pairing as p

PORT = 31504
SIZE = 512 * 1024
ROUNDS = 3
MAX_NAMES = 6
LIMIT = 16
REQUEST = b"GET /direct-check HTTP/1.0\r\n\r\n"


def validate(names):
    p.check(isinstance(names, list) and 1 <= len(names) <= MAX_NAMES, "Use 1 to 6 Direct names.")
    for name in names:
        p.check(isinstance(name, str) and 3 <= len(name) <= 253 and "." in name
                and not name.rsplit(".", 1)[-1].isdigit()
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                        for x in name.split(".")), "Invalid Direct hostname.")
    p.check(len(set(names)) == len(names), "Duplicate Direct names.")


def resolve4(name, address):
    ips = {row[4][0] for row in socket.getaddrinfo(name, PORT, socket.AF_INET, socket.SOCK_STREAM)}
    p.check(ips == {address}, "Direct DNS must point only to this exit IPv4.")


def verify_live(name, address, attempts=30):
    """Wait for DNS propagation and verify the actual public listener from the entry."""
    validate([name])
    ctx = ssl.create_default_context()
    for i in range(attempts):
        try:
            resolve4(name, address)
            with socket.create_connection((address, PORT), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=name):
                    return
        except (OSError, p.PairError):
            if i + 1 < attempts:
                time.sleep(3)
    raise p.PairError("Direct DNS or public TLS verification failed at the Iran entry.")


def rule(s):
    p.check(p.public(s["peer"]) and p.public(s["ip"]) and s["peer"] != s["ip"])
    return ["-s", s["peer"], "-d", s["ip"], "-p", "tcp", "--dport", str(PORT)]


class ProbeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def verify_request(self, request, address):
        return address[0] == self.peer and time.monotonic() < self.deadline


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(6)
            with self.server.tls.wrap_socket(self.request, server_side=True) as conn:
                with conn.makefile("rb") as stream:
                    if stream.read(len(REQUEST)) != REQUEST:
                        return
                    conn.sendall(self.server.response)
                    conn.recv(1)
        except OSError:
            return


@contextlib.contextmanager
def serve(address, peer, names):
    """One temporary certificate for all names. Only the authenticated peer can read the sample."""
    validate(names)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    with tempfile.TemporaryDirectory() as tmp:
        key, pem = Path(tmp) / "key", Path(tmp) / "cert"
        p.cmd("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
              "-nodes", "-days", "1", "-subj", "/CN=Direct test", "-addext", "basicConstraints=critical,CA:FALSE",
              "-addext", "extendedKeyUsage=serverAuth", "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names),
              "-keyout", key, "-out", pem)
        ctx.load_cert_chain(pem, key)
        public = pem.read_text()
    ctx.set_servername_callback(lambda sock, name, ctx: None if name in names else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
    payload = secrets.token_bytes(SIZE)
    with ProbeServer((address, PORT), Handler) as server:
        server.tls, server.peer = ctx, peer
        server.deadline = time.monotonic() + ROUNDS * MAX_NAMES * (LIMIT + 8) + 30
        server.response = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % SIZE + payload
        worker = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
        worker.start()
        try:
            yield dict(names=names, pem=public, digest=hashlib.sha256(payload).hexdigest())
        finally:
            server.shutdown()
            worker.join()


def sample(address, name, ctx, leaf, digest):
    start = time.monotonic()
    try:
        # Bind the TCP destination to the enrolled exit, never a peer-provided DNS result.
        with socket.create_connection((address, PORT), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as sock:
                if sock.getpeercert(binary_form=True) != leaf:
                    return None
                sock.sendall(REQUEST)
                data = bytearray()
                while len(data) < SIZE + 256:
                    left = LIMIT - (time.monotonic() - start)
                    if left <= 0:
                        return None
                    sock.settimeout(min(5, left))
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) >= SIZE:
                        header, _, body = data.partition(b"\r\n\r\n")
                        if header == b"HTTP/1.0 200 OK\r\nContent-Length: %d" % SIZE and len(body) == SIZE:
                            if hashlib.sha256(body).hexdigest() == digest:
                                return max(1, round(1000 * (time.monotonic() - start)))
                            return None
    except OSError:
        pass
    return None


def measure(address, offer):
    names = offer["names"]
    validate(names)
    pem, digest = offer["pem"], offer["digest"]
    p.check(isinstance(pem, str) and len(pem) < 8192 and re.fullmatch("[0-9a-f]{64}", digest))
    leaf = ssl.PEM_cert_to_DER_cert(pem)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cadata=pem)
    results = {name: [] for name in names}
    existing = offer.get("existing", [])
    p.check(isinstance(existing, list) and len(existing) <= len(names) and all(n in names for n in existing))
    for name in set(existing):
        try:
            resolve4(name, address)
        except (OSError, p.PairError):
            print("  Skipping Direct name with inconsistent entry DNS:", name, flush=True)
            results[name] = [None] * ROUNDS
    for r in range(ROUNDS):
        order = names if r == 0 else names[::-1] if r == 1 else names[1:] + names[:1]
        for name in order:
            if len(results[name]) < ROUNDS:
                results[name].append(sample(address, name, ctx, leaf, digest))
    return results


def ranking(names, results):
    validate(names)
    p.check(isinstance(results, dict) and set(results) == set(names), "Direct results do not match the offer.")
    choices = []
    for pos, name in enumerate(names):
        rows = results[name]
        p.check(isinstance(rows, list) and len(rows) == ROUNDS
                and all(v is None or type(v) is int and 0 < v <= (LIMIT + 1) * 1000 for v in rows),
                "Invalid Direct sample.")
        good = [v for v in rows if v is not None]
        median = statistics.median(good) if good else None
        print("  Direct", name, f"{len(good)}/{ROUNDS}", "median ms", median or "-", flush=True)
        if len(good) >= 2:
            choices.append((-len(good), median, pos, name))
    p.check(choices, "No Direct SNI delivered two complete samples. Check TCP 31504 and try other names.")
    return [row[-1] for row in sorted(choices)]


def compare(s, sock, names):
    """Send only public trial data over the already authenticated pairing channel."""
    if s["role"] == "iran":
        offer = p.recv(sock)
        results = measure(s["peer"], offer)
        p.send(sock, {"direct_ms": results})
        s["direct_choices"] = ranking(offer["names"], results)
        return
    access = rule(s)
    s["direct_probe"] = True
    p.save(s)
    try:
        with serve(s["ip"], s["peer"], names) as offer:
            offer["existing"] = [name for name, cfg in s["direct_candidates"].items()
                                 if cfg.get("provider") or cfg.get("existing")]
            p.allow(access, True)
            p.send(sock, offer)
            results = p.recv(sock).get("direct_ms")
    finally:
        p.allow(access, False)
        del s["direct_probe"]
        p.save(s)
    ordered = ranking(names, results)
    s["direct_ms"] = results
    return ordered
