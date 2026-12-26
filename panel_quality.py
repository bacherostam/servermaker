"""Bounded public reachability tests through a local Xray client. No accounts or user sessions."""
import hashlib
import re
import statistics
import time
import urllib.parse

import pairing as p

# Only route suffixes associated with each platform.
SITES = {
    "Instagram": ("www.instagram.com", b"instagram", ("instagram.com", "cdninstagram.com")),
    "YouTube": ("www.youtube.com", b"youtube", ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com")),
    "Telegram": ("telegram.org", b"telegram", ("telegram.org", "t.me", "telegram.me", "telesco.pe")),
    "WhatsApp": ("www.whatsapp.com", b"whatsapp", ("whatsapp.com", "whatsapp.net", "wa.me")),
    "Google": ("www.google.com", b"google", ("google.com", "gstatic.com")),
    "GitHub": ("github.com", b"github", ("github.com", "githubusercontent.com", "githubassets.com")),
    "X": ("x.com", b"x.com", ("x.com", "twitter.com", "twimg.com")),
}
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
FILE = "https://www.python.org/ftp/python/3.12.8/Python-3.12.8.tar.xz"
SHA = "c909157bb25ec114e5869124cc2a9c4a4d4c1e957ca4ff553f1edc692101154e"
SIZE = 20489808


def fetch(port, url, limit, timeout):
    opts = ["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
            "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
            "-sS", "-L", "--max-redirs", "3", "--cookie", "",
            "--speed-limit", "1024", "--speed-time", "10",
            "--connect-timeout", "6", "--max-time", str(timeout), "--max-filesize", str(limit),
            "-w", "%{stderr}\nSM-RESULT %{http_code} %{time_starttransfer} %{time_total} "
                  "%{ssl_verify_result} %{url_effective}", url]
    failed = dict(ok=False, status=0, bytes=0, ms=None, ttfb=None)
    try:
        result = p.cmd(*opts, timeout=timeout+5, optional=True)
        status, first, total, tls, final = result.stderr.rsplit(b"\nSM-RESULT ", 1)[-1].decode().split(" ", 4)
        endpoint = urllib.parse.urlsplit(final)
        body = result.stdout
        row = dict(status=int(status), ok=(result.returncode == 0 and status == "200" and tls == "0"
                   and endpoint.scheme == "https" and 0 < len(body) <= limit), bytes=len(body),
                   ms=max(1, round(float(total)*1000)), ttfb=round(float(first)*1000))
        return row, endpoint, body
    except (ValueError, p.PairError):
        return failed, None, b""


def test_site(port, site):
    host, marker, domains = SITES[site]
    row, dest, body = fetch(port, "https://" + host + "/", 7500000, 15)
    final = (dest.hostname or "") if dest else ""
    valid = any(final == d or final.endswith("." + d) for d in domains)
    lower = body.lower()
    row["ok"] = (row["ok"] and valid and len(body) > 1024 and marker in lower and b"<html" in lower
                 and not any(x in lower for x in (b"<title>just a moment", b"<title>access denied",
                                                  b"<title>too many requests")))
    row["login"] = bool(valid and dest.path.startswith("/accounts/login"))
    return row


def verify_exit(port, warp):
    row, dest, body = fetch(port, TRACE, 16384, 12)
    mode = re.search(rb"(?m)^warp=(on|plus|off)\r?$", body)
    return bool(row["ok"] and dest.hostname == "www.cloudflare.com" and mode and (mode[1] != b"off") == warp)


def diagnose(port, warp, *, download=True, rounds=2, cooldown=()):
    import pair_route
    p.check(rounds in (1, 2))
    report = dict(checked=int(time.time()), warp=warp, verified=verify_exit(port, warp),
                  sites={}, udp=False, download=None)
    if not report["verified"]:
        return report
    try:
        pair_route.udp_probe(port)
        report["udp"] = True
    except (p.PairError, OSError, ValueError):
        pass
    for i in range(rounds):
        for site in list(SITES)[::1 if i == 0 else -1]:
            if site in cooldown:
                continue
            rows = report["sites"].setdefault(site, [])
            if rows and rows[-1]["status"] == 429:
                continue
            rows.append(test_site(port, site))
        if i == 0 and download:
            row, dest, blob = fetch(port, FILE, SIZE, 110)
            row["ok"] = bool(row["ok"] and dest.hostname == "www.python.org" and len(blob) == SIZE
                             and hashlib.sha256(blob).hexdigest() == SHA)
            if row["ok"]:
                row["mbps"] = round(8 * SIZE / (1000 * row["ms"]), 2)
            report["download"] = row
    report["verified"] = verify_exit(port, warp)
    return report


def good(row):
    return sum(bool(x["ok"]) for x in row)


def usable(r):
    return bool(r and r.get("verified") and r.get("udp") and any(good(rows) for rows in r["sites"].values()))


def score(r):
    sites = r["sites"]
    successes = [x for rows in sites.values() for x in rows if x["ok"]]
    return (sum(len(rows) >= 2 and good(rows) == len(rows) for rows in sites.values()),
            sum(good(rows) > 0 for rows in sites.values()), len(successes), int(r["udp"]),
            int(bool((r.get("download") or {}).get("ok"))),
            (r.get("download") or {}).get("mbps", 0),
            -statistics.median(x["ttfb"] for x in successes))


def best(reports):
    candidates = [k for k, r in reports.items() if usable(r)]
    p.check(candidates, "No route passed the exit, UDP and platform checks. No automatic route selected.")
    return max(candidates, key=lambda k: score(reports[k]))


def choose(mode, reports):
    p.check(mode in ("auto", "direct", "warp"), "Choose auto, direct or warp.")
    if mode != "auto":
        p.check(usable(reports.get(mode)), "Requested exit was not verified. No fallback.")
        return dict(default=mode, exceptions={})
    winner = best(reports)
    other = "warp" if winner == "direct" else "direct"
    choices = dict(default=winner, exceptions={})
    if not usable(reports.get(other)):
        return choices
    for name in SITES:
        base = reports[winner]["sites"].get(name, [])
        alt = reports[other]["sites"].get(name, [])
        if good(alt) >= 2 and good(alt) > good(base):
            choices["exceptions"][name] = other
    return choices


def display(name, r):
    if not r or not r.get("verified"):
        print("  ", name, "exit unavailable or not verified")
        return
    print("  ", name, "UDP", "OK" if r["udp"] else "unverified",
          "download", (r.get("download") or {}).get("mbps", "-"), "Mbps")
    if usable(r):
        stable, reached, hits, _, _, _, delay = score(r)
        print("    Server probe: stable sites", stable, "reached", reached, "valid pages", hits,
              "median first byte", -delay, "ms")
    for site, results in r["sites"].items():
        print(f"    {site:12} {good(results)}/{len(results)}", " ".join(
            f"HTTP {x['status']} {x['ms']}ms" + (" login" if x.get("login") else "")
            for x in results))


def summary(report):
    """Bounded numeric measurements for the authenticated pairing channel."""
    if not usable(report):
        return []
    return list(score(report))


def recommend(scores):
    p.check(set(scores) == {"2", "4", "6", "8"})
    for row in scores.values():
        p.check(isinstance(row, list) and (not row or len(row) == 7 and all(
            type(x) in (int, float) and -1e9 < x < 1e9 for x in row)), "Invalid profile measurements.")
    order = [k for k in ("4", "2", "6", "8") if scores[k]]
    return max(order, key=scores.get, default=None)
