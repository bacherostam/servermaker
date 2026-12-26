#!/usr/bin/env python3
"""ServerMaker — fresh Ubuntu host provisioning. Standard library only."""
import argparse
import base64
import binascii
import datetime
import errno
import contextlib
import stat
import fcntl
import getpass
import hashlib
import hmac
import pwd
import shlex
import signal
import http.cookiejar
import http.client
import http.server
import socketserver
import unicodedata
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path("/opt/servermaker")
STATE = ROOT / "state.json"
COMPOSE = ROOT / "compose.json"  # JSON is a valid Compose file.
INSTALL = Path("/usr/local/sbin/servermaker")
MENU_COMMAND = Path("/usr/local/sbin/sermake")
VERSION = "4.1.0"
WG_LINK = "sm-pair"
WG_LINK_CONFIG = Path("/etc/wireguard") / (WG_LINK + ".conf")
MAIN_LOCK = Path("/run/lock/servermaker.lock")
LOCK_HANDLE = None
PROMPT_ACTIVE = False
STOP_REQUESTED = False
TOKEN_DIR = Path("/etc/sermake")
TOKEN_FILE = TOKEN_DIR / "cloudflare.json"
REPO_RAW = "https://raw.githubusercontent.com/bacherostam/servermaker/v4.1.0/"
LOG_DIR = Path("/var/log/sermake")
ARCHIVE_DIR = Path("/var/backups/sermake")
LOG_FILE = None
PROGRESS_ACTIVE = False
PROGRESS_OPEN = False
OUTPUT_LOCK = threading.RLock()
REDACTIONS = set()
XUI_IMAGE = "ghcr.io/mhsanaei/3x-ui:3.12.0"
NPM_IMAGE = "jc21/nginx-proxy-manager:2.17.1"
PANEL_PORT, NPM_PORT, INBOUND_PORT = 2053, 81, 10000
CLOUDFLARE = "https://api.cloudflare.com/client/v4"
NPM = "http://127.0.0.1:81/api"
UA = "ServerMaker/1.0"
WEB_SOCKET = ".sermake-web.sock"
WEB_UNIT = Path("/etc/systemd/system/sermake-web.service")
WEB_SESSION_TTL = 12 * 60 * 60
WEB_ASSET_DIR = ROOT / "web-assets"
WEB_DEVICE_RESULT = ROOT / "web-device-result.json"
WEB_DEVICE_REPORTS = ROOT / "web-device-reports.json"
WEB_REPORT_LOCK = threading.Lock()
WEB_FONT_ASSETS = {
    "vazirmatn-arabic-400-normal.woff2": "e31830d3a52e0259b176326385d82bc469581a9898046300de46e5c00f6b7064",
    "vazirmatn-arabic-700-normal.woff2": "aa79f9419fa0f5efcf301158b7405d188c4d434c86c32efad1e8669752feb344",
    "vazirmatn-latin-400-normal.woff2": "a650d62e37f036d53367b383e7c723c2efd426baf74ee8ccb95b634974955f49",
    "vazirmatn-latin-700-normal.woff2": "a1d13d1cf4cd1ec6af4623ccdacff9cc7beedd6d9cbc4944b56faf59da95478b",
}
os.umask(0o077)


class Failure(Exception):
    def __init__(self, message, *, detail=None, recovery=None, http_status=None):
        super().__init__(message)
        self.detail = detail
        self.recovery = recovery
        self.http_status = http_status
        self.step = None


class SessionReplaced(BaseException):
    """Stop only at an interactive boundary; never kill package or Docker commands."""


def update_lock_activity(activity):
    if LOCK_HANDLE is None:
        return
    try:
        # Metadata is a hint, not the proof of ownership. The kernel lock is authoritative.
        LOCK_HANDLE.seek(0)
        LOCK_HANDLE.truncate()
        LOCK_HANDLE.write(json.dumps({"pid": os.getpid(), "version": VERSION,
                                      "activity": activity, "handoff": 1}) + "\n")
        LOCK_HANDLE.flush()
    except OSError:
        pass


def takeover_signal(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True
    if PROMPT_ACTIVE:
        raise SessionReplaced()


@contextlib.contextmanager
def interactive_prompt():
    global PROMPT_ACTIVE
    if STOP_REQUESTED:
        raise SessionReplaced()
    PROMPT_ACTIVE = True
    try:
        update_lock_activity("prompt")
        if STOP_REQUESTED:
            raise SessionReplaced()
        yield
    finally:
        PROMPT_ACTIVE = False
        update_lock_activity("working")


def prompt_input(message):
    with interactive_prompt():
        return input(message)


def prompt_secret(message):
    with interactive_prompt():
        return getpass.getpass(message)


def lock_holder(lock):
    """Read the actual exclusive flock owner, not a stale PID file."""
    info = os.fstat(lock.fileno())
    target = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
    owners = set()
    for line in Path("/proc/locks").read_text().splitlines():
        fields = line.split()
        if len(fields) < 8 or fields[1:4] != ["FLOCK", "ADVISORY", "WRITE"]:
            continue
        try:
            major, minor, inode = fields[5].split(":")
            actual = (int(major, 16), int(minor, 16), int(inode))
            owner = int(fields[4])
        except ValueError:
            continue
        if actual == target and owner > 0:
            owners.add(owner)
    require(len(owners) <= 1, "Cannot identify a unique owner of the SERMAKE lock.")
    return next(iter(owners), None)


def verified_sermake_process(pid):
    """Only a genuine root-owned Python SERMAKE command can be replaced."""
    proc = Path("/proc") / str(pid)
    try:
        if proc.stat().st_uid != os.geteuid():
            return False
        executable = Path(os.readlink(proc / "exe")).name
        if not re.fullmatch(r"python(?:3(?:\.\d+)?)?(?: \(deleted\))?", executable):
            return False
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        if len(argv) < 2:
            return False
        script = Path(os.fsdecode(argv[1]))
        if not script.is_absolute():
            script = proc / "cwd" / script
        # The same signature already protects the installed launcher.
        fd = os.open(script.resolve(strict=True), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return False
            head = f.read(2048)
        return head.startswith(b'#!/usr/bin/env python3\n"""ServerMaker') and b"servermaker" in head
    except (OSError, ValueError):
        return False


def holder_has_children(pid):
    # Check every thread so a child package manager/container CLI is never interrupted.
    try:
        tasks = list((Path("/proc") / str(pid) / "task").iterdir())
        return any((task / "children").read_text().strip() for task in tasks)
    except OSError:
        # Some kernels omit task/children (CONFIG_CHECKPOINT_RESTORE). Fall back
        # to the process table; a forked process always exposes its PPid.
        try:
            for proc in Path("/proc").iterdir():
                if not proc.name.isdigit():
                    continue
                try:
                    status = (proc / "status").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except PermissionError:
                    return True
                match = re.search(r"(?m)^PPid:\s*(\d+)\s*$", status)
                if match and int(match.group(1)) == pid:
                    return True
            return False
        except OSError:
            return True


def stopped_process(pid):
    try:
        return bool(re.search(r"(?m)^State:\s*[Tt]\b",
                              (Path("/proc") / str(pid) / "status").read_text()))
    except OSError:
        return False


def legacy_waiting_for_input(pid):
    """Older versions did not write activity metadata. Verify a blocking TTY read."""
    proc = Path("/proc") / str(pid)
    try:
        fields = (proc / "syscall").read_text().split()
        read_number = {"x86_64": 0, "aarch64": 63}.get(os.uname().machine)
        if read_number is None or len(fields) < 2 or int(fields[0], 0) != read_number:
            return False
        fd = int(fields[1], 0)
        destination = os.readlink(proc / "fd" / str(fd))
        return fd == 0 or destination == "/dev/tty" or destination.startswith("/dev/pts/")
    except (OSError, ValueError):
        return False


def holder_is_prompting(lock, pid):
    try:
        lock.seek(0)
        metadata = json.loads(lock.read(4096))
        if (isinstance(metadata, dict) and metadata.get("pid") == pid and
                metadata.get("handoff") == 1 and metadata.get("activity") == "prompt"):
            return True, True
    except (OSError, ValueError):
        pass
    return legacy_waiting_for_input(pid), False


def try_lock(lock):
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def replace_previous_session(lock, timeout=90):
    """Request handoff only at a safe prompt, and acquire the actual kernel lock."""
    deadline = time.monotonic() + timeout
    interrupted = set()
    last_wait = None
    while time.monotonic() < deadline:
        if try_lock(lock):
            return
        require(not PENDING.exists(), "SSH security transaction is pending; wait for its verification or rollback.")
        pid = lock_holder(lock)
        if pid is None:
            time.sleep(0.2)
            continue
        require(pid != os.getpid(), "SERMAKE lock is already owned by this process.")
        require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                "Safe process handoff is unavailable on this kernel/Python.")
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            # pidfd protects against PID reuse. Never signal unrelated lock holders.
            if lock_holder(lock) != pid:
                continue
            if not verified_sermake_process(pid):
                if try_lock(lock):
                    return
                raise Failure("Another program holds the SERMAKE lock; refusing to terminate it.")
            prompting, cooperative = holder_is_prompting(lock, pid)
            if prompting and not holder_has_children(pid):
                require(not PENDING.exists(), "SSH security transaction is pending; wait for rollback.")
                if cooperative:
                    sig = signal.SIGTERM
                elif pid not in interrupted:
                    # Restore terminal echo if older getpass is active. Its outer menu
                    # may catch SIGINT and wait again; SIGTERM is used only at that prompt.
                    sig = signal.SIGINT
                    interrupted.add(pid)
                else:
                    sig = signal.SIGTERM
                if try_lock(lock):
                    return
                if lock_holder(lock) != pid:
                    continue
                note(f"Closing previous SERMAKE session (PID {pid}).")
                try:
                    paused = stopped_process(pid)
                    signal.pidfd_send_signal(pidfd, sig)
                    if paused:
                        # Ctrl+Z can leave the old prompt stopped. Resume it only
                        # after sending the termination request to the same pidfd.
                        signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                time.sleep(0.5)
            else:
                now = time.monotonic()
                if last_wait is None or now - last_wait >= 10:
                    note(f"Previous SERMAKE session (PID {pid}) is busy; waiting for a safe handoff.")
                    last_wait = now
                time.sleep(1)
        finally:
            os.close(pidfd)
    if try_lock(lock):
        return
    raise Failure("Previous SERMAKE session is still performing work or its prompt cannot be verified. No process was force-killed; retry after it becomes idle.")


@contextlib.contextmanager
def main_lock(takeover=False):
    global LOCK_HANDLE, STOP_REQUESTED
    fd = os.open(MAIN_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077,
                "Unsafe SERMAKE lock file.")
        if not try_lock(lock):
            if not takeover:
                raise Failure("Another SERMAKE process is running. Use the bootstrap to close an idle previous session.")
            replace_previous_session(lock)
        LOCK_HANDLE = lock
        STOP_REQUESTED = False
        previous_handler = signal.signal(signal.SIGTERM, takeover_signal)
        try:
            update_lock_activity("working")
            yield
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
            LOCK_HANDLE = None
            STOP_REQUESTED = False
            # Closing the descriptor releases the kernel lock. Never unlink the inode.


def style(value, color):
    codes = {"blue": "36", "green": "32", "yellow": "33", "red": "31", "dim": "90", "bold": "1"}
    return f"\033[{codes[color]}m{value}\033[0m" if sys.stdout.isatty() and not os.getenv("NO_COLOR") and os.getenv("TERM") != "dumb" else str(value)


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not path.is_symlink() and path.is_dir() and path.stat().st_uid == os.geteuid()
            and not path.stat().st_mode & 0o077, f"Unsafe directory: {path}")


def start_log():
    global LOG_FILE
    private_directory(LOG_DIR)
    fd, filename = tempfile.mkstemp(prefix=datetime.datetime.now().strftime("%Y%m%d-%H%M%S-"), suffix=".log", dir=LOG_DIR)
    os.close(fd)
    LOG_FILE = Path(filename)
    log("SERMAKE " + VERSION + " SHA256 " + hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


def redact(value):
    value = str(value)
    value = re.sub(r"\bSM1-[A-Za-z0-9_-]{80,}", "[redacted invitation]", value)
    for secret in sorted(REDACTIONS, key=len, reverse=True):
        if secret:
            value = value.replace(secret, "[redacted]")
    value = re.sub(r"(?i)(authorization|password|api[_ -]?token|secret|dns_cloudflare_api_token)(\s*[:=]\s*|\s+)[^\r\n]+", r"\1\2[redacted]", value)
    value = re.sub(r"(?i)(?:vless|trojan|vmess)://[^\s]+", "[redacted URI]", value)
    value = re.sub(r"\bcf[ua]t_[A-Za-z0-9_-]+\b", "[redacted token]", value)
    value = re.sub(r"(?i)Bearer\s+[A-Za-z0-9_.-]+", "Bearer [redacted]", value)
    return "".join(ch for ch in value if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127))


def log(message):
    if LOG_FILE:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(redact(message).rstrip() + "\n")


def live_terminal():
    return sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"


def finish_progress_line(clear=False):
    global PROGRESS_OPEN
    with OUTPUT_LOCK:
        if PROGRESS_OPEN:
            print("\r\033[2K" if clear else "", end="" if clear else "\n", flush=True)
            PROGRESS_OPEN = False


def note(message, important=False):
    log(message)
    if important or not PROGRESS_ACTIVE:
        with OUTPUT_LOCK:
            finish_progress_line(clear=PROGRESS_ACTIVE)
            print(style("  › ", "blue") + str(message), flush=True)


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(*args, capture=False, timeout=1200, quiet=False):
    """Suppress commands during provisioning; never log arguments or private API output."""
    try:
        p = subprocess.run(
            list(map(str, args)), check=False, text=True, timeout=timeout,
            stdout=subprocess.PIPE if capture or quiet or PROGRESS_ACTIVE or LOG_FILE else None,
            stderr=subprocess.PIPE if capture or quiet or PROGRESS_ACTIVE or LOG_FILE else None,
            errors="replace",
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log(f"{args[0]}: {type(e).__name__}")
        raise Failure(f"{args[0]} could not complete ({type(e).__name__})") from None
    if not capture and not quiet:
        log((p.stdout or "") + (p.stderr or ""))
    elif p.returncode and not quiet and args[0] in ("apt-get", "docker", "ufw", "systemctl"):
        # Captured/quiet commands may contain credentials; only ordinary diagnostics are logged.
        log(p.stderr or "")
    log(f"{args[0]}: exit {p.returncode}")
    if p.returncode:
        reason = None
        if not quiet and not capture:
            lines = (str(p.stderr or "") + "\n" + str(p.stdout or "")).splitlines()
            for line in reversed(lines):
                if re.search(r"(?i)\b(error|failed|cannot|denied|invalid|unable|conflict)\b", line):
                    # Some CLI error messages contain secret-valued arguments. A single
                    # redacted diagnostic is enough; full output stays in the root log.
                    reason = redact(line.strip())[:220]
                    break
        raise Failure(f"{args[0]} exited with code {p.returncode}.", detail=reason)
    return p.stdout if capture else ""


def show_failure(exc):
    finish_progress_line(clear=True)
    message = str(exc) if isinstance(exc, Failure) else type(exc).__name__
    step = getattr(exc, "step", None)
    if step:
        message = f"{step}: {message}"
    message = redact(message)
    print(style("  ✗ ERROR ", "red") + message, file=sys.stderr, flush=True)
    log("ERROR: " + message)
    detail = getattr(exc, "detail", None)
    if detail:
        detail = redact(detail).replace("\n", " ")[:220]
        log("Reason: " + detail)
        print(f"    Reason: {detail}", file=sys.stderr)
    recovery = getattr(exc, "recovery", None)
    if recovery:
        print(f"    Recovery: {redact(recovery)}", file=sys.stderr)
        log("Recovery: " + recovery)
    if LOG_FILE:
        print(style("    Details: ", "dim") + str(LOG_FILE), file=sys.stderr)


def render_progress(index, total, label, elapsed=0, frame=0, *, complete=False):
    global PROGRESS_OPEN
    columns = max(28, shutil.get_terminal_size((80, 24)).columns)
    width = 24 if columns >= 105 else 16 if columns >= 72 else 8
    completed = index if complete else index - 1
    count = completed * width // total
    bar = style("━" * count, "green") + style("─" * (width - count), "dim")
    pct = completed * 100 // total
    clock = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
    spinner = style("✓", "green") if complete else style("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[frame % 10], "blue")
    # Keep the entire row inside the terminal's width; no wrapping during polling.
    available = max(4, columns - width - 20)
    short_label = label if len(label) <= available else label[:available - 1] + "…"
    line = f"  [{bar}] {pct:3d}% {spinner} {short_label} {style(clock, 'dim')}"
    with OUTPUT_LOCK:
        if live_terminal():
            print("\r\033[2K" + line, end="", flush=True)
            PROGRESS_OPEN = True
        else:
            print(line, flush=True)


@contextlib.contextmanager
def stage(index, total, label):
    global PROGRESS_ACTIVE
    old = PROGRESS_ACTIVE
    PROGRESS_ACTIVE = True
    log(f"STEP {index}/{total}: {label}")
    stop = threading.Event()
    started = time.monotonic()
    interactive = live_terminal()
    render_progress(index, total, label)

    def heartbeat():
        frame = 0
        while not stop.wait(0.25):
            frame += 1
            render_progress(index, total, label, int(time.monotonic() - started), frame)

    worker = threading.Thread(target=heartbeat, daemon=True)
    if interactive:
        worker.start()
    success = False
    try:
        yield
        success = True
    except BaseException as exc:
        log(f"FAILED: {label}")
        if isinstance(exc, Failure) and not exc.step:
            exc.step = label
        raise
    else:
        log(f"OK: {label}")
    finally:
        stop.set()
        if worker.is_alive():
            worker.join()
        PROGRESS_ACTIVE = old
        if not success:
            finish_progress_line(clear=True)
        elif interactive:
            render_progress(index, total, label, int(time.monotonic() - started), complete=True)
            if index == total:
                finish_progress_line()
        elif index == total:
            # Pipes/files cannot show a live animation; one final completion line.
            render_progress(index, total, label, int(time.monotonic() - started), complete=True)


def compose(*args, capture=False, quiet=False):
    return run("docker", "compose", "-p", "servermaker", "-f", COMPOSE, *args,
               capture=capture, quiet=quiet)


def atomic_text(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".servermaker-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def atomic_bytes(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".servermaker-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def save_state(s):
    atomic_text(STATE, json.dumps(s, indent=2) + "\n")


def read_state():
    require(not STATE.is_symlink() and not ROOT.is_symlink(), "Managed directory or state is a symlink; refusing unsafe access.")
    require(STATE.exists(), f"Managed state does not exist: {STATE}.")
    require(STATE.is_file(), f"Managed state is not a regular file: {STATE}.")
    require(STATE.stat().st_uid == 0 and not (STATE.stat().st_mode & 0o077), "State permissions are unsafe.")
    s = json.loads(STATE.read_text())
    require(s.get("schema") == 1, "Unsupported state version.")
    return s


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, method="GET", data=None, token=None, headers=None, opener=None, timeout=30):
    """Fail closed without displaying a response body that may contain credentials."""
    h = {"Accept": "application/json", "User-Agent": UA}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        # Never use user/global proxy variables for local admin endpoints.
        op = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with op.open(req, timeout=timeout) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as ex:
        detail = None
        # Do not publish arbitrary remote HTML or credential-bearing API responses.
        try:
            if "json" in ex.headers.get("Content-Type", "").lower():
                data = json.loads(ex.read(65536))
                if isinstance(data, dict):
                    error = data.get("error")
                    message = error.get("message") if isinstance(error, dict) else error
                    if not message:
                        message = data.get("message")
                    if not message and isinstance(data.get("errors"), list):
                        message = next((e.get("message") for e in data["errors"] if isinstance(e, dict) and e.get("message")), None)
                    if isinstance(message, str):
                        detail = redact(message).replace("\n", " ")[:200]
        except (ValueError, OSError, AttributeError):
            pass
        raise Failure(f"{method} {urllib.parse.urlsplit(url).path}: HTTP {ex.code}",
                      detail=detail, http_status=ex.code) from None
    except (OSError, ValueError, urllib.error.URLError) as ex:
        raise Failure(f"{method} {urllib.parse.urlsplit(url).path}: {type(ex).__name__}") from None


def wait_for(label, fn, seconds=180):
    limit = time.monotonic() + seconds
    last = None
    while time.monotonic() < limit:
        try:
            return fn()
        except Failure as e:
            last = e
            time.sleep(3)
    raise Failure(f"{label} not ready: {last}")


def cf(token, path, method="GET", body=None):
    r = request(CLOUDFLARE + path, method, body, token)
    require(r.get("success") is True, "Cloudflare API rejected the request; check scopes/zone.")
    return r["result"]


def fqdn(value):
    value = value.strip().lower().rstrip(".")
    require(len(value) <= 253 and "." in value and
            all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                for x in value.split(".")), "Invalid DNS hostname (use ASCII/punycode).")
    return value


def ask(label, default=None):
    val = prompt_input(label + (f" [{default}]" if default else "") + ": ").strip()
    return val or default or ""


def yes(label):
    return ask(label + " (y/N)").lower() in {"y", "yes"}


def valid_public_ipv4(value):
    try:
        ip = ipaddress.IPv4Address(str(value).strip())
        return str(ip) if ip.is_global and not ip.is_multicast and not ip.is_reserved else None
    except ValueError:
        return None


def detect_public_ipv4(override=None):
    if override is not None:
        ip = valid_public_ipv4(override)
        require(ip, "--public-ip must be a publicly routable IPv4.")
        note(f"Using explicitly overridden public IPv4: {ip}")
        return ip
    local = None
    try:
        route = json.loads(run("ip", "-j", "-4", "route", "get", "1.1.1.1", capture=True, timeout=5))
        local = valid_public_ipv4(route[0].get("prefsrc") or route[0].get("src"))
    except (Failure, ValueError, IndexError, TypeError):
        pass
    seen = []
    for endpoint in ("https://api.ipify.org", "https://checkip.amazonaws.com",
                     "https://ipv4.icanhazip.com"):
        try:
            answer = run("curl", "-4", "--noproxy", "*", "--fail", "--silent",
                         "--show-error", "--max-time", "7", endpoint, capture=True, timeout=9)
            ip = valid_public_ipv4(answer)
            if ip:
                seen.append(ip)
                if seen.count(ip) >= 2:
                    if local and local != ip:
                        note("Detected outbound public IPv4 differs from interface IPv4; confirm inbound NAT is configured.")
                    note(f"Automatically detected public IPv4: {ip}")
                    return ip
        except Failure:
            continue
    if local and (not seen or all(ip == local for ip in seen)):
        note(f"Automatically detected public IPv4 from the default route: {local}")
        return local
    require(False, "Public IPv4 detection could not be verified; check outbound HTTPS/NAT or use --public-ip.")


def configure_runtime(s):
    global PANEL_PORT, NPM_PORT, INBOUND_PORT, NPM
    ports = s.get("ports", {})
    values = (ports.get("panel", 2053), ports.get("npm", 81), ports.get("inbound", 10000))
    require(all(type(v) is int and 1 <= v <= 65535 and v not in (22, 80, 443) for v in values)
            and values[0] >= 1024 and values[2] >= 1024 and len(set(values)) == 3,
            "Ports must be distinct; panel/inbound require 1024–65535; SSH/HTTP/HTTPS ports are reserved.")
    PANEL_PORT, NPM_PORT, INBOUND_PORT = values
    NPM = f"http://127.0.0.1:{NPM_PORT}/api"


def new_state(public_ip=None, mode="advanced"):
    zone = fqdn(ask("Cloudflare zone (example.com)"))
    panel_default = fqdn(f"panel-{secrets.token_hex(4)}.{zone}")
    proxy_default = fqdn(f"node-{secrets.token_hex(4)}.{zone}")
    if mode == "simple":
        panel, proxy = panel_default, proxy_default
    else:
        panel = fqdn(ask("3x-ui panel hostname", panel_default))
        proxy = fqdn(ask("Client hostname", proxy_default))
    require(panel != proxy and panel.endswith("." + zone) and proxy.endswith("." + zone),
            "Use two distinct subdomains within the specified zone.")
    ip = detect_public_ipv4(public_ip)
    # Resolve the administrative email after authenticating with Cloudflare.
    email = None
    proxied = True  # Both managed hostnames must remain behind Cloudflare.
    ssh_guard = True if mode == "simple" else ask("Install an SSH Fail2ban jail if not already installed? (y/n)", "y").lower() in {"y", "yes"}
    ports = {}
    if mode == "advanced":
        try:
            ports = {"panel": int(ask("Local 3x-ui panel port", "2053")),
                     "npm": int(ask("Local NPM admin port", "81")),
                     "inbound": int(ask("Private VLESS WebSocket inbound port", "10000"))}
        except ValueError:
            raise Failure("Ports must be integers.") from None
        configure_runtime({"ports": ports})
    return {
        "mode": mode, "ports": ports, "ssh_guard": ssh_guard, "bridge_name": "br-servermaker", "domains": [], "schema": 1, "phase": "prepared", "zone": zone, "panel": panel, "proxy": proxy,
        "public_ip": str(ip), "email": email, "proxied": proxied,
        "panel_user": "sm-" + secrets.token_hex(4),
        "panel_password": secrets.token_urlsafe(27),
        "panel_path": "/" + secrets.token_hex(12) + "/",
        "npm_password": secrets.token_urlsafe(27),
        "ws_path": "/" + secrets.token_hex(12),
        "client_uuid": str(uuid.uuid4()), "client_email": "servermaker-client",
        "images": {"xui": XUI_IMAGE, "npm": NPM_IMAGE},
    }


def dns_records(s, token, zone_id, name):
    return cf(token, f"/zones/{zone_id}/dns_records?" +
              urllib.parse.urlencode({"name": name, "per_page": 100}))


def dns_plan(s, token, zone_id):
    """Create proxied records or enable proxy on exact matching managed A records."""
    plan = []
    for name in (s.get("panel"), s.get("proxy")):
        if not name:
            continue
        records = dns_records(s, token, zone_id, name)
        require(len(records) < 100, f"Too many DNS records at {name}; inspect manually.")
        want = {"type": "A", "name": name, "content": s["public_ip"],
                "ttl": 1, "proxied": True}
        conflicting = [r for r in records if r["type"] in ("A", "AAAA", "CNAME")]
        if not conflicting:
            plan.append(want)
        else:
            require(len(conflicting) == 1 and
                    all(conflicting[0].get(key) == want[key]
                        for key in ("type", "content")),
                    f"DNS conflict at {name}; resolve it manually (nothing overwritten).")
            require(conflicting[0].get("proxied") in (True, False), f"Unknown proxy state at {name}.")
            if not conflicting[0]["proxied"]:
                require(conflicting[0].get("id"), f"Missing record ID for {name}.")
                plan.append(dict(want, _update_id=conflicting[0]["id"]))
    return plan


def resolve_cloudflare_zone(token, zone):
    require(bool(token) and "\n" not in token and "\r" not in token,
            "A scoped Cloudflare API token is required.")
    zones = cf(token, "/zones?" + urllib.parse.urlencode({"name": zone, "status": "active"}))
    zones = [z for z in zones if z["name"] == zone]
    require(len(zones) == 1, "Cloudflare zone not found/active; verify nameservers and permissions.")
    return zones[0]["id"]


def cloudflare_preflight(s, token):
    zone_id = resolve_cloudflare_zone(token, s["zone"])
    dns_plan(s, token, zone_id)
    return zone_id


def read_private_text(path, max_bytes=65536):
    # No symlink traversal of the final file, and never read group/world-readable
    # credentials. The caller must likewise trust the enclosing directory.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077 and info.st_size <= max_bytes,
                f"Unsafe credential file: {path}")
        return f.read(max_bytes + 1)


def token_cache():
    if not TOKEN_FILE.exists() and not TOKEN_FILE.is_symlink():
        return {}
    private_directory(TOKEN_DIR)
    data = json.loads(read_private_text(TOKEN_FILE, 1024 * 1024))
    require(isinstance(data, dict) and all(isinstance(v, dict) for v in data.values()),
            "Invalid Cloudflare credential store.")
    # Register secrets before any operation can emit diagnostics.
    for values in data.values():
        for key in ("dns", "settings"):
            if isinstance(values.get(key), str):
                REDACTIONS.add(values[key])
    return data


def valid_admin_email(email):
    return (isinstance(email, str) and len(email) <= 254
            and bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email))
            and all(ch.isprintable() for ch in email))


def remember_token(zone, kind, token, *, email=None):
    require(kind in {"dns", "settings"} and re.fullmatch(r"[A-Za-z0-9_-]+", token),
            "Invalid Cloudflare token format.")
    private_directory(TOKEN_DIR)
    data = token_cache()
    entry = data.setdefault(fqdn(zone), {})
    entry[kind] = token
    if email is not None:
        require(valid_admin_email(email), "Invalid Cloudflare administrator email.")
        entry["email"] = email
    REDACTIONS.add(token)
    atomic_text(TOKEN_FILE, json.dumps(data, indent=2) + "\n", 0o600)


def legacy_npm_tokens():
    """Recover previous SERMAKE DNS-01 tokens from NPM's private renewal files."""
    directory = ROOT / "npm" / "letsencrypt" / "credentials"
    if any(p.is_symlink() for p in (ROOT, ROOT / "npm", ROOT / "npm" / "letsencrypt", directory)):
        return []
    tokens = []
    def collect(content):
        if not isinstance(content, str):
            return
        matches = re.findall(r"(?m)^\s*dns_cloudflare_api_token\s*=\s*([A-Za-z0-9_-]+)\s*$", content)
        for token in matches:
            REDACTIONS.add(token)
            if token not in tokens:
                tokens.append(token)
    if directory.is_dir():
        for path in sorted(directory.glob("credentials-*")):
            if not re.fullmatch(r"credentials-\d+", path.name):
                continue
            try:
                collect(read_private_text(path))
            except (OSError, Failure, UnicodeError):
                continue
    # Fallback: NPM stores the certificate provider credentials in its own SQLite
    # metadata, even if a renewal file has been removed. Read only the managed
    # database, with a read-only connection; the value never reaches logs/stdout.
    data_dir = ROOT / "npm" / "data"
    database = data_dir / "database.sqlite"
    try:
        if (ROOT.is_dir() and ROOT.stat().st_uid == os.geteuid()
                and not ROOT.stat().st_mode & 0o077 and not data_dir.is_symlink()
                and database.is_file() and not database.is_symlink()
                and database.stat().st_uid == os.geteuid()):
            with contextlib.closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                rows = db.execute("SELECT meta FROM certificate WHERE provider = 'letsencrypt' AND is_deleted = 0 LIMIT 200")
                for (raw,) in rows:
                    try:
                        meta = json.loads(raw)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(meta, dict) and meta.get("dns_provider") == "cloudflare":
                        collect(meta.get("dns_provider_credentials"))
    except (OSError, sqlite3.Error):
        pass
    return tokens


# These are public client identifiers, never credentials. The redirect is fixed.
OAUTH_CLIENT_ID = "c3f6dea187a4fa30f8b5ced86ff07e49"
OAUTH_RELAY = "https://sermake-auth.pages.dev"
OAUTH_DASH = "https://dash.cloudflare.com/oauth2"
OAUTH_SCOPES = "zone.read dns.write zone-settings.write account-api-tokens.write user-details.read"


class OAuthMintUncertain(Failure):
    """A persistent token may have been created; never silently create another."""


def oauth_form(endpoint, fields, *, parse=True):
    require(endpoint in {"token", "revoke"}, "Invalid OAuth endpoint.")
    req = urllib.request.Request(OAUTH_DASH + "/" + endpoint,
        data=urllib.parse.urlencode(fields).encode("ascii"), method="POST",
        headers={"Content-Type":"application/x-www-form-urlencoded", "Accept":"application/json", "User-Agent":UA})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=30) as res:
            raw = res.read(65536)
            return json.loads(raw) if parse else None
    except urllib.error.HTTPError as ex:
        raise Failure(f"Cloudflare OAuth {endpoint}: HTTP {ex.code}.", http_status=ex.code) from None
    except (OSError, ValueError, urllib.error.URLError):
        raise Failure(f"Cloudflare OAuth {endpoint} unavailable.") from None


def oauth_authorize_url(state, verifier):
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return OAUTH_DASH + "/auth?" + urllib.parse.urlencode({
        "client_id": OAUTH_CLIENT_ID, "redirect_uri": OAUTH_RELAY + "/callback",
        "response_type": "code", "scope": OAUTH_SCOPES, "state": state,
        "code_challenge": challenge, "code_challenge_method":"S256"})


def oauth_session():
    state, poll_secret, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    REDACTIONS.update((state, poll_secret, verifier))
    ack = request(OAUTH_RELAY + "/api/session", "POST", {
        "state":state, "poll_hash":hashlib.sha256(poll_secret.encode("ascii")).hexdigest()}, timeout=15)
    require(isinstance(ack,dict) and ack.get("status")=="pending" and ack.get("expires_in")==600,
            "Cloudflare browser connection service is unavailable.")
    return state, poll_secret, verifier


def oauth_access_token(state, poll_secret, verifier):
    url = oauth_authorize_url(state, verifier)
    # The authorization URL contains a one-time state and PKCE challenge, not the verifier.
    print("\n  " + style("╭─ Connect Cloudflare ───────────────────╮", "blue"))
    print("  Open the official Cloudflare authorization page.")
    print("  Select the account containing your chosen zone and review consent.")
    print("  Temporary account access: DNS, Zone Settings, Zone Read and API token creation.")
    print("  On the Cloudflare consent screen, enable Account API Tokens Write.")
    print("  Keep User Details Read enabled to detect your administrator email.")
    print("  SERMAKE creates a persistent token restricted to your selected zone.")
    print("  " + url)
    print_qr(url)
    copy_items_menu([("Cloudflare authorization link", url)], back_label="Start waiting")
    print("  Waiting for authorization (10 minutes). Type m + Enter for manual token.")
    deadline = time.monotonic() + 600
    # Mark polling as an interruptible interactive boundary, not a package operation.
    with interactive_prompt():
        while time.monotonic() < deadline:
            data = request(OAUTH_RELAY + "/api/poll", "POST", {"state":state,"poll_secret":poll_secret}, timeout=15)
            require(isinstance(data,dict), "Invalid authorization service response.")
            if data.get("status") == "complete":
                require(not data.get("error"), "Cloudflare authorization was declined.")
                code = data.get("code")
                require(isinstance(code,str) and 1 <= len(code) <= 2048 and all(32 < ord(c) < 127 for c in code),
                        "Invalid authorization code.")
                REDACTIONS.add(code)
                result = oauth_form("token", {"grant_type":"authorization_code", "client_id": OAUTH_CLIENT_ID,
                    "redirect_uri":OAUTH_RELAY+"/callback", "code":code, "code_verifier":verifier})
                token = result.get("access_token") if isinstance(result,dict) else None
                require(isinstance(token,str) and re.fullmatch(r"[A-Za-z0-9._~-]+",token), "No valid Cloudflare access token.")
                REDACTIONS.add(token)
                required = set(OAUTH_SCOPES.split()) - {"user-details.read"}
                granted = set(str(result.get("scope", "")).split())
                if not required <= granted:
                    try: oauth_form("revoke", {"client_id":OAUTH_CLIENT_ID,"token":token,"token_type_hint":"access_token"},parse=False)
                    except Failure: note("Could not revoke temporary Cloudflare access. It was not saved; revoke SERMAKE in Cloudflare Connected Applications.", important=True)
                    raise Failure("Required Cloudflare permissions were not granted. Enable Account API Tokens Write on the consent screen.")
                if isinstance(result.get("refresh_token"), str):
                    REDACTIONS.add(result["refresh_token"])
                return token
            require(data.get("status") == "pending", "Cloudflare authorization session expired.")
            if sys.stdin.isatty():
                import select
                if select.select([sys.stdin],[],[],3)[0]:
                    if sys.stdin.readline().strip().lower() in ("m", "manual"):
                        raise Failure("Manual token requested.")
            else:
                time.sleep(3)
    raise Failure("Cloudflare authorization timed out.")


def oauth_zone_policy(groups, zone_id):
    require(isinstance(groups,list) and re.fullmatch(r"[a-f0-9]{32}",zone_id), "Invalid Cloudflare permission groups or zone ID.")
    selected = []
    for names in ({"Zone Read"}, {"DNS Write", "DNS Edit"}, {"Zone Settings Write", "Zone Settings Edit"}):
        matching = [g for g in groups if isinstance(g,dict) and g.get("name") in names
                    and re.fullmatch(r"[a-f0-9]{32}", str(g.get("id", "")))
                    and g.get("is_selectable") is True and isinstance(g.get("scopes"),list)
                    and "com.cloudflare.api.account.zone" in g["scopes"]]
        require(len(matching)==1, "Required zone-scoped Cloudflare permission group not available: " + "/".join(sorted(names)))
        selected.append({"id":matching[0]["id"]})
    require(len({g["id"] for g in selected})==3, "Invalid Cloudflare permission group IDs.")
    return {"effect":"allow","resources":{"com.cloudflare.api.account.zone."+zone_id:"*"},"permission_groups":selected}


def oauth_policy_matches(actual, intended):
    if not isinstance(actual, list) or len(actual) != 1 or not isinstance(actual[0],dict):
        return False
    p = actual[0]
    groups = p.get("permission_groups")
    return (p.get("effect") == "allow" and p.get("resources") == intended["resources"]
            and isinstance(groups,list) and len(groups)==len(intended["permission_groups"])
            and all(isinstance(g,dict) and isinstance(g.get("id"),str) for g in groups)
            and {g["id"] for g in groups} == {g["id"] for g in intended["permission_groups"]})


def oauth_create_zone_token(access, zone, expected_zone_id=None):
    """Create exactly one account-owned API token, restricted to one active zone."""
    zones = cf(access, "/zones?" + urllib.parse.urlencode({"name":zone,"status":"active"}))
    matches = [z for z in zones if z.get("name")==zone and z.get("status")=="active"]
    require(len(matches)==1, "Selected zone is not available in the authorized account.")
    z=matches[0]; zone_id=z.get("id", ""); account_id=z.get("account",{}).get("id", "")
    require(re.fullmatch(r"[a-f0-9]{32}",zone_id) and re.fullmatch(r"[a-f0-9]{32}",account_id), "Invalid Cloudflare zone/account IDs.")
    require(expected_zone_id is None or zone_id==expected_zone_id, "Cloudflare zone ID changed.")
    endpoint=f"/accounts/{account_id}/tokens"
    groups=cf(access,endpoint+"/permission_groups")
    policy=oauth_zone_policy(groups,zone_id)
    # Capture email while temporary OAuth access is available. It is optional.
    email = None
    try:
        user=cf(access,"/user")
        candidate=user.get("email") if isinstance(user,dict) else None
        if valid_admin_email(candidate):
            email = candidate
    except Failure:
        pass
    # Preflight local credential store before creating a persistent remote credential.
    private_directory(TOKEN_DIR); token_cache()
    name=("SERMAKE "+zone[:80]+" "+secrets.token_hex(4))
    try:
        result=cf(access,endpoint,"POST",{"name":name,"policies":[policy]})
    except Failure as exc:
        if exc.http_status in (400,401,403,404,422):
            raise Failure("Cloudflare did not permit creating the zone-scoped API token.", http_status=exc.http_status) from None
        raise OAuthMintUncertain("API token creation result is uncertain. Check Cloudflare Account API Tokens before retrying.") from None
    token=result.get("value") if isinstance(result,dict) else None
    token_id=result.get("id") if isinstance(result,dict) else None
    if isinstance(token,str): REDACTIONS.add(token)
    if not (isinstance(token,str) and re.fullmatch(r"[A-Za-z0-9_-]+",token) and isinstance(token_id,str) and re.fullmatch(r"[a-f0-9]{32}",token_id)):
        raise OAuthMintUncertain("Cloudflare returned incomplete API token details. Check Account API Tokens before retrying.")
    try:
        actual = result.get("policies")
        if actual is None:
            actual = cf(access,endpoint+"/"+token_id).get("policies")
        require(oauth_policy_matches(actual,policy), "Created token does not have the exact expected zone-only policy.")
        require(resolve_cloudflare_zone(token,zone)==zone_id,"Created token could not identify the selected zone.")
        cf(token,f"/zones/{zone_id}/dns_records?per_page=1")
        cf(token,f"/zones/{zone_id}/settings/ssl")
        remember_token(zone,"dns",token,email=email)
    except (Failure,OSError):
        try: cf(access,endpoint+"/"+token_id,"DELETE")
        except Failure:
            raise OAuthMintUncertain("New token could not be validated or revoked. Check Cloudflare Account API Tokens before retrying.") from None
        raise Failure("The new scoped token failed validation and was revoked. Use a manual token.") from None
    return token, zone_id


def oauth_connect(zone, expected_zone_id=None):
    prepare_qr()
    state, poll_secret, verifier=oauth_session()
    access=oauth_access_token(state,poll_secret,verifier)
    try:
        return oauth_create_zone_token(access,zone,expected_zone_id)
    finally:
        # Never request offline access or retain a refresh token. Revoke the bootstrap access token.
        try: oauth_form("revoke", {"client_id":OAUTH_CLIENT_ID,"token":access,"token_type_hint":"access_token"},parse=False)
        except Failure: note("Could not revoke temporary Cloudflare access. It was not saved; revoke SERMAKE in Cloudflare Connected Applications.", important=True)


def cf_token_url(zone, *, settings_only=False):
    """Official template link, not an OAuth consent flow; scope must be reviewed."""
    zone = fqdn(zone)
    permissions = ([{"key": "zone_settings", "type": "edit"}] if settings_only else
                   [{"key": "zone", "type": "read"}, {"key": "dns", "type": "edit"},
                    {"key": "zone_settings", "type": "edit"}])
    data = {"permissionGroupKeys": json.dumps(permissions, separators=(",", ":")),
            "accountId": "*", "zoneId": "all", "name": f"SERMAKE {zone}" + (" settings" if settings_only else "")}
    return "https://dash.cloudflare.com/profile/api-tokens?" + urllib.parse.urlencode(data, quote_via=urllib.parse.quote)

def copy_public_link(url):
    """Copy locally when possible, otherwise request the SSH terminal via OSC 52.

    OSC 52 deliberately has no acknowledgement, so a remote process must never
    claim that the desktop clipboard changed.  Callers decide whether a value is
    safe to copy.  The payload is neither passed to the shell nor diagnostic log.
    """
    if not live_terminal():
        return "unavailable"

    # A directly attached Linux desktop can provide a verifiable local copy.
    if not os.environ.get("SSH_CONNECTION"):
        commands = []
        if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
            commands.append(["wl-copy"])
        if os.environ.get("DISPLAY") and shutil.which("xclip"):
            commands.append(["xclip", "-selection", "clipboard"])
        if os.environ.get("DISPLAY") and shutil.which("xsel"):
            commands.append(["xsel", "--clipboard", "--input"])
        for command in commands:
            try:
                copied = subprocess.run(command, input=url, text=True,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        timeout=5, check=False)
                if copied.returncode == 0:
                    return "copied"
            except (OSError, subprocess.SubprocessError):
                pass

    # tmux can forward through the terminal's advertised clipboard capability.
    if os.environ.get("TMUX") and shutil.which("tmux"):
        try:
            copied = subprocess.run(["tmux", "set-buffer", "-w", "--", url],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=5, check=False)
            if copied.returncode == 0:
                return "requested"
        except (OSError, subprocess.SubprocessError):
            pass

    sequence = "\x1b]52;c;" + base64.b64encode(url.encode()).decode("ascii") + "\x07"
    # GNU screen needs a DCS pass-through wrapper. Plain terminals receive OSC 52 directly.
    if os.environ.get("STY"):
        sequence = "\x1bP" + sequence + "\x1b\\"
    sys.stdout.write(sequence)
    sys.stdout.flush()
    return "requested"


def copy_items_menu(items, *, back_label="Continue", browser_state=None):
    """Offer explicit numbered clipboard actions without logging payloads."""
    if not live_terminal():
        return
    clean = [(str(label), str(value)) for label, value in items if value not in (None, "")]
    if not clean:
        return
    options = [(str(index), f"Send {label} to local clipboard")
               for index, (label, _value) in enumerate(clean, 1)]
    options.append(("0", back_label))
    choice = choose(options, "Clipboard", default="0")
    if choice == "0":
        return
    label, value = clean[int(choice) - 1]
    result = copy_public_link(value)
    if result == "copied":
        note(f"{label} copied to the terminal clipboard.")
    elif result == "requested" or result is True:  # True keeps external callers backward-compatible.
        note("Clipboard request sent to the SSH terminal. If Paste is empty, the terminal did not accept OSC 52.",
             important=True)
        if browser_state is not None:
            try:
                browser_clipboard_copy(browser_state, label, value)
            except (Failure, OSError, ValueError) as exc:
                log("Browser clipboard fallback unavailable: " + redact(str(exc)))
                note("The secure browser-copy fallback could not be opened; use the displayed value/QR.",
                     important=True)
        else:
            note("This stage cannot publish the browser fallback yet; use the displayed value/QR or enable "
                 "remote clipboard access in the terminal settings.", important=True)
    else:
        note("No usable clipboard channel is available; copy the displayed value manually or scan its QR.",
             important=True)

def prepare_qr():
    if not shutil.which("qrencode") and live_terminal():
        try:
            with stage(1, 1, "Preparing local QR generator"):
                run("apt-get", "update", timeout=120)
                run("apt-get", "install", "-y", "--no-install-recommends", "qrencode", timeout=120)
        except Failure:
            log("QR generator unavailable; link remains usable.")

def print_qr(url):
    if shutil.which("qrencode") and live_terminal():
        try:
            qr = run("qrencode", "-t", "ANSIUTF8", "-l", "L", "-m", "2", url, capture=True, quiet=True, timeout=10)
            print(qr, end="" if qr.endswith("\n") else "\n")
        except Failure:
            log("QR rendering unavailable.")

def display_cf_token_link(zone, *, settings_only=False):
    url = cf_token_url(zone, settings_only=settings_only)
    prepare_qr()
    print("\n  " + style("╭─ Connect Cloudflare ───────────────────╮", "blue"))
    print("  Open the official Cloudflare token setup page.")
    print(f"  IMPORTANT: select ONLY the zone {zone} before creating the token.")
    if not settings_only:
        print("  Optional: add User > User Details > Read to detect your email.")
    print("  " + url)
    print_qr(url)
    copy_items_menu([("Cloudflare token setup link", url)], back_label="Continue")
    print("  Create the scoped token in Cloudflare, then paste it here.")
    print("  " + style("╰───────────────────────────────────────╯", "blue"))

def legacy_cloudflare_email(zone):
    """Migrate email from private pre-2.2.2 logs only when tied to this exact zone."""
    zone = fqdn(zone)
    if not LOG_DIR.is_dir() or LOG_DIR.is_symlink():
        return None
    private_directory(LOG_DIR)
    pattern = re.compile(r"(?m)^Cloudflare account email detected: ([^\r\n]+)\n"
                         + r"Cloudflare SSL mode for " + re.escape(zone)
                         + r": (?:off|flexible|full|strict)$")
    for path in sorted(LOG_DIR.glob("*.log"), reverse=True)[:100]:
        try:
            data = read_private_text(path, 1024 * 1024)
        except (OSError, Failure, UnicodeError):
            continue
        if not re.match(r"^SERMAKE 2\.(?:1\.[01]|2\.[01])\n", data):
            continue
        matches = [email for email in pattern.findall(data) if valid_admin_email(email)]
        if matches and len(set(matches)) == 1:
            return matches[0]
    return None


def resolve_admin_email(s, token):
    zone = s["zone"]
    def save(email, source):
        remember_token(zone, "dns", token, email=email)
        s["email"] = email
        note(source)
    if valid_admin_email(s.get("email")):
        remember_token(zone, "dns", token, email=s["email"])
        return
    cached = token_cache().get(zone, {}).get("email")
    if valid_admin_email(cached):
        s["email"] = cached
        note("Reusing saved Cloudflare administrator email.")
        return
    try:
        user = cf(token, "/user")
    except Failure:
        log("Cloudflare User Details permission unavailable.")
        user = None
    email = user.get("email") if isinstance(user, dict) else None
    if valid_admin_email(email):
        save(email, "Cloudflare administrator email detected and saved.")
        return
    recovered = legacy_cloudflare_email(zone)
    if recovered:
        save(recovered, "Previously detected Cloudflare administrator email recovered and saved.")
        return
    while True:
        email = ask("NPM administrator / Let's Encrypt email")
        if valid_admin_email(email):
            save(email, "Administrator email saved for future installations.")
            return
        print(style("  Enter a valid email address.", "yellow"))

def dns_token_for(zone, *, allow_prompt=True, expected_zone_id=None):
    """Reuse a verified cached or legacy Certbot token; never prompt on cleanup."""
    zone = fqdn(zone)
    stored = token_cache().get(zone, {}).get("dns")
    candidates = ([stored] if isinstance(stored, str) else []) + legacy_npm_tokens()
    for token in dict.fromkeys(candidates):
        try:
            zone_id = resolve_cloudflare_zone(token, zone)
            require(expected_zone_id is None or zone_id == expected_zone_id, "Cloudflare zone ID changed.")
            # A zone lookup alone does not establish DNS access.
            cf(token, f"/zones/{zone_id}/dns_records?per_page=1")
        except Failure:
            continue
        remember_token(zone, "dns", token)
        note(f"Reusing saved Cloudflare credentials for {zone}.")
        return token, zone_id
    if not allow_prompt:
        return None, None
    if os.environ.get("SERMAKE_CLOUDFLARE_MANUAL") != "1" and live_terminal():
        try:
            token, zone_id = oauth_connect(zone, expected_zone_id)
            note("Cloudflare connected. Zone-scoped API token saved on this server.")
            return token, zone_id
        except OAuthMintUncertain:
            raise
        except Failure as exc:
            note("Browser connection unavailable: " + redact(str(exc)), important=True)
            note("Continuing with a manual zone-scoped API token.", important=True)
    display_cf_token_link(zone)
    while True:
        token = prompt_secret(f"Waiting for Cloudflare token for {zone} (paste, Enter; Ctrl+C cancels): ").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            print(style("  Invalid token format. Try again.", "yellow"))
            continue
        REDACTIONS.add(token)
        try:
            zone_id = resolve_cloudflare_zone(token, zone)
            require(expected_zone_id is None or zone_id == expected_zone_id, "Cloudflare zone ID changed.")
            cf(token, f"/zones/{zone_id}/dns_records?per_page=1")
        except Failure as exc:
            print(style("  Token not accepted: ", "yellow") + redact(str(exc)))
            print("  Check scope, zone, token expiration and try again.")
            continue
        remember_token(zone, "dns", token)
        note("Cloudflare connected.")
        return token, zone_id


def forget_tokens():
    if TOKEN_FILE.exists() or TOKEN_FILE.is_symlink():
        private_directory(TOKEN_DIR)
        # Validate the file before unlinking it; never follow a symlink.
        read_private_text(TOKEN_FILE, 1024 * 1024)
        TOKEN_FILE.unlink()
    if TOKEN_DIR.is_dir() and not TOKEN_DIR.is_symlink() and not any(TOKEN_DIR.iterdir()):
        TOKEN_DIR.rmdir()


def simple_ssl_zone_check(s, dns_token, zone_id):
    """Do not automatically change SSL for a zone hosting unrelated proxied sites."""
    records = cf(dns_token, f"/zones/{zone_id}/dns_records?proxied=true&per_page=100&page=1")
    require(isinstance(records, list) and len(records) < 100 and
            all(isinstance(r, dict) and r.get("proxied") is True
                and r.get("type") == "A" and r.get("name") in (s.get("panel"), s.get("proxy"))
                and r.get("content") == s["public_ip"] for r in records),
            "Simple Install cannot safely change this zone to Full (strict): "
            "other proxied DNS records exist or could not be verified. "
            "Use Advanced Install to review the change, or verify those origins and set Full (strict) in Cloudflare.")


def cloudflare_ssl_plan(s, dns_token, zone_id):
    """Read the real zone mode; in Simple mode safely plan an automatic upgrade.

    A separate settings token is optional and is never handed to NPM.
    Verified tokens are stored locally in the root-only credential store.
    """
    if not (s.get("panel") or s.get("proxy")):
        return None
    token = dns_token
    ssl_path = f"/zones/{zone_id}/settings/ssl"
    auto_path = f"/zones/{zone_id}/settings/ssl_automatic_mode"
    try:
        setting = cf(token, ssl_path)
    except Failure:
        saved = token_cache().get(s["zone"], {}).get("settings")
        setting = None
        if isinstance(saved, str):
            try:
                setting = cf(saved, ssl_path)
                token = saved
            except Failure:
                pass
        if setting is None:
            note("DNS token could not read SSL settings. A separate scoped Zone Settings Read/Edit token can be used.")
            display_cf_token_link(s["zone"], settings_only=True)
            token = prompt_secret("Cloudflare settings token (Zone Settings Read/Edit): ").strip()
            REDACTIONS.add(token)
            require(bool(re.fullmatch(r"[A-Za-z0-9_-]+", token)),
                    "SSL verification requires a valid Zone Settings Read or Edit token.")
            setting = cf(token, ssl_path)
            remember_token(s["zone"], "settings", token)
    mode = setting.get("value")
    require(mode in {"off", "flexible", "full", "strict"}, "Cloudflare returned an unrecognized SSL mode.")
    note(f"Cloudflare SSL mode for {s['zone']}: {mode}")
    if mode == "strict":
        note("Already Full (strict); no Cloudflare zone SSL change needed.")
        return {"token": token, "original": mode, "auto": None}
    require(setting.get("editable") is not False, "Cloudflare SSL mode cannot be edited on this zone.")
    automatic = cf(token, auto_path)
    auto = automatic.get("value")
    require(auto in {"auto", "custom"}, "Cloudflare returned an unrecognized automatic SSL mode.")
    if auto == "auto":
        require(automatic.get("editable") is not False, "Automatic SSL mode cannot be changed on this zone.")
    note(f"Cloudflare automatic SSL setting: {auto}.")
    simple = s.get("mode") == "simple"
    if simple:
        simple_ssl_zone_check(s, dns_token, zone_id)
        note("Full (strict) will be set automatically after origin TLS verification.")
    else:
        require(yes(f"Change the WHOLE zone {s['zone']} SSL mode from {mode} to Full (strict) after origin TLS passes? "
                    "Other proxied origins must already have valid certificates"),
                "SSL change declined; orange-cloud provisioning stopped without changing zone settings.")
    return {"token": token, "original": mode, "auto": auto,
            "simple_dns_token": dns_token if simple else None}


def cloudflare_ssl_apply(s, zone_id, plan):
    """Apply only after authenticated origin HTTPS/WebSocket verification."""
    if plan is None:
        return
    token = plan["token"]
    ssl_path = f"/zones/{zone_id}/settings/ssl"
    auto_path = f"/zones/{zone_id}/settings/ssl_automatic_mode"
    current = cf(token, ssl_path).get("value")
    if current == "strict":
        note("Cloudflare Full (strict) verified.")
        return
    require(plan["original"] != "strict" and current == plan["original"],
            "Cloudflare SSL mode changed since preflight; rerun to review the new setting.")
    auto = cf(token, auto_path).get("value")
    require(auto == plan["auto"], "Cloudflare automatic SSL mode changed since preflight; rerun to review.")
    if plan.get("simple_dns_token"):
        simple_ssl_zone_check(s, plan["simple_dns_token"], zone_id)
    switched_auto = False
    try:
        if auto == "auto":
            cf(token, auto_path, "PATCH", {"value": "custom"})
            switched_auto = True
            require(cf(token, auto_path).get("value") == "custom",
                    "Cloudflare automatic SSL mode did not switch to custom.")
        cf(token, ssl_path, "PATCH", {"value": "strict"})
        require(cf(token, ssl_path).get("value") == "strict",
                "Cloudflare did not report Full (strict) after update.")
    except Failure as exc:
        # If the SSL write failed after switching Automatic off, try to restore
        # only our change, and only if the original encryption mode still holds.
        if switched_auto:
            try:
                if cf(token, ssl_path).get("value") == current and cf(token, auto_path).get("value") == "custom":
                    cf(token, auto_path, "PATCH", {"value": "auto"})
                    note("Restored prior Automatic SSL setting after failed change.")
            except Failure:
                note("Could not verify/restore Automatic SSL setting; inspect the Cloudflare dashboard.")
        raise Failure(f"Cloudflare SSL update could not be verified. "
                      f"Check Zone Settings Edit permission and the dashboard; no new DNS records created by this step. "
                      f"Details: {exc}") from None
    note("Cloudflare Full (strict) set and verified.")



def check_os(require_resources=True):
    release = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            release[k] = v.strip('"')
    require(release.get("ID") == "ubuntu" and release.get("VERSION_ID") in {"22.04", "24.04", "26.04"},
            "Supported Ubuntu LTS versions: 22.04, 24.04, 26.04.")
    require(os.uname().machine in {"x86_64", "aarch64"}, "Use amd64 or arm64.")
    if require_resources:
        require(shutil.disk_usage("/").free >= 3 * 1024**3, "At least 3 GiB free disk space required.")
        mem = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1))
        require(mem >= 900000, "At least 1 GiB RAM required; 2 GiB+ recommended.")
    return release


def check_ports():
    require(shutil.which("ss") is not None, "Install iproute2 first.")
    out = run("ss", "-H", "-ltn", capture=True)
    busy = set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4:
            tail = fields[3].rsplit(":", 1)[-1]
            if tail.isdigit():
                busy.add(int(tail))
    conflicts = busy.intersection({80, 443, NPM_PORT, PANEL_PORT})
    require(not conflicts, f"Ports already occupied: {sorted(conflicts)}. No takeover attempted.")
    if shutil.which("docker"):
        # An existing Docker daemon is OK; an existing stack with same project is not.
        names = run("docker", "ps", "-a", "--filter", "label=com.docker.compose.project=servermaker",
                    "--format", "{{.Names}}", capture=True).strip()
        require(not names, "Existing ServerMaker containers found without managed state; inspect manually.")


def install_docker(release):
    # Reuse an existing working Docker Compose; never uninstall or replace other engines.
    if shutil.which("docker"):
        run("docker", "info", capture=True)
        run("docker", "compose", "version", capture=True)
        note("Using installed Docker + Compose.")
        return
    require(not shutil.which("podman") and not Path("/var/lib/docker").exists(),
            "Existing container runtime/data detected. Install Docker manually or use a clean VPS.")
    note("Installing Docker Engine and Compose from the official apt repository.")
    run("apt-get", "update")
    run("apt-get", "install", "-y", "ca-certificates", "curl")
    Path("/etc/apt/keyrings").mkdir(parents=True, exist_ok=True)
    key = Path("/etc/apt/keyrings/docker.asc")
    src = Path("/etc/apt/sources.list.d/docker.sources")
    codename = release.get("UBUNTU_CODENAME") or release.get("VERSION_CODENAME")
    require(codename and re.fullmatch(r"[a-z]+", codename), "Unknown Ubuntu codename.")
    arch = run("dpkg", "--print-architecture", capture=True).strip()
    require(arch in ("amd64", "arm64"), "Unsupported architecture.")
    source_text = f"""Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: {codename}
Components: stable
Architectures: {arch}
Signed-By: {key}
"""
    if src.exists():
        require(src.read_text() == source_text, "Existing Docker apt source differs; inspect manually.")
    else:
        atomic_text(src, source_text, 0o644)
    run("curl", "--fail", "--silent", "--show-error", "--location",
        "https://download.docker.com/linux/ubuntu/gpg", "-o", key)
    key.chmod(0o644)
    run("apt-get", "update")
    run("apt-get", "install", "-y", "docker-ce", "docker-ce-cli", "containerd.io",
        "docker-buildx-plugin", "docker-compose-plugin")
    run("systemctl", "enable", "--now", "docker")
    run("docker", "compose", "version")


def compose_spec(s):
    logs = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}
    spec = {"services": {
        "npm": {"image": s["images"]["npm"], "restart": "unless-stopped",
                "ports": ["0.0.0.0:80:80", "0.0.0.0:443:443", f"127.0.0.1:{NPM_PORT}:81"],
                "volumes": ["./npm/data:/data", "./npm/letsencrypt:/etc/letsencrypt"],
                "environment": {"DISABLE_IPV6": "true"}, "logging": logs},
        "xui": {"image": s["images"]["xui"], "restart": "unless-stopped",
                "ports": [f"127.0.0.1:{PANEL_PORT}:{PANEL_PORT}"],
                "volumes": ["./xui/db:/etc/x-ui", "./xui/cert:/root/cert",
                            "./xui/acme:/root/.acme.sh"],
                "environment": {"XUI_ENABLE_FAIL2BAN": "true" if s.get("panel4") else "false", "TZ": "UTC",
                                "XUI_PORT": str(PANEL_PORT)},
                "logging": logs},
    }}
    if s.get("bridge_name"):
        spec["networks"] = {"default": {"driver": "bridge", "driver_opts": {
            "com.docker.network.bridge.name": s["bridge_name"]}, "enable_ipv6": False}}
    return spec


def prepare_stack(s):
    expected = json.dumps(compose_spec(s), indent=2) + "\n"
    if COMPOSE.exists():
        require(COMPOSE.read_text() == expected, "Compose file differs from the managed template; refusing overwrite.")
    else:
        atomic_text(COMPOSE, expected)
    for folder in ("npm/data", "npm/letsencrypt", "xui/db", "xui/cert", "xui/acme"):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    compose("config", "--quiet")
    compose("pull")
    compose("up", "-d")


FAIL2BAN_JAIL = Path("/etc/fail2ban/jail.d/servermaker-sshd.local")
FAIL2BAN_CONFIG = """[sshd]
enabled = true
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
usedns = no
maxretry = 6
findtime = 10m
bantime = 1h
banaction = nftables[type=multiport]
"""


def fail2ban_ready():
    run("fail2ban-client", "ping", capture=True, timeout=10)
    run("fail2ban-client", "status", "sshd", capture=True, timeout=10)
    return True


def optional_ssh_guard(s):
    if not s.get("ssh_guard"):
        s["ssh_guard_status"] = "skipped"
        save_state(s)
        return True
    try:
        # A previous interrupted installation may already have the packages.
        if not shutil.which("fail2ban-client"):
            s["ssh_guard_started"] = True
            save_state(s)
            run("apt-get", "update")
            run("apt-get", "install", "-y", "fail2ban", "python3-systemd")
        if FAIL2BAN_JAIL.is_file() and not FAIL2BAN_JAIL.is_symlink() and FAIL2BAN_JAIL.read_text() == FAIL2BAN_CONFIG:
            s["ssh_guard_started"] = True
        if s.get("ssh_guard_started"):
            if FAIL2BAN_JAIL.exists() or FAIL2BAN_JAIL.is_symlink():
                require(not FAIL2BAN_JAIL.is_symlink() and FAIL2BAN_JAIL.read_text() == FAIL2BAN_CONFIG,
                        "Existing Fail2ban configuration differs.")
            else:
                atomic_text(FAIL2BAN_JAIL, FAIL2BAN_CONFIG, 0o644)
            run("fail2ban-client", "-t", quiet=True)
            run("systemctl", "enable", "--now", "fail2ban")
            run("systemctl", "restart", "fail2ban")
        # systemctl is asynchronous: the socket/jail may take several seconds.
        wait_for("Fail2ban SSH jail", fail2ban_ready, seconds=60)
        s["ssh_guard_status"] = "active"
        save_state(s)
        return True
    except (Failure, OSError) as exc:
        # Do not fail a successfully configured proxy stack over an optional SSH jail.
        s["ssh_guard_status"] = "failed"
        save_state(s)
        log(f"Fail2ban setup: {exc}")
        try:
            log(run("journalctl", "-u", "fail2ban", "-n", "50", "--no-pager", capture=True, timeout=15))
        except Failure:
            pass
        note("WARNING: Fail2ban not ready; applications will continue installing. Retry from SSH & firewall security.", important=True)
        if LOG_FILE:
            note(f"Details: {LOG_FILE}", important=True)
        return False


ALIAS_BLOCK = "\n# >>> SERMAKE clear alias >>>\nalias c='clear'\n# <<< SERMAKE clear alias <<<\n"
SHELL_REFRESH_BLOCK = """
# >>> SERMAKE interactive shell refresh >>>
sermake() {
    local _sm_before="${HOSTNAME:-}" _sm_after _sm_rc=0
    command /usr/local/sbin/sermake "$@" || _sm_rc=$?
    if (( _sm_rc == 0 )) && [[ $- == *i* && -t 0 && -t 1 ]] &&
       [[ $# == 0 || "${1:-}" == "--install" ]]; then
        _sm_after="$(hostname 2>/dev/null)" || _sm_after=""
        if [[ -n "$_sm_before" && -n "$_sm_after" && "$_sm_before" != "$_sm_after" ]]; then
            printf '\\n  Hostname updated: %s. Refreshing interactive Bash ...\\n' "$_sm_after"
            exec /bin/bash -l
        fi
    fi
    return "$_sm_rc"
}
# <<< SERMAKE interactive shell refresh <<<
"""
LEGACY_ALIAS = "\n# ServerMaker: clear terminal\nif ! alias c >/dev/null 2>&1; then alias c='clear'; fi\n"


def update_bashrc(account, remove=False):
    rc = Path(account.pw_dir) / ".bashrc"
    if remove and not rc.exists():
        return
    require(not rc.is_symlink(), f"Unsafe Bash RC symlink: {rc}")
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    created = not rc.exists()
    if created:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(rc, flags, 0o644)
    with os.fdopen(fd, "r+", encoding="utf-8", errors="surrogateescape") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and (info.st_uid == account.pw_uid or created and info.st_uid == 0),
                f"Unsafe Bash RC ownership: {rc}")
        if info.st_uid != account.pw_uid:
            require(created and info.st_size == 0, f"Refusing to edit a root-owned user RC: {rc}")
            os.fchown(f.fileno(), account.pw_uid, account.pw_gid)
        before = f.read()
        after = before.replace(ALIAS_BLOCK, "").replace(SHELL_REFRESH_BLOCK, "")
        if not remove:
            after += SHELL_REFRESH_BLOCK + ALIAS_BLOCK
        if after != before:
            f.seek(0)
            f.write(after)
            f.truncate()


def install_alias(s=None):
    names = {"root"}
    if os.environ.get("SUDO_USER"):
        names.add(os.environ["SUDO_USER"])
    if s is not None:
        names.update(s.get("alias_users", []))
    done = []
    for name in sorted(names):
        try:
            update_bashrc(pwd.getpwnam(name))
            done.append(name)
        except (KeyError, OSError, Failure) as exc:
            note(f"Alias skipped for {name}: {type(exc).__name__}", important=True)
    if s is not None:
        s["alias_users"] = done
        save_state(s)


def remove_alias(s):
    names = set(s.get("alias_users", [])) | {"root"}
    if os.environ.get("SUDO_USER"):
        names.add(os.environ["SUDO_USER"])
    for name in names:
        try:
            update_bashrc(pwd.getpwnam(name), remove=True)
        except (KeyError, OSError, Failure):
            note(f"Could not remove managed alias for {name}; inspect manually.")
    rc = Path("/etc/bash.bashrc")
    if rc.is_file() and not rc.is_symlink() and LEGACY_ALIAS in rc.read_text():
        atomic_text(rc, rc.read_text().replace(LEGACY_ALIAS, ""), rc.stat().st_mode & 0o777)


class LocalPanelHTTPS(urllib.request.HTTPSHandler):
    """Connect to loopback while validating TLS against the actual panel hostname."""
    def https_open(self, req):
        class Connection(http.client.HTTPSConnection):
            def connect(self):
                raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
                try:
                    self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
                except BaseException:
                    raw.close()
                    raise
        return self.do_open(Connection, req, context=ssl.create_default_context())

def xui_session(s, *, cookie_jar=None, ready_seconds=180, timeout=30):
    # Authenticate with an ephemeral cookie session + native CSRF, never mint a durable API token.
    handlers = [urllib.request.ProxyHandler({}), NoRedirect(),
                urllib.request.HTTPCookieProcessor(cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar())]
    if s.get("backend_tls"):
        handlers.append(LocalPanelHTTPS())
        panel_base = f"https://{s['panel']}:{PANEL_PORT}"
    else:
        panel_base = f"http://127.0.0.1:{PANEL_PORT}"
    opener = urllib.request.build_opener(*handlers)
    panel_base += s["panel_path"].rstrip("/")
    def call(path, method="GET", data=None, csrf=None):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        obj = request(panel_base + path, method, data, headers=headers, opener=opener, timeout=timeout)
        require(obj.get("success") is True, f"3x-ui rejected {path}.")
        return obj.get("obj")

    csrf = wait_for("3x-ui web", lambda: call("/csrf-token"), seconds=ready_seconds)
    call("/login", "POST", {"username": s["panel_user"], "password": s["panel_password"]}, csrf)
    csrf = call("/csrf-token")
    return call, csrf


def ensure_xui_host(s, call, csrf, inbound_id, hostname, remark):
    prefix = "/panel/api"
    expected_host = {"inboundId": inbound_id, "remark": remark,
                     "address": hostname, "port": 443, "security": "tls",
                     "sni": hostname, "hostHeader": hostname, "path": s["ws_path"],
                     "allowInsecure": False}
    def host_rows():
        return [r for r in (call(prefix + "/hosts/raw") or [])
                if r.get("inboundId") == inbound_id and r.get("remark") == expected_host["remark"]]
    if not host_rows():
        call(prefix + "/hosts/add", "POST", {
            "inboundIds": [inbound_id], "hosts": [hostname], "port": 443,
            "remark": expected_host["remark"], "security": "tls", "sni": hostname,
            "hostHeader": hostname, "path": s["ws_path"], "allowInsecure": False,
        }, csrf)
    rows = host_rows()
    require(len(rows) == 1 and not rows[0].get("isDisabled") and
            all(rows[0].get(k) == v for k, v in expected_host.items()),
            "3x-ui public host rule not found or differs; refusing overwrite.")


def xui_json_object(value, label):
    """3x-ui accepts JSON strings on write but may return native objects on read."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise Failure(f"3x-ui {label} is not valid JSON.") from None
    require(isinstance(value, dict), f"3x-ui {label} must be a JSON object.")
    return value


def validate_xui_inbound(s, inbound):
    cfg = xui_json_object(inbound.get("settings"), "inbound settings")
    transport = xui_json_object(inbound.get("streamSettings"), "inbound streamSettings")
    clients = cfg.get("clients")
    ws = transport.get("wsSettings")
    require(inbound.get("remark") == "servermaker-ws" and inbound.get("protocol") == "vless" and
            inbound.get("port") == INBOUND_PORT and inbound.get("enable") and
            transport.get("network") == "ws" and isinstance(ws, dict) and ws.get("path") == s["ws_path"] and
            isinstance(clients, list) and
            any(isinstance(c, dict) and c.get("id") == s["client_uuid"] and c.get("enable") for c in clients),
            "Existing inbound differs from managed settings; refusing replacement.")


def setup_xui(s):
    base = f"http://127.0.0.1:{PANEL_PORT}"
    # Wait until the first user and SQLite migration exist before changing credentials.
    xcmd = ("exec", "-T", "xui", "/app/x-ui", "setting")
    if s["phase"] == "prepared":
        wait_for("3x-ui database", lambda: compose("exec", "-T", "xui", "test",
                 "-s", "/etc/x-ui/x-ui.db", quiet=True))
        # Wait until the local panel server is actually listening.
        def port_open():
            try:
                with socket.create_connection(("127.0.0.1", PANEL_PORT), timeout=2):
                    return True
            except OSError:
                raise Failure("3x-ui port not responding") from None
        wait_for("3x-ui startup", port_open)
        # A previous interrupted run may have changed the same settings; reapply identical values.
        compose(*xcmd, "-port", str(PANEL_PORT), "-username", s["panel_user"],
                "-password", s["panel_password"], "-webBasePath", s["panel_path"],
                "-listenIP", "0.0.0.0", quiet=True)
        compose("restart", "xui")
        s["phase"] = "panel-configured"
        save_state(s)

    call, csrf = xui_session(s)
    prefix = "/panel/api"
    inbounds = call(prefix + "/inbounds/list") or []
    matched = [x for x in inbounds if x.get("port") == INBOUND_PORT or
               x.get("remark") == "servermaker-ws"]
    if not matched:
        client = {"id": s["client_uuid"], "email": s["client_email"], "enable": True,
                  "flow": "", "limitIp": 0, "totalGB": 0, "expiryTime": 0,
                  "subId": secrets.token_hex(8), "reset": 0}
        payload = {
            "up": 0, "down": 0, "total": 0, "remark": "servermaker-ws", "enable": True,
            "expiryTime": 0, "trafficReset": "never", "listen": "0.0.0.0",
            "port": INBOUND_PORT, "protocol": "vless",
            "settings": json.dumps({"clients": [client], "decryption": "none", "fallbacks": []}),
            "streamSettings": json.dumps({"network": "ws", "security": "none",
                                            "wsSettings": {"path": s["ws_path"], "headers": {},
                                                           "acceptProxyProtocol": False, "heartbeatPeriod": 30}}),
            "sniffing": json.dumps({"enabled": False, "destOverride": []}),
            "shareAddrStrategy": "custom", "shareAddr": s["proxy"],
        }
        note("Creating VLESS/WebSocket inbound with a random client UUID.")
        call(prefix + "/inbounds/add", "POST", payload, csrf)
    inbounds = call(prefix + "/inbounds/list") or []
    matched = [x for x in inbounds if x.get("port") == INBOUND_PORT]
    require(len(matched) == 1, "Managed inbound was not found or duplicated.")
    b = matched[0]
    validate_xui_inbound(s, b)
    # Override advertised address/port/TLS for future panel-generated client links.
    # TLS is enabled end-to-end after the NPM certificate has been issued.
    ensure_xui_host(s, call, csrf, b["id"], s["proxy"], "servermaker-public-tls")
    call(prefix + "/server/restartXrayService", "POST", {}, csrf)
    call("/logout", "POST", {}, csrf)
    s["phase"] = "inbound-configured"
    save_state(s)


def npm_call(path, token=None, method="GET", data=None, timeout=30):
    return request(NPM + path, method, data, token=token, timeout=timeout)


def npm_ready():
    info = npm_call("/")
    require(info.get("status") == "OK", "NPM API is still starting.")
    return info

def npm_diag_files(kind):
    folder = ROOT / "npm/data/logs"
    if not folder.is_dir() or folder.is_symlink():
        return []
    rgx = r"letsencrypt\.log(?:\.\d+)?" if kind == "certificate" else r"(?:proxy-host-\d+|default-host|fallback|default)_error\.log"
    try:
        return [p for p in folder.iterdir() if re.fullmatch(rgx, p.name) and not p.is_symlink() and p.is_file()]
    except OSError:
        return []

def npm_diag_start(kind):
    offsets = {}
    for p in npm_diag_files(kind):
        try:
            info = p.stat()
            offsets[p] = (info.st_ino, info.st_size)
        except OSError:
            pass
    return time.time(), offsets

def npm_diag(kind, mark, exc):
    started, offsets = mark
    parts = []
    try:
        stamp = datetime.datetime.fromtimestamp(started, datetime.timezone.utc).isoformat()
        parts.append(compose("logs", "--no-color", "--since", stamp, "--tail", "100", "npm", capture=True, quiet=True))
    except Failure:
        pass
    for p in npm_diag_files(kind):
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                info = os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mtime < started - 1:
                    continue
                prev = offsets.get(p)
                start = prev[1] if prev and prev[0] == info.st_ino and prev[1] <= info.st_size else 0
                f.seek(max(start, info.st_size - 32768))
                parts.append(f.read(32768).decode("utf-8", "replace"))
        except OSError:
            continue
    detail = getattr(exc, "detail", None)
    if detail:
        parts.append(detail)
    body = "\n".join(parts)
    lines = [redact(line.strip())[:400] for line in body.splitlines() if
             re.search(r"(?i)rate.?limit|too many|retry.after|challenge failed|error|failed|refused|\[emerg\]|upstream timed out|permission denied|no such file|unauthorized|502 bad gateway|certificate verify", line)]
    if lines:
        log("NPM diagnostic (recent, filtered):\n" + "\n".join(lines[-15:]))
    if kind == "certificate":
        rate = next((line for line in reversed(lines) if re.search(r"(?i)too many (?:certificates|failed authorizations|new orders|requests)|urn:ietf:params:acme:error:rateLimited|rate.?limit", line)), None)
        if rate:
            return "Let's Encrypt rate limit: " + rate[:160]
    # Prefer nginx configuration errors over generic connection failure lines.
    precise = next((line for line in reversed(lines) if re.search(r"(?i)\[emerg\]|certificate verify|permission denied|no such file|challenge failed|unauthorized|error determining zone", line)), None)
    if precise:
        return precise[:200]
    if detail:
        return redact(detail)[:200]
    if getattr(exc, "http_status", None) in (502, 503, 504) or re.search(r"HTTP (502|503|504)", str(exc)):
        recent = next((line for line in reversed(lines) if re.search(r"(?i)connect\(\) failed|connection refused|upstream timed out|prematurely closed|bad gateway", line)), None)
        if recent:
            return recent[:200]
        return "NPM's local HTTP API gateway could not reach its backend; exact cause not in recent logs."
    return (lines[-1][:200] if lines else str(exc))

def update_npm_tls(s, host_id, port, token):
    path = f"/nginx/proxy-hosts/{host_id}"
    target = {"forward_scheme": "https", "advanced_config":
              panel_proxy_config(s) if port == PANEL_PORT else upstream_tls_config(s, port)}
    for attempt in range(3):
        wait_for("NPM API readiness", npm_ready, seconds=90)
        row = npm_call(path, token)
        if all(row.get(k) == v for k, v in target.items()):
            return
        require(row.get("forward_scheme") == "http" and not row.get("advanced_config"),
                f"NPM host {host_id} changed during TLS migration; refusing overwrite.")
        try:
            npm_call(path, token, "PUT", target)
            return
        except Failure as exc:
            # nginx may reload/restart while the PUT is in flight. Inspect the
            # persisted host before repeating an idempotent update, never reissue SSL.
            transient = exc.http_status in (502,503,504) or bool(re.search(r"HTTP (502|503|504)|URLError|TimeoutError", str(exc)))
            if not transient:
                raise
            if attempt == 2:
                wait_for("NPM API readiness", npm_ready, seconds=45)
                current = npm_call(path, token)
                if all(current.get(k) == v for k, v in target.items()):
                    return
                raise
            log(f"NPM proxy host {host_id}: transient gateway error; checking persisted config before retry.")
            time.sleep(3)

def ensure_npm_hosts(s, cf_token, pairs):
    h = wait_for("NPM web/API", npm_ready)
    if not h.get("setup"):
        note("Creating the NPM administrator through the first-run API.")
        npm_call("/users", method="POST", data={
            "name": "ServerMaker Admin", "nickname": "Admin", "email": s["email"],
            "roles": ["admin"], "is_disabled": False,
            "auth": {"type": "password", "secret": s["npm_password"]},
        })
    r = npm_call("/tokens", method="POST",
                 data={"identity": s["email"], "secret": s["npm_password"]})
    token = r.get("token")
    require(token, "NPM login failed; check managed credentials.")
    REDACTIONS.add(token)
    hosts = [name for name, port in pairs]
    existing = npm_call("/nginx/certificates", token)
    certs = [x for x in existing if set(x.get("domain_names", [])) == set(hosts) and
             x.get("provider") == "letsencrypt"]
    require(len(certs) <= 1, "Multiple matching NPM certificates; inspect manually.")
    if certs:
        cert = certs[0]
        log("Reusing existing Let's Encrypt certificate; no new ACME request.")
    else:
        note("Requesting Let's Encrypt certificate via Cloudflare DNS-01 (up to 15 minutes).")
        marker = npm_diag_start("certificate")
        try:
            cert = npm_call("/nginx/certificates", token, "POST", {
                "provider": "letsencrypt", "domain_names": hosts,
                "meta": {"dns_challenge": True, "dns_provider": "cloudflare",
                         "dns_provider_credentials": "dns_cloudflare_api_token = " + cf_token,
                         "propagation_seconds": 60},
            }, timeout=920)
        except Failure as exc:
            reason = npm_diag("certificate", marker, exc)
            # A dropped API response may leave an issued certificate. Avoid
            # automatic retries of ACME certificate creation.
            raise Failure("Certificate request failed.", detail=reason,
                          recovery="Do not reset or reissue repeatedly. Resume after checking the cause; an existing matching certificate will be reused.") from None
    cert_id = cert.get("id")
    require(isinstance(cert_id, int) and cert_id > 0, "Certificate request returned no certificate ID.")
    for name, port in pairs:
        expected = {"domain_names": [name], "forward_scheme": "https" if s.get("backend_tls") else "http", "forward_host": "xui",
                    "forward_port": port, "certificate_id": cert_id, "ssl_forced": True,
                    "allow_websocket_upgrade": True, "http2_support": True,
                    "block_exploits": True, "caching_enabled": False, "enabled": True}
        if s.get("backend_tls"):
            expected["advanced_config"] = panel_proxy_config(s) if port == PANEL_PORT else upstream_tls_config(s, port)
        found = [x for x in npm_call("/nginx/proxy-hosts", token) if name in x.get("domain_names", [])]
        require(len(found) <= 1, f"Multiple hosts exist for {name}.")
        if found:
            require(all(found[0].get(k) == v for k, v in expected.items()),
                    f"NPM host conflict for {name}; refusing overwrite.")
        else:
            note(f"Creating HTTPS reverse proxy: {name}")
            npm_call("/nginx/proxy-hosts", token, "POST", expected)
    compose("exec", "-T", "npm", "nginx", "-t", quiet=True)


CERT_MOUNT = "/root/cert/sermake/current"
CERT_TIMER = Path("/etc/systemd/system/sermake-certificate-sync.timer")
CERT_SERVICE = Path("/etc/systemd/system/sermake-certificate-sync.service")

def upstream_tls_config(s, port, *, mobile=True):
    name = fqdn(s["panel"] if port == PANEL_PORT else s["proxy"])
    config = ("proxy_ssl_server_name on;\n"
            f"proxy_ssl_name {name};\n"
            "proxy_ssl_verify on;\n"
            "proxy_ssl_verify_depth 3;\n"
            "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;")
    if mobile and port == INBOUND_PORT:
        # Keep the Cloudflare -> NPM -> Xray WebSocket as a streaming tunnel.
        # These directives affect only the managed VLESS host; the panel and
        # unrelated NPM hosts retain their normal proxy behaviour.
        config += ("\nproxy_connect_timeout 30s;"
                   "\nproxy_read_timeout 86400s;\nproxy_send_timeout 86400s;"
                   "\nproxy_buffering off;\nproxy_request_buffering off;"
                   "\nproxy_cache off;\nproxy_socket_keepalive on;")
    return config


def web_dashboard_path(s):
    value = s.get("web_path")
    require(isinstance(value, str) and re.fullmatch(r"/sermake-[a-f0-9]{16}/", value),
            "Managed web dashboard path is missing or invalid.")
    return value


def web_dashboard_route(s):
    if not s.get("web_enabled"):
        return ""
    path = web_dashboard_path(s)
    return f"""

# Persistent SERMAKE web dashboard; private Unix socket, no public origin port.
location ^~ {path} {{
    access_log off;
    client_max_body_size 32k;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Real-IP "";
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_pass http://unix:/data/{WEB_SOCKET}:/;
}}"""


def safari_test_path(s):
    value = s.get("safari_path")
    require(isinstance(value, str) and re.fullmatch(r"/sermake-device-[a-f0-9]{32}/", value),
            "Managed Safari test path is missing or invalid.")
    return value


def safari_test_url(s):
    # Older installs can already have a ready management dashboard.
    if not s.get("safari_path"):
        return None
    return f"https://{fqdn(s['proxy'])}{safari_test_path(s)}"


def safari_test_route(s):
    if not s.get("web_enabled") or not s.get("safari_path"):
        return ""
    path = safari_test_path(s)
    return f"""

# Passwordless SERMAKE physical-device test; unguessable capability path.
location ^~ {path} {{
    access_log off;
    client_max_body_size 48k;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Real-IP "";
    proxy_set_header Cookie "";
    proxy_set_header Authorization "";
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_pass http://unix:/data/{WEB_SOCKET}:/;
}}"""


def client_proxy_config(s, *, include_safari=True):
    return (upstream_tls_config(s, INBOUND_PORT)
            + (safari_test_route(s) if include_safari else ""))


def recover_safari_path(s):
    """Reconcile interrupted upgrades before rendering any client route or result."""
    value = s.get("safari_path")
    if isinstance(value, str) and re.fullmatch(r"/sermake-device-[a-f0-9]{32}/", value):
        return
    if not s.get("web_enabled") and not s.get("web_ready") and value in (None, ""):
        return
    rows = [r for r in npm_call("/nginx/proxy-hosts", npm_auth(s))
            if s["proxy"] in r.get("domain_names", [])]
    require(len(rows) == 1, "Could not uniquely identify the managed client proxy.")
    row = rows[0]
    require(row.get("domain_names") == [s["proxy"]] and row.get("enabled")
            and row.get("allow_websocket_upgrade") and row.get("forward_scheme") == "https"
            and row.get("forward_host") == "xui" and row.get("forward_port") == INBOUND_PORT,
            "Cannot recover Safari state from an unmanaged client proxy.")
    config = row.get("advanced_config") or ""
    paths = re.findall(r"\nlocation \^~ (/sermake-device-[a-f0-9]{32}/) \{\n", config)
    if not paths and "/sermake-device-" not in config and value in (None, ""):
        return  # Pre-device installation. Generate only during dashboard setup.
    require(len(paths) == 1, "Cannot recover a unique managed Safari test path.")
    candidate = dict(s, web_enabled=True, safari_path=paths[0])
    xhttp = read_xhttp_test()
    expected = xhttp_proxy_config(candidate, xhttp) if xhttp else client_proxy_config(candidate)
    require(config == expected, "Refusing to recover Safari state from a custom route.")
    s.update(web_enabled=True, safari_path=paths[0])
    register_secrets(s)
    save_state(s)


def panel_proxy_config(s):
    return upstream_tls_config(s, PANEL_PORT) + web_dashboard_route(s)


def legacy_mobile_upstream_tls_config(s):
    """Exact v2.3.0-v2.3.8 value, accepted only for an in-place managed upgrade."""
    return upstream_tls_config(s, INBOUND_PORT, mobile=False) + (
        "\nproxy_read_timeout 3600s;\nproxy_send_timeout 3600s;"
        "\nproxy_buffering off;\nproxy_request_buffering off;\nproxy_socket_keepalive on;"
    )


def mobile_xray_upgrade(s):
    """Update only the managed WS transport; preserve clients and credentials."""
    call, csrf = xui_session(s)
    prefix = "/panel/api"
    old = None
    changed = False
    try:
        rows = [r for r in call(prefix + "/inbounds/list") if r.get("port") == INBOUND_PORT]
        require(len(rows) == 1, "Managed inbound is not unique.")
        inbound = dict(rows[0])
        # UUID/path/port/protocol identify our inbound even if the display remark was renamed.
        validate_xui_inbound(s, dict(inbound, remark="servermaker-ws"))
        cfg = xui_json_object(inbound["settings"], "settings")
        require(cfg.get("decryption") == "none" and any(c.get("id") == s["client_uuid"] and not c.get("flow") for c in cfg["clients"]),
                "Managed VLESS client requires standard no-flow/no-encryption settings.")
        transport = xui_json_object(inbound["streamSettings"], "streamSettings")
        require(transport.get("security") == "tls", "Managed inbound must use TLS.")
        ws = dict(transport["wsSettings"])
        require(not ws.get("acceptProxyProtocol"), "Custom PROXY protocol enabled; inspect manually.")
        if ws.get("heartbeatPeriod") == 30:
            return False
        require(ws.get("heartbeatPeriod") in (0, None), "Custom WebSocket heartbeat; inspect manually.")
        old = dict(inbound)
        for key in ("settings", "streamSettings", "sniffing"):
            if not isinstance(old.get(key), str):
                old[key] = json.dumps(old.get(key) or {})
        ws.update(heartbeatPeriod=30, acceptProxyProtocol=False)
        transport = dict(transport, wsSettings=ws)
        update = dict(old, streamSettings=json.dumps(transport))
        changed = True
        call(prefix + f"/inbounds/update/{inbound['id']}", "POST", update, csrf)
        current = next(r for r in call(prefix + "/inbounds/list") if r.get("id") == inbound["id"])
        require(xui_json_object(current["streamSettings"], "streamSettings")["wsSettings"].get("heartbeatPeriod") == 30,
                "3x-ui did not persist the WebSocket heartbeat.")
        compose("restart", "xui", quiet=True)
        wait_for("WebSocket after Xray update", lambda: verify_origin(s), seconds=90)
        return True
    except (Failure, OSError, ValueError, StopIteration, KeyboardInterrupt):
        if changed and old:
            try:
                call(prefix + f"/inbounds/update/{old['id']}", "POST", old, csrf)
                compose("restart", "xui", quiet=True)
                wait_for("restored WebSocket", lambda: verify_origin(s), seconds=90)
            except (Failure, OSError):
                note("Xray rollback could not be verified; inspect the managed inbound.", important=True)
        raise
    finally:
        try:
            call("/logout", "POST", {}, csrf)
        except Failure:
            pass


def mobile_proxy_upgrade(s):
    """Upgrade only exact managed node hosts. Retain UUID, path, TLS and custom locations."""
    token = npm_auth(s)
    xhttp = read_xhttp_test()
    active_xhttp_configs = ((xhttp_proxy_config(s, xhttp),
                             xhttp_proxy_config(s, xhttp, include_safari=False),
                             legacy_xhttp_proxy_config(s, xhttp))
                            if xhttp else ())
    changes = []
    try:
        for d in [s] + [x for x in s.get("domains", []) if x.get("phase") == "complete"]:
            name = d.get("proxy")
            if not name:
                continue
            rows = [r for r in npm_call("/nginx/proxy-hosts", token) if name in r.get("domain_names", [])]
            require(len(rows) == 1, f"Client proxy is not unique: {name}")
            row = rows[0]
            require(row.get("domain_names") == [name] and row.get("forward_host") == "xui"
                    and row.get("forward_port") == INBOUND_PORT and row.get("forward_scheme") == "https"
                    and row.get("allow_websocket_upgrade") and row.get("enabled"),
                    f"Client proxy differs from managed settings: {name}")
            target = client_proxy_config(s, include_safari=d is s)
            old = row.get("advanced_config")
            if (old == target or old in active_xhttp_configs
                    or managed_xhttp_proxy_config(s, old)
                    or managed_iphone_probe_config(s, old)):
                continue
            require(old in (upstream_tls_config(s, INBOUND_PORT),
                            upstream_tls_config(s, INBOUND_PORT, mobile=False),
                            legacy_mobile_upstream_tls_config(s)),
                    f"Custom client proxy configuration at {name}; inspect manually.")
            path = f"/nginx/proxy-hosts/{row['id']}"
            changes.append((path, old))
            try:
                npm_call(path, token, "PUT", {"advanced_config": target})
            except Failure as exc:
                if exc.http_status not in (502, 503, 504):
                    raise
                wait_for("NPM API readiness", npm_ready, seconds=45)
            require(npm_call(path, token).get("advanced_config") == target, "NPM did not save mobile proxy settings.")
        compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
        wait_for("local origin after mobile proxy update", lambda: verify_origin(s), seconds=60)
        return bool(changes)
    except (Failure, OSError, KeyboardInterrupt) as exc:
        for path, old in reversed(changes):
            try:
                npm_call(path, token, "PUT", {"advanced_config": old})
            except (Failure, OSError):
                note("NPM rollback could not be confirmed; inspect the proxy before retrying.", important=True)
        raise


def npm_auth(s):
    token = npm_call("/tokens", method="POST",
                     data={"identity":s["email"], "secret":s["npm_password"]}).get("token")
    require(bool(token), "NPM login failed.")
    REDACTIONS.add(token)
    return token


# ---- One-time 3x-ui browser login (no password or session cookie in the URL) ----
QUICK_LOGIN_TTL = 120
QUICK_LOGIN_SOCKET = ".sermake-login.sock"
CLIPBOARD_TTL = 180
CLIPBOARD_SOCKET = ".sermake-clipboard.sock"


def quick_login_path(s):
    base = s["panel_path"]
    require(isinstance(base, str) and re.fullmatch(r"/[A-Za-z0-9_-]+/", base),
            "The panel URL path is not a supported managed path.")
    return base + "sermake-login"


def quick_login_config(s):
    path = quick_login_path(s)
    return panel_proxy_config(s) + f"""

# Temporary SERMAKE one-time login endpoint
location = {path} {{
    access_log off;
    client_max_body_size 1k;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header Cookie "";
    proxy_set_header Authorization "";
    proxy_set_header Connection "";
    proxy_set_header Upgrade "";
    proxy_read_timeout 45s;
    proxy_pass http://unix:/data/{QUICK_LOGIN_SOCKET}:/login;
}}"""


def browser_clipboard_path(s):
    base = s["panel_path"]
    require(isinstance(base, str) and re.fullmatch(r"/[A-Za-z0-9_-]+/", base),
            "The panel URL path is not a supported managed path.")
    return base + "sermake-copy"


def browser_clipboard_config(s):
    path = browser_clipboard_path(s)
    return panel_proxy_config(s) + f"""

# Temporary SERMAKE browser clipboard endpoint. The copied value stays in the URL fragment.
location = {path} {{
    access_log off;
    client_max_body_size 1k;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header Cookie "";
    proxy_set_header Authorization "";
    proxy_set_header Connection "";
    proxy_set_header Upgrade "";
    proxy_read_timeout 45s;
    proxy_pass http://unix:/data/{CLIPBOARD_SOCKET}:/copy;
}}"""


def browser_clipboard_proxy(s, token):
    rows = [r for r in npm_call("/nginx/proxy-hosts", token)
            if s["panel"] in r.get("domain_names", [])]
    require(len(rows) == 1, "Could not uniquely identify the managed panel proxy.")
    row = rows[0]
    config = panel_proxy_config(s)
    require(type(row.get("id")) is int and row["id"] > 0
            and row.get("domain_names") == [s["panel"]]
            and row.get("forward_host") == "xui" and row.get("forward_port") == PANEL_PORT
            and row.get("forward_scheme") == "https" and row.get("ssl_forced")
            and row.get("enabled") and row.get("access_list_id") == 0
            and not row.get("locations")
            and row.get("advanced_config") in (config, browser_clipboard_config(s)),
            "Browser clipboard requires the unmodified managed HTTPS panel proxy.")
    return f"/nginx/proxy-hosts/{row['id']}"


def quick_login_proxy(s, token):
    rows = [r for r in npm_call("/nginx/proxy-hosts", token)
            if s["panel"] in r.get("domain_names", [])]
    require(len(rows) == 1, "Could not uniquely identify the managed panel proxy.")
    row = rows[0]
    config = panel_proxy_config(s)
    require(type(row.get("id")) is int and row["id"] > 0
            and row.get("domain_names") == [s["panel"]]
            and row.get("forward_host") == "xui" and row.get("forward_port") == PANEL_PORT
            and row.get("forward_scheme") == "https" and row.get("ssl_forced")
            and row.get("enabled") and row.get("access_list_id") == 0
            and not row.get("locations")
            and row.get("advanced_config") in (config, quick_login_config(s)),
            "One-time login requires an unmodified managed HTTPS panel proxy without an NPM access list. Use normal sign-in.")
    return f"/nginx/proxy-hosts/{row['id']}"


def change_quick_login_proxy(path, token, source, target):
    # Never overwrite unrelated/custom settings; inspect persisted state after a gateway error.
    for attempt in range(2):
        wait_for("NPM API readiness", npm_ready, seconds=30)
        row = npm_call(path, token)
        current = row.get("advanced_config")
        if current == target:
            return
        require(current == source, "Panel proxy configuration changed; refusing to overwrite it.")
        try:
            npm_call(path, token, "PUT", {"advanced_config": target})
        except Failure as exc:
            if exc.http_status not in (502, 503, 504) and not re.search(r"HTTP (502|503|504)|URLError|TimeoutError", str(exc)):
                raise
        wait_for("NPM API readiness", npm_ready, seconds=30)
        if npm_call(path, token).get("advanced_config") == target:
            return
    raise Failure("NPM did not confirm the one-time login proxy configuration.")


def native_browser_cookie(s):
    """Use the native login + CSRF flow, preserving normal authentication/2FA."""
    jar = http.cookiejar.CookieJar()
    xui_session(s, cookie_jar=jar, ready_seconds=10, timeout=10)
    # The pinned 3x-ui version uses a signed, host-only 3x-ui session cookie.
    matches = [c for c in jar if c.name == "3x-ui" and c.domain.lstrip(".") == s["panel"]
               and c.path == s["panel_path"] and c.secure and not c.domain_specified]
    require(len(matches) == 1, "Native panel login did not return a valid secure session.")
    cookie = matches[0]
    require(isinstance(cookie.value, str) and len(cookie.value) <= 8192
            and re.fullmatch(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+", cookie.value),
            "Native panel session cookie format is not supported.")
    REDACTIONS.add(cookie.value)
    result = f"3x-ui={cookie.value}; Path={s['panel_path']}; Secure; HttpOnly; SameSite=Lax"
    if cookie.expires is not None:
        age = int(cookie.expires - time.time())
        require(age > 0, "Native panel session expired.")
        result += f"; Max-Age={age}"
    return result


class QuickLoginHandler(http.server.BaseHTTPRequestHandler):
    # No access log, request URL, token, request body or session cookie is logged.
    def log_message(self, fmt, *args):
        pass

    def address_string(self):
        return "local-proxy"

    def respond(self, status, body=b"", *, cookie=None, page_nonce=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if page_nonce else "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if page_nonce:
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{page_nonce}'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def valid_target(self):
        return self.path == "/login" and self.headers.get("Host") == self.server.panel

    def do_GET(self):
        if not self.valid_target():
            return self.respond(404, b"Not found.")
        nonce = secrets.token_urlsafe(24)
        base = json.dumps(self.server.state["panel_path"])
        # A URL fragment never travels to Nginx or the server on GET. Only the
        # browser POSTs it, after removing it from the visible URL/history.
        html = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SERMAKE · One-time sign-in</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101827;color:#e5edf7;font:16px system-ui}
main{max-width:440px;margin:20px;padding:32px;border:1px solid #334155;border-radius:20px;background:#172337}
h1{font-size:25px}p{color:#a7b9cd;line-height:1.55}a{color:#83d9ff}</style>
<main><strong>SERMAKE</strong><h1>One-time panel sign-in</h1>
<p id="status">Connecting to your panel…</p><p><a id="manual" href="./">Open normal sign-in</a></p></main>
<script nonce="NONCE">const statusText=document.getElementById('status'), base=BASE;
const key=location.hash.slice(1);document.getElementById('manual').href=base;
history.replaceState(null,'',location.pathname);
if(!/^[A-Za-z0-9_-]{43}$/.test(key)){statusText.textContent='Open a new sign-in link from SERMAKE.';}
else{fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json'},
credentials:'same-origin',cache:'no-store',body:JSON.stringify({key})}).then(r=>{
if(!r.ok)throw Error();location.replace(base);
}).catch(()=>{statusText.textContent='This link expired, was already used, or native login requires manual authentication.';});}
</script></html>""".replace("NONCE", nonce).replace("BASE", base)
        self.respond(200, html.encode("utf-8"), page_nonce=nonce)

    def do_POST(self):
        srv = self.server
        if (not self.valid_target() or self.headers.get("Origin") != "https://" + srv.panel
                or self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json"):
            return self.respond(403, b"Forbidden.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 256:
                return self.respond(400, b"Invalid request.")
            body = json.loads(self.rfile.read(length))
            key = body.get("key") if isinstance(body, dict) else None
        except (ValueError, OSError):
            return self.respond(400, b"Invalid request.")
        if (srv.consumed or time.monotonic() >= srv.deadline or
                not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key)
                or not hmac.compare_digest(hashlib.sha256(key.encode("ascii")).digest(), srv.key_digest)):
            return self.respond(410, b"Invalid or expired link.")
        # This Unix server is single-threaded. Consume before authenticating,
        # including failure; a second request can never establish another session.
        srv.consumed = True
        try:
            cookie = native_browser_cookie(srv.state)
            self.respond(200, b"Signed in.", cookie=cookie)
            srv.succeeded = True
        except (Failure, OSError, ValueError):
            with contextlib.suppress(OSError):
                self.respond(403, b"Native login unavailable. Use normal sign-in.")
        finally:
            srv.finished.set()


class QuickLoginServer(socketserver.UnixStreamServer):
    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(4)
        return conn, addr

    def handle_error(self, request, client_address):
        # A disconnected/malformed client must not dump a traceback or request data.
        log("Temporary login request did not complete.")


def temporary_npm_socket(name, description):
    require(re.fullmatch(r"\.sermake-[a-z-]+\.sock", name), "Invalid temporary socket name.")
    private_directory(ROOT)
    parent = ROOT / "npm/data"
    require(parent.is_dir() and not parent.is_symlink() and not parent.parent.is_symlink(),
            "Managed NPM data directory is unsafe or missing.")
    path = parent / name
    if path.exists() or path.is_symlink():
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(),
                f"Unexpected file at the temporary {description} socket path.")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            result = probe.connect_ex(str(path))
        require(result == errno.ECONNREFUSED,
                f"An existing temporary {description} listener or unsafe socket is present.")
        path.unlink()
    return path


def quick_login_socket():
    return temporary_npm_socket(QUICK_LOGIN_SOCKET, "login")


class BrowserClipboardHandler(http.server.BaseHTTPRequestHandler):
    """Serve a copy button while keeping the clipboard value out of HTTP requests."""
    def log_message(self, fmt, *args):
        pass

    def address_string(self):
        return "local-proxy"

    def respond(self, status, body=b"", *, nonce=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if nonce else "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if nonce:
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def valid_target(self):
        return self.path == "/copy" and self.headers.get("Host") == self.server.panel

    def do_GET(self):
        if not self.valid_target() or time.monotonic() >= self.server.deadline:
            return self.respond(404, b"Not found.")
        nonce = secrets.token_urlsafe(24)
        html = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SERMAKE · Browser clipboard</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101827;color:#e5edf7;font:16px system-ui}
main{width:min(520px,calc(100% - 40px));padding:28px;border:1px solid #334155;border-radius:20px;background:#172337;box-sizing:border-box}
h1{font-size:25px}p{color:#a7b9cd;line-height:1.55}textarea{width:100%;height:130px;box-sizing:border-box;background:#0d1523;color:#dbeafe;border:1px solid #475569;border-radius:10px;padding:12px;resize:vertical}
button{width:100%;margin-top:14px;padding:14px;border:0;border-radius:10px;background:#38bdf8;color:#082f49;font-weight:800;font-size:17px}</style>
<main><strong>SERMAKE</strong><h1>Copy to this device</h1>
<p id="status">Preparing the value locally in your browser…</p><textarea id="value" readonly></textarea>
<button id="copy" type="button">Copy</button></main>
<script nonce="NONCE">const statusText=document.getElementById('status'),box=document.getElementById('value'),button=document.getElementById('copy');
const raw=location.hash.slice(1);history.replaceState(null,'',location.pathname);
function decode(v){if(!/^[A-Za-z0-9_-]{1,65536}$/.test(v))throw Error();let b=v.replace(/-/g,'+').replace(/_/g,'/');b+='='.repeat((4-b.length%4)%4);const bytes=Uint8Array.from(atob(b),c=>c.charCodeAt(0));return new TextDecoder('utf-8',{fatal:true}).decode(bytes)}
let value='';try{value=decode(raw);box.value=value;statusText.textContent='The value stayed in the URL fragment and was not sent to the server.'}catch(e){statusText.textContent='Open a new browser-copy link from SERMAKE.';button.disabled=true}
async function copied(){try{await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',cache:'no-store',body:'{"done":true}'})}catch(e){}}
button.addEventListener('click',async()=>{let ok=false;try{await navigator.clipboard.writeText(value);ok=true}catch(e){box.focus();box.select();try{ok=document.execCommand('copy')}catch(x){}}
if(ok){statusText.textContent='Copied. Return to your SSH app and paste it.';button.textContent='Copied';button.disabled=true;copied()}else{statusText.textContent='Automatic copy was blocked. Select the text above and copy it manually.'}});
</script></html>""".replace("NONCE", nonce)
        self.respond(200, html.encode("utf-8"), nonce=nonce)

    def do_POST(self):
        if (not self.valid_target() or time.monotonic() >= self.server.deadline
                or self.headers.get("Origin") != "https://" + self.server.panel
                or self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json"):
            return self.respond(403, b"Forbidden.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length)) if 1 <= length <= 64 else None
        except (ValueError, OSError):
            body = None
        if body != {"done": True}:
            return self.respond(400, b"Invalid request.")
        self.server.copied = True
        self.server.finished.set()
        self.respond(204)


class BrowserClipboardServer(socketserver.UnixStreamServer):
    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(4)
        return conn, addr

    def handle_error(self, request, client_address):
        log("Temporary browser clipboard request did not complete.")


def browser_clipboard_copy(s, label, value):
    require(s.get("backend_tls") and s.get("phase") == "complete" and not PENDING.exists(),
            "Complete managed end-to-end TLS before using browser clipboard.")
    encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
    require(1 <= len(encoded) <= 65536, "The selected value is too large for browser clipboard.")
    REDACTIONS.add(encoded)
    host = fqdn(s["panel"])
    public_path = browser_clipboard_path(s)
    socket_path = temporary_npm_socket(CLIPBOARD_SOCKET, "clipboard")
    server = BrowserClipboardServer(str(socket_path), BrowserClipboardHandler)
    server.panel = host
    server.deadline = time.monotonic() + CLIPBOARD_TTL
    server.finished = threading.Event()
    server.copied = False
    os.chmod(socket_path, 0o666)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    token = route = None
    base, temporary = panel_proxy_config(s), browser_clipboard_config(s)
    try:
        token = npm_auth(s)
        route = browser_clipboard_proxy(s, token)
        change_quick_login_proxy(route, token, base, temporary)
        compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
        page = run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                   "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                   f"https://{host}{public_path}", capture=True, quiet=True)
        require("Copy to this device" in page, "Browser clipboard route failed its HTTPS check.")
        link = f"https://{host}{public_path}#{encoded}"
        print("\n  " + style("Browser clipboard fallback", "green"))
        print("  Open this temporary link on the device where you want to paste, then tap Copy:")
        print("  " + link)
        print(f"  It expires in {CLIPBOARD_TTL} seconds. Press Enter to cancel waiting.")
        with interactive_prompt():
            while not server.finished.wait(0.25) and time.monotonic() < server.deadline:
                try:
                    readable, _writeable, _errors = select.select([sys.stdin], [], [], 0)
                except (OSError, ValueError):
                    readable = []
                if readable:
                    sys.stdin.readline()
                    break
        if server.copied:
            note(f"{label} copied by the browser on this device.")
        elif time.monotonic() >= server.deadline:
            note("Browser-copy link expired; the displayed value remains available.", important=True)
        else:
            note("Browser-copy waiting cancelled.")
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()
        socket_path.unlink(missing_ok=True)
        if route is not None:
            try:
                change_quick_login_proxy(route, token, temporary, base)
                compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
                verify_panel(s, host)
            except (Failure, OSError):
                note("Temporary browser-copy route could not be removed. Its private socket is closed.", important=True)


# ---- Persistent SERMAKE web dashboard (Cloudflare -> NPM -> private Unix socket) ----
def ensure_web_assets():
    require(not WEB_ASSET_DIR.is_symlink(), "SERMAKE web asset directory is unsafe.")
    WEB_ASSET_DIR.mkdir(parents=True, exist_ok=True)
    require(WEB_ASSET_DIR.is_dir() and WEB_ASSET_DIR.stat().st_uid == os.geteuid(),
            "SERMAKE web asset directory is not owned by the service account.")
    for name, expected in WEB_FONT_ASSETS.items():
        target = WEB_ASSET_DIR / name
        if target.is_file() and not target.is_symlink():
            raw = target.read_bytes()
            if hashlib.sha256(raw).hexdigest() == expected:
                os.chmod(target, 0o644)
                continue
        require(not target.exists() and not target.is_symlink() or target.is_file() and not target.is_symlink(),
                f"Unsafe SERMAKE web asset: {name}")
        cache_key = f"{VERSION}-{secrets.token_hex(8)}"
        encoded = run("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                      "--max-time", "60", "--header", "Cache-Control: no-cache",
                      REPO_RAW + "assets/" + name + ".b64?" + urllib.parse.urlencode({"v": cache_key}),
                      capture=True, quiet=True)
        try:
            raw = base64.b64decode("".join(encoded.split()), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise Failure(f"Invalid bundled web font: {name}") from exc
        require(hashlib.sha256(raw).hexdigest() == expected,
                f"Bundled web font checksum mismatch: {name}")
        atomic_bytes(target, raw, 0o644)


def web_device_result_read():
    if not WEB_DEVICE_RESULT.exists():
        return None
    try:
        value = json.loads(read_private_text(WEB_DEVICE_RESULT, 32768))
        require(isinstance(value, dict) and value.get("schema") == 2
                and type(value.get("ok")) is bool
                and all(type(value.get(k)) in (int, float) for k in
                        ("bytes", "http_ms", "echoes", "rtt_ms", "close_code")),
                "Saved iPhone browser result is invalid.")
        return web_device_report(value)
    except (Failure, KeyError, TypeError, ValueError, OverflowError, OSError):
        return None


def web_device_reports_read():
    if not WEB_DEVICE_REPORTS.exists():
        return []
    try:
        value = json.loads(read_private_text(WEB_DEVICE_REPORTS, 262144))
        require(isinstance(value, list) and len(value) <= 20
                and all(isinstance(item, dict) and item.get("schema") == 2
                        for item in value), "Saved Safari report history is invalid.")
        return [web_device_report(item) for item in value]
    except (Failure, KeyError, TypeError, ValueError, OverflowError, OSError):
        return []


def web_device_report(value):
    """Keep arbitrary strings (including capability URLs in fetch errors) out of reports."""
    def choice(text, allowed, default="unknown"):
        return text if isinstance(text, str) and text in allowed else default

    attempts = []
    for item in value.get("http_attempts", [])[:4]:
        if not isinstance(item, dict):
            continue
        attempts.append({
            "status": max(0, min(599, int(item.get("status") or 0))),
            "bytes": max(0, min(4 * 1024 * 1024, int(item.get("bytes") or 0))),
            "ms": max(0, min(120000, int(item.get("ms") or 0))),
            "error": choice(item.get("error") or "", ("", "timeout", "network", "http",
                                                        "length", "aborted"), "network"),
        })
    connection = value.get("connection") if isinstance(value.get("connection"), dict) else {}
    run_id = value.get("run_id")
    result = {
        "schema": 2,
        "run_id": run_id if isinstance(run_id, str) and re.fullmatch(r"[a-f0-9]{16}", run_id) else None,
        "recorded": str(value.get("recorded", "")) if re.fullmatch(
            r"[0-9T.:+Z-]{10,40}", str(value.get("recorded", ""))) else "",
        "ua": next((name for name in ("iPhone", "iPad", "Android", "Windows", "Macintosh")
                    if name in str(value.get("ua"))), "other"),
        "network": choice(value.get("network"), ("wifi", "lte", "5g", "cellular", "other")),
        "vpn": choice(value.get("vpn"), ("off", "on")),
        "bytes": int(value["bytes"]), "http_ms": int(value["http_ms"]),
        "http_errors": int(value.get("http_errors") or 0),
        "echoes": int(value["echoes"]), "rtt_ms": int(value["rtt_ms"]),
        "close_code": int(value["close_code"]), "clean": bool(value.get("clean")),
        "duration_ms": int(value.get("duration_ms") or 0), "ok": bool(value["ok"]),
        "online": bool(value.get("online", True)),
        "visibility": choice(value.get("visibility"), ("visible", "hidden", "prerender")),
        "http_attempts": attempts,
        "ws_opened": bool(value.get("ws_opened")),
        "ws_sent": max(0, min(20, int(value.get("ws_sent") or 0))),
        "ws_end": choice(value.get("ws_end"), ("complete", "deadline", "remote", "open-error", "send-error")),
        "ws_errors": max(0, min(20, int(value.get("ws_errors") or 0))),
        "connection": {
            "type": choice(connection.get("type"), ("wifi", "cellular", "ethernet", "none")),
            "effectiveType": choice(connection.get("effectiveType"), ("slow-2g", "2g", "3g", "4g")),
            "downlink": connection.get("downlink") if type(connection.get("downlink")) in (int, float) else None,
            "rtt": connection.get("rtt") if type(connection.get("rtt")) in (int, float) else None,
            "saveData": bool(connection.get("saveData")),
        },
    }
    return result


def web_device_result_write(value):
    result = web_device_report(value)
    history = web_device_reports_read()
    # A phone can lose the response after we have already persisted its POST.
    # Retrying an older run must not displace a newer result.
    if result["run_id"] and any(r.get("run_id") == result["run_id"] for r in history):
        return history[0]
    result["recorded"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    atomic_text(WEB_DEVICE_RESULT, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    history = [result] + [item for item in history
                          if item.get("recorded") != result["recorded"]]
    atomic_text(WEB_DEVICE_REPORTS,
                json.dumps(history[:20], ensure_ascii=False, indent=2) + "\n")
    return result


def web_b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def web_session_token(s):
    payload = web_b64(json.dumps({"exp": int(time.time()) + WEB_SESSION_TTL,
                                  "nonce": secrets.token_hex(12)}, separators=(",", ":")).encode())
    signature = web_b64(hmac.new(s["web_session_secret"].encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


def web_session_valid(s, token):
    try:
        payload, signature = token.split(".", 1)
        expected = web_b64(hmac.new(s["web_session_secret"].encode(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return False
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        data = json.loads(raw)
        return isinstance(data, dict) and int(data.get("exp", 0)) >= int(time.time())
    except (ValueError, TypeError, json.JSONDecodeError):
        return False


def web_csrf(s, token):
    return web_b64(hmac.new(s["web_session_secret"].encode(), ("csrf:" + token).encode(), hashlib.sha256).digest())


@contextlib.contextmanager
def web_operation_lock():
    fd = os.open(MAIN_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                "Unsafe SERMAKE operation lock.")
        if not try_lock(lock):
            try:
                # The persistent terminal menu historically kept MAIN_LOCK
                # while waiting at a prompt.  Reuse the pidfd-protected handoff
                # to close only a verified, idle SERMAKE prompt.  A busy task,
                # security transaction, or unrelated lock owner is never
                # terminated and produces a clear error instead.
                replace_previous_session(lock, timeout=8)
            except Failure as exc:
                raise Failure(
                    "یک عملیات واقعی SERMAKE هنوز در حال اجراست؛ پس از پایان آن دوباره تلاش کنید.",
                    detail=str(exc),
                ) from None
        lock.seek(0)
        lock.truncate()
        lock.write(json.dumps({"pid": os.getpid(), "version": VERSION, "activity": "web-operation"}))
        lock.flush()
        yield


def wireguard_status(*, probe=False):
    """Observe only the dedicated point-to-point interface. Never read private keys."""
    if not WG_LINK_CONFIG.is_file() or WG_LINK_CONFIG.is_symlink():
        return None
    result = {"state": "unavailable", "age": None, "rx": None, "tx": None, "probe": None}

    def single_peer(column):
        lines = run("wg", "show", WG_LINK, column, capture=True, quiet=True, timeout=3).splitlines()
        require(len(lines) == 1, "Expected one WireGuard peer.")
        return lines[0].split()

    try:
        key, address = single_peer("allowed-ips")
        route = ipaddress.IPv4Network(address)
        require(route.prefixlen == 32 and any(route.subnet_of(ipaddress.IPv4Network(cidr))
                for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
                "Expected one private host route.")
        peer = str(route.network_address)
        routes = json.loads(run("ip", "-j", "route", "get", peer, capture=True, quiet=True, timeout=3))
        require(isinstance(routes, list) and len(routes) == 1 and isinstance(routes[0], dict)
                and routes[0].get("dev") == WG_LINK, "WireGuard route is not active.")
        if probe:
            result["probe"] = False
            try:
                # Bind to this interface and require the complete echo series.
                data = run("ping", "-n", "-I", WG_LINK, "-M", "do", "-s", "1200",
                           "-c", "3", "-i", "0.5", "-w", "6", peer, capture=True, quiet=True, timeout=8)
                result["probe"] = bool(re.search(r"(?m)^3 packets transmitted, 3 received,", data))
                stats = re.search(r"(?m)^rtt min/avg/max/mdev = ([0-9.]+)/([0-9.]+)/([0-9.]+)/[0-9.]+ ms", data)
                if stats:
                    low, avg, high = map(float, stats.groups())
                    if 0 <= low <= avg <= high <= 6000:
                        result["rtt_ms"] = [round(v, 1) for v in (low, avg, high)]
            except Failure:
                pass
            if result["probe"]:
                try:
                    small = run("ping", "-n", "-I", WG_LINK, "-s", "56", "-c", "12",
                                "-i", "0.25", "-W", "2", peer, capture=True, quiet=True, timeout=7)
                    times = sorted(float(v) for v in re.findall(
                        r"\btime=([0-9]+(?:\.[0-9]+)?)\s*ms\b", small))
                    if 0 < len(times) <= 12 and times[-1] <= 7000:
                        mid = len(times) // 2
                        result["small_echo"] = {"received": len(times),
                            "median": round((times[mid] + times[(len(times)-1)//2]) / 2, 1),
                            "max": round(times[-1], 1)}
                except Failure:
                    result["small_echo"] = None
        hkey, timestamp = single_peer("latest-handshakes")
        tkey, rx, tx = single_peer("transfer")
        require(key == hkey == tkey and all(x.isdecimal() for x in (timestamp, rx, tx)),
                "Inconsistent WireGuard snapshot.")
        age = int(time.time()) - int(timestamp) if int(timestamp) else None
        state = "waiting" if age is None else "recent" if 0 <= age <= 180 else "stale"
        result.update(state=state, age=age, rx=int(rx), tx=int(tx))
    except (Failure, OSError, ValueError, TypeError):
        pass
    return result


def wireguard_summary(info):
    if not info:
        return "Not configured"
    text = info["state"]
    if info["age"] is not None:
        text += f" | handshake age {info['age']}s"
    if info["rx"] is not None:
        text += f" | RX {info['rx']} B, TX {info['tx']} B"
    if info["probe"] is not None:
        text += " | echo 3/3" if info["probe"] else " | echo incomplete"
        if info.get("rtt_ms"):
            text += " | RTT min/avg/max " + "/".join(map(str, info["rtt_ms"])) + " ms"
        small = info.get("small_echo")
        if small:
            text += (f" | small echo {small['received']}/12"
                     f" | median {small['median']} ms | max {small['max']} ms")
        elif "small_echo" in info:
            text += " | small echo unavailable"
    return text


def instagram_exit_check(relay):
    """Explicit admin test only. Never fall back to host networking or follow redirects."""
    if not relay or relay.get("warp_only") is not True:
        return None
    result = {"name": "Instagram (HTTPS via WARP)", "ok": False, "detail": "Protected exit unavailable"}
    if warp_service_state(relay) != "active":
        return result
    tunnel = "sermake-warp-full"
    try:
        # Pin the container instance for all checks and for the request.
        cid = run("docker", "inspect", "-f", '{{if and .State.Running (eq (index .Config.Labels '
                  '"org.sermake.component") "sermake-warp-full")}}{{.Id}}{{end}}', tunnel,
                  capture=True, quiet=True, timeout=4).strip()
        if not re.fullmatch(r"[a-f0-9]{64}", cid):
            return result
        guard = run("docker", "exec", cid, "nft", "-n", "list", "table", "inet", "sm_guard",
                    capture=True, quiet=True, timeout=4)
        if not all(token in guard for token in ('oifname "CloudflareWARP"', "63387", "reject")):
            return result
        for family in ("-4", "-6"):
            rules = run("docker", "exec", cid, "ip", family, "rule", capture=True, quiet=True, timeout=4)
            for priority, action in (("11700:", "lookup 65743"), ("11710:", "unreachable")):
                if not any(line.startswith(priority) and "63387-63387" in line and action in line
                           for line in rules.splitlines()):
                    return result
        result["detail"] = "No verified HTTPS response"
        data = run("docker", "exec", "--user", "63387:63387", cid, "curl", "-q", "--silent",
                   "--interface", "if!CloudflareWARP", "--noproxy", "*", "--proto", "=https",
                   "--doh-url", "https://1.1.1.1/dns-query", "--connect-timeout", "5",
                   "--max-time", "12", "--max-filesize", "2097152", "--output", "/dev/null",
                   "--write-out", "%{http_code} %{time_starttransfer} %{size_download} %{ssl_verify_result}",
                   "https://www.instagram.com/", capture=True, quiet=True, timeout=16)
        match = re.fullmatch(r"([1-5]\d\d) (\d{1,2}\.\d{1,9}) (\d{1,8}) 0", data.strip())
        if match:
            status, first, size = match.groups()
            result["ok"] = status == "200" and 0 < int(size) <= 2097152
            result["detail"] = f"HTTP {status} | first byte {round(float(first)*1000)} ms | {size} B"
            if status.startswith("3"):
                result["detail"] += " | redirect, page not verified"
    except (Failure, OSError, subprocess.SubprocessError, ValueError):
        pass
    return result


def web_container_summary():
    result = {}
    try:
        rows = container_states(compose("ps", "--all", "--format", "json", capture=True, quiet=True))
        for key, label in (("npm", "Nginx Proxy Manager"), ("xui", "3x-ui / Xray")):
            row = rows.get(key, {})
            result[key] = {"label": label, "state": row.get("State") or "unknown",
                           "health": row.get("Health") or "", "running": row.get("State") == "running"}
    except (Failure, ValueError):
        for key, label in (("npm", "Nginx Proxy Manager"), ("xui", "3x-ui / Xray")):
            result[key] = {"label": label, "state": "unknown", "health": "", "running": False}
    return result


def traffic_since_baseline(up, down, baseline=None):
    baseline = baseline if isinstance(baseline, dict) else {}
    base_up = int(baseline.get("up") or 0)
    base_down = int(baseline.get("down") or 0)
    return max(0, int(up or 0) - base_up), max(0, int(down or 0) - base_down)


def web_ios_payload(s):
    session = read_ios_test()
    if not session or session.get("phase") != "active":
        return None
    try:
        stats = ios_live_stats(s)
    except (Failure, OSError, ValueError):
        stats = {}
    profiles = []
    for profile in session["profiles"]:
        traffic = stats.get(profile["email"], {})
        up, down = traffic_since_baseline(traffic.get("up"), traffic.get("down"),
                                          profile.get("traffic_baseline"))
        profiles.append({
            "key": profile["key"], "title": profile["title"], "mtu": profile["mtu"],
            "fingerprint": profile.get("fingerprint") or "پیش‌فرض برنامه",
            "alpn": profile.get("alpn") or "خودکار", "server_verified": bool(profile.get("server_verified")),
            "result": profile.get("result", "not-tested"), "note": profile.get("note", ""),
            "traffic": {"up": up, "down": down, "total": up + down},
            "uri": ios_profile_uri(s, profile, profile["id"]),
        })
    return {"profiles": profiles, "created": session.get("created")}


def web_recommendation(device, ios, xhttp):
    if not device:
        return {"code": "browser-first", "tone": "info", "title": "ابتدا آزمون واقعی آیفون را اجرا کنید",
                "detail": "پنل جداگانهٔ Safari را با QR روی آیفون باز کنید و آزمون را تا پایان باز نگه دارید؛ گزارش خودکار اینجا ثبت می‌شود."}
    payload_size = 262144
    https_ok = min(4, int(device.get("bytes", 0) or 0) // payload_size)
    https_errors = int(device.get("http_errors", 0) or 0)
    if https_ok == 0:
        return {"code": "https-edge", "tone": "bad", "title": "مسیر HTTPS آیفون تا Cloudflare ناقص است",
                "detail": "مشکل قبل از VLESS/Xray رخ می‌دهد. ابتدا شبکه، DNS و مسیر Cloudflare را بررسی و تعمیر امن سرور را اجرا کنید."}
    xtraffic = int((xhttp or {}).get("traffic", {}).get("total") or 0)
    if xhttp and xhttp.get("result") == "works" and xtraffic > 0:
        return {"code": "xhttp-winner", "tone": "ok", "title": "پروفایل XHTTP آیفون تأیید شد",
                "detail": "ترافیک احرازشده به Xray رسیده و نتیجهٔ دستگاه پایدار ثبت شده است؛ همین پروفایل را نگه دارید."}
    if https_ok < 4 or https_errors:
        echoes = int(device.get("echoes", 0) or 0)
        return {"code": "edge-intermittent", "tone": "warn",
                "title": "آیفون به Cloudflare می‌رسد، اما مسیر مقطعی است",
                "detail": (f"{https_ok} از ۴ بارگیری HTTPS و {echoes} از ۲۰ پیام WebSocket عبور کرد. "
                           "این قطع کامل یا خرابی UUID نیست؛ برای دورزدن ناپایداری WebSocket، "
                           "پروفایل XHTTP آیفون روی HTTP/2 را بسازید و با MTU 1280 و Mux خاموش امتحان کنید.")}
    if device.get("echoes", 0) < 18 or device.get("close_code") != 1000:
        return {"code": "prefer-xhttp", "tone": "warn", "title": "WebSocket روی این آیفون پایدار نیست",
                "detail": "برای این دستگاه XHTTP روی HTTP/2 با packet-up، MTU 1280 و Mux خاموش گزینهٔ مناسب‌تری است."}
    winners = [p for p in (ios or {}).get("profiles", [])
               if p.get("result") == "works" and p.get("traffic", {}).get("total", 0) > 0]
    if winners:
        winner = sorted(winners, key=lambda p: (p.get("mtu") != 1280,
                                                p.get("fingerprint") == "پیش‌فرض برنامه",
                                                p.get("alpn") == "خودکار"))[0]
        return {"code": "ws-winner", "tone": "ok", "title": f"{winner['title']} تأیید شد",
                "detail": "ترافیک واقعی این UUID به Xray رسیده و نتیجهٔ پایدار ثبت شده است.",
                "profile": winner["key"]}
    if xhttp and xtraffic > 0 and xhttp.get("result") in ("fails", "unstable"):
        return {"code": "after-xray", "tone": "warn", "title": "تونل به Xray می‌رسد؛ خرابی بعد از اتصال است",
                "detail": "مشکل محتمل در TUN، DNS، IPv6 یا MTU برنامه است. MTU را 1280، Mux را خاموش و DNS را IPv4/1.1.1.1 تنظیم کنید."}
    pending = [p for p in (ios or {}).get("profiles", []) if p.get("traffic", {}).get("total", 0) > 0
               and p.get("result") == "not-tested"]
    if pending or xtraffic > 0:
        return {"code": "record-result", "tone": "info", "title": "اتصال احرازشده به Xray دیده شد",
                "detail": "حالا وب‌گردی و برنامه‌ها را یک دقیقه امتحان کنید و نتیجهٔ همان پروفایل را ثبت کنید."}
    return {"code": "client-layer", "tone": "info", "title": "لبهٔ Cloudflare سالم است؛ تست پروفایل را ادامه دهید",
            "detail": "اگر پس از روشن‌کردن VPN ترافیک صفر ماند، لینک در برنامه پشتیبانی نمی‌شود یا تنظیمات import/transport اشتباه است. ابتدا XHTTP آیفون را بسازید."}


RELAY_FORMATS = ("sing-box.json", "xray.json", "mihomo.yaml")
RELAY_SUFFIX = ["ir", "xn--mgba3a4f16a"]
RELAY_LOCAL = ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
               "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]


def relay_links(s, *, direct_udp=False):
    if not (base := safari_test_url(s)):
        return {}
    path = "api/ir-de/udp/" if direct_udp else "api/ir-de/"
    tag = "SERMAKE-IR-DE-UDP" if direct_udp else "SERMAKE-IR-DE"
    out = {k.split(".")[0]: base + path + k for k in RELAY_FORMATS}
    out["sing_qr"] = "sing-box://import-remote-profile?url=" + urllib.parse.quote(out["sing-box"], safe="") + "#" + tag
    out["clash_qr"] = "clash://install-config?url=" + urllib.parse.quote(out["mihomo"], safe="") + "&name=" + tag
    return out


def relay_routes(raw):
    if not isinstance(raw, list) or len(raw) > 1024:
        raise ValueError("Invalid relay rules")
    result = []
    for item in raw:
        net = ipaddress.ip_network(item)
        if net.prefixlen < (12 if net.version == 4 else 20) or str(net) != item:
            raise ValueError("Invalid route size")
        result.append(item)
    return result


def relay_config(r, name):
    """Client-side rules only. No WAN or management endpoints other than the relay."""
    direct_udp = r.get("direct_udp") is True
    tag = "SERMAKE-IR-DE-UDP" if direct_udp else "SERMAKE-IR-DE"
    entry, port, uid, host, path = (r[k] for k in ("entry", "port", "client_id", "sni", "path"))
    extra = r.get("networks", [])
    if name == "sing-box.json":
        root = ("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/"
                "6dfc808de56044087fe8a392d829ac4d4e1bfa06/")
        sets = [{"tag": key, "type": "remote", "format": "binary", "url": root + key + ".srs",
                 "download_detour": "local", "update_interval": "720h"}
                for key in ("geosite-ir", "geoip-ir")]
        local = {"action": "route", "outbound": "local"}
        rules = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
                 {"domain_suffix": RELAY_SUFFIX, **local}, {"rule_set": "geosite-ir", **local},
                 {"action": "resolve", "strategy": "prefer_ipv4"},
                 {"ip_is_private": True, **local}, {"rule_set": "geoip-ir", **local}]
        if extra:
            rules.append({"ip_cidr": extra, **local})
        if not direct_udp:
            rules.append({"network": "udp", "action": "reject"})
        return {
            "log": {"level": "warn"},
            "dns": {"servers": [{"type": "local", "tag": "device"}], "final": "device"},
            "inbounds": [{"type": "tun", "tag": "tun", "address": ["172.29.244.1/30", "fd8a:bf16:5400::1/126"],
                          "mtu": 1280, "stack": "mixed", "auto_route": True, "strict_route": True}],
            "outbounds": [{"type": "direct", "tag": "local"},
                          {"type": "vless", "tag": tag, "server": entry, "server_port": port, "uuid": uid,
                           "tls": {"enabled": True, "server_name": host, "insecure": False, "alpn": ["http/1.1"]},
                           "transport": {"type": "ws", "path": path, "headers": {"Host": host}},
                           **({"packet_encoding": "xudp"} if direct_udp else {}),
                           "multiplex": {"enabled": False}}],
            "route": {"auto_detect_interface": True, "default_domain_resolver": "device",
                      "rule_set": sets, "rules": rules, "final": tag}}
    if name == "xray.json":
        rules = [
            {"type": "field", "domain": ["domain:" + k for k in RELAY_SUFFIX] + ["geosite:ir"],
             "outboundTag": "local"},
            {"type": "field", "ip": ["geoip:ir", *RELAY_LOCAL, *extra], "outboundTag": "local"}]
        if not direct_udp:
            rules.append({"type": "field", "network": "udp", "outboundTag": "block"})
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": 10828, "protocol": "mixed",
                          "settings": {"auth": "noauth", "udp": True},
                          "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}}],
            "outbounds": [
                {"tag": tag, "protocol": "vless",
                 "settings": {"vnext": [{"address": entry, "port": port, "users": [{"id": uid, "encryption": "none"}]}]},
                 "streamSettings": {"network": "ws", "security": "tls",
                                    "tlsSettings": {"serverName": host, "alpn": ["http/1.1"], "allowInsecure": False},
                                    "wsSettings": {"host": host, "path": path}}, "mux": {"enabled": False}},
                {"tag": "local", "protocol": "freedom", "settings": {}},
                {"tag": "block", "protocol": "blackhole", "settings": {}}],
            "routing": {"domainStrategy": "IPOnDemand", "rules": rules}}
    if name == "mihomo.yaml":
        entries = [("ir-domains", "domain", "text", "https://github.com/bootmortis/iran-hosted-domains/"
                    "releases/download/202610230802/clash_rules_other.txt"),
                   ("ir-net", "ipcidr", "mrs", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
                    "72a5474a02fc0877e3471fb9fe37c6c9ddc012cd/geo/geoip/ir.mrs")]
        sets = {key: {"type": "http", "behavior": behavior, "format": fmt, "url": url,
                      "path": "./ruleset/sermake-" + key + "." + fmt, "interval": 2592000,
                      "proxy": "DIRECT"} for key, behavior, fmt, url in entries}
        rules = ["DOMAIN-SUFFIX," + suffix + ",DIRECT" for suffix in RELAY_SUFFIX]
        rules.extend(["RULE-SET,ir-domains,DIRECT", "RULE-SET,ir-net,DIRECT"])
        for net in RELAY_LOCAL + extra:
            rules.append(("IP-CIDR6," if ":" in net else "IP-CIDR,") + net + ",DIRECT")
        if not direct_udp:
            rules.append("NETWORK,UDP,REJECT")
        rules.append("MATCH," + tag)
        return {"mixed-port": 10828, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule",
                "log-level": "warning", "ipv6": True,
                "proxies": [{"name": tag, "type": "vless", "server": entry, "port": port, "uuid": uid,
                             "tls": True, "servername": host, "skip-cert-verify": False, "udp": direct_udp,
                             **({"packet-encoding": "xudp"} if direct_udp else {}),
                             "network": "ws", "alpn": ["http/1.1"], "ws-opts": {"path": path, "headers": {"Host": host}}}],
                "rule-providers": sets, "rules": rules}
    raise ValueError("Unsupported profile format")



def relay_feature_configured(uri, filename):
    """A deployment receipt bound to this exact node, never a live health claim."""
    try:
        receipt = json.loads(read_private_text(TOKEN_DIR / filename, 1024))
        return (isinstance(receipt, dict) and receipt.get("enabled") is True
                and receipt.get("node_sha256") == hashlib.sha256(uri.encode("ascii")).hexdigest())
    except (OSError, Failure, ValueError, RecursionError):
        return False


def relay_split_configured(uri):
    return relay_feature_configured(uri, "relay-split.json")


def warp_service_state(relay):
    """Only the authenticated dashboard sees the supervisor state."""
    if not relay or not relay.get("warp_only"):
        return None
    try:
        p = subprocess.run(["systemctl", "is-active", "sermake-warp-full.service"],
                           capture_output=True, timeout=2, check=False)
        return {b"active": "active", b"activating": "starting",
                b"reloading": "starting", b"inactive": "stopped",
                b"failed": "stopped"}.get(p.stdout.strip(), "unknown")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def relay_profile(s, export=None, *, require_udp=False):
    """Expose just the separately provisioned client profile. Never infer a fallback address."""
    try:
        row = json.loads(read_private_text(TOKEN_DIR / "relay.json", 65536))
        if not isinstance(row, dict) or row.get("enabled") is not True:
            return None
        direct_udp = row.get("direct_udp", False)
        if type(direct_udp) is not bool or (require_udp and not direct_udp):
            return None
        if direct_udp and row.get("split") is not True:
            return None
        address = row["entry"]
        port = row["port"]
        secret = row["client_id"]
        path = row["path"]
        host = row["sni"]
        if not all(isinstance(v, str) for v in (address, secret, path, host)):
            return None
        entry = ipaddress.IPv4Address(address)
        if (not entry.is_global or entry.is_multicast or not s.get("public_ip")
                or str(entry) == s["public_ip"] or host != s["proxy"]
                or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]", host)
                or type(port) is not int or not 1024 <= port <= 65535
                or secret == s["client_uuid"] or str(uuid.UUID(secret)) != secret
                or uuid.UUID(secret).version != 4 or path == s["ws_path"]
                or not re.fullmatch(r"/[A-Za-z0-9_-]{32,80}", path)):
            return None
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        query = urllib.parse.urlencode({"encryption": "none", "security": "tls",
                                        "sni": host, "type": "ws", "host": host,
                                        "path": path, "alpn": "http/1.1"})
        name = "SERMAKE-Mobile" if row.get("split") is True else "SERMAKE-IR-DE"
        uri = f"vless://{secret}@{entry}:{port}?{query}#{name}"
        REDACTIONS.update((secret, address, path, uri))
        title = ("ایران به خارج · SERMAKE-Mobile" if row.get("automatic_pair") is True
                 else "ایران به آلمان · SERMAKE-IR-DE")
        if row.get("split") is True:
            row["networks"] = relay_routes(row.get("networks", []))
            links = relay_links(s, direct_udp=direct_udp)
            if direct_udp:
                title += "-UDP"
            if not links:
                return None
            if export is not None:
                return relay_config(row, export)
            return {"title": title, "uri": uri, "links": links, "direct_udp": direct_udp,
                    "server_split": relay_split_configured(uri),
                    "warp_only": direct_udp and relay_feature_configured(uri, "relay-warp.json")}
        if export is None and "split" not in row:
            return {"title": title, "uri": uri}
        return None
    except (OSError, Failure, ValueError, KeyError, TypeError, RecursionError):
        return None


def web_allowed_config_uris(s):
    values = {client_uri(s)}
    if relay := relay_profile(s):
        values.add(relay["uri"])
        if "links" in relay:
            values.update(relay["links"].values())
    if safari_url := safari_test_url(s):
        values.add(safari_url)
    ios = read_ios_test()
    if ios and ios.get("phase") == "active":
        values.update(ios_profile_uri(s, p, p["id"]) for p in ios["profiles"])
    xhttp = read_xhttp_test()
    if xhttp and xhttp.get("phase") == "active":
        values.update(xhttp_test_uri(s, xhttp, mode) for mode in XHTTP_CLIENT_MODES)
    return values


def web_qr_png(s, value):
    require(isinstance(value, str) and value in web_allowed_config_uris(s),
            "این کانفیگ متعلق به پروفایل فعال SERMAKE نیست.")
    require(shutil.which("qrencode"), "مولد QR روی سرور نصب نیست؛ از دکمهٔ کپی استفاده کنید.")
    try:
        result = subprocess.run(["qrencode", "-t", "PNG", "-l", "M", "-m", "4", "-s", "7", "-o", "-"],
                                input=value.encode("utf-8"),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Failure("ساخت QR ناموفق بود.") from exc
    require(result.returncode == 0 and result.stdout.startswith(b"\x89PNG")
            and len(result.stdout) <= 2 * 1024 * 1024, "ساخت QR ناموفق بود.")
    return result.stdout


def web_status_payload(s, token, server):
    xhttp = read_xhttp_test()
    traffic = None
    if xhttp and xhttp.get("phase") == "active":
        try:
            up, down = traffic_since_baseline(*xhttp_stats(s, xhttp),
                                              xhttp.get("traffic_baseline"))
            traffic = {"up": up, "down": down, "total": up + down}
        except (Failure, OSError, ValueError):
            traffic = {"up": 0, "down": 0, "total": 0}
    xhttp_payload = ({"traffic": traffic, "ios_uri": xhttp_test_uri(s, xhttp, "ios-h2"),
                      "android_uri": xhttp_test_uri(s, xhttp, "android-h3"),
                      "result": xhttp.get("result", "not-tested"), "note": xhttp.get("note", ""),
                      "server_verified": bool(xhttp.get("synthetic_verified")),
                      "edge": xhttp_edge_status(xhttp)}
                     if xhttp and xhttp.get("phase") == "active" else None)
    try:
        ios_payload = web_ios_payload(s)
    except (Failure, OSError, ValueError):
        ios_payload = None
    device = server.device_result
    relay = relay_profile(s)
    return {"version": VERSION, "hostname": socket.gethostname(), "phase": s.get("phase"),
            "security": security_label(), "backend_tls": bool(s.get("backend_tls")),
            "origin_guard": origin_guard_status(), "proxied": bool(s.get("proxied")),
            "panel_url": f"https://{s['panel']}{s['panel_path']}",
            "safari_url": safari_test_url(s),
            "client_uri": client_uri(s), "containers": web_container_summary(),
            "wireguard": wireguard_status(), "relay": relay, "warp_service": warp_service_state(relay),
            "csrf": web_csrf(s, token), "job": server.job, "xhttp": xhttp_payload,
            "ios": ios_payload, "last_device_test": device,
            "device_reports": web_device_reports_read(),
            "recommendation": web_recommendation(device, ios_payload, xhttp_payload)}


def web_device_status_payload(s, server):
    """Minimal capability-scoped data for the passwordless physical device."""
    try:
        ios = web_ios_payload(s)
    except (Failure, OSError, ValueError):
        ios = None
    xhttp = read_xhttp_test()
    xhttp_payload = None
    if xhttp and xhttp.get("phase") == "active":
        try:
            up, down = traffic_since_baseline(*xhttp_stats(s, xhttp),
                                              xhttp.get("traffic_baseline"))
        except (Failure, OSError, ValueError):
            up, down = 0, 0
        xhttp_payload = {
            "traffic": {"up": up, "down": down, "total": up + down},
            "ios_uri": xhttp_test_uri(s, xhttp, "ios-h2"),
            "result": xhttp.get("result", "not-tested"),
        }
    return {
        "version": VERSION,
        "updated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "primary": {"title": "کانفیگ اصلی WebSocket", "uri": client_uri(s)},
        "relay": relay_profile(s),
        "ios": ios,
        "xhttp": xhttp_payload,
        "last_device_test": server.device_result,
    }


def web_job_update(server, **values):
    with server.job_lock:
        server.job.update(values)


def web_reset_test_results(s, server):
    """Clear observations while preserving every test UUID, route and client."""
    ios = read_ios_test()
    xhttp = read_xhttp_test()
    ios_stats = ios_live_stats(s) if ios and ios.get("phase") == "active" else {}
    xhttp_current = xhttp_stats(s, xhttp) if xhttp and xhttp.get("phase") == "active" else None
    if ios and ios.get("phase") == "active":
        for profile in ios["profiles"]:
            current = ios_stats.get(profile["email"], {})
            profile["result"] = "not-tested"
            profile["note"] = ""
            profile["traffic_baseline"] = {
                "up": int(current.get("up") or 0), "down": int(current.get("down") or 0),
            }
        write_ios_test(ios)
    if xhttp and xhttp.get("phase") == "active":
        xhttp["result"] = "not-tested"
        xhttp["note"] = ""
        xhttp["traffic_baseline"] = {"up": xhttp_current[0], "down": xhttp_current[1]}
        write_xhttp_test(xhttp)
    with WEB_REPORT_LOCK:
        WEB_DEVICE_RESULT.unlink(missing_ok=True)
        WEB_DEVICE_REPORTS.unlink(missing_ok=True)
        server.device_result = None


def web_run_job(server, kind):
    try:
        web_job_update(server, state="running", progress=5, message="شروع عملیات…", error=None)
        s = read_state()
        configure_runtime(s)
        register_secrets(s)
        if kind == "server":
            checks = []
            web_job_update(server, progress=20, message="بررسی TLS و WebSocket داخلی…")
            try:
                verify_origin(s)
                checks.append({"name": "Origin TLS / WebSocket", "ok": True})
            except (Failure, OSError, ValueError) as exc:
                checks.append({"name": "Origin TLS / WebSocket", "ok": False, "detail": redact(str(exc))})
            web_job_update(server, progress=55, message="بررسی مسیر Cloudflare و VLESS…")
            try:
                verify_public(s, data=True)
                checks.append({"name": "Cloudflare VLESS data", "ok": True})
            except (Failure, OSError, ValueError) as exc:
                checks.append({"name": "Cloudflare VLESS data", "ok": False, "detail": redact(str(exc))})
            checks.append({"name": "Origin guard", "ok": origin_guard_status()})
            link = wireguard_status(probe=True)
            if link:
                checks.append({"name": "WireGuard", "ok": link["probe"] is True and link["state"] == "recent",
                               "detail": wireguard_summary(link)})
            instagram = instagram_exit_check(relay_profile(s))
            if instagram:
                checks.append(instagram)
            checks.extend({"name": row["label"], "ok": row["running"], "detail": row["state"]}
                          for row in web_container_summary().values())
            web_job_update(server, state="done", progress=100, message="آزمایش سرور کامل شد.",
                           result={"checks": checks})
        elif kind == "xhttp":
            web_job_update(server, progress=20, message="ساخت پروفایل ایزوله XHTTP…")
            with web_operation_lock():
                session = start_xhttp_test(s)
            web_job_update(server, state="done", progress=100, message="پروفایل‌های XHTTP آماده‌اند.",
                           result={"ios_uri": xhttp_test_uri(s, session, "ios-h2"),
                                   "android_uri": xhttp_test_uri(s, session, "android-h3")})
        elif kind == "xhttp-cleanup":
            web_job_update(server, progress=25, message="حذف مسیر و کلاینت آزمایشی XHTTP…")
            with web_operation_lock():
                cleanup_xhttp_test(s)
            web_job_update(server, state="done", progress=100, message="تست موقت XHTTP حذف شد.", result={})
        elif kind == "ios-start":
            web_job_update(server, progress=20, message="ساخت و اعتبارسنجی چهار پروفایل ایزولهٔ آیفون…")
            with web_operation_lock():
                session = start_ios_test(s)
            web_job_update(server, state="done", progress=100,
                           message="پروفایل‌های WebSocket آیفون آماده‌اند.",
                           result={"profiles": len(session["profiles"])})
        elif kind == "ios-cleanup":
            web_job_update(server, progress=25, message="حذف کلاینت‌های موقت آزمون آیفون…")
            with web_operation_lock():
                cleanup_ios_test(s)
            web_job_update(server, state="done", progress=100,
                           message="کلاینت‌های موقت آیفون حذف شدند.", result={})
        elif kind == "repair-mobile":
            with web_operation_lock():
                web_job_update(server, progress=15, message="بررسی مالکیت سرویس‌ها و TLS داخلی…")
                verify_managed_compose(s)
                verify_origin(s)
                web_job_update(server, progress=35, message="اعمال محافظت مبدا و تنظیم امن Xray…")
                install_origin_guard()
                mobile_xray_upgrade(s)
                web_job_update(server, progress=65, message="اصلاح مسیر مدیریت‌شدهٔ NPM بدون بازنویسی تنظیم سفارشی…")
                mobile_proxy_upgrade(s)
                web_job_update(server, progress=85, message="اعتبارسنجی نهایی از مسیر Cloudflare…")
                verify_public(s, data=True)
            web_job_update(server, state="done", progress=100,
                           message="تعمیر امن انجام و مسیر عمومی دوباره تأیید شد.", result={"repaired": True})
        elif kind == "results-reset":
            web_job_update(server, progress=35, message="پاک‌کردن نتایج و ثبت مبنای تازهٔ ترافیک…")
            with web_operation_lock():
                web_reset_test_results(s, server)
            web_job_update(server, state="done", progress=100,
                           message="نتایج پاک شد؛ پروفایل‌ها و UUIDها بدون تغییر باقی ماندند.",
                           result={"results_reset": True})
        else:
            raise Failure("Unsupported web job.")
    except BaseException as exc:
        web_job_update(server, state="error", progress=100, message="عملیات ناموفق بود.",
                       error=redact(str(exc))[:500])


def safari_test_html():
    return r'''<!doctype html>
<html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="robots" content="noindex,nofollow,noarchive">
<title>SERMAKE · آزمایش آیفون</title><style>
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-arabic-400-normal.woff2') format('woff2');font-weight:400;font-display:swap}
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-arabic-700-normal.woff2') format('woff2');font-weight:700 900;font-display:swap}
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-latin-400-normal.woff2') format('woff2');font-weight:400;font-display:swap;unicode-range:U+0000-024F}
:root{color-scheme:dark;--bg:#06101d;--card:#10213a;--line:#29496e;--cyan:#37ccfa;--green:#32d39a;--red:#ff6687;--amber:#f7b64f;--muted:#a9bdd3;--text:#f2f8ff}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 85% -5%,#234d7b,var(--bg) 42%);color:var(--text);font-family:Vazirmatn,Tahoma,sans-serif;line-height:1.75;min-height:100vh}.shell{max-width:760px;margin:auto;padding:20px 13px 70px}.brand{direction:ltr;letter-spacing:5px;font-weight:900;font-size:23px}.muted{color:var(--muted)}.card{background:linear-gradient(145deg,#132846,var(--card));border:1px solid var(--line);border-radius:20px;padding:18px;margin:14px 0;box-shadow:0 18px 50px #0005}h1{font-size:25px;line-height:1.5}h2{font-size:20px}h3{font-size:17px}h1,h2,h3,p{margin-top:0}.pill{display:inline-block;background:#193653;border-radius:999px;padding:4px 10px;font-size:13px}.ok{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}button,a.btn{font:inherit;border:0;border-radius:13px;padding:12px 15px;background:var(--cyan);color:#03283a;font-weight:800;text-decoration:none;display:inline-flex;justify-content:center;align-items:center;margin:3px;cursor:pointer}button.good{background:#08775f;color:#fff}button.warn{background:#8b5813;color:#fff}button.bad{background:#8c2038;color:#fff}.row{display:flex;flex-wrap:wrap;gap:6px}.row>*{flex:1 1 145px}.profile{border:1px solid var(--line);border-radius:16px;background:#081829;padding:14px;margin:11px 0}textarea{width:100%;min-height:92px;background:#04101d;color:#d4edff;border:1px solid var(--line);border-radius:11px;padding:11px;direction:ltr;text-align:left;word-break:break-all;resize:vertical;font:13px ui-monospace,monospace}.metric{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}.metric>div{background:#071522;border:1px solid #24415f;border-radius:12px;padding:10px}.ltr{direction:ltr;text-align:left}progress{width:100%;height:14px;accent-color:var(--cyan)}#toast{position:fixed;bottom:15px;left:15px;right:15px;background:#183655;border:1px solid #4d779d;padding:13px;border-radius:13px;display:none;z-index:5}@media(max-width:520px){.metric{grid-template-columns:1fr}button,a.btn{width:100%;margin:3px 0}.card{padding:16px}}
select{font:inherit;background:#10213a;color:white;padding:.6em;border:1px solid #547297;border-radius:8px}button[hidden]{display:none}</style><main class="shell"><div class="brand">SERMAKE</div><p class="muted">آزمایش فیزیکی آیفون · بدون ورود به پنل مدیریت</p>
<section class="card"><span class="pill">مرحلهٔ ۱</span><h1>آزمون مسیر Safari</h1><p class="muted">چهار درخواست HTTPS و بیست رفت‌وبرگشت WebSocket از همین آیفون اجرا و گزارش کامل آن خودکار در پنل مدیریتی ذخیره می‌شود.</p><div class="row"><label>شبکه <select id="network"><option value="unknown">نامشخص</option><option value="wifi">Wi-Fi</option><option value="lte">LTE</option><option value="5g">5G</option><option value="cellular">داده تلفن</option></select></label>
<label>VPN <select id="vpn"><option value="unknown">نامشخص</option><option value="off">خاموش</option><option value="on">روشن</option></select></label></div>
<p class="muted">شبکه و وضعیت VPN را انتخاب کنید. صفحه را تا پایان آزمون (حداکثر ۹۰ ثانیه) باز نگه دارید.</p>
<button id="runTest">شروع آزمون</button> <button id="retryReport" hidden>ارسال دوبارهٔ گزارش</button><progress id="testProgress" max="24" value="0"></progress><p id="testLive" class="muted">آماده</p><div id="testResult"></div></section>
<section class="card"><span class="pill">مرحلهٔ ۲ و ۳</span><h2>کانفیگ‌های آمادهٔ همین سرور</h2><p class="muted">هر کانفیگی که روی پنل مدیریتی ساخته شود، خودکار اینجا ظاهر می‌شود. آن را در برنامه باز کن، یک دقیقه وصل بمان و سپس نتیجه را همین‌جا ثبت کن.</p><div id="configs"><p class="muted">در حال دریافت کانفیگ‌ها…</p></div></section>
<section class="card"><h2>ارتباط با پنل مدیریتی</h2><div class="metric"><div><b>آخرین همگام‌سازی</b><div id="updated" class="ltr muted">-</div></div><div><b>ارسال گزارش</b><div id="reportState" class="muted">آماده</div></div></div><button id="refresh">به‌روزرسانی کانفیگ و ترافیک</button><p class="muted">این نشانی تصادفی نقش مجوز آزمایش را دارد؛ آن را عمومی منتشر نکن.</p></section></main><div id="toast"></div>
<script nonce="NONCE">
const $=q=>document.querySelector(q),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),fmt=n=>new Intl.NumberFormat('fa-IR').format(Number(n||0));let state=null;
function toast(s){const t=$('#toast');t.textContent=s;t.style.display='block';clearTimeout(t._);t._=setTimeout(()=>t.style.display='none',3500)}
async function api(path,opt={}){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
  try{
    const r=await fetch(path,{...opt,credentials:'omit',cache:'no-store',signal:controller.signal,
      headers:{...opt.headers,Accept:'application/json'}});
    const d=await r.json();
    if(!r.ok)throw Error('server');
    return d;
  }catch(e){
    throw Error(controller.signal.aborted?'پاسخ سرور در ۱۲ ثانیه نرسید.':'ارتباط با سرور برقرار نشد.');
  }finally{clearTimeout(timer)}
}
async function copy(v){try{await navigator.clipboard.writeText(v);toast('کانفیگ کپی شد.')}catch(e){toast('متن کانفیگ را لمس و Copy کن.')}}
function buttons(kind,key,result){return `<div class="row"><button class="good" data-result="works" data-kind="${kind}" data-key="${esc(key)}">پایدار بود</button><button class="warn" data-result="unstable" data-kind="${kind}" data-key="${esc(key)}">ناپایدار بود</button><button class="bad" data-result="fails" data-kind="${kind}" data-key="${esc(key)}">کار نکرد</button></div><p class="muted">نتیجهٔ ثبت‌شده: ${esc(({works:'پایدار',unstable:'ناپایدار',fails:'ناموفق','not-tested':'هنوز ثبت نشده'})[result]||result)}</p>`}
function card(title,uri,traffic,kind,key,result,extra=''){const id='c-'+Math.random().toString(16).slice(2),resultUi=kind==='primary'?'':buttons(kind,key,result);return `<article class="profile"><h3>${esc(title)}</h3>${extra}<p style="display:${kind==='primary'?'none':'block'}"><b class="${traffic>0?'ok':'muted'}">${fmt(traffic)} بایت ترافیک احرازشدهٔ Xray</b></p><textarea id="${id}" readonly>${esc(uri)}</textarea><div class="row"><a class="btn" href="${esc(uri)}">بازکردن در برنامه</a><button data-copy="${id}">کپی کانفیگ</button></div>${resultUi}</article>`}
function splitCard(p){
  const u=p.links;
  const mode=p.warp_only
    ? 'خروجی خارجی فقط از WARP است. اگر تونل قطع شود، ترافیک خارجی متوقف می‌شود. برای تماس، VPN و UDP را روشن کنید.'
    : p.direct_udp?'برای تماس، حالت VPN و پشتیبانی UDP را روشن کنید. سایت‌های خارجی IP آلمان را می‌بینند.':'این نسخه از UDP خارجی پشتیبانی نمی‌کند.';
  const routing=p.server_split
    ? '<b>مسیریابی ایران روی سرور تنظیم شده است.</b> مقصدهای ‎.ir و ‎.ایران و IPهای شناخته‌شدهٔ ایران از سرور ایران خارج می‌شوند. برای حذف مصرف سرور ایران هم باید در برنامه قانون DIRECT داشته باشید.'
    : '<b>مسیریابی ایران در لینک نیست.</b> قبل از اتصال، دامنه‌های ‎.ir و ‎.ایران و فهرست دامنه‌ها و IPهای ایران را در خود برنامه روی DIRECT بگذارید. وگرنه این ترافیک هم ممکن است از سرورها بگذرد.';
  const note='<span class="pill">VLESS · WS · TLS</span> <span class="pill">Mux خاموش</span><p>'+mode+'</p><p>'+routing+'</p>';
  const expanded=$('#fullProfiles')?.open?' open':'';
  return card('اندروید و آیفون · SERMAKE-Mobile',p.uri,0,'primary','relay','not-tested',note)+
    '<details id="fullProfiles" class="profile"'+expanded+'><summary>پیشرفته · پروفایل‌های کامل با قوانین ایران</summary><p>'+esc(p.title)+' · برای برنامه‌هایی که کل پروفایل را در حالت Rule وارد می‌کنند.</p><div class="row"><a class="btn" href="'+esc(u.sing_qr)+'">ورود به sing-box</a><a class="btn" href="'+esc(u.clash_qr)+'">ورود به Mihomo</a></div>'+
    ['sing-box','mihomo','xray'].map(k=>'<div class="row"><input id="ir-'+k+'" class="ltr" readonly value="'+esc(u[k])+'"><button data-copy="ir-'+k+'">کپی آدرس '+k+'</button></div>').join('')+
    '<p class="muted">نشانی‌ها خصوصی‌اند و به صفحهٔ تست دسترسی می‌دهند. در صورت باز نشدن برنامه، آدرس را به عنوان پروفایل راه دور وارد کنید.</p></details>';
}
function render(d){state=d;$('#updated').textContent=d.updated||'-';let html=card(d.primary.title,d.primary.uri,0,'primary','primary','not-tested','<span class="pill">استفادهٔ روزمره</span>');if(d.relay?.links)html=splitCard(d.relay)+html;else if(d.relay)html+=card(d.relay.title,d.relay.uri,0,'primary','relay','not-tested','<span class="pill">ورودی مستقل ایران · Mux خاموش</span>');if(d.ios)html+=d.ios.profiles.map(p=>card(p.title,p.uri,p.traffic.total,'ios',p.key,p.result,`<span class="pill">MTU ${esc(p.mtu)}</span> <span class="pill">Mux خاموش</span>`)).join('');if(d.xhttp)html+=card('XHTTP آیفون · H2 packet-up',d.xhttp.ios_uri,d.xhttp.traffic.total,'xhttp','ios-h2',d.xhttp.result,'<span class="pill">MTU 1280</span> <span class="pill">Mux خاموش</span>');$('#configs').innerHTML=html;if(d.last_device_test)renderResult(d.last_device_test)}
async function load(){
  if(loading||testing||sending)return;
  loading=true;
  try{
    const d=await api('api/device-status');
    if(testing||sending)return;
    if(pendingReport&&d.last_device_test?.run_id===pendingReport.run_id)reportSaved();
    if(!pendingReport)render(d);
  }catch(e){
    if(!testing)$('#updated').textContent='ارتباط موقتاً قطع شد. تلاش بعدی خودکار است.';
  }finally{loading=false}
}
function renderResult(d){const h=Math.min(4,Math.floor(Number(d.bytes||0)/262144)),stable=d.ok&&d.echoes>=18&&d.close_code===1000;$('#testResult').innerHTML=`<div class="metric"><div><b>HTTPS</b><div class="ltr">${fmt(h)}/4 · ${fmt(d.bytes)} bytes · ${fmt(d.http_ms)} ms</div><div class="muted">${fmt(d.http_errors)} خطا</div></div><div><b>WebSocket</b><div class="ltr">${fmt(d.echoes)}/20 · ${fmt(d.rtt_ms)} ms</div></div><div><b>بسته‌شدن</b><div class="ltr">${esc(d.close_code||'-')} · clean=${esc(Boolean(d.clean))}</div></div></div><p class="${stable?'ok':'bad'}">${stable?'مسیر پایدار بود.':'اتصال ناقص یا ناپایدار بازتولید شد.'}</p>`}
async function record(kind,key,result){if(kind==='primary'){toast('کانفیگ اصلی از روی ترافیک و تست‌های ایزوله بررسی می‌شود.');return}const path=kind==='ios'?'api/ios-result':'api/xhttp-result';try{await api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key,result,note:'ثبت‌شده از پنل Safari آیفون'})});toast('نتیجه ثبت و به پنل مدیریتی ارسال شد.');load()}catch(e){toast(e.message)}}
document.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.copy)copy($('#'+b.dataset.copy).value);if(b.dataset.result)record(b.dataset.kind,b.dataset.key,b.dataset.result)});$('#refresh').onclick=load;
let pendingReport=null,testing=false,loading=false,sending=false;
function reportSaved(){
  pendingReport=null;$('#retryReport').hidden=true;$('#runTest').disabled=false;
  $('#reportState').textContent='گزارش با موفقیت ذخیره شد.';
  $('#testLive').textContent='گزارش در پنل مدیریتی ذخیره شد.';
}
async function submitReport(){
  if(!pendingReport||sending)return;
  const b=$('#retryReport'),live=$('#testLive');
  sending=true;b.disabled=true;
  try{
    const reply=await api('api/device-result',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(pendingReport)});
    if(!reply.ok)throw Error('unconfirmed');
    reportSaved();
  }catch(e){
    b.hidden=false;$('#reportState').textContent='در انتظار تأیید سرور';
    live.textContent='تأیید ذخیره هنوز نرسیده است. صفحه را باز نگه دارید تا وضعیت را بررسی کنیم. می‌توانید ارسال را دوباره امتحان کنید.';
  }finally{sending=false;b.disabled=false}
}
$('#retryReport').onclick=submitReport;
async function payloadAttempt(i){
  const t=performance.now(),a={status:0,bytes:0,ms:0,error:''};
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
  try{
    const r=await fetch('api/payload?n='+Date.now()+'-'+i,{credentials:'omit',cache:'no-store',signal:controller.signal});
    a.status=r.status;
    if(!r.ok){a.error='http';return a}
    if(r.body?.getReader){
      const reader=r.body.getReader();
      while(true){const {done,value}=await reader.read();if(done)break;a.bytes+=value.byteLength}
    }else{a.bytes=(await r.arrayBuffer()).byteLength}
    if(a.bytes!==262144)a.error='length';
  }catch(e){a.error=controller.signal.aborted?'timeout':e?.name==='AbortError'?'aborted':'network'}
  finally{clearTimeout(timer);a.ms=Math.round(performance.now()-t)}
  return a;
}
function echoTest(out,bar,live){
  return new Promise(resolve=>{
    let done=false,sum=0,timer,grace,ws;
    const pending=new Map();
    function finish(){
      if(done)return;
      done=true;clearInterval(timer);clearTimeout(grace);clearTimeout(kill);
      out.rtt_ms=Math.round(sum/Math.max(1,out.echoes));resolve();
    }
    const kill=setTimeout(()=>{
      out.ws_end='deadline';finish();try{ws?.close()}catch(e){}
    },30000);
    try{ws=new WebSocket(new URL('ws',location.href).href.replace(/^http/,'ws'))}
    catch(e){out.ws_errors++;out.ws_end='open-error';finish();return}
    ws.onopen=()=>{
      if(done)return;
      out.ws_opened=true;
      timer=setInterval(()=>{
        if(ws.readyState!==WebSocket.OPEN)return;
        const v='sermake-'+out.ws_sent+'-'+Date.now();
        pending.set(v,performance.now());
        try{ws.send(v)}catch(e){out.ws_errors++;out.ws_end='send-error';finish();ws.close();return}
        out.ws_sent++;bar.value=4+out.ws_sent;
        live.textContent='پاسخ WebSocket: '+out.echoes+'/20';
        if(out.ws_sent===20){
          clearInterval(timer);
          grace=setTimeout(()=>{if(!done){out.ws_end='complete';ws.close(1000,'complete')}},2200);
        }
      },1000);
    };
    ws.onmessage=e=>{
      if(done)return;
      const t=pending.get(String(e.data));
      if(t!==undefined){sum+=performance.now()-t;pending.delete(String(e.data));out.echoes++}
    };
    ws.onerror=()=>{if(!done)out.ws_errors++};
    ws.onclose=e=>{
      if(done)return;
      out.close_code=e.code;out.clean=e.wasClean;
      if(!out.ws_end)out.ws_end='remote';
      finish();
    };
  });
}
$('#runTest').onclick=async()=>{
  if(testing||pendingReport)return;
  const b=$('#runTest'),bar=$('#testProgress'),live=$('#testLive'),started=performance.now();
  const conn=navigator.connection||navigator.webkitConnection||{};
  const run_id=Array.from(crypto.getRandomValues(new Uint8Array(8)),v=>v.toString(16).padStart(2,'0')).join('');
  const out={schema:2,run_id,ua:navigator.userAgent,network:$('#network').value,vpn:$('#vpn').value,
    bytes:0,http_ms:0,http_errors:0,http_attempts:[],echoes:0,rtt_ms:0,close_code:0,clean:false,
    duration_ms:0,ok:false,online:navigator.onLine,visibility:document.visibilityState,
    ws_opened:false,ws_sent:0,ws_errors:0,ws_end:'',
    connection:{type:conn.type||'',effectiveType:conn.effectiveType||'',downlink:conn.downlink??null,rtt:conn.rtt??null,saveData:Boolean(conn.saveData)}};
  testing=true;b.disabled=true;bar.value=0;live.textContent='در حال آزمون HTTPS…';
  $('#reportState').textContent='آزمون در حال اجراست';
  try{
    for(let i=0;i<4;i++){
      const a=await payloadAttempt(i);
      if(a.error)out.http_errors++;else out.bytes+=a.bytes;
      out.http_ms+=a.ms;out.http_attempts.push(a);bar.value++;
    }
    live.textContent='در حال آزمون WebSocket…';
    await echoTest(out,bar,live);
    out.duration_ms=Math.round(performance.now()-started);
    out.ok=out.bytes===1048576&&!out.http_errors&&out.echoes>=18&&out.clean&&out.close_code===1000&&out.ws_end==='complete';
    renderResult(out);pendingReport=out;live.textContent='در حال ثبت گزارش روی پنل مدیریتی…';
    await submitReport();
  }finally{testing=false;b.disabled=Boolean(pendingReport)}
};
load();setInterval(load,5000);

</script></html>'''


def web_dashboard_html():
    return r'''<!doctype html>
<html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>SERMAKE · مرکز اتصال آیفون</title>
<style>
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-arabic-400-normal.woff2') format('woff2');font-weight:400;font-display:swap;unicode-range:U+0600-06FF,U+0750-077F,U+08A0-08FF,U+FB50-FDFF,U+FE70-FEFF}
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-arabic-700-normal.woff2') format('woff2');font-weight:700 900;font-display:swap;unicode-range:U+0600-06FF,U+0750-077F,U+08A0-08FF,U+FB50-FDFF,U+FE70-FEFF}
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-latin-400-normal.woff2') format('woff2');font-weight:400;font-display:swap;unicode-range:U+0000-024F}
@font-face{font-family:Vazirmatn;src:url('assets/vazirmatn-latin-700-normal.woff2') format('woff2');font-weight:700 900;font-display:swap;unicode-range:U+0000-024F}
:root{color-scheme:dark;--bg:#06101d;--surface:#0d1b2c;--card:#112238;--card2:#0b1828;--line:#243d5b;--cyan:#2cc5f4;--green:#28d39a;--red:#ff6b82;--amber:#f9b44d;--muted:#9db1c8;--text:#edf7ff;--shadow:0 20px 55px #0005}*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(circle at 88% -10%,#153b63 0,var(--bg) 40%);color:var(--text);font-family:Vazirmatn,Tahoma,sans-serif;min-height:100vh;line-height:1.75}button,input,textarea{font:inherit}.shell{max-width:1440px;margin:auto;padding:24px 18px 80px}.top{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:22px}.brand{font-size:27px;font-weight:900;letter-spacing:6px;direction:ltr}.subtitle,.muted{color:var(--muted)}.layout{display:grid;grid-template-columns:250px minmax(0,1fr);gap:18px}.side{position:sticky;top:18px;align-self:start;background:#0b192a;border:1px solid var(--line);border-radius:20px;padding:16px}.side a{display:block;color:#cfe4f8;text-decoration:none;padding:11px 13px;border-radius:11px;margin:3px 0}.side a:hover{background:#17304d}.side .focus{background:#123d57;color:#77dcff;font-weight:700}.content{min-width:0}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px}.card{background:linear-gradient(145deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:20px;padding:20px;box-shadow:var(--shadow);margin-bottom:16px}.stat{min-height:145px}.wide{grid-column:1/-1}h1,h2,h3,h4,p{margin-top:0}h1{font-size:27px;line-height:1.45}h2{font-size:21px}h3{font-size:17px}.value{font-size:22px;font-weight:900}.ok{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}.info{color:var(--cyan)}button,a.btn{border:0;border-radius:12px;padding:11px 16px;background:var(--cyan);color:#042638;font-weight:800;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:7px;margin:4px}button:hover,a.btn:hover{filter:brightness(1.09)}button:disabled{opacity:.55;cursor:not-allowed}button.alt{background:#263d59;color:#edf7ff}button.good{background:#087a61;color:#fff}button.warnbtn{background:#8c5a13;color:#fff}button.red{background:#8c2038;color:#fff}input{width:100%;padding:13px;border:1px solid var(--line);border-radius:11px;background:#061321;color:#fff;margin:7px 0 12px}textarea{direction:ltr;text-align:left;background:#05111e;color:#c9eaff;border:1px solid var(--line);border-radius:11px;padding:12px;width:100%;display:block;overflow:auto;word-break:break-all;resize:vertical}.row{display:flex;gap:7px;align-items:center;flex-wrap:wrap}.between{display:flex;justify-content:space-between;gap:14px;align-items:start;flex-wrap:wrap}.line{padding:10px 0;border-bottom:1px solid #233a55}.dot{width:10px;height:10px;border-radius:50%;display:inline-block;background:var(--red)}.dot.on{background:var(--green)}.pill{display:inline-flex;padding:4px 10px;border-radius:999px;background:#1a304a;color:#c8d9eb;font-size:13px}.stepper{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:18px 0}.step{padding:10px;border:1px solid var(--line);border-radius:12px;color:var(--muted);text-align:center}.step.active{border-color:#2abbea;background:#11354d;color:#ddf7ff}.recommend{border-right:4px solid var(--cyan);padding:16px 18px;background:#0a1a2a;border-radius:13px}.recommend.ok{border-color:var(--green)}.recommend.warn{border-color:var(--amber)}.recommend.bad{border-color:var(--red)}.profile{border:1px solid #294662;background:#091727;border-radius:16px;padding:16px;margin:11px 0}.profile.selected{border-color:var(--cyan);box-shadow:0 0 0 1px #2cc5f455}.metric{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:9px;margin:12px 0}.metric>div{background:#071522;border:1px solid #203851;border-radius:11px;padding:10px}.ltr{direction:ltr;text-align:left}.tiny{font-size:13px}.notice{padding:12px 14px;border:1px solid #72521f;background:#2c2313;color:#ffd89c;border-radius:12px}.jobbar{position:sticky;bottom:12px;z-index:5;background:#0d1d30eF;backdrop-filter:blur(12px)}progress{width:100%;height:13px;accent-color:var(--cyan)}#app{display:none}#toast{position:fixed;left:20px;bottom:20px;z-index:20;background:#17304e;border:1px solid #3c5f85;border-radius:12px;padding:13px;display:none;max-width:min(420px,calc(100% - 40px))}.modal{position:fixed;inset:0;background:#020812dd;display:none;place-items:center;z-index:30;padding:20px}.modal.open{display:grid}.modalbox{width:min(480px,100%);background:#102238;border:1px solid var(--line);border-radius:20px;padding:20px;text-align:center}.modal img{max-width:100%;border-radius:12px;background:#fff;padding:8px}.spinner{width:18px;height:18px;border:2px solid #ffffff55;border-top-color:#fff;border-radius:50%;display:inline-block;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}@media(max-width:1000px){.grid{grid-template-columns:repeat(2,1fr)}.layout{grid-template-columns:1fr}.side{position:static;display:flex;overflow:auto}.side a{white-space:nowrap}}@media(max-width:620px){.shell{padding:16px 11px 70px}.grid{grid-template-columns:1fr}.stepper{grid-template-columns:1fr 1fr}.brand{font-size:21px}.card{padding:16px}.stat{min-height:0}button,a.btn{width:100%;margin:3px 0}.row button,.row a.btn{flex:1 1 140px}}
</style>
<div class="shell"><div class="top"><div><div class="brand">SERMAKE</div><div class="subtitle">مرکز تشخیص و اصلاح اتصال آیفون</div></div><button id="logout" class="alt" hidden>خروج</button></div>
<section id="login" class="card" style="max-width:440px;margin:9vh auto"><h1>ورود به مدیریت SERMAKE</h1><p class="muted">این حساب مستقل از 3x-ui و NPM است.</p><input id="user" autocomplete="username" placeholder="نام کاربری"><input id="pass" type="password" autocomplete="current-password" placeholder="رمز عبور"><button id="loginBtn">ورود امن</button><p id="loginError" class="bad"></p></section>
<section id="app" class="layout"><nav class="side"><a class="focus" href="#iphone">دستیار اتصال آیفون</a><a href="#profiles">پروفایل‌های آزمایشی</a><a href="#server">سلامت سرور</a><a href="#config">کانفیگ اصلی</a><a href="#operations">عملیات جاری</a></nav><div class="content">
<div class="grid"><div class="card stat"><h3>وضعیت نصب</h3><div id="phase" class="value"></div><p id="host" class="muted ltr"></p></div><div class="card stat"><h3>محافظت مبدا</h3><div id="guard" class="value"></div><p class="muted">فقط از Cloudflare</p></div><div class="card stat"><h3>TLS سرتاسری</h3><div id="tls" class="value"></div><p class="muted">Cloudflare ← NPM ← Xray</p></div><div class="card stat"><h3>امنیت میزبان</h3><div id="security" class="value"></div><p id="version" class="muted ltr"></p></div></div>
<section id="iphone" class="card"><div class="between"><div><span class="pill">پیشنهاد ویژهٔ آیفون</span><h1>دستیار تشخیص اتصال</h1><p class="muted">از لبهٔ Cloudflare تا ترافیک احرازشدهٔ Xray را مرحله‌به‌مرحله بررسی می‌کند.</p></div><div class="row"><button data-job="repair-mobile" class="alt">اعمال تعمیر امن مسیر موبایل</button><button data-job="results-reset" class="red">پاک‌کردن نتایج آزمون‌ها</button></div></div><div class="stepper"><div class="step active">۱. آزمون Safari</div><div class="step">۲. ساخت پروفایل</div><div class="step">۳. اتصال یک‌دقیقه‌ای</div><div class="step">۴. ثبت نتیجه</div></div><div id="recommendation"></div></section>
<section class="card"><div class="between"><div><h2>۱. پنل مستقل Safari آیفون</h2><p class="muted">آزمون فیزیکی و کانفیگ‌های ساخته‌شده روی یک صفحهٔ جدا، بدون نام کاربری و رمز، اما با نشانی تصادفی نمایش داده می‌شوند. نتیجه‌ها خودکار به همین پنل مدیریتی برمی‌گردند.</p></div><div class="row" id="safariActions" style="display:none"><a id="safariLink" class="btn" target="_blank" rel="noopener">باز کردن پنل آیفون</a><button id="copySafari">کپی نشانی</button><button id="qrSafari" class="alt">QR پنل آیفون</button></div></div><textarea id="safariUrl" readonly rows="2"></textarea><div id="deviceResult"></div><h3>آخرین گزارش فنی Safari</h3><textarea id="deviceReport" readonly rows="12">هنوز گزارشی ثبت نشده است.</textarea><button id="copyDeviceReport" class="alt">کپی گزارش برای بررسی</button></section>
<section id="profiles" class="card"><div class="between"><div><h2>۲. پروفایل‌های WebSocket مخصوص آیفون</h2><p class="muted">هر پروفایل UUID مستقل دارد؛ بنابراین ترافیک واقعی همان تست جداگانه اندازه‌گیری می‌شود.</p></div><div class="row"><button data-job="ios-start">ساخت/بررسی پروفایل‌های WS</button><button data-job="ios-cleanup" class="red">حذف پروفایل‌های WS</button></div></div><div id="iosProfiles"><p class="muted">هنوز پروفایل آزمایشی ساخته نشده است.</p></div></section>
<section class="card"><div class="between"><div><h2>۳. پروفایل جایگزین XHTTP برای آیفون</h2><p class="muted">HTTP/2 + packet-up، با UUID معتبر و پورت کاملاً داخلی. مبدا عمومی نمی‌شود.</p></div><div class="row"><button data-job="xhttp">ساخت/بررسی XHTTP</button><button data-job="xhttp-cleanup" class="red">حذف XHTTP</button></div></div><div id="xhttp"><p class="muted">هنوز پروفایل XHTTP ساخته نشده است.</p></div></section>
<section class="card"><h2>روش تست ساده‌شده</h2><div class="notice">این پنل مدیریتی فقط روی لپ‌تاپ باز می‌ماند. یک‌بار QR پنل Safari را با آیفون باز کن؛ از آن پس آزمون، کانفیگ‌های تازه، ثبت نتیجه و مشاهدهٔ ترافیک همگی روی همان صفحهٔ آیفون انجام می‌شوند و گزارش کامل خودکار اینجا ذخیره می‌شود.</div></section>
<section id="server" class="card"><div class="between"><div><h2>سلامت سرور و Cloudflare</h2><p class="muted">TLS، دادهٔ VLESS، کانتینرها و Origin Guard بدون تغییر تنظیمات بررسی می‌شوند.</p></div><button data-job="server">اجرای آزمایش کامل سرور</button></div><div id="services" class="metric"></div>
<div id="wgLink" class="notice" hidden><div class="between"><b>ارتباط خصوصی دو سرور · WireGuard</b><span id="wgState"></span></div>
<p id="wgStats" class="ltr"></p><p class="muted">آزمایش کامل سرور زمان رفت‌وبرگشت تونل را می‌سنجد. اگر خروجی WARP برای این پروفایل تنظیم شده باشد، پاسخ وب اینستاگرام را هم از همان خروجی بررسی می‌کند.</p></div><div id="checks"></div></section>
<section id="relayCard" class="card" hidden>
<div class="between"><div><h2>کانفیگ مشترک اندروید و آیفون</h2><p class="muted">ایران به آلمان · VLESS · WebSocket · TLS</p></div>
<div class="row"><button data-qr-id="relayUri" data-qr-title="Android + iPhone · VLESS">نمایش QR مشترک</button><button class="alt" data-copy-id="relayUri">کپی کانفیگ</button></div></div>
<p>از داخل برنامه گزینهٔ اسکن QR را بزنید. Mux را خاموش نگه دارید و کد را با دیگران به اشتراک نگذارید.</p>
<p id="relayMode" hidden></p>
<p id="relayLocal"><b>مسیریابی ایران در QR نیست.</b> قبل از اتصال، دامنه‌های ‎.ir و ‎.ایران و فهرست دامنه‌ها و IPهای ایران را در خود برنامه روی DIRECT بگذارید. وگرنه این ترافیک هم ممکن است از سرورها بگذرد.</p>
<p id="relayServer" hidden><b>مسیریابی ایران روی سرور تنظیم شده است.</b> دامنه‌های ‎.ir و ‎.ایران و IPهای شناخته‌شدهٔ ایران از سرور ایران خارج می‌شوند. این ترافیک از حجم سرور ایران مصرف می‌کند. قانون DIRECT روی دستگاه می‌تواند همین مصرف را هم حذف کند.</p>
<details><summary>نمایش لینک خصوصی VLESS</summary><textarea class="ltr" id="relayUri" readonly rows="4"></textarea></details>
<details id="splitCard" hidden>
<summary>پیشرفته · پروفایل‌های کامل با قوانین ایران</summary>
<h3 id="splitTitle">ایران به آلمان</h3>
<p>پروفایل کامل را در حالت Rule وارد کنید تا مقصدهای شناخته‌شدهٔ ایرانی مستقیم باز شوند.</p>
<p class="muted">برای Xray به فایل‌های GeoIP و GeoSite دارای گروه IR نیاز است. پورت محلی دو قالب دسکتاپ ۱۰۸۲۸ است.</p>
<div id="splitLinks"></div>
<p class="muted">آدرس‌ها و QRها خصوصی‌اند و به صفحهٔ آیفون هم دسترسی می‌دهند. آن‌ها را در سرویس‌های تبدیل لینک وارد نکنید.</p>
</details>
</section>
<section id="config" class="card"><div class="between"><div><h2>پنل و کانفیگ اصلی</h2><p class="muted">برای استفادهٔ روزمره؛ پروفایل‌های بالا فقط برای جداسازی عیب هستند.</p></div><div class="row"><a id="panelLink" class="btn" target="_blank" rel="noopener">باز کردن 3x-ui</a><button id="copyClient">کپی کانفیگ</button><button id="qrClient" class="alt">نمایش QR</button></div></div><textarea id="client" readonly rows="4"></textarea></section>
<section id="operations" class="card jobbar"><div class="between"><h3>عملیات جاری</h3><span id="jobState" class="pill">آماده</span></div><div id="jobText" class="muted">آماده</div><progress id="progress" max="100" value="0"></progress><p id="jobError" class="bad"></p></section>
</div></section></div><div id="toast"></div><div id="qrModal" class="modal"><div class="modalbox"><div class="between"><h2 id="qrTitle">QR کانفیگ</h2><button id="closeQr" class="alt">بستن</button></div><img id="qrImage" alt="QR کانفیگ"><p class="muted">با اسکنر داخلی برنامهٔ کلاینت اسکن کنید؛ دوربین معمولی ممکن است لینک VLESS را باز نکند.</p></div></div>
<script nonce="NONCE">
let csrf='',state=null,poll=null,refreshTimer=null,qrUrl='';const $=q=>document.querySelector(q),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(s){const t=$('#toast');t.textContent=s;t.style.display='block';clearTimeout(t._timer);t._timer=setTimeout(()=>t.style.display='none',3500)}
async function api(path,opt={}){opt.credentials='same-origin';opt.cache='no-store';opt.headers={...(opt.headers||{}),'Accept':'application/json'};if(opt.method&&opt.method!=='GET')opt.headers['X-CSRF-Token']=csrf;const r=await fetch(path,opt);if(r.status===401){showLogin();throw Error('ورود منقضی شده است.')}const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'خطای سرور');return d}
function showLogin(){renderRelay(null);$('#login').style.display='block';$('#app').style.display='none';$('#logout').hidden=true}function showApp(){$('#login').style.display='none';$('#app').style.display='grid';$('#logout').hidden=false}
async function load(){try{const d=await api('api/status');state=d;csrf=d.csrf;showApp();render(d)}catch(e){if(String(e).includes('منقضی'))showLogin()}}
function yes(v){return `<span class="${v?'ok':'bad'}">${v?'فعال':'غیرفعال'}</span>`}function fmt(n){return new Intl.NumberFormat('fa-IR').format(Number(n||0))}function labelResult(r){return({works:'پایدار',unstable:'ناپایدار',fails:'ناموفق','not-tested':'ثبت‌نشده'})[r]||r}
function renderSafariLink(url){
  $('#safariActions').style.display = url ? '' : 'none';
  $('#safariUrl').value = url || 'نشانی پنل آیفون پس از تکمیل نصب نمایش داده می‌شود.';
  if(url) $('#safariLink').href = url;
  else $('#safariLink').removeAttribute('href');
}
function renderLink(w){
  $('#wgLink').hidden=!w;
  if(!w)return;
  $('#wgState').textContent=({recent:'دست‌دهی اخیر',waiting:'در انتظار اولین اتصال',stale:'دست‌دهی قدیمی',unavailable:'ارتباط قابل بررسی نیست'})[w.state]||'نامشخص';
  $('#wgStats').textContent=w.rx==null?'':('RX '+fmt(w.rx)+' B  ·  TX '+fmt(w.tx)+' B'+(w.age==null?'':'  ·  '+fmt(w.age)+' s'));
}
function renderRelay(p){
  const u=p?.links,links=$('#splitLinks');
  $('#splitCard').hidden=!u;
  $('#relayMode').hidden=!u;
  $('#relayLocal').hidden=!!p?.server_split;
  $('#relayServer').hidden=!p?.server_split;
  $('#splitTitle').textContent=p?.title||'';
  const warpState=({active:'در حال اجرا',starting:'در حال راه‌اندازی',stopped:'متوقف',unknown:'نامشخص'})[state?.warp_service]||'نامشخص';
  $('#relayMode').textContent=p?.warp_only
    ? 'خروجی خارجی فقط از WARP · TCP و UDP · وضعیت سرویس '+warpState+' است. در صورت قطع تونل، مسیر مستقیم آلمان بسته می‌ماند.'
    : p?.direct_udp?'خروجی مستقیم آلمان · TCP و UDP فعال است. سایت‌های خارجی IP آلمان را می‌بینند. برای تماس روی گوشی، حالت VPN را فعال کنید.':'UDP خارجی در این نسخه بسته است.';
  $('#relayCard').hidden=!p?.uri;
  if(!u)links.replaceChildren();
  else if($('#src-sing-box')?.value!==u['sing-box']){
    links.innerHTML=[['sing-box','sing_qr','sing-box'],['mihomo','clash_qr','Mihomo'],['xray','xray','Xray']].map(([key,qr,title])=>
      '<article class="profile"><div class="between"><strong>'+title+'</strong><div class="row"><button data-copy-id="src-'+key+'">کپی نشانی</button><button class="alt" data-qr-id="qr-'+key+'" data-qr-title="'+esc(p.title)+' · '+title+'">نمایش QR</button><a class="btn" href="'+esc(u[key])+'" download="SERMAKE-IR-DE-'+(p.direct_udp?'UDP-':'')+key+(key==='mihomo'?'.yaml':'.json')+'" rel="noreferrer">دریافت</a></div></div><input hidden id="qr-'+key+'" value="'+esc(u[qr])+'"><textarea readonly class="ltr" rows="2" id="src-'+key+'">'+esc(u[key])+'</textarea></article>').join('');
  }
  $('#relayUri').value=p?.uri||'';
}
function render(d){renderLink(d.wireguard);renderRelay(d.relay);$('#phase').innerHTML=yes(d.phase==='complete');$('#host').textContent=d.hostname;$('#guard').innerHTML=yes(d.origin_guard);$('#tls').innerHTML=yes(d.backend_tls);$('#security').textContent=d.security;$('#version').textContent='SERMAKE '+d.version;$('#panelLink').href=d.panel_url;$('#client').value=d.client_uri;renderSafariLink(d.safari_url);const report=d.device_reports?.[0]||d.last_device_test;$('#deviceReport').value=report?JSON.stringify(report,null,2):'هنوز گزارشی ثبت نشده است.';$('#services').innerHTML=Object.values(d.containers).map(x=>`<div><span class="dot ${x.running?'on':''}"></span> <b>${esc(x.label)}</b><div class="muted ltr">${esc(x.state)}</div></div>`).join('');renderJob(d.job);renderIos(d.ios);renderXhttp(d.xhttp);renderRecommendation(d.recommendation);if(d.last_device_test)renderDevice(d.last_device_test);else $('#deviceResult').innerHTML='<p class="muted">هنوز آزمونی از پنل Safari آیفون دریافت نشده است.</p>'}
function renderRecommendation(r){if(!r)return;const xhttpAction=['prefer-xhttp','edge-intermittent'].includes(r.code)?'<div class="row" style="margin-top:12px"><button data-job="xhttp">ساخت/بررسی XHTTP آیفون</button></div>':'';$('#recommendation').innerHTML=`<div class="recommend ${esc(r.tone)}"><h2>${esc(r.title)}</h2><div>${esc(r.detail)}</div>${xhttpAction}</div>`}
function renderJob(j){if(!j)return;$('#progress').value=j.progress||0;$('#jobText').textContent=j.message||'آماده';$('#jobError').textContent=j.error||'';$('#jobState').textContent=j.state==='running'?'در حال اجرا':j.state==='error'?'خطا':'آماده';if(j.result?.checks)$('#checks').innerHTML=j.result.checks.map(x=>`<div class="line"><span class="${x.ok?'ok':'bad'}">${x.ok?'✓':'✗'}</span> ${esc(x.name)} <span class="muted ltr">${esc(x.detail||'')}</span></div>`).join('');if(j.state==='running'&&!poll)poll=setInterval(load,1500);if(j.state!=='running'&&poll){clearInterval(poll);poll=null}}
function resultButtons(kind,key,current){return `<div class="row"><button class="good" data-record-kind="${kind}" data-record-key="${esc(key)}" data-record="works">پایدار</button><button class="warnbtn" data-record-kind="${kind}" data-record-key="${esc(key)}" data-record="unstable">ناپایدار</button><button class="red" data-record-kind="${kind}" data-record-key="${esc(key)}" data-record="fails">ناموفق</button><span class="pill">نتیجه: ${esc(labelResult(current))}</span></div>`}
function profileHtml(p){const id='uri-'+p.key;return `<article class="profile"><div class="between"><div><h3>${esc(p.title)}</h3><span class="pill">MTU ${esc(p.mtu)}</span> <span class="pill">Mux خاموش</span> <span class="pill">ALPN ${esc(p.alpn)}</span></div><div><b class="${p.traffic.total>0?'ok':'muted'}">${fmt(p.traffic.total)} بایت</b><div class="tiny muted">ترافیک احرازشدهٔ Xray</div></div></div><textarea id="${id}" readonly rows="3">${esc(p.uri)}</textarea><div class="row"><button data-copy-id="${id}">کپی</button><button class="alt" data-qr-id="${id}" data-qr-title="${esc(p.title)}">QR</button></div>${resultButtons('ios',p.key,p.result)}${p.note?`<p class="muted">${esc(p.note)}</p>`:''}</article>`}
function renderIos(x){$('#iosProfiles').innerHTML=x?x.profiles.map(profileHtml).join(''):'<p class="muted">هنوز پروفایل آزمایشی ساخته نشده است.</p>'}
function renderXhttp(x){if(!x){$('#xhttp').innerHTML='<p class="muted">هنوز پروفایل XHTTP ساخته نشده است.</p>';return}const id='iosXhttpUri';$('#xhttp').innerHTML=`<article class="profile selected"><div class="between"><div><h3>iPhone · HTTP/2 · packet-up</h3><span class="pill">MTU 1280</span> <span class="pill">Mux خاموش</span></div><div><b class="${x.traffic.total>0?'ok':'muted'}">${fmt(x.traffic.total)} بایت</b><div class="tiny muted">${esc(x.edge)}</div></div></div><textarea id="${id}" readonly rows="3">${esc(x.ios_uri)}</textarea><div class="row"><button data-copy-id="${id}">کپی آیفون</button><button class="alt" data-qr-id="${id}" data-qr-title="XHTTP آیفون">QR آیفون</button></div>${resultButtons('xhttp','ios-h2',x.result)}${x.note?`<p class="muted">${esc(x.note)}</p>`:''}<details><summary>پروفایل Android / H3</summary><textarea id="androidUri" readonly rows="3">${esc(x.android_uri)}</textarea><button data-copy-id="androidUri">کپی اندروید</button></details></article>`}
async function copy(v){try{await navigator.clipboard.writeText(v);toast('در کلیپ‌بورد همین مرورگر کپی شد.')}catch(e){toast('مرورگر اجازهٔ کپی نداد؛ متن را لمس و انتخاب کنید.')}}
async function showQr(value,title){try{const r=await fetch('api/qr',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({value})});if(!r.ok){const d=await r.json().catch(()=>({}));throw Error(d.error||'ساخت QR ناموفق بود.')}const blob=await r.blob();if(qrUrl)URL.revokeObjectURL(qrUrl);qrUrl=URL.createObjectURL(blob);$('#qrImage').src=qrUrl;$('#qrTitle').textContent=title;$('#qrModal').classList.add('open')}catch(e){toast(e.message)}}
async function startJob(kind){try{await api('api/job',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind})});toast('عملیات شروع شد.');load()}catch(e){toast(e.message)}}
async function record(kind,key,result){try{const path=kind==='ios'?'api/ios-result':'api/xhttp-result';await api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key,result,note:''})});toast('نتیجه ثبت شد.');load()}catch(e){toast(e.message)}}
document.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.copyId)copy($('#'+b.dataset.copyId).value);if(b.dataset.qrId)showQr($('#'+b.dataset.qrId).value,b.dataset.qrTitle||'QR کانفیگ');if(b.dataset.job){if(b.dataset.job==='results-reset'&&!confirm('فقط نتایج و شمارندهٔ این دور پاک شوند؟ پروفایل‌ها و UUIDها باقی می‌مانند.'))return;startJob(b.dataset.job)}if(b.dataset.record)record(b.dataset.recordKind,b.dataset.recordKey,b.dataset.record)});$('#copyClient').onclick=()=>copy($('#client').value);$('#qrClient').onclick=()=>showQr($('#client').value,'کانفیگ اصلی');$('#copySafari').onclick=()=>copy($('#safariUrl').value);$('#qrSafari').onclick=()=>showQr($('#safariUrl').value,'پنل Safari آیفون');$('#copyDeviceReport').onclick=()=>copy($('#deviceReport').value);$('#closeQr').onclick=()=>$('#qrModal').classList.remove('open');$('#qrModal').onclick=e=>{if(e.target.id==='qrModal')$('#qrModal').classList.remove('open')};
$('#loginBtn').onclick=async()=>{try{const r=await fetch('api/login',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('#user').value,password:$('#pass').value})});const d=await r.json();if(!r.ok)throw Error(d.error||'ورود ناموفق');$('#pass').value='';load()}catch(e){$('#loginError').textContent=e.message}};$('#pass').addEventListener('keydown',e=>{if(e.key==='Enter')$('#loginBtn').click()});$('#logout').onclick=async()=>{try{await api('api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})}catch(e){}showLogin()};
function renderDevice(d){const stable=d.ok&&d.echoes>=18&&d.close_code===1000,httpsOk=Math.min(4,Math.floor(Number(d.bytes||0)/262144));$('#deviceResult').innerHTML=`<div class="metric"><div><b>HTTPS</b><div class="ltr">${fmt(httpsOk)}/4 · ${fmt(d.bytes)} bytes · ${fmt(d.http_ms)} ms</div><div class="muted">${fmt(d.http_errors||0)} خطا</div></div><div><b>WebSocket</b><div class="ltr">${fmt(d.echoes)}/20 · ${fmt(d.rtt_ms||0)} ms</div></div><div><b>بسته‌شدن</b><div class="ltr">${esc(d.close_code||'-')} · clean=${esc(Boolean(d.clean))}</div></div></div><div class="line ${stable?'ok':'bad'}">${stable?'مسیر Safari → Cloudflare → NPM پایدار بود.':'اتصال ناپایدار یا ناقص بازتولید شد.'}</div>`}
load();refreshTimer=setInterval(()=>{if($('#app').style.display!=='none'&&(!state?.job||state.job.state!=='running'))load()},5000);
</script></html>'''


class SermakeWebHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def address_string(self):
        return "cloudflare-proxy"

    def path_only(self):
        return urllib.parse.urlsplit(self.path).path

    def is_panel_host(self):
        return self.headers.get("Host") == fqdn(self.server.state["panel"])

    def is_device_host(self):
        return self.headers.get("Host") == fqdn(self.server.state["proxy"])

    def valid_host(self):
        return self.is_panel_host() or self.is_device_host()

    def cookie_token(self):
        raw = self.headers.get("Cookie", "")
        matches = [part.strip().split("=", 1)[1] for part in raw.split(";")
                   if part.strip().startswith("sermake_web=") and "=" in part]
        return matches[0] if len(matches) == 1 else ""

    def authenticated(self):
        token = self.cookie_token()
        return token if token and web_session_valid(self.server.state, token) else ""

    def headers_common(self, content_type, length, *, nonce=None, cookie=None):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if self.is_device_host():
            self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        if nonce:
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                             "font-src 'self'; img-src 'self' blob:; connect-src 'self' https: wss:; "
                             "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if cookie:
            self.send_header("Set-Cookie", cookie)

    def json_response(self, status, value, *, cookie=None):
        body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.headers_common("application/json; charset=utf-8", len(body), cookie=cookie)
        self.end_headers()
        self.wfile.write(body)

    def binary_response(self, status, content_type, body):
        self.send_response(status)
        self.headers_common(content_type, len(body))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self, maximum=32768):
        require(self.headers.get("Content-Type", "").split(";", 1)[0] == "application/json", "JSON required.")
        length = int(self.headers.get("Content-Length", "0"))
        require(1 <= length <= maximum, "Invalid request size.")
        value = json.loads(self.rfile.read(length))
        require(isinstance(value, dict), "JSON object required.")
        return value

    def require_session(self, *, csrf=False):
        token = self.authenticated()
        if not token:
            self.json_response(401, {"error": "ورود لازم است."})
            return None
        if csrf and (self.headers.get("Origin") != "https://" + self.server.state["panel"]
                     or not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""),
                                                web_csrf(self.server.state, token))):
            self.json_response(403, {"error": "درخواست امنیتی نامعتبر است."})
            return None
        return token

    def save_profile_result(self, path, body):
        result = body.get("result")
        note_text = body.get("note") if isinstance(body.get("note"), str) else ""
        if path == "/api/ios-result":
            session = read_ios_test()
            key = body.get("key")
            if (not session or session.get("phase") != "active"
                    or result not in ("works", "unstable", "fails", "not-tested")
                    or not isinstance(key, str) or len(note_text) > 200):
                return self.json_response(400, {"error": "نتیجهٔ پروفایل نامعتبر است."})
            profile = next((p for p in session["profiles"] if p.get("key") == key), None)
            if not profile:
                return self.json_response(404, {"error": "پروفایل پیدا نشد."})
            profile["result"], profile["note"] = result, note_text
            write_ios_test(session)
            return self.json_response(200, {"ok": True})
        session = read_xhttp_test()
        if (not session or session.get("phase") != "active"
                or result not in ("works", "unstable", "fails", "not-tested")
                or len(note_text) > 200):
            return self.json_response(400, {"error": "نتیجهٔ XHTTP نامعتبر است."})
        session["result"], session["note"], session["selected_mode"] = result, note_text, "ios-h2"
        write_xhttp_test(session)
        return self.json_response(200, {"ok": True})

    def save_device_result(self, body):
        numeric = ("bytes", "http_ms", "http_errors", "echoes", "rtt_ms", "close_code", "duration_ms")
        if not (body.get("schema") == 2 and type(body.get("ok")) is bool
                and all(type(body.get(key)) in (int, float) for key in numeric)
                and 0 <= body["bytes"] <= 16 * 1024 * 1024
                and 0 <= body["echoes"] <= 20
                and isinstance(body.get("http_attempts", []), list)
                and len(body.get("http_attempts", [])) <= 4):
            return self.json_response(400, {"error": "نتیجه نامعتبر است."})
        try:
            with WEB_REPORT_LOCK:
                self.server.device_result = web_device_result_write(body)
        except (ValueError, TypeError, OverflowError):
            return self.json_response(400, {"error": "نتیجه نامعتبر است."})
        return self.json_response(200, {"ok": True})

    def do_GET(self):
        if not self.valid_host():
            return self.json_response(404, {"error": "Not found"})
        path = self.path_only()
        if path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(24)
            page = web_dashboard_html() if self.is_panel_host() else safari_test_html()
            body = page.replace("NONCE", nonce).encode()
            self.send_response(200)
            self.headers_common("text/html; charset=utf-8", len(body), nonce=nonce)
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/healthz":
            # Stable machine-readable readiness contract.  Never couple
            # deployment health to translated or redesigned page text.
            value = {"ok": True, "version": VERSION}
            if self.is_device_host():
                value["surface"] = "device"
            return self.json_response(200, value)
        if path.startswith("/assets/"):
            name = path.removeprefix("/assets/")
            if name not in WEB_FONT_ASSETS:
                return self.json_response(404, {"error": "Not found"})
            asset = WEB_ASSET_DIR / name
            if (not asset.is_file() or asset.is_symlink()
                    or hashlib.sha256(asset.read_bytes()).hexdigest() != WEB_FONT_ASSETS[name]):
                return self.json_response(404, {"error": "Font unavailable"})
            return self.binary_response(200, "font/woff2", asset.read_bytes())
        if self.is_device_host():
            if path.startswith("/api/ir-de/"):
                name = path.removeprefix("/api/ir-de/")
                require_udp = name.startswith("udp/")
                if require_udp:
                    name = name.removeprefix("udp/")
                if name in RELAY_FORMATS:
                    body = relay_profile(self.server.state, export=name, require_udp=require_udp)
                    if body:
                        # JSON flow syntax is also valid YAML. Never cache client material.
                        content_type = "application/yaml" if name.endswith(".yaml") else "application/json"
                        return self.binary_response(200, content_type, json.dumps(body, separators=(",", ":")).encode())
                return self.json_response(404, {"error": "Not found"})
            if path == "/api/device-status":
                return self.json_response(200, web_device_status_payload(self.server.state, self.server))
            if path == "/api/payload":
                body = secrets.token_bytes(262144)
                self.send_response(200)
                self.headers_common("application/octet-stream", len(body))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/ws":
                return self.websocket_echo()
            return self.json_response(404, {"error": "Not found"})
        token = self.require_session()
        if not token:
            return
        if path == "/api/status":
            return self.json_response(200, web_status_payload(self.server.state, token, self.server))
        if path == "/ws":
            return self.websocket_echo()
        return self.json_response(404, {"error": "Not found"})

    def websocket_echo(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        if (self.headers.get("Upgrade", "").lower() != "websocket"
                or not re.fullmatch(r"[A-Za-z0-9+/]{20,28}={0,2}", key)):
            return self.json_response(400, {"error": "WebSocket required"})
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        # Allow the browser's 30-second test deadline to expire first.
        self.connection.settimeout(35)
        try:
            while True:
                head = self.rfile.read(2)
                if len(head) != 2:
                    return
                opcode, masked, length = head[0] & 15, head[1] >> 7, head[1] & 127
                if length == 126:
                    length = int.from_bytes(self.rfile.read(2), "big")
                elif length == 127:
                    length = int.from_bytes(self.rfile.read(8), "big")
                if not masked or length > 4096:
                    return
                mask, data = self.rfile.read(4), self.rfile.read(length)
                if len(mask) != 4 or len(data) != length:
                    return
                data = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
                if opcode == 8:
                    self.wfile.write(b"\x88\x02\x03\xe8")
                    self.wfile.flush()
                    return
                if opcode not in (1, 2, 9):
                    continue
                out_opcode = 10 if opcode == 9 else opcode
                prefix = (bytes([0x80 | out_opcode, len(data)]) if len(data) < 126 else
                          bytes([0x80 | out_opcode, 126]) + len(data).to_bytes(2, "big"))
                self.wfile.write(prefix + data)
                self.wfile.flush()
        except (OSError, TimeoutError):
            return

    def do_POST(self):
        if not self.valid_host():
            return self.json_response(404, {"error": "Not found"})
        path = self.path_only()
        if self.is_device_host():
            if (self.headers.get("Origin") != "https://" + fqdn(self.server.state["proxy"])
                    or path not in ("/api/device-result", "/api/ios-result", "/api/xhttp-result")):
                return self.json_response(403, {"error": "درخواست مجاز نیست."})
            try:
                body = self.read_json()
            except (Failure, ValueError, OSError):
                return self.json_response(400, {"error": "درخواست نامعتبر است."})
            if path == "/api/device-result":
                return self.save_device_result(body)
            return self.save_profile_result(path, body)
        if path == "/api/login":
            if self.headers.get("Origin") != "https://" + self.server.state["panel"]:
                return self.json_response(403, {"error": "مبدأ درخواست معتبر نیست."})
            with self.server.login_lock:
                now = time.monotonic()
                self.server.login_failures[:] = [x for x in self.server.login_failures if now - x < 300]
                if len(self.server.login_failures) >= 8:
                    return self.json_response(429, {"error": "تلاش‌های ناموفق زیاد است؛ چند دقیقه صبر کنید."})
                try:
                    body = self.read_json(2048)
                except (Failure, ValueError, OSError):
                    return self.json_response(400, {"error": "درخواست نامعتبر است."})
                username = body.get("username") if isinstance(body.get("username"), str) else ""
                password = body.get("password") if isinstance(body.get("password"), str) else ""
                good = (hmac.compare_digest(username, self.server.state["web_user"])
                        & hmac.compare_digest(password, self.server.state["web_password"]))
                if not good:
                    self.server.login_failures.append(now)
                    return self.json_response(401, {"error": "نام کاربری یا رمز اشتباه است."})
                self.server.login_failures.clear()
            token = web_session_token(self.server.state)
            cookie = (f"sermake_web={token}; Path={web_dashboard_path(self.server.state)}; "
                      f"Max-Age={WEB_SESSION_TTL}; Secure; HttpOnly; SameSite=Strict")
            return self.json_response(200, {"ok": True}, cookie=cookie)
        token = self.require_session(csrf=True)
        if not token:
            return
        if path == "/api/logout":
            cookie = (f"sermake_web=deleted; Path={web_dashboard_path(self.server.state)}; "
                      "Max-Age=0; Secure; HttpOnly; SameSite=Strict")
            return self.json_response(200, {"ok": True}, cookie=cookie)
        try:
            body = self.read_json()
        except (Failure, ValueError, OSError):
            return self.json_response(400, {"error": "درخواست نامعتبر است."})
        if path == "/api/job":
            kind = body.get("kind")
            if kind not in ("server", "xhttp", "xhttp-cleanup", "ios-start", "ios-cleanup",
                            "repair-mobile", "results-reset"):
                return self.json_response(400, {"error": "عملیات نامعتبر است."})
            with self.server.job_lock:
                if self.server.job.get("state") == "running":
                    return self.json_response(409, {"error": "یک عملیات دیگر در حال اجراست."})
                self.server.job = {"state": "running", "progress": 0, "message": "",
                                   "result": None, "error": None, "kind": kind}
            threading.Thread(target=web_run_job, args=(self.server, kind), daemon=True).start()
            return self.json_response(202, {"ok": True})
        if path == "/api/qr":
            try:
                image = web_qr_png(self.server.state, body.get("value"))
            except Failure as exc:
                return self.json_response(400, {"error": str(exc)})
            return self.binary_response(200, "image/png", image)
        if path in ("/api/ios-result", "/api/xhttp-result"):
            return self.save_profile_result(path, body)
        if path == "/api/device-result":
            return self.save_device_result(body)
        return self.json_response(404, {"error": "Not found"})


class SermakeWebServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(45)
        return conn, addr

    def handle_error(self, request, client_address):
        log("SERMAKE web request failed safely.")


def web_daemon():
    s = read_state()
    configure_runtime(s)
    register_secrets(s)
    require(s.get("phase") == "complete" and s.get("web_enabled") and not s.get("cleanup_started"),
            "SERMAKE web dashboard is not configured.")
    socket_path = temporary_npm_socket(WEB_SOCKET, "web dashboard")
    server = SermakeWebServer(str(socket_path), SermakeWebHandler)
    server.state = s
    server.login_failures = []
    server.login_lock = threading.Lock()
    server.job = {"state": "idle", "progress": 0, "message": "", "result": None,
                  "error": None, "kind": None}
    server.job_lock = threading.Lock()
    server.device_result = web_device_result_read()
    os.chmod(socket_path, 0o666)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        socket_path.unlink(missing_ok=True)


def web_service_text():
    return """[Unit]
Description=SERMAKE secure web dashboard
After=docker.service
Requires=docker.service

[Service]
Type=simple
ExecStart=/usr/local/sbin/servermaker --web-daemon
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
"""


def ensure_web_dashboard(s):
    require(s.get("phase") == "complete" and s.get("backend_tls"),
            "Complete end-to-end TLS before enabling the web dashboard.")
    recover_safari_path(s)
    changed = False
    if not s.get("web_path"):
        s["web_path"] = f"/sermake-{secrets.token_hex(8)}/"
        changed = True
    if not s.get("safari_path"):
        s["safari_path"] = f"/sermake-device-{secrets.token_hex(16)}/"
        changed = True
    if not s.get("web_user"):
        s["web_user"] = "sermake-admin"
        changed = True
    if not s.get("web_password"):
        s["web_password"] = secrets.token_urlsafe(18)
        changed = True
    if not s.get("web_session_secret"):
        s["web_session_secret"] = secrets.token_urlsafe(32)
        changed = True
    if not s.get("web_enabled"):
        s["web_enabled"] = True
        changed = True
    if changed:
        save_state(s)
        register_secrets(s)
    ensure_web_assets()
    if not shutil.which("qrencode"):
        try:
            run("apt-get", "update", timeout=120, quiet=True)
            run("apt-get", "install", "-y", "--no-install-recommends", "qrencode", timeout=120, quiet=True)
        except Failure:
            note("QR generator could not be installed; browser copy remains available.", important=True)
    unit = web_service_text()
    require(not WEB_UNIT.is_symlink() and (not WEB_UNIT.exists() or WEB_UNIT.read_text() == unit),
            "Existing SERMAKE web service conflicts.")
    atomic_text(WEB_UNIT, unit, 0o644)
    run("systemctl", "daemon-reload", quiet=True)
    # `enable --now` does not restart an already running daemon.  That left the
    # old Python process (and its embedded HTML/CSS) alive after a SERMAKE
    # update, so the browser kept receiving the previous dashboard and fonts.
    # A deliberate restart is safe here: NPM reconnects to the private Unix
    # socket, while no public listener or client tunnel is changed.
    run("systemctl", "enable", WEB_UNIT.name, quiet=True)
    run("systemctl", "restart", WEB_UNIT.name, quiet=True)
    socket_path = ROOT / "npm/data" / WEB_SOCKET
    def socket_ready():
        require(socket_path.is_socket(), "SERMAKE web socket is not ready.")
        return True
    wait_for("SERMAKE web socket", socket_ready, seconds=30)
    token = npm_auth(s)
    rows = [row for row in npm_call("/nginx/proxy-hosts", token)
            if s["panel"] in row.get("domain_names", [])]
    require(len(rows) == 1, "Could not identify panel proxy for SERMAKE web dashboard.")
    row = rows[0]
    old = upstream_tls_config(s, PANEL_PORT)
    target = panel_proxy_config(s)
    require(row.get("domain_names") == [s["panel"]] and row.get("forward_host") == "xui"
            and row.get("forward_port") == PANEL_PORT and row.get("forward_scheme") == "https"
            and row.get("enabled") and not row.get("locations")
            and row.get("advanced_config") in (old, target),
            "Panel proxy differs from managed settings; refusing web dashboard change.")
    if row.get("advanced_config") != target:
        npm_call(f"/nginx/proxy-hosts/{row['id']}", token, "PUT", {"advanced_config": target})

    # Publish the separate passwordless Safari test only on the managed client
    # hostname.  The 128-bit capability path is the secret; neither the panel
    # login nor any origin port is exposed.  Preserve an active XHTTP route.
    node_rows = [item for item in npm_call("/nginx/proxy-hosts", token)
                 if s["proxy"] in item.get("domain_names", [])]
    require(len(node_rows) == 1, "Could not identify client proxy for the Safari test panel.")
    node = node_rows[0]
    xhttp = read_xhttp_test()
    old_node_base = client_proxy_config(s, include_safari=False)
    new_node_base = client_proxy_config(s)
    if xhttp:
        old_node_targets = (xhttp_proxy_config(s, xhttp, include_safari=False),
                            legacy_xhttp_proxy_config(s, xhttp))
        new_node_target = xhttp_proxy_config(s, xhttp)
    else:
        old_node_targets = (old_node_base,)
        new_node_target = new_node_base
    require(node.get("domain_names") == [s["proxy"]]
            and node.get("forward_host") == "xui"
            and node.get("forward_port") == INBOUND_PORT
            and node.get("forward_scheme") == "https"
            and node.get("allow_websocket_upgrade") and node.get("enabled")
            and node.get("advanced_config") in old_node_targets + (new_node_target,),
            "Client proxy differs from managed settings; refusing Safari test route change.")
    if node.get("advanced_config") != new_node_target:
        npm_call(f"/nginx/proxy-hosts/{node['id']}", token, "PUT",
                 {"advanced_config": new_node_target})
    compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
    host = fqdn(s["panel"])
    def https_ready():
        raw = run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                  "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                  f"https://{host}{web_dashboard_path(s)}healthz", capture=True, quiet=True)
        try:
            health = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise Failure("SERMAKE web dashboard returned invalid health data.") from exc
        require(health == {"ok": True, "version": VERSION},
                "SERMAKE web dashboard version is not ready.")
        return True
    wait_for("SERMAKE web dashboard HTTPS", https_ready, seconds=45)
    device_host = fqdn(s["proxy"])
    def safari_ready():
        raw = run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                  "--noproxy", "*", "--resolve", f"{device_host}:443:127.0.0.1",
                  f"https://{device_host}{safari_test_path(s)}healthz",
                  capture=True, quiet=True)
        try:
            health = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise Failure("SERMAKE Safari test panel returned invalid health data.") from exc
        require(health == {"ok": True, "version": VERSION, "surface": "device"},
                "SERMAKE Safari test panel version is not ready.")
        return True
    wait_for("SERMAKE Safari test panel HTTPS", safari_ready, seconds=45)
    s["web_ready"] = True
    save_state(s)
    write_results(s)


def stop_web_dashboard():
    if WEB_UNIT.exists() or WEB_UNIT.is_symlink():
        require(WEB_UNIT.is_file() and not WEB_UNIT.is_symlink()
                and "ExecStart=/usr/local/sbin/servermaker --web-daemon" in WEB_UNIT.read_text(),
                "Unknown SERMAKE web service.")
        run("systemctl", "disable", "--now", WEB_UNIT.name, quiet=True)
        WEB_UNIT.unlink()
        run("systemctl", "daemon-reload", quiet=True)


def web_dashboard_details(s):
    require(s.get("web_ready"), "SERMAKE web dashboard is not ready.")
    url = f"https://{s['panel']}{web_dashboard_path(s)}"
    banner("SERMAKE web dashboard")
    field("URL", url)
    safari_url = safari_test_url(s)
    if safari_url:
        field("Safari test", safari_url)
    field("Username", s["web_user"])
    field("Password", s["web_password"])
    field("Exposure", "Cloudflare only; private Unix socket origin")
    prepare_qr()
    print_qr(url)
    items = [("SERMAKE web URL", url), ("SERMAKE web username", s["web_user"]),
             ("SERMAKE web password", s["web_password"])]
    if safari_url:
        items.insert(1, ("iPhone Safari test URL", safari_url))
    copy_items_menu(items, back_label="Back", browser_state=s)


def quick_panel_login(s):
    require(s.get("backend_tls") and s["phase"] == "complete" and not PENDING.exists(),
            "Complete managed end-to-end TLS before using one-time login.")
    host = fqdn(s["panel"])
    path = quick_login_path(s)
    socket_path = quick_login_socket()
    key = secrets.token_urlsafe(32)
    REDACTIONS.add(key)
    server = QuickLoginServer(str(socket_path), QuickLoginHandler)
    server.panel, server.state = host, s
    server.key_digest = hashlib.sha256(key.encode("ascii")).digest()
    server.deadline, server.consumed, server.succeeded = 0, False, False
    server.finished = threading.Event()
    # Only NPM needs access: host-side parent/ROOT are root-only; no TCP port.
    os.chmod(socket_path, 0o666)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    token = route = None
    base, temporary = panel_proxy_config(s), quick_login_config(s)
    try:
        with stage(1, 1, "Preparing one-time HTTPS sign-in"):
            token = npm_auth(s)
            route = quick_login_proxy(s, token)
            change_quick_login_proxy(route, token, base, temporary)
            compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
            verify_panel(s, host)
            # Test the actual HTTPS route and the private Unix socket before
            # showing a credential-bearing fragment to the operator.
            response = run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                           "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                           f"https://{host}{path}", capture=True, quiet=True)
            require("One-time panel sign-in" in response, "One-time login route failed its HTTPS check.")
        server.deadline = time.monotonic() + QUICK_LOGIN_TTL
        link = f"https://{host}{path}#{key}"
        print("\n  " + style("One-time panel login", "green"))
        print("  " + link)
        copy_items_menu([("one-time panel login link", link)], back_label="Start waiting")
        print(f"  Open within {QUICK_LOGIN_TTL} seconds. This link is private; Ctrl+C cancels.")
        with interactive_prompt():
            while not server.finished.wait(0.25):
                if not server.consumed and time.monotonic() >= server.deadline:
                    break
        if server.finished.is_set():
            note("Browser sign-in completed." if server.succeeded else "Native login failed; use normal panel sign-in.", important=True)
        else:
            note("One-time link expired.")
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()
        socket_path.unlink(missing_ok=True)
        if route is not None:
            try:
                change_quick_login_proxy(route, token, temporary, base)
                compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
                verify_panel(s, host)
            except (Failure, OSError):
                note("Temporary login route could not be removed. Its private socket is closed; normal panel login remains the intended fallback.", important=True)

def primary_cert(s, token):
    certs = [x for x in npm_call("/nginx/certificates", token)
             if x.get("provider") == "letsencrypt" and set(x.get("domain_names", [])) == {s["panel"],s["proxy"]}]
    require(len(certs) == 1 and isinstance(certs[0].get("id"), int) and certs[0]["id"] > 0,
            "Primary NPM certificate not uniquely identified.")
    return certs[0]["id"]

def certificate_bundle(s, cert_id):
    require(type(cert_id) is int and cert_id > 0, "Invalid certificate ID.")
    base = ROOT / "npm/letsencrypt"
    archive = (base / "archive" / f"npm-{cert_id}").resolve(strict=True)
    require(archive.is_relative_to(base.resolve()), "Certificate path escapes managed NPM directory.")
    pem = {}
    for name in ("fullchain.pem", "privkey.pem"):
        path = (base / "live" / f"npm-{cert_id}" / name).resolve(strict=True)
        require(path.is_relative_to(archive) and path.is_file(), "Certificate points outside its managed archive.")
        pem[name] = path.read_text()
    dest = ROOT / "xui/cert/sermake"
    private_directory(dest)
    digest = hashlib.sha256((pem["fullchain.pem"] + pem["privkey.pem"]).encode()).hexdigest()[:20]
    version = dest / digest
    private_directory(version)
    for name, value in pem.items():
        target = version / name
        require(not target.is_symlink(), "Unsafe certificate file.")
        if not target.is_file() or target.read_text() != value:
            atomic_text(target, value, 0o600)
        else:
            target.chmod(0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(version / "fullchain.pem"), str(version / "privkey.pem"))
    for name in (s["panel"], s["proxy"]):
        run("openssl", "x509", "-in", version / "fullchain.pem", "-noout", "-checkhost", fqdn(name), quiet=True)
    run("openssl", "x509", "-in", version / "fullchain.pem", "-noout", "-checkend", "86400", quiet=True)
    return dest, digest

def activate_cert(dest, digest):
    current = dest / "current"
    require(not current.exists() or current.is_symlink(), "Managed certificate pointer is not a symlink.")
    require(re.fullmatch(r"[a-f0-9]{20}", digest), "Invalid certificate version.")
    tmp = dest / (".current-" + secrets.token_hex(4))
    tmp.symlink_to(digest)
    os.replace(tmp, current)

def tls_timer():
    service = ("[Unit]\nDescription=SERMAKE renew 3x-ui TLS certificate\nAfter=docker.service\n"
               "[Service]\nType=oneshot\nExecStart=/usr/local/sbin/servermaker --sync-tls\n")
    timer = ("[Unit]\nDescription=SERMAKE certificate synchronization\n"
             "[Timer]\nOnBootSec=5min\nOnUnitActiveSec=1h\nPersistent=true\n"
             "[Install]\nWantedBy=timers.target\n")
    for path, body in ((CERT_SERVICE, service), (CERT_TIMER, timer)):
        require(not path.is_symlink() and (not path.exists() or path.read_text() == body),
                "Existing certificate service conflicts.")
        atomic_text(path, body, 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", CERT_TIMER.name)

def stop_tls_timer():
    if CERT_TIMER.exists():
        require(CERT_TIMER.is_file() and not CERT_TIMER.is_symlink() and
                "SERMAKE certificate synchronization" in CERT_TIMER.read_text(), "Unknown certificate timer.")
        run("systemctl", "disable", "--now", CERT_TIMER.name)
        CERT_TIMER.unlink()
    if CERT_SERVICE.exists():
        require(CERT_SERVICE.is_file() and not CERT_SERVICE.is_symlink() and
                "ExecStart=/usr/local/sbin/servermaker --sync-tls" in CERT_SERVICE.read_text(), "Unknown certificate service.")
        CERT_SERVICE.unlink()
    run("systemctl", "daemon-reload")

def sync_backend_cert(s):
    if not s.get("backend_tls") or s.get("cleanup_started"):
        return
    cid = s.get("backend_cert_id")
    if not cid:
        cid = primary_cert(s, npm_auth(s))
        s["backend_cert_id"] = cid
        save_state(s)
    dest, digest = certificate_bundle(s, cid)
    current = dest / "current"
    old = os.readlink(current) if current.is_symlink() else None
    if old == digest:
        # A previous interrupted synchronization may have swapped the pointer but
        # not restarted the panel. Compare its live leaf certificate to the disk.
        try:
            expected = ssl.PEM_cert_to_DER_cert((dest / digest / "fullchain.pem").read_text().split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----")
            with socket.create_connection(("127.0.0.1", PANEL_PORT), timeout=5) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=s["panel"]) as sock:
                    if sock.getpeercert(binary_form=True) == expected:
                        return
        except (OSError, ValueError):
            pass
    activate_cert(dest, digest)
    try:
        compose("restart", "xui")
        wait_for("renewed TLS certificate", lambda: verify_origin(s), seconds=75)
    except (Failure, OSError, KeyboardInterrupt):
        if old:
            activate_cert(dest, old)
            compose("restart", "xui")
        raise
    note("3x-ui certificate synchronized.")

def tls_pairs(s):
    pairs = [(s["panel"], PANEL_PORT), (s["proxy"], INBOUND_PORT)]
    for domain in s.get("domains", []):
        require(domain.get("phase") == "complete", "Complete pending domain setup before enabling backend TLS.")
        pairs.extend(domain_targets(domain))
    return pairs

def tls_snapshot_paths():
    return ["xui/db", "npm/data/database.sqlite", "npm/data/nginx"] + [
        name for name in ("npm/data/database.sqlite-wal", "npm/data/database.sqlite-shm")
        if (ROOT / name).exists()]

def recover_tls_transaction(s):
    folder = ROOT / ".tls-migration"
    if not folder.exists():
        return
    require(not folder.is_symlink() and folder.is_dir() and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o077, "Unsafe TLS recovery directory.")
    manifest = folder / "manifest.json"
    if not manifest.exists():
        # No mutations were allowed before the manifest was written.
        compose("start")
        shutil.rmtree(folder)
        return
    if (folder / "committed").exists():
        shutil.rmtree(folder)
        return
    names = json.loads(manifest.read_text())
    require(isinstance(names, list) and {"xui/db","npm/data/database.sqlite","npm/data/nginx"}.issubset(names)
            and all(name in {"xui/db","npm/data/database.sqlite","npm/data/nginx","npm/data/database.sqlite-wal","npm/data/database.sqlite-shm"} for name in names),
            "TLS recovery manifest is invalid.")
    require(all((folder / name).exists() and not (folder / name).is_symlink() for name in names),
            "TLS recovery snapshot is incomplete; no data was removed.")
    compose("stop")
    for name in {"xui/db","npm/data/database.sqlite","npm/data/nginx","npm/data/database.sqlite-wal","npm/data/database.sqlite-shm"}:
        target = ROOT / name
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        else:
            target.unlink(missing_ok=True)
        if name in names:
            source = folder / name
            run("cp", "-a", "--", source, target)
    s.pop("backend_tls", None)
    s.pop("backend_cert_id", None)
    save_state(s)
    compose("start")
    wait_for("restored origin", lambda: verify_origin(s), seconds=90)
    shutil.rmtree(folder)

def enable_backend_tls(s):
    recover_tls_transaction(s)
    if s.get("backend_tls"):
        sync_backend_cert(s)
        verify_origin(s)
        tls_timer()
        return
    pairs = tls_pairs(s)
    token = npm_auth(s)
    cid = primary_cert(s, token)
    dest, digest = certificate_bundle(s, cid)
    hosts = npm_call("/nginx/proxy-hosts", token)
    selected = []
    for name, port in pairs:
        matches = [r for r in hosts if name in r.get("domain_names", [])]
        require(len(matches) == 1, f"Managed proxy host not uniquely identified: {name}")
        row = matches[0]
        require(row.get("domain_names") == [name] and row.get("forward_scheme") == "http" and
                row.get("forward_host") == "xui" and row.get("forward_port") == port and
                not row.get("advanced_config") and row.get("enabled") and not row.get("locations"),
                f"Existing proxy configuration differs: {name}")
        selected.append((row["id"], port))
    folder = ROOT / ".tls-migration"
    private_directory(folder)
    compose("stop")
    try:
        names = tls_snapshot_paths()
        for name in names:
            source, target = ROOT / name, folder / name
            require(source.exists() and not source.is_symlink(), "TLS migration snapshot source missing or unsafe.")
            target.parent.mkdir(parents=True, exist_ok=True)
            run("cp", "-a", "--", source, target)
        atomic_text(folder / "manifest.json", json.dumps(names))
    finally:
        compose("start")
    marker = npm_diag_start("proxy")
    try:
        wait_for("NPM API after maintenance restart", npm_ready, seconds=120)
        token = npm_auth(s)
        activate_cert(dest, digest)
        call, csrf = xui_session(s)
        prefix = "/panel/api"
        rows = [r for r in call(prefix + "/inbounds/list") if r.get("port") == INBOUND_PORT]
        require(len(rows) == 1, "Managed inbound must be unique.")
        inbound = dict(rows[0])
        validate_xui_inbound(s, inbound)
        transport = xui_json_object(inbound["streamSettings"], "streamSettings")
        require(transport.get("security") == "none", "Unexpected inbound security configuration.")
        transport["security"] = "tls"
        transport["tlsSettings"] = {"serverName": s["proxy"], "minVersion":"1.2",
            "alpn":["http/1.1"], "certificates":[{"certificateFile": CERT_MOUNT+"/fullchain.pem",
                                                "keyFile":CERT_MOUNT+"/privkey.pem"}]}
        inbound["streamSettings"] = json.dumps(transport)
        for key in ("settings", "sniffing"):
            if not isinstance(inbound.get(key), str):
                inbound[key] = json.dumps(inbound.get(key) or {})
        call(prefix + f"/inbounds/update/{inbound['id']}", "POST", inbound, csrf)
        call("/logout", "POST", {}, csrf)
        compose("exec", "-T", "xui", "/app/x-ui", "cert", "-webCert", CERT_MOUNT+"/fullchain.pem",
                "-webCertKey", CERT_MOUNT+"/privkey.pem", quiet=True)
        compose("restart", "xui")
        # These are admin-owned exact single-domain proxies; do not overwrite custom locations.
        for host_id, port in selected:
            update_npm_tls(s, host_id, port, token)
        compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
        s["backend_tls"] = True
        s["backend_cert_id"] = cid
        wait_for("end-to-end HTTPS and WebSocket", lambda: verify_origin(s), seconds=90)
        # Verify the running panel itself presents a trusted certificate on its private port.
        call, csrf = xui_session(s)
        inbound = next(r for r in call(prefix + "/inbounds/list") if r.get("port") == INBOUND_PORT)
        require(xui_json_object(inbound["streamSettings"], "streamSettings").get("security") == "tls",
                "3x-ui inbound TLS is not enabled.")
        call("/logout", "POST", {}, csrf)
        save_state(s)
        atomic_text(folder / "committed", "yes")
    except (Failure, OSError, ValueError, KeyboardInterrupt, StopIteration) as exc:
        reason = npm_diag("proxy", marker, exc) if isinstance(exc, Failure) else type(exc).__name__
        try:
            recover_tls_transaction(s)
        except (Failure, OSError) as rollback:
            log("TLS recovery error: " + str(rollback))
            raise Failure("Backend TLS migration and recovery failed.", detail=reason,
                          recovery="Snapshot retained in /opt/servermaker/.tls-migration; rerun the installer to recover.") from None
        raise Failure("Backend TLS migration failed.", detail=reason,
                      recovery="Previous application configuration and existing certificate restored; resume without resetting.") from None
    shutil.rmtree(folder)
    tls_timer()

def setup_npm(s, cf_token):
    ensure_npm_hosts(s, cf_token, [(s["panel"], PANEL_PORT), (s["proxy"], INBOUND_PORT)])
    s["phase"] = "proxy-configured"
    save_state(s)


def verify_panel(s, hostname):
    # Force the connection to the local NPM, preserving real TLS SNI and hostname validation.
    run("curl", "--fail", "--silent", "--show-error", "--max-time", "20",
        "--noproxy", "*", "--resolve", f'{hostname}:443:127.0.0.1',
        f'https://{hostname}{s["panel_path"]}', "-o", "/dev/null", quiet=True)


def verify_ws(s, hostname, *, address="127.0.0.1", data=False):
    # Test the RFC 6455 handshake and validate the TLS peer even on loopback.
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    try:
        with socket.create_connection((address, 443), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as sock:
                key = base64.b64encode(secrets.token_bytes(16)).decode()
                msg = (f'GET {s["ws_path"]} HTTP/1.1\r\nHost: {hostname}\r\n'
                       f'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                       f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n')
                sock.sendall(msg.encode("ascii"))
                with sock.makefile("rb") as stream:
                    status = stream.readline(4096)
                    require(status.startswith(b"HTTP/1.1 101 "), "TLS WebSocket upgrade failed (HTTP " + (status.split()[1].decode("ascii", errors="replace") if len(status.split()) > 1 and status.split()[1].isdigit() else "unknown") + ").")
                    headers = {}
                    for _ in range(100):
                        line = stream.readline(4096)
                        if line == b"\r\n":
                            break
                        name, sep, value = line.partition(b":")
                        require(sep and len(line) < 4096, "Invalid WebSocket handshake response.")
                        headers[name.lower()] = value.strip()
                    else:
                        raise Failure("Too many WebSocket response headers.")
                    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
                    require(headers.get(b"sec-websocket-accept") == accept, "WebSocket accept key mismatch.")
                    if data:
                        return probe_vless_data(sock, stream, s["client_uuid"])
    except OSError as e:
        raise Failure(f"TLS/WebSocket test failed: {type(e).__name__}") from None


def edge_addresses(name, ranges):
    """Never attempt an external connection to a non-Cloudflare address."""
    networks = [ipaddress.ip_network(x) for addresses in ranges.values() for x in addresses]
    try:
        answers = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(fqdn(name), 443, type=socket.SOCK_STREAM)}
    except OSError:
        raise Failure(f"Public DNS lookup failed: {name}") from None
    require(answers and all(any(ip in network for network in networks) for ip in answers),
            f"Public DNS for {name} has a non-Cloudflare address; no direct connection attempted.")
    return sorted(answers, key=lambda x: (x.version, int(x)))


def websocket_binary_frame(payload, opcode=2):
    mask = secrets.token_bytes(4)
    require(len(payload) < 126, "Diagnostic frame too large.")
    return bytes([0x80 | opcode, 0x80 | len(payload)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(payload))


def exact_read(stream, size):
    result = stream.read(size)
    require(len(result) == size, "Remote connection closed during diagnostic data transfer.")
    return result


def probe_vless_data(sock, stream, client):
    # Authenticated TCP request through the managed VLESS/WS inbound to a public
    # HTTP test endpoint. Never send panel credentials or test directly to origin.
    dest = b"example.com"
    header = b"\x00" + uuid.UUID(client).bytes + b"\x00\x01\x00\x50\x02" + bytes([len(dest)]) + dest
    sock.sendall(websocket_binary_frame(header + b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
    data = b""
    for _ in range(32):
        head = exact_read(stream, 2)
        size = head[1] & 127
        require(not head[1] & 128, "Unexpected masked server WebSocket frame.")
        if size in (126, 127):
            size = int.from_bytes(exact_read(stream, 2 if size == 126 else 8), "big")
        require(size <= 1024 * 1024, "Oversize diagnostic response.")
        payload = exact_read(stream, size)
        opcode = head[0] & 15
        if opcode == 9:
            sock.sendall(websocket_binary_frame(payload, opcode=10))
            continue
        require(opcode != 8, "WebSocket closed before VLESS returned application data.")
        if opcode not in (0, 2):
            continue
        data += payload
        if len(data) >= 2:
            require(data[0] == 0, "Invalid VLESS response version.")
            app = data[2 + data[1]:]
            if app.startswith(b"HTTP/1.") and b"\r\n" in app:
                return app.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        require(len(data) <= 65536, "Unexpected VLESS application response.")
    raise Failure("VLESS data response did not contain an HTTP status line.")


def edge_test(s, hostname, *, data=False):
    ranges = cf_networks(json.loads(read_private_text(origin_ranges_file())))
    addresses = edge_addresses(hostname, ranges)
    # The origin listens only on IPv4, but Cloudflare can serve IPv6 clients as well.
    # A server lacking IPv6 egress cannot establish an IPv6 test; do not mark it verified.
    errors = []
    for address in [next((x for x in addresses if x.version == 4), None), next((x for x in addresses if x.version == 6), None)]:
        if address is None:
            continue
        try:
            result = verify_ws(s, hostname, address=str(address), data=data)
            note(f"Cloudflare IPv{address.version}: {'VLESS data ' + result if data else 'WS 101'} verified ({hostname}).")
        except Failure as exc:
            errors.append((address.version, str(exc)))
            note(f"Cloudflare IPv{address.version}: {str(exc)}", important=True)
    require(len(errors) < len({x.version for x in addresses}), f"Cloudflare WebSocket test failed for {hostname}; inspect edge and origin logs.")
    return errors


def verify_public(s, *, data=False):
    for domain in [s] + [d for d in s.get("domains", []) if d.get("phase") == "complete"]:
        ranges = cf_networks(json.loads(read_private_text(origin_ranges_file())))
        if domain.get("panel"):
            # Pin the tested address to an official Cloudflare edge; no origin fallback.
            addrs = edge_addresses(domain["panel"], ranges)
            selected = next((x for x in addrs if x.version == 4), addrs[0])
            ip = str(selected) if selected.version == 4 else f"[{selected}]"
            run("curl", "--fail", "--silent", "--show-error", "--max-time", "20", "--noproxy", "*",
                "--resolve", f"{domain['panel']}:443:{ip}", f"https://{domain['panel']}{s['panel_path']}", "-o", "/dev/null", quiet=True)
        if domain.get("proxy"):
            edge_test(s, domain["proxy"], data=data)



IPHONE_PROBE_TTL = 600
IPHONE_PROBE_SOCKET = ".sermake-iphone-probe.sock"


def iphone_probe_config(s, public_path):
    require(re.fullmatch(r"/sermake-ios-[a-f0-9]{24}/", public_path),
            "Invalid iPhone probe path.")
    return client_proxy_config(s) + f"""

# Temporary SERMAKE physical-iPhone probe
location = {public_path} {{
    access_log off;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_cache off;
    proxy_read_timeout 90s;
    proxy_send_timeout 90s;
    proxy_pass http://unix:/data/{IPHONE_PROBE_SOCKET}:/probe;
}}"""


def managed_iphone_probe_config(s, value):
    """Return true only for the exact generated probe block, including its random path."""
    if not isinstance(value, str):
        return False
    match = re.search(r"\nlocation = (/sermake-ios-[a-f0-9]{24}/) \{\n", value)
    return bool(match and value == iphone_probe_config(s, match.group(1)))


def iphone_probe_proxy(s, token, temporary):
    host = fqdn(s["proxy"])
    rows = [r for r in npm_call("/nginx/proxy-hosts", token)
            if host in r.get("domain_names", [])]
    require(len(rows) == 1, "Could not uniquely identify the managed client proxy.")
    row = rows[0]
    base = client_proxy_config(s)
    current = row.get("advanced_config")
    require(type(row.get("id")) is int and row["id"] > 0
            and row.get("domain_names") == [host]
            and row.get("forward_host") == "xui"
            and row.get("forward_port") == INBOUND_PORT
            and row.get("forward_scheme") == "https"
            and row.get("allow_websocket_upgrade")
            and row.get("enabled")
            and (current in (base, temporary) or managed_iphone_probe_config(s, current)),
            "Physical-iPhone probe requires the unmodified managed client proxy.")
    return f"/nginx/proxy-hosts/{row['id']}", base, current


class IPhoneProbeHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def address_string(self):
        return "cloudflare-proxy"

    def headers_common(self, content_type, length):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    def valid(self):
        return self.headers.get("Host") == self.server.host and time.monotonic() < self.server.deadline

    def do_GET(self):
        if not self.valid():
            self.send_error(404)
            return
        target = urllib.parse.urlsplit(self.path)
        if target.path != "/probe":
            self.send_error(404)
            return
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket()
        query = urllib.parse.parse_qs(target.query)
        if query.get("payload") == ["1"]:
            body = self.server.payload
            self.send_response(200)
            self.headers_common("application/octet-stream", len(body))
            self.end_headers()
            self.wfile.write(body)
            return
        nonce = secrets.token_urlsafe(24)
        html = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>SERMAKE iPhone test</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#e5edf7;font:16px system-ui}
main{width:min(440px,calc(100% - 40px));padding:28px;border:1px solid #334155;border-radius:20px;background:#172337}
h1{font-size:24px}p{color:#b8c5d6;line-height:1.55}.ok{color:#6ee7b7}.bad{color:#fca5a5}
progress{width:100%;height:14px}</style>
<main><strong>SERMAKE</strong><h1>Physical iPhone network test</h1>
<p id="status">Starting through Cloudflare…</p><progress id="bar" max="24" value="0"></progress>
<p id="detail">Keep Safari open for about 30 seconds.</p></main>
<script nonce="NONCE">
const statusEl=document.getElementById('status'),detail=document.getElementById('detail'),bar=document.getElementById('bar');
const result={schema:1,ua:navigator.userAgent,started:Date.now(),http:[],httpErrors:[],ws:[],wsClose:null,wsError:null};
statusEl.textContent='Connected to SERMAKE through Cloudflare';
statusEl.className='ok';detail.textContent='Testing HTTPS payload…';
async function run(){
 for(let i=0;i<4;i++){try{const t=performance.now(),r=await fetch(location.pathname+'?payload=1&n='+Math.random(),{cache:'no-store'});
   if(!r.ok)throw Error('HTTP '+r.status);const data=await r.arrayBuffer();result.http.push({ms:Math.round(performance.now()-t),bytes:data.byteLength});}
   catch(e){result.httpErrors.push(String(e&&e.message||e));}bar.value++;}
 detail.textContent='Testing WebSocket stability for 20 seconds…';
 try{await new Promise((resolve,reject)=>{const ws=new WebSocket('wss://'+location.host+location.pathname);
   let sent=0,pending=new Map(),timer,settled=false;
   const done=error=>{if(settled)return;settled=true;clearInterval(timer);error?reject(error):resolve();};
   ws.onopen=()=>{statusEl.textContent='WebSocket connected through Cloudflare';timer=setInterval(()=>{if(sent>=20){clearInterval(timer);setTimeout(()=>ws.close(1000,'complete'),500);return}
    const value=String(Date.now())+'-'+sent++;pending.set(value,performance.now());ws.send(value);bar.value=4+sent;},1000)};
   ws.onmessage=e=>{const start=pending.get(String(e.data));if(start!==undefined){result.ws.push(Math.round(performance.now()-start));pending.delete(String(e.data));}};
   ws.onerror=()=>{try{ws.close();}catch(e){}done(Error('WebSocket failed'));};
   ws.onclose=e=>{result.wsClose={code:e.code,clean:e.wasClean,count:result.ws.length};done();};});}
 catch(e){result.wsError=String(e&&e.message||e);}
 result.finished=Date.now();
 for(let attempt=0;attempt<5;attempt++){try{const report=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json'},cache:'no-store',body:JSON.stringify(result)});
   if(report.ok)break;}catch(e){}await new Promise(resolve=>setTimeout(resolve,500));}
 const good=result.ws.length>=18&&result.wsClose&&result.wsClose.code===1000;
 statusEl.textContent=good?'WebSocket test completed successfully':'WebSocket test found an unstable connection';
 statusEl.className=good?'ok':'bad';detail.textContent='Return to the server terminal for the detailed result.';bar.value=24;
}
run();
</script></html>""".replace("NONCE", nonce)
        if self.headers.get("CF-Ray"):
            self.server.connected.set()
        body = html.encode()
        self.send_response(200)
        self.headers_common("text/html; charset=utf-8", len(body))
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                         "connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not re.fullmatch(r"[A-Za-z0-9+/]{20,28}={0,2}", key):
            self.send_error(400)
            return
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.connection.settimeout(8)
        try:
            while True:
                head = self.rfile.read(2)
                if len(head) != 2:
                    return
                opcode, masked, length = head[0] & 15, head[1] >> 7, head[1] & 127
                if length == 126:
                    length = int.from_bytes(self.rfile.read(2), "big")
                elif length == 127:
                    length = int.from_bytes(self.rfile.read(8), "big")
                if not masked or length > 4096:
                    return
                mask = self.rfile.read(4)
                data = self.rfile.read(length)
                if len(mask) != 4 or len(data) != length:
                    return
                data = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
                if opcode == 8:
                    self.wfile.write(b"\x88\x02\x03\xe8")
                    self.wfile.flush()
                    return
                if opcode == 9:
                    out = bytes([0x8A, len(data)]) + data
                elif opcode in (1, 2):
                    out = bytes([0x80 | opcode, len(data)]) + data
                else:
                    continue
                self.wfile.write(out)
                self.wfile.flush()
        except (OSError, TimeoutError):
            return

    def do_POST(self):
        if (not self.valid() or urllib.parse.urlsplit(self.path).path != "/probe"
                or self.headers.get("Origin") != "https://" + self.server.host
                or self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json"):
            self.send_error(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            require(1 <= length <= 16384, "Invalid probe result size.")
            result = json.loads(self.rfile.read(length))
            require(isinstance(result, dict) and result.get("schema") == 1
                    and isinstance(result.get("http"), list)
                    and isinstance(result.get("ws"), list), "Invalid probe result.")
            self.server.result = result
            self.server.finished.set()
            body = b"Recorded."
            self.send_response(200)
            self.headers_common("text/plain; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)
        except (Failure, ValueError, OSError):
            self.send_error(400)


class IPhoneProbeServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(45)
        return conn, addr

    def handle_error(self, request, client_address):
        log("Temporary iPhone probe request did not complete.")


def physical_iphone_probe(s):
    require(s.get("backend_tls") and s["phase"] == "complete"
            and origin_guard_status() and not PENDING.exists(),
            "Apply origin protection and complete TLS before the physical-iPhone test.")
    host = fqdn(s["proxy"])
    public_path = f"/sermake-ios-{secrets.token_hex(12)}/"
    socket_path = ROOT / "npm/data" / IPHONE_PROBE_SOCKET
    require(socket_path.parent.is_dir() and not socket_path.parent.is_symlink(),
            "Managed NPM data directory is unsafe or missing.")
    if socket_path.exists() or socket_path.is_symlink():
        info = socket_path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(),
                "Unexpected file at the temporary iPhone probe socket path.")
        socket_path.unlink()
    server = IPhoneProbeServer(str(socket_path), IPhoneProbeHandler)
    server.host = host
    server.deadline = time.monotonic() + IPHONE_PROBE_TTL
    server.finished = threading.Event()
    server.connected = threading.Event()
    server.result = None
    server.payload = secrets.token_bytes(65536)
    os.chmod(socket_path, 0o666)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    token = route = base = temporary = None
    try:
        temporary = iphone_probe_config(s, public_path)
        with stage(1, 1, "Publishing temporary Cloudflare-only iPhone probe"):
            token = npm_auth(s)
            route, base, current = iphone_probe_proxy(s, token, temporary)
            if current != base:
                note("Removing a stale SERMAKE iPhone probe route from NPM.")
                change_quick_login_proxy(route, token, current, base)
            change_quick_login_proxy(route, token, base, temporary)
            compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
            response = run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                           "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                           f"https://{host}{public_path}", capture=True, quiet=True)
            require("Physical iPhone network test" in response,
                    "Temporary iPhone probe failed its local HTTPS check.")
        link = f"https://{host}{public_path}"
        banner("Physical iPhone test")
        print("  Scan this QR with the iPhone Camera and keep Safari open.")
        print("  No ChatGPT login, panel password or origin IP is used.\n")
        print("  " + link)
        prepare_qr()
        print_qr(link)
        copy_items_menu([("physical iPhone test link", link)], back_label="Start test", browser_state=s)
        server.deadline = time.monotonic() + IPHONE_PROBE_TTL
        announced = False
        with interactive_prompt():
            while not server.finished.wait(0.25):
                if server.connected.is_set() and not announced:
                    note("iPhone reached SERMAKE through Cloudflare; running HTTPS and WebSocket tests.")
                    announced = True
                if time.monotonic() >= server.deadline:
                    break
        result = server.result
        if not result:
            note("Physical-iPhone test expired or did not return a result.", important=True)
            return
        http_rows = result.get("http", [])
        ws_rows = [x for x in result.get("ws", []) if type(x) is int and 0 <= x <= 60000]
        close = result.get("wsClose") if isinstance(result.get("wsClose"), dict) else {}
        total = sum(x.get("bytes", 0) for x in http_rows if isinstance(x, dict))
        duration = sum(x.get("ms", 0) for x in http_rows if isinstance(x, dict))
        field("Device", "iPhone/iOS" if re.search(r"iPhone|iPad", str(result.get("ua", ""))) else "Other browser")
        field("Cloudflare page", "Connected" if server.connected.is_set() else "Not observed")
        field("HTTPS payload", f"{total} bytes in {duration} ms · errors {len(result.get('httpErrors', []))}")
        field("WebSocket echoes", f"{len(ws_rows)}/20")
        field("WebSocket RTT", f"{round(sum(ws_rows)/len(ws_rows))} ms average" if ws_rows else "No replies")
        field("Close", f"{close.get('code', '-')} · clean={close.get('clean', False)}")
        if len(ws_rows) >= 18 and close.get("code") == 1000:
            note("Physical iPhone → Cloudflare → NPM WebSocket path is stable.")
            note("If SNI Tunnel still stalls, the remaining fault is inside its VLESS/TUN handling, not the server edge.", important=True)
        else:
            note("Physical iPhone browser reproduced a WebSocket failure: " + str(result.get("wsError") or close), important=True)
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()
        socket_path.unlink(missing_ok=True)
        if route is not None:
            try:
                change_quick_login_proxy(route, token, temporary, base)
                compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
                verify_origin(s)
            except (Failure, OSError):
                note("Temporary probe route could not be removed; its private socket is closed.", important=True)


def mobile_diagnostics(s):
    banner("Cloudflare / mobile diagnostics")
    field("Origin guard", "Installed" if origin_guard_status() else "Missing or unverified")
    failure = None
    try:
        verify_origin(s)
        note("Local TLS and WebSocket upgrade passed.")
        verify_public(s, data=True)
    except (Failure, OSError, ValueError) as exc:
        failure = exc
        note("Connection diagnostic failed: " + str(exc), important=True)
    instagram = instagram_exit_check(relay_profile(s))
    if instagram:
        field(instagram["name"], instagram["detail"])
    note("This is a server-side protocol/data test; an actual iPhone/Android network test is still required.")
    # Print only status summaries, not client identifiers, URLs, or IP addresses.
    for path in sorted((ROOT / "npm/data/logs").glob("proxy-host-*_access.log")):
        try:
            with path.open("rb") as f:
                f.seek(max(0, path.stat().st_size - 65536))
                lines = f.read().decode(errors="replace").splitlines()
            statuses = {}
            for line in lines:
                match = re.search(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) [^"]*"\s+(\d{3})\b', line)
                if not match:
                    # NPM custom format: [date] - upstream_status status - method ...
                    match = re.search(r"^\[[^]]+\]\s+-\s+(?:\d{3}|-)\s+(\d{3})\s+-", line)
                if match:
                    statuses[match[1]] = statuses.get(match[1], 0) + 1
            print(f"  {path.name}: {json.dumps(statuses, sort_keys=True)}")
        except OSError:
            continue
    for path in sorted((ROOT / "npm/data/logs").glob("proxy-host-*_error.log")):
        try:
            with path.open("rb") as f:
                f.seek(max(0, path.stat().st_size - 65536))
                content = f.read().decode(errors="replace").lower()
            counts = {word: content.count(word) for word in ("upstream timed out", "connection refused", "prematurely closed", "certificate verify failed", "connection reset by peer")}
            print(f"  {path.name}: {json.dumps(counts)}")
        except OSError:
            continue
    if failure:
        raise Failure("Mobile connection test incomplete; see the status summaries above.")




XHTTP_TEST_PORT = 10001


def xhttp_test_file():
    return ROOT / "xhttp-compatibility.json"


def read_xhttp_test():
    path = xhttp_test_file()
    if not path.exists():
        return None
    data = json.loads(read_private_text(path, 65536))
    require(isinstance(data, dict) and data.get("schema") in (1, 2)
            and data.get("phase") in ("preparing", "active")
            and type(data.get("port")) is int
            and re.fullmatch(r"/sermake-xhttp-[a-f0-9]{12}/", str(data.get("path", "")))
            and re.fullmatch(r"[0-9a-f-]{36}", str(data.get("client_id", ""))),
            "XHTTP test state is invalid.")
    if data.get("schema") == 1:
        legacy = data.get("selected_mode")
        data["schema"] = 2
        data["selected_mode"] = {
            "auto": "ios-h2", "packet-up": "ios-h2", "stream-up": "stream-h2",
        }.get(legacy, "ios-h2")
        data.pop("synthetic_verified", None)
        write_xhttp_test(data)
    return data


def write_xhttp_test(data):
    atomic_text(xhttp_test_file(), json.dumps(data, indent=2) + "\n")


def legacy_xhttp_proxy_config(s, session):
    path = session["path"]
    port = session["port"]
    require(re.fullmatch(r"/sermake-xhttp-[a-f0-9]{12}/", path)
            and 10001 <= port <= 65535, "Invalid managed XHTTP route.")
    return upstream_tls_config(s, INBOUND_PORT) + f"""

# Temporary SERMAKE XHTTP compatibility route
location ^~ {path} {{
    proxy_pass https://xui:{port};
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_cache off;
    proxy_connect_timeout 30s;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_socket_keepalive on;
    proxy_ssl_server_name on;
    proxy_ssl_name {fqdn(s["proxy"])};
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
}}"""


def xhttp_proxy_config(s, session, *, include_safari=True):
    path = session["path"]
    port = session["port"]
    require(re.fullmatch(r"/sermake-xhttp-[a-f0-9]{12}/", path)
            and 10001 <= port <= 65535, "Invalid managed XHTTP route.")
    return client_proxy_config(s, include_safari=include_safari) + f"""

# Temporary SERMAKE XHTTP compatibility route (HTTP/2 end-to-end)
location ^~ {path} {{
    client_max_body_size 0;
    grpc_pass grpcs://xui:{port};
    grpc_set_header Host $host;
    grpc_set_header X-Forwarded-Proto https;
    grpc_read_timeout 3600s;
    grpc_send_timeout 3600s;
    grpc_socket_keepalive on;
    grpc_ssl_server_name on;
    grpc_ssl_name {fqdn(s["proxy"])};
    grpc_ssl_verify on;
    grpc_ssl_verify_depth 3;
    grpc_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
}}"""


def managed_xhttp_proxy_config(s, value):
    """Recognize an exact SERMAKE XHTTP route even when its state file is stale."""
    if not isinstance(value, str):
        return False
    paths = re.findall(r"\nlocation \^~ (/sermake-xhttp-[a-f0-9]{12}/) \{\n", value)
    current_ports = re.findall(r"\n    grpc_pass grpcs://xui:([0-9]{5});\n", value)
    legacy_ports = re.findall(r"\n    proxy_pass https://xui:([0-9]{5});\n", value)
    if len(paths) != 1 or len(current_ports) + len(legacy_ports) != 1:
        return False
    try:
        port = int((current_ports or legacy_ports)[0])
        session = {"path": paths[0], "port": port}
        expected = xhttp_proxy_config(s, session) if current_ports else legacy_xhttp_proxy_config(s, session)
    except (Failure, KeyError, TypeError, ValueError):
        return False
    return value == expected or (bool(current_ports)
                                 and value == xhttp_proxy_config(s, session, include_safari=False))


def xhttp_npm_route(s, token, session, *, install):
    host = fqdn(s["proxy"])
    rows = [r for r in npm_call("/nginx/proxy-hosts", token)
            if host in r.get("domain_names", [])]
    require(len(rows) == 1, "Could not uniquely identify the managed client proxy.")
    row = rows[0]
    endpoint = f"/nginx/proxy-hosts/{row['id']}"
    base = client_proxy_config(s)
    old_base = client_proxy_config(s, include_safari=False)
    temporary = xhttp_proxy_config(s, session)
    old_temporary = xhttp_proxy_config(s, session, include_safari=False)
    legacy = legacy_xhttp_proxy_config(s, session)
    current = row.get("advanced_config")
    require(row.get("domain_names") == [host] and row.get("forward_host") == "xui"
            and row.get("forward_port") == INBOUND_PORT and row.get("forward_scheme") == "https"
            and row.get("allow_websocket_upgrade") and row.get("enabled"),
            "Managed client proxy differs from the expected route.")
    target = temporary if install else base
    if current == target:
        return
    allowed = ((base, old_base, legacy) if install
               else (temporary, old_temporary, legacy))
    require(current in allowed, "Client proxy has unrelated custom settings; refusing XHTTP route change.")
    change_quick_login_proxy(endpoint, token, current, target)
    compose("exec", "-T", "npm", "nginx", "-t", quiet=True)


def validate_xhttp_inbound(s, session, row):
    try:
        client_uuid = uuid.UUID(str(session["client_id"]))
    except (ValueError, TypeError, KeyError) as exc:
        raise Failure("XHTTP test client UUID is invalid.") from exc
    require(client_uuid.version == 4 and str(client_uuid) == session["client_id"],
            "XHTTP test client is not a canonical UUID v4.")
    settings = xui_json_object(row.get("settings"), "XHTTP inbound settings")
    stream = xui_json_object(row.get("streamSettings"), "XHTTP inbound streamSettings")
    clients = settings.get("clients") or []
    matches = [c for c in clients if isinstance(c, dict)
               and c.get("id") == session["client_id"]
               and c.get("email") == session["email"]]
    xhttp = stream.get("xhttpSettings") or {}
    require(row.get("enable") and row.get("protocol") == "vless"
            and row.get("port") == session["port"],
            "Persisted XHTTP inbound identity differs from the test state.")
    require(len(matches) == 1 and matches[0].get("enable") is True
            and int(matches[0].get("expiryTime") or 0) == 0,
            "3x-ui did not persist the active XHTTP test UUID.")
    tls = stream.get("tlsSettings") or {}
    require(stream.get("network") == "xhttp" and stream.get("security") == "tls"
            and xhttp.get("path") == session["path"]
            and xhttp.get("host") in (None, "")
            and xhttp.get("mode") in (None, "", "auto")
            and tls.get("alpn") == ["h2"],
            "3x-ui did not persist the managed HTTP/2 XHTTP server transport.")
    session["client_verified"] = True
    return row


def xhttp_inbound(s, session, *, remove=False):
    call, csrf = xui_session(s)
    prefix = "/panel/api"
    try:
        rows = call(prefix + "/inbounds/list") or []
        matches = [r for r in rows if r.get("remark") == session["remark"]]
        if remove:
            for row in matches:
                require(row.get("port") == session["port"], "XHTTP test remark collision.")
                call(prefix + f"/inbounds/del/{row['id']}", "POST", {}, csrf)
            compose("restart", "xui", quiet=True)
            wait_for("primary WebSocket after XHTTP removal", lambda: verify_origin(s), seconds=90)
            return
        if matches:
            require(len(matches) == 1, "XHTTP test inbound collision.")
            current = matches[0]
            current_stream = xui_json_object(current.get("streamSettings"), "XHTTP inbound streamSettings")
            current_xhttp = dict(current_stream.get("xhttpSettings") or {})
            current_tls = dict(current_stream.get("tlsSettings") or {})
            desired_xhttp = {"path": session["path"]}
            current_tls["alpn"] = ["h2"]
            if current_xhttp != desired_xhttp or current_stream.get("tlsSettings", {}).get("alpn") != ["h2"]:
                current_stream["xhttpSettings"] = desired_xhttp
                current_stream["tlsSettings"] = current_tls
                update = dict(current, streamSettings=json.dumps(current_stream))
                for key in ("settings", "sniffing"):
                    if not isinstance(update.get(key), str):
                        update[key] = json.dumps(update.get(key) or {})
                call(prefix + f"/inbounds/update/{current['id']}", "POST", update, csrf)
                rows = call(prefix + "/inbounds/list") or []
                current = next((r for r in rows if r.get("id") == current["id"]), None)
                require(current is not None, "XHTTP inbound disappeared during automatic-mode migration.")
                note("Migrated the XHTTP origin transport to HTTP/2; client UUID retained.")
                compose("restart", "xui", quiet=True)
                wait_for("primary WebSocket after XHTTP migration", lambda: verify_origin(s), seconds=90)
            validate_xhttp_inbound(s, session, current)
            session["inbound_id"] = current["id"]
            write_xhttp_test(session)
            return
        source = ios_managed_inbound(s, rows)
        stream = xui_json_object(source.get("streamSettings"), "managed streamSettings")
        tls = dict(stream.get("tlsSettings") or {})
        require(isinstance(tls, dict), "Managed backend TLS settings are unavailable.")
        tls["alpn"] = ["h2"]
        client = {"id": session["client_id"], "email": session["email"], "enable": True,
                  "flow": "", "limitIp": 0, "totalGB": 0, "expiryTime": 0,
                  "subId": secrets.token_hex(8), "reset": 0}
        payload = {
            "up": 0, "down": 0, "total": 0, "remark": session["remark"],
            "enable": True, "expiryTime": 0, "trafficReset": "never",
            "listen": "0.0.0.0", "port": session["port"], "protocol": "vless",
            "settings": json.dumps({"clients": [client], "decryption": "none", "fallbacks": []}),
            "streamSettings": json.dumps({
                "network": "xhttp", "security": "tls", "tlsSettings": tls,
                "xhttpSettings": {"path": session["path"]},
            }),
            "sniffing": json.dumps({"enabled": False, "destOverride": []}),
            "shareAddrStrategy": "custom", "shareAddr": s["proxy"],
        }
        call(prefix + "/inbounds/add", "POST", payload, csrf)
        rows = call(prefix + "/inbounds/list") or []
        matches = [r for r in rows if r.get("remark") == session["remark"]]
        require(len(matches) == 1, "3x-ui did not persist the XHTTP test inbound.")
        validate_xhttp_inbound(s, session, matches[0])
        session["inbound_id"] = matches[0]["id"]
        write_xhttp_test(session)
        compose("restart", "xui", quiet=True)
        wait_for("primary WebSocket after XHTTP creation", lambda: verify_origin(s), seconds=90)
    finally:
        try:
            call("/logout", "POST", {}, csrf)
        except Failure:
            pass


XHTTP_CLIENT_MODES = {
    "ios-h2": ("iPhone H2 packet-up", "packet-up", "h2", "safari"),
    "android-h3": ("Android H3 packet-up", "packet-up", "h3", "chrome"),
    "stream-h2": ("H2 stream-up", "stream-up", "h2", "chrome"),
}


def xhttp_test_uri(s, session, mode="ios-h2"):
    require(mode in XHTTP_CLIENT_MODES, "Unknown XHTTP client test mode.")
    query_data = {
        "encryption": "none", "security": "tls", "sni": s["proxy"],
        "type": "xhttp", "host": s["proxy"], "path": session["path"],
        "alpn": XHTTP_CLIENT_MODES[mode][2],
        "fp": XHTTP_CLIENT_MODES[mode][3],
    }
    wire_mode = XHTTP_CLIENT_MODES[mode][1]
    if wire_mode:
        query_data["mode"] = wire_mode
    query = urllib.parse.urlencode(query_data)
    label = urllib.parse.quote("SERMAKE-XHTTP-" + mode, safe="")
    return f"vless://{session['client_id']}@{s['proxy']}:443?{query}#{label}"


def verify_xhttp_public(s, session):
    ranges = cf_networks(json.loads(read_private_text(origin_ranges_file())))
    addresses = edge_addresses(s["proxy"], ranges)
    selected = next((x for x in addresses if x.version == 4), addresses[0])
    ip = str(selected) if selected.version == 4 else f"[{selected}]"
    status = run("curl", "--silent", "--show-error", "--max-time", "20", "--noproxy", "*",
                 "--resolve", f"{s['proxy']}:443:{ip}", "-o", "/dev/null", "-w", "%{http_code}",
                 f"https://{s['proxy']}{session['path']}", capture=True, quiet=True).strip()
    # Different Xray/Nginx releases can reject the deliberately unauthenticated
    # request with a different client-error status.  This is only a routing
    # preflight; the real UUID-authenticated Xray client below is authoritative.
    require(status in {"400", "405", "415"},
            f"Cloudflare/XHTTP route preflight returned unexpected HTTP {status}; "
            "expected an unauthenticated protocol rejection (400, 405 or 415).")
    session["edge_status"] = status
    session["edge_reachable"] = True


def xhttp_edge_status(session):
    status = str(session.get("edge_status") or "-")
    if not session.get("edge_reachable"):
        return f"Not verified (HTTP {status})"
    if status in {"400", "405", "415"}:
        return f"Route preflight reached Xray (expected unauthenticated HTTP {status})"
    return f"Reached through Cloudflare (HTTP {status})"


def verify_xhttp_authenticated(s, session):
    """Run a real VLESS/XHTTP client through Cloudflare before showing any QR."""
    baseline = sum(xhttp_stats(s, session))
    container = compose("ps", "-q", "xui", capture=True, quiet=True).strip()
    require(re.fullmatch(r"[a-f0-9]{12,64}", container or ""),
            "Could not identify the managed 3x-ui container.")
    xray = compose("exec", "-T", "xui", "sh", "-c",
                   'for p in /app/bin/xray-linux-amd64 /app/bin/xray /usr/local/bin/xray; do '
                   '[ -x "$p" ] && { printf "%s" "$p"; exit 0; }; done; exit 1',
                   capture=True, quiet=True).strip()
    require(xray.startswith("/") and re.fullmatch(r"[A-Za-z0-9_./-]+", xray),
            "Xray client binary was not found inside the managed container.")
    container_ip = run("docker", "inspect", "-f",
                       "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                       container, capture=True, quiet=True).strip()
    require(ipaddress.ip_address(container_ip).version == 4,
            "Managed Xray container has no reachable private IPv4 address.")
    nonce = secrets.token_hex(6)
    config_path = f"/tmp/sermake-xhttp-e2e-{nonce}.json"
    log_path = f"/tmp/sermake-xhttp-e2e-{nonce}.log"
    pid_path = f"/tmp/sermake-xhttp-e2e-{nonce}.pid"
    local_port = 20000 + secrets.randbelow(30000)
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "0.0.0.0", "port": local_port,
                      "protocol": "http", "settings": {}}],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": s["proxy"], "port": 443,
                                      "users": [{"id": session["client_id"],
                                                 "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": s["proxy"], "alpn": ["h2"],
                                "fingerprint": "chrome"},
                "xhttpSettings": {"host": s["proxy"], "path": session["path"],
                                  "mode": "packet-up"},
            },
        }],
    }
    base = ["docker", "exec", "-i", container]
    try:
        written = subprocess.run(
            base + ["sh", "-c", 'umask 077; cat > "$1"', "sh", config_path],
            input=json.dumps(config).encode(), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=15)
        require(written.returncode == 0, "Could not stage the temporary XHTTP client config.")
        started = subprocess.run(
            ["docker", "exec", "-d", container, "sh", "-c",
             '"$1" run -c "$2" >"$3" 2>&1 & echo $! >"$4"; wait',
             "sh", xray, config_path, log_path, pid_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        require(started.returncode == 0, "Could not start the temporary XHTTP client.")
        deadline = time.monotonic() + 30
        last_error = None
        while time.monotonic() < deadline:
            try:
                status = run("curl", "--silent", "--show-error", "--max-time", "10",
                             "--proxy", f"http://{container_ip}:{local_port}",
                             "--output", "/dev/null", "--write-out", "%{http_code}",
                             "https://cp.cloudflare.com/generate_204",
                             capture=True, quiet=True).strip()
                if status == "204":
                    break
                last_error = f"HTTP {status}"
            except Failure as exc:
                last_error = str(exc)
            time.sleep(1)
        else:
            raise Failure("Authenticated XHTTP end-to-end test failed through Cloudflare.",
                          detail=redact(last_error or "No response"))
        for _attempt in range(10):
            if sum(xhttp_stats(s, session)) > baseline:
                session["synthetic_verified"] = True
                session["synthetic_verified_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                return
            time.sleep(1)
        raise Failure("XHTTP carried the synthetic request, but 3x-ui did not record its UUID traffic.")
    finally:
        subprocess.run(
            ["docker", "exec", container, "sh", "-c",
             'if [ -f "$1" ]; then kill "$(cat "$1")" 2>/dev/null || true; fi; '
             'rm -f "$1" "$2" "$3"', "sh", pid_path, config_path, log_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)


def start_xhttp_test(s):
    require(origin_guard_status(), "Apply origin protection before the XHTTP test.")
    session = read_xhttp_test()
    if not session:
        call, csrf = xui_session(s)
        try:
            used = {int(r.get("port") or 0) for r in (call("/panel/api/inbounds/list") or [])}
        finally:
            try: call("/logout", "POST", {}, csrf)
            except Failure: pass
        port = XHTTP_TEST_PORT
        while port in used:
            port += 1
        nonce = secrets.token_hex(6)
        session = {
            "schema": 2, "phase": "preparing", "created": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "port": port, "path": f"/sermake-xhttp-{nonce}/",
            "remark": f"sermake-xhttp-{nonce}", "client_id": str(uuid.uuid4()),
            "email": f"sermake-xhttp-{nonce}", "result": "not-tested", "note": "",
            "selected_mode": "ios-h2",
        }
        write_xhttp_test(session)
    token = npm_auth(s)
    cloudflare_token, zone_id = dns_token_for(s["zone"])
    try:
        cloudflare_features = ensure_cloudflare_xhttp(cloudflare_token, zone_id)
        session["cloudflare_grpc_api"] = cloudflare_features["grpc_api"]
        write_xhttp_test(session)
        xhttp_inbound(s, session)
        xhttp_npm_route(s, token, session, install=True)
        verify_xhttp_public(s, session)
        verify_xhttp_authenticated(s, session)
        session["phase"] = "active"
        write_xhttp_test(session)
    except BaseException:
        with contextlib.suppress(BaseException):
            xhttp_npm_route(s, token, session, install=False)
        with contextlib.suppress(BaseException):
            xhttp_inbound(s, session, remove=True)
        xhttp_test_file().unlink(missing_ok=True)
        raise
    note("Authenticated XHTTP passed through Cloudflare and the isolated UUID recorded traffic; no public origin port was opened.")
    return session


def cleanup_xhttp_test(s):
    session = read_xhttp_test()
    if not session:
        note("No XHTTP test exists.")
        return
    token = npm_auth(s)
    xhttp_npm_route(s, token, session, install=False)
    xhttp_inbound(s, session, remove=True)
    xhttp_test_file().unlink(missing_ok=True)
    wait_for("primary WebSocket after XHTTP cleanup", lambda: verify_origin(s), seconds=60)
    note("Temporary XHTTP inbound, client and NPM route removed.")


def show_xhttp_test(s, session, mode="ios-h2"):
    uri = xhttp_test_uri(s, session, mode)
    prepare_qr()
    banner("XHTTP physical-device test")
    field("Transport", f"VLESS / XHTTP / {XHTTP_CLIENT_MODES[mode][0]} / TLS")
    field("Public endpoint", f"{s['proxy']}:443 via Cloudflare")
    field("Origin exposure", "Blocked; Docker-internal port only")
    field("Client UUID", "Verified in 3x-ui" if session.get("client_verified") else "Pending verification")
    field("End-to-end test", "Passed with this UUID" if session.get("synthetic_verified") else "Not verified")
    field("MTU", "1280")
    field("Mux", "Off")
    if mode == "stream-h2" and session.get("cloudflare_grpc_api") is False:
        note("Cloudflare no longer exposes the gRPC toggle through Zone Settings API. "
             "This stream-up profile is experimental; packet-up is the verified compatibility profile.",
             important=True)
    print("\n  Import link:\n  " + uri)
    print_qr(uri)
    copy_items_menu([("XHTTP import link", uri)], back_label="Continue", browser_state=s)
    print("  Import this one profile, set MTU 1280 and Mux off, then browse for at least one minute.")


def xhttp_stats(s, session):
    call, csrf = xui_session(s)
    try:
        rows = call("/panel/api/inbounds/list") or []
        row = next((r for r in rows if r.get("remark") == session["remark"]), None)
        require(row is not None, "XHTTP test inbound is missing.")
        was_verified = bool(session.get("client_verified"))
        validate_xhttp_inbound(s, session, row)
        if not was_verified:
            write_xhttp_test(session)
        stat_row = next((x for x in row.get("clientStats") or [] if x.get("email") == session["email"]), {})
        return int(stat_row.get("up") or 0), int(stat_row.get("down") or 0)
    finally:
        try: call("/logout", "POST", {}, csrf)
        except Failure: pass


def xhttp_compatibility_menu(s):
    require(s["phase"] == "complete", "Complete installation first.")
    existing = read_xhttp_test()
    if existing:
        start_xhttp_test(s)
    while True:
        session = read_xhttp_test()
        banner("XHTTP compatibility test")
        if not session:
            choice = choose([("1", "Create isolated XHTTP inbound and client"), ("0", "Back")])
            if choice == "0": return
            session = start_xhttp_test(s)
            show_xhttp_test(s, session, "ios-h2")
        else:
            choice = choose([("1", "Show import link / QR"), ("2", "Record device result"),
                             ("3", "View traffic"), ("4", "Remove temporary XHTTP test"),
                             ("0", "Back")])
            if choice == "0": return
            if choice == "1":
                mode_choice = choose([("1", "iPhone · HTTP/2 · packet-up"),
                                      ("2", "Android · HTTP/3 · packet-up"),
                                      ("3", "HTTP/2 · stream-up"), ("0", "Back")])
                selected = {"1":"ios-h2", "2":"android-h3", "3":"stream-h2"}.get(mode_choice)
                if selected:
                    session["selected_mode"] = selected
                    write_xhttp_test(session)
                    show_xhttp_test(s, session, selected)
            elif choice == "2":
                result = choose([("1", "Works reliably"), ("2", "Connects but unstable"),
                                 ("3", "Fails"), ("4", "Not tested"), ("0", "Back")])
                if result != "0":
                    session["result"] = {"1":"works","2":"unstable","3":"fails","4":"not-tested"}[result]
                    session["note"] = ask("Short note (blank allowed)")[:200]
                    write_xhttp_test(session)
            elif choice == "3":
                up, down = xhttp_stats(s, session)
                field("Result", session.get("result", "not-tested"))
                field("Traffic", f"up {up} · down {down} · total {up+down} bytes")
                field("Cloudflare route", xhttp_edge_status(session))
                field("Synthetic E2E", "Passed" if session.get("synthetic_verified") else "Not verified")
                if up + down == 0:
                    note("No authenticated XHTTP connection has reached Xray yet. Choose 1, import the test link, connect it, and browse for at least one minute.")
                else:
                    note("Authenticated XHTTP traffic reached the isolated test client through Cloudflare.")
            elif choice == "4" and yes("Remove only the temporary XHTTP inbound, client and route?"):
                cleanup_xhttp_test(s)
        prompt_input("\n  Press Enter to continue...")


IOS_TEST_PROFILES=(
 {"key":"safe-1280","title":"iOS Safe 1280","mtu":1280,"fingerprint":"safari","alpn":"http/1.1"},
 {"key":"balanced-1360","title":"iOS Balanced 1360","mtu":1360,"fingerprint":"safari","alpn":"http/1.1"},
 {"key":"generic-1280","title":"iOS Generic 1280","mtu":1280,"fingerprint":None,"alpn":"http/1.1"},
 {"key":"auto-alpn-1280","title":"iOS Auto ALPN 1280","mtu":1280,"fingerprint":"safari","alpn":None},
)
def ios_test_file(): return ROOT/"ios-compatibility.json"
def ios_profile_uri(s,p,cid):
    q={"encryption":"none","security":"tls","sni":s["proxy"],"type":"ws","host":s["proxy"],"path":s["ws_path"]}
    if p.get("alpn"):q["alpn"]=p["alpn"]
    if p.get("fingerprint"):q["fp"]=p["fingerprint"]
    return f"vless://{cid}@{s['proxy']}:443?{urllib.parse.urlencode(q)}#{urllib.parse.quote('SERMAKE-'+p['key'],safe='')}"
def read_ios_test():
    path=ios_test_file()
    if not path.exists():return None
    d=json.loads(read_private_text(path,262144))
    require(isinstance(d,dict) and d.get("schema")==1 and d.get("phase") in ("preparing","active") and isinstance(d.get("profiles"),list),"iOS test state is invalid.")
    for p in d["profiles"]:
        require(re.fullmatch(r"[a-z0-9-]+",str(p.get("key",""))) and re.fullmatch(r"[0-9a-f-]{36}",str(p.get("id",""))) and re.fullmatch(r"sermake-ios-[a-z0-9-]+",str(p.get("email",""))),"iOS test profile is invalid.")
    return d
def write_ios_test(d):atomic_text(ios_test_file(),json.dumps(d,indent=2)+"\n")
def ios_managed_inbound(s,rows):
    found=[x for x in rows if x.get("port")==INBOUND_PORT and x.get("protocol")=="vless"]
    require(len(found)==1,"Managed VLESS inbound was not found or duplicated.")
    inbound=found[0]
    settings=xui_json_object(inbound.get("settings"),"inbound settings")
    stream=xui_json_object(inbound.get("streamSettings"),"inbound streamSettings")
    clients=settings.get("clients");ws=stream.get("wsSettings")
    require(inbound.get("enable") and stream.get("network")=="ws" and
            isinstance(ws,dict) and ws.get("path")==s["ws_path"] and
            isinstance(clients,list) and any(isinstance(c,dict) and
            c.get("id")==s["client_uuid"] and c.get("enable") for c in clients),
            "Existing inbound does not match the managed port, path and primary client.")
    return inbound
def ios_xui_update(s,session,remove=False):
    call,csrf=xui_session(s);prefix="/panel/api";added=[]
    try:
        inbound=ios_managed_inbound(s,call(prefix+"/inbounds/list") or [])
        settings=xui_json_object(inbound.get("settings"),"inbound settings")
        clients=list(settings.get("clients") or [])
        by_id={c.get("id"):c for c in clients if isinstance(c,dict)}
        test_ids={p["id"] for p in session["profiles"]}
        test_emails={p["email"] for p in session["profiles"]}
        require(any(c.get("id")==s["client_uuid"] and c.get("enable") for c in by_id.values()),
                "Primary client is unavailable; refusing iOS client update.")
        if remove:
            for profile in session["profiles"]:
                existing=by_id.get(profile["id"])
                if existing:
                    require(existing.get("email")==profile["email"],
                            "iOS test UUID belongs to another client.")
                    email=urllib.parse.quote(profile["email"],safe="")
                    call(prefix+f"/clients/del/{email}","POST",{},csrf)
        else:
            require(not any(c.get("email") in test_emails and c.get("id") not in test_ids
                            for c in by_id.values()),"iOS test client email collision.")
            for profile in session["profiles"]:
                existing=by_id.get(profile["id"])
                if existing:
                    require(existing.get("email")==profile["email"],
                            "iOS test UUID belongs to another client.")
                    continue
                client={"id":profile["id"],"email":profile["email"],"enable":True,
                        "flow":"","limitIp":0,"totalGB":0,"expiryTime":0,
                        "subId":secrets.token_hex(8),"reset":0}
                call(prefix+"/clients/add","POST",
                     {"client":client,"inboundIds":[inbound["id"]]},csrf)
                added.append(profile["email"])
        compose("restart", "xui", quiet=True)
        wait_for("existing WebSocket after iOS update",lambda:verify_origin(s),seconds=90)
    except(Failure,OSError,ValueError,KeyboardInterrupt):
        if added:
            for email in reversed(added):
                try:
                    encoded=urllib.parse.quote(email,safe="")
                    call(prefix+f"/clients/del/{encoded}","POST",{},csrf)
                except Failure:pass
            try:
                compose("restart", "xui", quiet=True)
                wait_for("restored primary WebSocket",lambda:verify_origin(s),seconds=90)
            except(Failure,OSError):note("iOS client rollback could not be verified.",important=True)
        raise
    finally:
        try:call("/logout","POST",{},csrf)
        except Failure:pass
def ios_test_presence(s,session):
    call,csrf=xui_session(s)
    try:
        inbound=ios_managed_inbound(s,call("/panel/api/inbounds/list") or [])
        clients=xui_json_object(inbound.get("settings"),"inbound settings").get("clients") or []
        present={c.get("id") for c in clients if isinstance(c,dict)}
        return sum(p["id"] in present for p in session["profiles"])
    finally:
        try:call("/logout","POST",{},csrf)
        except Failure:pass

def verify_ios_profiles(s,session):
    expected=len(session["profiles"])
    present=ios_test_presence(s,session)
    if present<expected:
        note(f"Restoring {expected-present} missing temporary iOS client(s).")
        ios_xui_update(s,session)
    require(ios_test_presence(s,session)==expected,
            "3x-ui did not persist every temporary iOS client.")
    for profile in session["profiles"]:
        test_state=dict(s,client_uuid=profile["id"])
        edge_test(test_state,s["proxy"],data=True)
        profile["server_verified"]=True
    session["verified"]=datetime.datetime.now(datetime.timezone.utc).isoformat()
    write_ios_test(session)
    note("Every temporary UUID passed authenticated VLESS data through Cloudflare.")

def resume_ios_test(s,session):
    expected=len(session["profiles"]);present=ios_test_presence(s,session)
    if present==expected:
        wait_for("existing WebSocket after interrupted iOS update",lambda:verify_origin(s),seconds=60)
    else:
        if present:
            note(f"Removing {present} partial iOS test client(s) before retry.",important=True)
            ios_xui_update(s,session,True)
        ios_xui_update(s,session)
    verify_ios_profiles(s,session)
    session["phase"]="active";write_ios_test(session)
    note("Interrupted iOS test transaction recovered.")
    return session

def start_ios_test(s):
    require(origin_guard_status(),"Apply origin protection before the iOS test.")
    session=read_ios_test()
    if session:
        if session["phase"]=="preparing":return resume_ios_test(s,session)
        return session
    nonce=secrets.token_hex(3);profiles=[]
    for item in IOS_TEST_PROFILES:
        p=dict(item);p.update(id=str(uuid.uuid4()),email=f"sermake-ios-{item['key']}-{nonce}",result="not-tested",note="");profiles.append(p)
    session={"schema":1,"phase":"preparing","created":datetime.datetime.now(datetime.timezone.utc).isoformat(),"profiles":profiles};write_ios_test(session)
    try:
        ios_xui_update(s,session)
        verify_ios_profiles(s,session)
        session["phase"]="active";write_ios_test(session)
    except BaseException:
        try:ios_xui_update(s,session,True)
        except BaseException:pass
        ios_test_file().unlink(missing_ok=True);raise
    note("Four isolated iOS clients created; primary client unchanged.");return session
def ios_live_stats(s):
    call,csrf=xui_session(s)
    try:
        inbound=ios_managed_inbound(s,call("/panel/api/inbounds/list") or []);out={}
        for x in inbound.get("clientStats") or []:
            if isinstance(x,dict) and x.get("email"):out[x["email"]]={"up":int(x.get("up") or 0),"down":int(x.get("down") or 0)}
        return out
    finally:
        try:call("/logout","POST",{},csrf)
        except Failure:pass
def show_ios_profile(s,session):
    choice=choose([(str(i),f"{p['title']} · MTU {p['mtu']}") for i,p in enumerate(session["profiles"],1)]+[("0","Back")],"Choose iPhone profile")
    if choice=="0":return
    p=session["profiles"][int(choice)-1];uri=ios_profile_uri(s,p,p["id"]);prepare_qr();banner(p["title"])
    field("MTU",p["mtu"]);field("Mux","Off");field("Early data","Off");field("TLS fingerprint",p.get("fingerprint") or "Client default");field("ALPN",p.get("alpn") or "Automatic")
    print("\n  Import link:\n  "+uri);print_qr(uri)
    copy_items_menu([("iOS import link", uri)], back_label="Continue", browser_state=s)
    print("  Set this MTU in SNI Tunnel, keep Mux off, connect and browse,\n  then record the result before the next profile.")
def record_ios_result(session):
    choice=choose([(str(i),p["title"]) for i,p in enumerate(session["profiles"],1)]+[("0","Back")],"Profile tested")
    if choice=="0":return
    p=session["profiles"][int(choice)-1];result=choose([("1","Works reliably"),("2","Connects but unstable"),("3","Fails"),("4","Not tested"),("0","Back")],"Observed result")
    if result=="0":return
    p["result"]={"1":"works","2":"unstable","3":"fails","4":"not-tested"}[result];p["note"]=ask("Short note (blank allowed)")[:200];write_ios_test(session)
def reset_ios_results_after_transport_change():
    """Discard observations made against an older proxy transport revision."""
    session = read_ios_test()
    if not session:
        return
    for profile in session["profiles"]:
        profile["result"] = "not-tested"
        profile["note"] = ""
        profile["server_verified"] = False
    write_ios_test(session)
    note("Previous iOS observations were reset because the shared transport changed.")


def ios_test_summary(s,session):
    stats=ios_live_stats(s);banner("iOS compatibility results");rank={"works":0,"unstable":1,"not-tested":2,"fails":3}
    for p in sorted(session["profiles"],key=lambda x:(rank.get(x["result"],9),x["mtu"])):
        st=stats.get(p["email"],{});total=st.get("up",0)+st.get("down",0);field(p["title"],f"{p['result']} · traffic {total} bytes"+(f" · {p['note']}" if p.get("note") else ""))
    winners=[p for p in session["profiles"] if p["result"]=="works"]
    if winners:
        best=sorted(winners,key=lambda p:(p["mtu"]!=1280,p.get("fingerprint") is None,p.get("alpn") is None))[0];note(f"Recommended iOS profile: {best['title']}")
        st=stats.get(best["email"],{})
        if st.get("up",0)+st.get("down",0)==0:note("No Xray traffic recorded; repeat browsing.",important=True)
    else:note("No reliable profile recorded yet.",important=True)
def cleanup_ios_test(s):
    session=read_ios_test()
    if not session:note("No iOS test clients exist.");return
    ios_xui_update(s,session,True);ios_test_file().unlink(missing_ok=True);note("Temporary iOS clients removed; primary configuration retained.")
def ios_compatibility_menu(s):
    require(s["phase"]=="complete","Complete installation first.")
    while True:
        session=read_ios_test();banner("iOS compatibility test")
        if session and session["phase"]=="active" and not all(p.get("server_verified") for p in session["profiles"]):
            note("Verifying temporary iOS UUIDs through Cloudflare before use.")
            verify_ios_profiles(s,session)
        if session and session["phase"]=="preparing":
            note("Recovering an interrupted iOS test transaction.")
            session=start_ios_test(s)
        if not session:
            choice=choose([("1","Create isolated iPhone test profiles"),("0","Back")])
            if choice=="0":return
            start_ios_test(s)
        else:
            choice=choose([("1","Show import link / QR"),("2","Record physical-iPhone result"),("3","View live traffic and recommendation"),("4","Remove temporary test clients"),("0","Back")])
            if choice=="0":return
            if choice=="1":show_ios_profile(s,session)
            elif choice=="2":record_ios_result(session)
            elif choice=="3":ios_test_summary(s,session)
            elif choice=="4" and yes("Remove only the four temporary iOS clients?"):cleanup_ios_test(s)
        prompt_input("\n  Press Enter to continue...")



def verify_origin(s):
    verify_panel(s, s["panel"])
    verify_ws(s, s["proxy"])
    for domain in s.get("domains", []):
        if domain.get("phase") == "complete":
            if domain.get("panel"):
                verify_panel(s, domain["panel"])
            if domain.get("proxy"):
                verify_ws(s, domain["proxy"])


def client_uri(s, hostname=None):
    hostname = hostname or s["proxy"]
    query = urllib.parse.urlencode({"encryption": "none", "security": "tls",
                                    "sni": hostname, "type": "ws", "host": hostname,
                                    "path": s["ws_path"], "alpn": "http/1.1"})
    tag = urllib.parse.quote("ServerMaker-" + hostname, safe="")
    return f'vless://{s["client_uuid"]}@{hostname}:443?{query}#{tag}'


def write_results(s):
    uri = client_uri(s)
    connection = os.environ.get("SSH_CONNECTION", "").split()
    ssh_port = connection[3] if len(connection) == 4 and connection[3].isdigit() else "22"
    summary = f"""ServerMaker setup
Panel URL: https://{s["panel"]}{s["panel_path"]}
Panel username: {s["panel_user"]}
Panel password: {s["panel_password"]}
NPM admin (SSH tunnel): http://127.0.0.1:8181/
NPM email: {s["email"]}
NPM password: {s["npm_password"]}
NPM SSH tunnel from your computer: ssh -N -L 8181:127.0.0.1:{NPM_PORT} -p {ssh_port} USER@{s["public_ip"]}
Client hostname: {s["proxy"]}
Client URI: {uri}
"""
    if s.get("web_ready"):
        summary += (f'SERMAKE web URL: https://{s["panel"]}{web_dashboard_path(s)}\n'
                    f'SERMAKE web username: {s["web_user"]}\n'
                    f'SERMAKE web password: {s["web_password"]}\n')
        if safari_url := safari_test_url(s):
            summary += f'iPhone Safari test URL: {safari_url}\n'
    uris = [uri]
    for domain in s.get("domains", []):
        if domain.get("phase") == "complete":
            if domain.get("panel"):
                summary += f'Additional panel URL: https://{domain["panel"]}{s["panel_path"]}\n'
            if domain.get("proxy"):
                extra_uri = client_uri(s, domain["proxy"])
                uris.append(extra_uri)
                summary += f'Additional client URI: {extra_uri}\n'
    atomic_text(ROOT / "credentials.txt", summary)
    atomic_text(ROOT / "client.txt", "\n".join(uris) + "\n")


def backup(s):
    require(s["phase"] == "complete", "Complete provisioning before backing up.")
    dest = ROOT / "backups"
    dest.mkdir(exist_ok=True, mode=0o700)
    path = dest / ("servermaker-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".tar.gz")
    require(not path.exists(), "Backup already exists.")
    note("Stopping only ServerMaker containers briefly for a consistent SQLite/certificate backup.")
    compose("stop")
    try:
        with tarfile.open(path, "x:gz") as archive:
            for name in ("state.json", "compose.json", "credentials.txt", "client.txt", "npm", "xui", "security"):
                source = ROOT / name
                if source.exists():
                    archive.add(source, arcname=name)
        path.chmod(0o600)
        # Confirm tar can be opened and required files exist.
        with tarfile.open(path, "r:gz") as archive:
            names = archive.getnames()
            require(all(x in names for x in ("state.json", "compose.json", "credentials.txt")),
                    "Backup archive verification failed.")
    finally:
        compose("start")
    note(f"Backup: {path} (contains private keys/passwords; store securely/off-server).")


def domain_targets(domain):
    return [(name, port) for name, port in
            [(domain.get("panel"), PANEL_PORT), (domain.get("proxy"), INBOUND_PORT)] if name]


def add_domain(s):
    """Add an independent DNS/SSL pair; preserve the primary host and UUID."""
    require(s["phase"] == "complete", "Complete initial provisioning first.")
    require(origin_guard_status(), "Apply origin protection (menu 13) before adding domains.")
    domains = s.setdefault("domains", [])
    pending = [x for x in domains if x["phase"] != "complete"]
    require(len(pending) <= 1, "Multiple incomplete domain operations; inspect state.")
    if pending:
        d = pending[0]
        note(f"Resuming additional domain: {d.get('panel') or '-'}, {d.get('proxy') or '-'}")
    else:
        zone = fqdn(ask("Additional Cloudflare zone (same or another active zone)"))
        panel = ask("Additional panel hostname (blank = skip)")
        proxy = ask("Additional client hostname (blank = skip)")
        panel = fqdn(panel) if panel else None
        proxy = fqdn(proxy) if proxy else None
        names = [name for name in (panel, proxy) if name]
        require(names and len(names) == len(set(names)), "Specify one or two distinct hostnames.")
        require(all(name == zone or name.endswith("." + zone) for name in names),
                "All hostnames must belong to the specified Cloudflare zone.")
        existing = {s["panel"], s["proxy"]}
        for x in domains:
            existing.update(name for name, _ in domain_targets(x))
        require(not existing.intersection(names), "This hostname is already managed.")
        proxied = True
        d = {"zone": zone, "panel": panel, "proxy": proxy, "proxied": proxied,
             "public_ip": s["public_ip"], "phase": "pending"}
    token, zone_id = dns_token_for(d["zone"])
    dns_plan(d, token, zone_id)
    ssl_plan = cloudflare_ssl_plan(d, token, zone_id)
    if not pending:
        require(yes("Create only these additional DNS records, certificate and proxy hosts?"),
                "Cancelled; existing domains unchanged.")
        domains.append(d)
        save_state(s)

    if d.get("proxy"):
        call, csrf = xui_session(s)
        found = [b for b in (call("/panel/api/inbounds/list") or [])
                 if b.get("port") == INBOUND_PORT and b.get("remark") == "servermaker-ws"]
        require(len(found) == 1 and found[0].get("enable"), "Managed inbound unavailable.")
        b = found[0]
        validate_xui_inbound(s, b)
        remark = "servermaker-host-" + hashlib.sha256(d["proxy"].encode()).hexdigest()[:12]
        ensure_xui_host(s, call, csrf, b["id"], d["proxy"], remark)
        call("/logout", "POST", {}, csrf)

    ensure_npm_hosts(s, token, domain_targets(d))
    def verify():
        if d.get("panel"):
            verify_panel(s, d["panel"])
        if d.get("proxy"):
            verify_ws(s, d["proxy"])
    wait_for("additional domain HTTPS/WebSocket", verify, seconds=120)
    cloudflare_ssl_apply(d, zone_id, ssl_plan)
    if d.get("proxy"):
        ensure_cloudflare_websockets(ssl_plan["token"] if ssl_plan else token, zone_id)
    create_dns_records(s, d, token, zone_id)
    audit_origin_dns(s, d, token, zone_id)
    d["phase"] = "complete"
    save_state(s)
    write_results(s)
    note("Additional domain(s) configured. All existing domains and client credentials retained.")
    note(f"Updated panel links and client URIs: {ROOT}/credentials.txt")


# ---- Host security, staged and automatically verified locally ----
SECURITY_DIR = ROOT / "security"
PENDING = SECURITY_DIR / "pending.json"
CONFIRMED = SECURITY_DIR / "confirmed.json"
SSH_DROPIN = Path("/etc/ssh/sshd_config.d/00-servermaker-hardening.conf")
DOCKER_FIREWALL_UNIT = Path("/etc/systemd/system/servermaker-docker-firewall.service")
DOCKER_CHAIN = "SMK-INGRESS"

def ok(*args):
    try:
        run(*args, quiet=True, timeout=30)
        return True
    except Failure:
        return False


def ssh_connection():
    parts = os.environ.get("SSH_CONNECTION", "").split()
    require(len(parts) == 4, "Run this from an SSH session. If using sudo, preserve SSH_CONNECTION.")
    # Validate both addresses, both ports, and the expected input shape.
    try:
        ipaddress.ip_address(parts[0])
        ipaddress.ip_address(parts[2])
        require(all(0 < int(parts[i]) <= 65535 for i in [1, 3]), "Invalid SSH connection ports.")
    except ValueError:
        raise Failure("Invalid SSH_CONNECTION.") from None
    return parts


def ssh_effective(user, connection):
    source, _, dest, dest_port = connection
    out = run("/usr/sbin/sshd", "-T", "-C",
              f"user={user},host={source},addr={source},laddr={dest},lport={dest_port}", capture=True)
    parsed = {}
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        parsed.setdefault(key, []).append(value)
    return parsed


def docker_bridge():
    net = json.loads(run("docker", "network", "inspect", "servermaker_default", capture=True))
    require(len(net) == 1 and net[0].get("Driver") == "bridge" and not net[0].get("EnableIPv6"),
            "Managed Docker IPv4 bridge not found or is configured differently.")
    addr = net[0].get("Options", {}).get("com.docker.network.bridge.name") or "br-" + net[0]["Id"][:12]
    require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", addr), "Unexpected Docker bridge name.")
    return addr


def ipt(*args, capture=False):
    return run("iptables", "-w", "10", *args, capture=capture, quiet=not capture, timeout=30)


def docker_rule_jump(bridge):
    return ["!", "-i", bridge, "-o", bridge, "-j", DOCKER_CHAIN]


def docker_jumps():
    lines = ipt("-S", "DOCKER-USER", capture=True).splitlines()
    result = []
    for line in lines:
        rule = shlex.split(line)
        if rule[:2] == ["-A", "DOCKER-USER"] and rule[-2:] == ["-j", DOCKER_CHAIN]:
            args = rule[2:]
            require(len(args) == 7 and args[:2] == ["!", "-i"] and args[3] == "-o" and args[2] == args[4],
                    "Unexpected existing ServerMaker jump; inspect firewall manually.")
            result.append(args)
    return result


# Pre-DNAT filter: Docker's published ports bypass the normal UFW INPUT chain.
# Separate, named chains in the IPv4 and IPv6 mangle tables; never flush a host table.
ORIGIN_CHAIN = "SMK-ORIGIN"
ORIGIN_MARK = "SERMAKE-origin-v1"
ORIGIN_SERVICE = Path("/etc/systemd/system/sermake-origin.service")
ORIGIN_REFRESH = Path("/etc/systemd/system/sermake-origin-refresh.service")
ORIGIN_TIMER = Path("/etc/systemd/system/sermake-origin-refresh.timer")


def cf_networks(data):
    require(isinstance(data, dict), "Invalid Cloudflare IP range response.")
    ranges = {}
    for key, version in (("ipv4_cidrs", 4), ("ipv6_cidrs", 6)):
        raw = data.get(key)
        require(isinstance(raw, list) and 1 <= len(raw) <= 256, "Cloudflare IP range list is empty or invalid.")
        rows = [ipaddress.ip_network(x, strict=True) for x in raw]
        require(all(r.version == version and r.is_global and r.prefixlen >= (8 if version == 4 else 19)
                    for r in rows), "Cloudflare IP range response contains an unsafe network.")
        ranges[key] = sorted(set(str(r) for r in rows))
    return ranges


def origin_ranges_file():
    return ROOT / "security" / "cloudflare-ranges.json"


def origin_jump():
    return ["!", "-i", "lo", "-p", "tcp", "-m", "multiport", "--dports", "80,443",
            "-m", "addrtype", "--dst-type", "LOCAL", "-m", "comment", "--comment", ORIGIN_MARK, "-j", ORIGIN_CHAIN]


def origin_ipt(binary, *args, capture=False):
    return run(binary, "-w", "10", "-t", "mangle", *args, capture=capture, quiet=not capture, timeout=30)


def origin_chain_owned(binary):
    if not ok(binary, "-w", "10", "-t", "mangle", "-S", ORIGIN_CHAIN):
        return False
    rows = [shlex.split(line) for line in origin_ipt(binary, "-S", ORIGIN_CHAIN, capture=True).splitlines() if line.startswith("-A ")]
    require(rows and all(ORIGIN_MARK in r and r[:2] == ["-A", ORIGIN_CHAIN] for r in rows),
            "Origin firewall chain name conflicts with unmanaged rules.")
    return True


def origin_rules(binary, ranges):
    origin_chain_owned(binary)
    hooked = ok(binary, "-w", "10", "-t", "mangle", "-C", "PREROUTING", *origin_jump())
    lines = ["*mangle", f":{ORIGIN_CHAIN} - [0:0]", f"-F {ORIGIN_CHAIN}"]
    if hooked:
        # Move our own jump to the beginning, without changing unrelated rules.
        lines.append("-D PREROUTING " + " ".join(origin_jump()))
    lines.append("-I PREROUTING 1 " + " ".join(origin_jump()))
    for cidr in ranges:
        lines.append(f"-A {ORIGIN_CHAIN} -s {cidr} -m comment --comment {ORIGIN_MARK} -j RETURN")
    lines += [f"-A {ORIGIN_CHAIN} -m comment --comment {ORIGIN_MARK} -j DROP", "COMMIT", ""]
    return "\n".join(lines)


def origin_guard_apply(*, refresh=False):
    """Use a verified cache on boot; on refresh, never replace it with an empty list."""
    with security_lock():
        path = origin_ranges_file()
        if refresh:
            reply = request(CLOUDFLARE + "/ips", timeout=20)
            require(reply.get("success") is True, "Cloudflare IP ranges could not be verified; existing policy retained.")
            ranges = cf_networks(reply.get("result"))
        else:
            ranges = cf_networks(json.loads(read_private_text(path)))
        # Prepare both tables before any commit; iptables-restore changes each table atomically.
        with tempfile.TemporaryDirectory(prefix="sermake-origin-") as temp:
            files = []
            for binary, key in (("iptables", "ipv4_cidrs"), ("ip6tables", "ipv6_cidrs")):
                require(shutil.which(binary) and shutil.which(binary + "-restore"), "Origin firewall requires IPv4 and IPv6 netfilter tools.")
                file = Path(temp) / binary
                atomic_text(file, origin_rules(binary, ranges[key]))
                run(binary + "-restore", "-w", "10", "--test", "--noflush", file, quiet=True, timeout=30)
                files.append((binary, file))
            for binary, file in files:
                run(binary + "-restore", "-w", "10", "--noflush", file, quiet=True, timeout=30)
                require(ok(binary, "-w", "10", "-t", "mangle", "-C", "PREROUTING", *origin_jump()),
                        "Origin firewall jump not installed.")
        if refresh:
            atomic_text(path, json.dumps(ranges))


def origin_units():
    return {
        ORIGIN_SERVICE: "[Unit]\nDescription=SERMAKE origin firewall\nBefore=docker.service\nAfter=local-fs.target ufw.service\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/servermaker --origin-guard\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target docker.service\n",
        ORIGIN_REFRESH: "[Unit]\nDescription=SERMAKE Cloudflare IP range refresh\nAfter=network-online.target sermake-origin.service\nWants=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/servermaker --refresh-origin-guard\n",
        ORIGIN_TIMER: "[Unit]\nDescription=SERMAKE Cloudflare allowlist refresh timer\n\n[Timer]\nOnBootSec=10min\nOnUnitActiveSec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
    }


def install_origin_guard():
    for path, body in origin_units().items():
        require(not path.is_symlink() and (not path.exists() or path.read_text() == body),
                "Existing origin firewall service conflicts; inspect manually.")
    origin_guard_apply(refresh=True)
    require(origin_guard_status(), "Cloudflare origin firewall rules did not verify.")
    for path, body in origin_units().items():
        atomic_text(path, body, 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", ORIGIN_SERVICE.name)
    run("systemctl", "enable", "--now", ORIGIN_TIMER.name)
    note("Origin web ports are restricted to official Cloudflare IP ranges (IPv4/IPv6).")


def remove_origin_guard():
    for path, body in origin_units().items():
        require(not path.is_symlink() and (not path.exists() or path.read_text() == body), "Unknown origin firewall unit; refusing cleanup.")
    if ORIGIN_TIMER.exists():
        run("systemctl", "disable", "--now", ORIGIN_TIMER.name)
    if ORIGIN_SERVICE.exists():
        run("systemctl", "disable", "--now", ORIGIN_SERVICE.name)
    for binary in ("iptables", "ip6tables"):
        if shutil.which(binary) and origin_chain_owned(binary):
            if ok(binary, "-w", "10", "-t", "mangle", "-C", "PREROUTING", *origin_jump()):
                origin_ipt(binary, "-D", "PREROUTING", *origin_jump())
            origin_ipt(binary, "-F", ORIGIN_CHAIN)
            origin_ipt(binary, "-X", ORIGIN_CHAIN)
    if any(path.exists() for path in origin_units()):
        for path in origin_units():
            path.unlink(missing_ok=True)
        run("systemctl", "daemon-reload")


def origin_guard_status():
    try:
        ranges = cf_networks(json.loads(read_private_text(origin_ranges_file())))
        for binary, key in (("iptables", "ipv4_cidrs"), ("ip6tables", "ipv6_cidrs")):
            if not origin_chain_owned(binary) or not ok(binary, "-w", "10", "-t", "mangle", "-C", "PREROUTING", *origin_jump()):
                return False
            jumps = [shlex.split(line) for line in origin_ipt(binary, "-S", "PREROUTING", capture=True).splitlines() if line.startswith("-A ")]
            if not jumps or jumps[0][-2:] != ["-j", ORIGIN_CHAIN] or sum(r[-2:] == ["-j", ORIGIN_CHAIN] for r in jumps) != 1:
                return False
            rows = [shlex.split(line) for line in origin_ipt(binary, "-S", ORIGIN_CHAIN, capture=True).splitlines() if line.startswith("-A ")]
            expected = [["-A", ORIGIN_CHAIN, "-s", cidr, "-m", "comment", "--comment", ORIGIN_MARK, "-j", "RETURN"] for cidr in ranges[key]]
            expected.append(["-A", ORIGIN_CHAIN, "-m", "comment", "--comment", ORIGIN_MARK, "-j", "DROP"])
            if rows != expected:
                return False
        return True
    except (Failure, OSError, ValueError):
        return False


def docker_firewall_apply(allow_existing=False):
    bridge = docker_bridge()
    ipt("-S", "DOCKER-USER", capture=True)
    rules = [
        ["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"],
        ["-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "RETURN"],
        ["-j", "DROP"],
    ]
    exists = ok("iptables", "-w", "10", "-S", DOCKER_CHAIN)
    if exists:
        require(allow_existing, "A Docker firewall chain with this name already exists.")
        require(all(ok("iptables", "-w", "10", "-C", DOCKER_CHAIN, *rule) for rule in rules)
                and len([line for line in ipt("-S", DOCKER_CHAIN, capture=True).splitlines()
                         if line.startswith("-A ")]) == len(rules),
                "Managed Docker chain differs; refusing to overwrite.")
    else:
        ipt("-N", DOCKER_CHAIN)
        for rule in rules:
            ipt("-A", DOCKER_CHAIN, *rule)
    jump = docker_rule_jump(bridge)
    # First ensure the correct bridge is protected. Then remove only our stale jumps.
    if not ok("iptables", "-w", "10", "-C", "DOCKER-USER", *jump):
        ipt("-I", "DOCKER-USER", "1", *jump)
    for old in docker_jumps():
        if old != jump:
            ipt("-D", "DOCKER-USER", *old)


def docker_firewall_remove():
    if ok("iptables", "-w", "10", "-S", "DOCKER-USER"):
        for jump in docker_jumps():
            ipt("-D", "DOCKER-USER", *jump)
    if ok("iptables", "-w", "10", "-S", DOCKER_CHAIN):
        ipt("-F", DOCKER_CHAIN)
        ipt("-X", DOCKER_CHAIN)


def write_docker_unit():
    require(not DOCKER_FIREWALL_UNIT.exists(), "Existing ServerMaker firewall unit; inspect manually.")
    unit = """[Unit]
Description=ServerMaker Docker ingress allowlist
Requires=docker.service
After=docker.service ufw.service
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/servermaker --docker-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target docker.service
"""
    atomic_text(DOCKER_FIREWALL_UNIT, unit, 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "servermaker-docker-firewall.service")


def security_lock():
    SECURITY_DIR.mkdir(exist_ok=True, mode=0o700)
    lock = open(SECURITY_DIR / "lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX)
    return lock


def pending_security(nonce):
    require(PENDING.is_file(), "No security transaction is pending.")
    doc = json.loads(PENDING.read_text())
    require(secrets.compare_digest(doc["nonce"], nonce), "Invalid security confirmation/rollback token.")
    return doc


def rollback_security(nonce):
    # Independent lock: rollback also works if SSH or the main installer dies.
    with security_lock():
        if not PENDING.exists():
            return
        d = pending_security(nonce)
        snapshot = SECURITY_DIR / ("snapshot-" + nonce)
        errors = []
        def attempt(label, func):
            try:
                func()
            except (Failure, OSError) as exc:
                errors.append(label)
                note(f"Rollback warning: {label}: {type(exc).__name__}")
        previous = d.get("previous_confirmed", False)
        if previous or d.get("retained_ssh"):
            attempt("restore previous SSH policy", lambda: shutil.copy2(snapshot / "ssh-dropin", SSH_DROPIN))
        elif SSH_DROPIN.exists():
            attempt("remove SSH hardening drop-in", lambda: SSH_DROPIN.unlink())
        attempt("SSH reload", lambda: (run("/usr/sbin/sshd", "-t", quiet=True),
                                        run("systemctl", "reload", "ssh.service")))
        def restore_ufw():
            if not d["ufw_active"]:
                run("ufw", "--force", "disable")
            run("cp", "-a", "--remove-destination", str(snapshot / "ufw") + "/.", "/etc/ufw/")
            shutil.copy2(snapshot / "ufw-default", "/etc/default/ufw")
            if d["ufw_active"]:
                run("ufw", "--force", "enable")
                run("ufw", "reload")
        if not previous:
            attempt("restore UFW configuration", restore_ufw)
            attempt("remove managed Docker chain", docker_firewall_remove)
        if not previous and DOCKER_FIREWALL_UNIT.exists():
            attempt("disable firewall unit", lambda: run("systemctl", "disable", "servermaker-docker-firewall.service"))
            attempt("remove firewall unit", lambda: DOCKER_FIREWALL_UNIT.unlink())
            attempt("systemd reload", lambda: run("systemctl", "daemon-reload"))
        if errors:
            raise Failure("Security rollback incomplete; use provider console and snapshot at " + str(snapshot))
        if previous:
            shutil.copy2(snapshot / "confirmed", CONFIRMED)
        else:
            CONFIRMED.unlink(missing_ok=True)
        PENDING.unlink()
        (SECURITY_DIR / "rolled-back").touch()
        note("Security settings rolled back to the prior SSH/UFW configuration. Explicitly added public keys retained.")


def mark_security_confirmed(d, verification):
    if not d.get("previous_confirmed"):
        write_docker_unit()
    atomic_text(CONFIRMED, json.dumps({"ssh_ports": d["ports"], "key_only": d["key_only"],
        "verification": verification, "confirmed_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}))
    PENDING.unlink()
    ok("systemctl", "stop", d["unit"] + ".timer")


def confirm_security(nonce):
    with security_lock():
        d = pending_security(nonce)
        require(d.get("stage") == "awaiting-confirmation", "Security settings are not ready for verification.")
        conn = ssh_connection()
        require(conn != d["connection"] and int(conn[3]) in d["ports"],
                "Confirmation must come from a NEW SSH connection on an allowed SSH port.")
        # Verify the active, real service plus firewall (not only a configuration file).
        require(ok("systemctl", "is-active", "--quiet", "ssh.service"), "SSH service is not active.")
        require("Status: active" in run("ufw", "status", capture=True), "UFW is not active.")
        docker_firewall_apply(allow_existing=True)
        s = read_state()
        configure_runtime(s)
        verify_origin(s)
        if d["key_only"]:
            effective = ssh_effective(d["user"], conn)
            require(effective.get("passwordauthentication") == ["no"] and
                    effective.get("kbdinteractiveauthentication") == ["no"] and
                    effective.get("pubkeyauthentication") == ["yes"], "Key-only SSH policy is not effective.")
        mark_security_confirmed(d, "external")
        note("Previous security transaction confirmed.")


def configure_ufw_ingress(ports, active):
    for port in sorted(set(ports + [80, 443])):
        # UFW's prepend works on an empty ruleset and orders each IP family.
        # Existing earlier broad denies cannot override the required SSH allow.
        run("ufw", "prepend", "allow", f"{port}/tcp", "comment", "ServerMaker")
    if not active:
        run("ufw", "default", "deny", "incoming")
        run("ufw", "default", "allow", "outgoing")
    run("ufw", "--force", "enable")


def secure_host(s, approved=False, interactive_keys=False):
    require(s["phase"] == "complete", "Complete application provisioning before securing the host.")
    previous = CONFIRMED.exists()
    require(not PENDING.exists(), "A previous security transaction is pending; wait for its automatic rollback.")
    connection = ssh_connection()
    user = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    require(re.fullmatch(r"[a-zA-Z0-9_.-]+", user) is not None, "Unsupported SSH account name.")
    require(ok("systemctl", "is-active", "--quiet", "ssh.service"), "OpenSSH service is not active.")
    retained_ssh = not previous and SSH_DROPIN.exists()
    if previous:
        require(SSH_DROPIN.is_file() and DOCKER_FIREWALL_UNIT.is_file(), "Previously managed security files missing.")
    else:
        require(not DOCKER_FIREWALL_UNIT.exists(), "Existing security configuration conflicts; inspect manually.")
        if retained_ssh:
            require(SSH_DROPIN.is_file() and not SSH_DROPIN.is_symlink() and
                    SSH_DROPIN.read_text().startswith("# ServerMaker managed SSH policy\n"),
                    "Existing SSH configuration conflicts; inspect manually.")
    require(not ok("systemctl", "is-active", "--quiet", "firewalld.service") and
            not ok("systemctl", "is-active", "--quiet", "nftables.service"),
            "Other host firewall manager is active; refusing to combine it with UFW automatically.")
    docker_bridge()
    ipt("-S", "DOCKER-USER", capture=True)
    if previous:
        require(ok("iptables", "-w", "10", "-S", DOCKER_CHAIN), "Previously confirmed Docker ingress chain missing.")
    else:
        require(not ok("iptables", "-w", "10", "-S", DOCKER_CHAIN), "Docker firewall chain already exists.")
    effective = ssh_effective(user, connection)
    ports = sorted(set([int(connection[3])] + [int(p) for p in effective.get("port", [])]))
    require(all(0 < p <= 65535 for p in ports), "Invalid SSH ports.")
    key_only = (effective.get("passwordauthentication") == ["no"] and
                effective.get("kbdinteractiveauthentication") == ["no"] and
                effective.get("pubkeyauthentication") == ["yes"])
    if previous:
        with stage(1, 1, "Checking existing host security"):
            local_security_probe(connection, ports, s)
            if origin_ranges_file().exists():
                origin_guard_apply()
        note("Existing SSH/firewall policy is working locally; login settings unchanged.")
        return
    log("Preserving existing SSH authentication and forwarding settings.")
    # Install UFW before snapshot (Ubuntu package defaults to inactive). Never reset existing active rules.
    if not shutil.which("ufw"):
        run("apt-get", "update")
        run("apt-get", "install", "-y", "ufw")
    ufw_status = run("ufw", "status", capture=True)
    active = "Status: active" in ufw_status
    if previous:
        require(active, "Previously confirmed UFW is inactive; inspect before upgrading SSH.")
    if active:
        log("Existing UFW rules/policy retained; adding required allow rules.")
    else:
        log("UFW inactive: enabling deny-incoming / allow-outgoing while retaining existing rules.")
    nonce = secrets.token_hex(12)
    unit = "servermaker-security-rollback-" + nonce[:12]
    with stage(1, 1, "Applying SSH and firewall policy"):
        with security_lock():
            snapshot = SECURITY_DIR / ("snapshot-" + nonce)
            snapshot.mkdir(mode=0o700)
            shutil.copytree("/etc/ufw", snapshot / "ufw", symlinks=True)
            shutil.copy2("/etc/default/ufw", snapshot / "ufw-default")
            if previous or retained_ssh:
                shutil.copy2(SSH_DROPIN, snapshot / "ssh-dropin")
            if previous:
                shutil.copy2(CONFIRMED, snapshot / "confirmed")
            d = {"nonce": nonce, "unit": unit, "user": user, "ports": ports, "ufw_active": active,
                 "key_only": key_only, "connection": connection, "stage": "armed", "previous_confirmed": previous,
                 "retained_ssh": retained_ssh}
            atomic_text(PENDING, json.dumps(d))
            # Arm BEFORE changing either sshd or UFW; survives the current session disconnecting.
            try:
                run("systemd-run", "--unit=" + unit, "--on-active=8min", "--timer-property=AccuracySec=1s",
                    "/usr/local/sbin/servermaker", "--rollback-security", nonce)
                require(ok("systemctl", "is-active", "--quiet", unit + ".timer"), "Rollback timer did not activate.")
            except Failure:
                PENDING.unlink()
                raise
            try:
                if not previous:
                    configure_ufw_ingress(ports, active)
                    docker_firewall_apply()
                else:
                    docker_firewall_apply(allow_existing=True)
                # Never alter existing authentication, root login, forwarding, or listener
                # settings automatically. Only add a non-authentication hardening rule.
                if not retained_ssh:
                    atomic_text(SSH_DROPIN, "# ServerMaker managed SSH policy\nx11forwarding no\n", 0o644)
                run("/usr/sbin/sshd", "-t", quiet=True)
                after = ssh_effective(user, connection)
                require(all(after.get(k) == v for k, v in effective.items() if k != "x11forwarding"),
                        "SSH effective configuration unexpectedly changed.")
                run("systemctl", "reload", "ssh.service")
                local_security_probe(connection, ports, s)
                mark_security_confirmed(d, "local")
            except (Failure, OSError, KeyboardInterrupt) as exc:
                log(f"Security change stopped: {exc if isinstance(exc, Failure) else type(exc).__name__}")
                # Leave locked scope before rollback acquires the same lock.
                failure = exc
            else:
                failure = None
        if failure is not None:
            rollback_security(nonce)
            reason = getattr(failure, "detail", None) or (str(failure) if isinstance(failure, Failure) else type(failure).__name__)
            raise Failure("SSH/firewall security could not be applied.", detail=reason,
                          recovery="Previous SSH and firewall settings restored; applications unaffected.")
    if origin_ranges_file().exists():
        origin_guard_apply()
    note("SSH handshake and firewall verified locally. Existing authentication retained.")

def local_security_probe(connection, ports, s):
    run("/usr/sbin/sshd", "-t", quiet=True)
    require(ok("systemctl", "is-active", "--quiet", "ssh.service"), "SSH service is not active.")
    firewall = run("ufw", "status", capture=True)
    require("Status: active" in firewall, "UFW is not active.")
    for port in set(ports + [80, 443]):
        # Accept the explicit rule only before any earlier deny/reject in that
        # address family; conservative on custom rules, rather than risk lockout.
        for family in (["v4", "v6"] if ":" in connection[2] else ["v4"]):
            relevant = [line for line in firewall.splitlines()
                        if ("(v6)" in line) == (family == "v6")]
            allow = next((i for i, line in enumerate(relevant)
                          if re.match(rf"^\s*{port}/tcp(?:\s+\(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", line)), None)
            require(allow is not None, f"Expected UFW allow rule for TCP {port} ({family}) is missing.")
            require(not any(re.search(r"\s(?:DENY|REJECT)(?: IN)?\s", line) for line in relevant[:allow]),
                    "An earlier UFW deny/reject rule may block access; rolling back.")
    # Probe current local interface without a password, private key or second user terminal.
    keys = run("ssh-keyscan", "-T", "5", "-p", connection[3], connection[2], capture=True, timeout=20)
    require(any(re.search(r"\s(?:ssh-|ecdsa-)[^ ]+\s+[A-Za-z0-9+/=]+", line)
                for line in keys.splitlines() if not line.startswith("#")), "Local SSH handshake failed.")
    docker_firewall_apply(allow_existing=True)
    verify_origin(s)

def security_label():
    if PENDING.exists():
        return "Pending rollback"
    if CONFIRMED.exists():
        try:
            return ("Locally verified" if json.loads(CONFIRMED.read_text()).get("verification") == "local"
                    else "Externally confirmed")
        except (ValueError, OSError):
            pass
    return "Not verified"


def check_launcher_paths():
    if INSTALL.exists() or INSTALL.is_symlink():
        require(INSTALL.is_file() and not INSTALL.is_symlink() and INSTALL.read_text().startswith('#!/usr/bin/env python3\n"""ServerMaker'),
                f"{INSTALL} already belongs to another application.")
    require(not MENU_COMMAND.exists() and not MENU_COMMAND.is_symlink() or
            MENU_COMMAND.is_symlink() and MENU_COMMAND.readlink() == INSTALL,
            f"{MENU_COMMAND} belongs to another application.")


def install_local_command():
    check_launcher_paths()
    atomic_text(INSTALL, Path(__file__).read_text(), 0o755)
    if not MENU_COMMAND.is_symlink():
        MENU_COMMAND.symlink_to(INSTALL)


def self_test():
    assert fqdn("Panel.Example.COM.") == "panel.example.com"
    try:
        fqdn("bad;host.example.com")
        raise AssertionError("invalid hostname accepted")
    except Failure:
        pass
    s = {"images": {"npm": NPM_IMAGE, "xui": XUI_IMAGE}, "client_uuid": "test",
         "proxy": "node.example.com", "ws_path": "/abc"}
    spec = compose_spec(s)
    assert spec["services"]["npm"]["ports"] == ["0.0.0.0:80:80", "0.0.0.0:443:443", "127.0.0.1:81:81"]
    assert spec["services"]["xui"]["ports"] == ["127.0.0.1:2053:2053"]
    assert "path=%2Fabc" in client_uri(s)
    print("Self-test passed (input validation, compose isolation, URI encoding).")


def banner(subtitle="Server management"):
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="")
    width = 54
    print(style("╔" + "═" * width + "╗", "blue"))
    print(style("║" + "  S E R M A K E".ljust(width) + "║", "blue"))
    print(style("║" + ("  Server provisioning & management     v" + VERSION).ljust(width) + "║", "blue"))
    print(style("╚" + "═" * width + "╝", "blue"))
    print("  " + style(subtitle, "bold") + "\n")


def choose(options, prompt="Select an option", default=None):
    for number, label in options:
        print(f"  {style(str(number).rjust(2), 'blue')}  {label}")
    print()
    allowed = {str(n) for n, _ in options}
    while True:
        answer = ask(prompt, default).translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
        if answer.lower() == "c":
            if sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            for number, label in options:
                print(f"  {style(str(number).rjust(2), 'blue')}  {label}")
            continue
        if answer in allowed:
            return answer
        print(style("  Invalid option. Try again.", "yellow"))


def install_mode():
    banner("Choose installation mode")
    return {"1": "simple", "2": "advanced", "0": None}[choose([
        ("1", "Simple Install  —  Recommended / automatic defaults"),
        ("2", "Advanced Install —  Customize ports, proxy and SSH"),
        ("0", "Exit"),
    ], default="1")]


def register_secrets(s):
    REDACTIONS.update(str(s[k]) for k in ("panel_password", "npm_password", "client_uuid", "ws_path", "panel_path",
                                                "web_password", "web_session_secret", "web_path", "safari_path")
                     if s.get(k))


def create_dns_records(s, domain, token, zone_id):
    for desired in dns_plan(domain, token, zone_id):
        record = dict(desired)
        update_id = record.pop("_update_id", None)
        if update_id:
            path = f"/zones/{zone_id}/dns_records/{update_id}"
            current = cf(token, path)
            require(all(current.get(k) == record[k] for k in ("name", "type", "content")),
                    "DNS record changed during migration; no overwrite attempted.")
            if current.get("proxied") is not True:
                cf(token, path, "PATCH", {"proxied": True, "ttl": 1})
            result = cf(token, path)
            require(all(result.get(k) == record[k] for k in ("name", "type", "content", "proxied")),
                    "Cloudflare did not confirm the proxied record.")
            log(f"DNS proxy enabled: {record['name']}")
        else:
            result = cf(token, f"/zones/{zone_id}/dns_records", "POST", record)
            if isinstance(result, dict) and result.get("id"):
                s.setdefault("owned_dns", []).append({"zone": domain["zone"], "zone_id": zone_id,
                                                     "id": result["id"], "record": record})
                save_state(s)
            log(f"DNS created: {record['name']}")
    # Reconcile ownership after an interrupted migration, without adopting unrelated DNS.
    for entry in s.get("owned_dns", []):
        old = entry["record"]
        if (entry["zone_id"] == zone_id and old.get("name") in (domain.get("panel"), domain.get("proxy"))
                and old.get("type") == "A" and old.get("content") == s["public_ip"] and not old.get("proxied")):
            current = cf(token, f"/zones/{zone_id}/dns_records/{entry['id']}")
            if all(current.get(k) == old.get(k) for k in ("name", "type", "content")) and current.get("proxied") is True:
                old.update(proxied=True, ttl=current.get("ttl", 1))
    domain["proxied"] = True
    save_state(s)


def ensure_cloudflare_websockets(token, zone_id):
    ensure_cloudflare_setting(token, zone_id, "websockets", "on", "WebSockets")


def ensure_cloudflare_setting(token, zone_id, setting_name, expected, label):
    require(re.fullmatch(r"[a-z0-9_]+", setting_name) and expected in ("on", 2),
            "Invalid managed Cloudflare setting.")
    path = f"/zones/{zone_id}/settings/{setting_name}"
    setting = cf(token, path)
    if str(setting.get("value")) == str(expected):
        return
    require(setting.get("editable") is not False,
            f"Cloudflare {label} is unavailable; check zone settings and plan support.")
    cf(token, path, "PATCH", {"value": expected})
    require(str(cf(token, path).get("value")) == str(expected),
            f"Cloudflare did not persist the required {label} setting.")


def ensure_cloudflare_optional_setting(token, zone_id, setting_name, expected, label):
    """Best-effort a documented dashboard feature absent from the Zone Settings API."""
    try:
        ensure_cloudflare_setting(token, zone_id, setting_name, expected, label)
    except Failure as exc:
        detail = str(exc.detail or "")
        unavailable = (exc.http_status in (400, 404)
                       and re.search(r"undefined zone setting|not found", detail, re.I))
        if not unavailable:
            raise
        note(f"Cloudflare does not expose the {label} toggle through this zone API; "
             "continuing with the authenticated XHTTP end-to-end test.", important=True)
        return False
    return True


def ensure_cloudflare_xhttp(token, zone_id):
    """Enable API-backed XHTTP features; validate packet-up with a real client later."""
    ensure_cloudflare_setting(token, zone_id, "http2", "on", "HTTP/2")
    ensure_cloudflare_setting(token, zone_id, "http3", "on", "HTTP/3")
    grpc_api = ensure_cloudflare_optional_setting(token, zone_id, "grpc", "on", "gRPC")
    ensure_cloudflare_setting(token, zone_id, "origin_max_http_version", 2,
                              "HTTP/2 to Origin")
    return {"grpc_api": grpc_api}


def secure_mobile_migration(s):
    require(s["phase"] == "complete" and s.get("backend_tls"), "Complete end-to-end TLS provisioning first.")
    require(not PENDING.exists(), "Wait for security rollback before migration.")
    verify_managed_compose(s)
    verify_origin(s)
    recover_safari_path(s)
    domains = [s] + [d for d in s.get("domains", []) if d.get("phase") == "complete"]
    if len(domains) != 1 + len(s.get("domains", [])):
        note("Pending additional domains are not changed; resume them from Manage domains after migration.", important=True)
    plans = []
    for d in domains:
        token, zone_id = dns_token_for(d["zone"])
        dns_plan(d, token, zone_id)
        plans.append((d, token, zone_id, cloudflare_ssl_plan(d, token, zone_id)))
    # Existing DNS-only records become proxied before the firewall blocks direct web access.
    for d, token, zone_id, plan in plans:
        cloudflare_ssl_apply(d, zone_id, plan)
        if d.get("proxy"):
            ensure_cloudflare_websockets(plan["token"] if plan else token, zone_id)
        create_dns_records(s, d, token, zone_id)
    install_origin_guard()
    for d, token, zone_id, plan in plans:
        audit_origin_dns(s, d, token, zone_id)
    xray_changed = mobile_xray_upgrade(s)
    proxy_changed = mobile_proxy_upgrade(s)
    if xray_changed or proxy_changed:
        reset_ios_results_after_transport_change()
    write_results(s)
    try:
        wait_for("Cloudflare public route", lambda: verify_public(s, data=True), seconds=90)
    except Failure as exc:
        note("Cloudflare data test not verified: " + str(exc), important=True)
        note("Origin guard and orange cloud are retained; use mobile diagnostics after DNS propagation.", important=True)
    note("Origin protection and mobile transport updated. Existing client UUIDs, hostnames and certificates retained.")


def audit_origin_dns(s, domain, token, zone_id):
    """Proxy stale SERMAKE hostnames; report other origin-pointing records."""
    managed = {name for d in [s] + s.get("domains", []) for name in (d.get("panel"), d.get("proxy")) if name}
    zone = re.escape(domain["zone"])
    stale_pattern = re.compile(rf"^(?:panel|node)-[0-9a-f]{{8}}\.{zone}$")
    for page in range(1, 101):
        records = cf(token, f"/zones/{zone_id}/dns_records?per_page=100&page={page}")
        require(isinstance(records, list), "Cloudflare DNS audit returned an invalid response.")
        for row in records:
            exposed = (row.get("type") == "A" and row.get("content") == s["public_ip"]
                       and row.get("proxied") is not True)
            if not exposed or row.get("name") in managed:
                continue
            if stale_pattern.fullmatch(str(row.get("name", ""))) and isinstance(row.get("id"), str):
                changed = cf(token, f"/zones/{zone_id}/dns_records/{row['id']}",
                             "PATCH", {"proxied": True})
                require(changed.get("proxied") is True,
                        f"Cloudflare did not proxy stale SERMAKE record: {row.get('name')}")
                note(f"Protected stale SERMAKE DNS record behind Cloudflare: {row.get('name')}")
            else:
                note(f"Potential origin disclosure in unrelated DNS record: {row.get('name')} ({row.get('type')}); review manually.", important=True)
        if len(records) < 100:
            return
    note("DNS audit incomplete: too many records; review the zone manually.", important=True)


CITY_CODES = {"london":"lon", "frankfurt":"fra", "frankfurt am main":"fra", "amsterdam":"ams", "paris":"par",
              "helsinki":"hel", "stockholm":"sto", "berlin":"ber", "dubai":"dxb",
              "istanbul":"ist", "singapore":"sin", "new york":"nyc", "los angeles":"lax",
              "tehran":"thr", "warsaw":"waw", "nuremberg":"nue", "munich":"muc"}

def geographic_name(country, city, identity):
    country = country.lower()
    require(re.fullmatch(r"[a-z]{2}", country), "Unknown location country.")
    country = "uk" if country == "gb" else country
    city = unicodedata.normalize("NFKD", city).encode("ascii", "ignore").decode().lower().strip()
    code = CITY_CODES.get(city) or re.sub(r"[^a-z0-9]", "", city)[:8]
    require(bool(code), "Unknown location city.")
    return f"{country}-{code}-{hashlib.sha256(identity.encode()).hexdigest()[:6]}"

PAIR_HOME = Path("/var/lib/sermake-pair")
PAIR_STATE = PAIR_HOME / "pair.json"
FLEET_HOME = Path("/var/lib/sermake-panels")
PAIR_ASSETS = {
    "panel_quality.py": "1d1df9f072a4ea94be8da37cdc77cbe15aa67751318a9c47406709d1d4051e89",
    "fleet_runtime.py": "8a2a72649e4378768b53ac11ca848b6fe04335f10d930d5617957d67e1cfae47",
    "fleet_panels.py": "48477eb723d3590c0b4f1ea624b2cc3a6b9ae054cf0e387e49d7d5e5ca7206b0",
    "fleet_install.py": "cb756bfac0de8ecdeb10009995fff52c62eb6c1afb5cf67ccfe9c33a34e44c4b",
    "pairing.py": "6696cdf678737783eeb029df5bc39e70c39c1e598732176731c92b42026feb7e",
    "pair_route.py": "da64d4b2a8ae08bc85dea372f095d66a714bf12a24166e51a73d8363f0e90adf",
    "pair-warp.Dockerfile": "69c69b5ae140de41bda326ffc7020583e0148863c5fbdfc50ae2b04e91d8a993",
    "relay_issue.py": "57130f26ada0886c328bc45edde6f6193ee61f8bd9fd4946ec9dcb36c32c05d0",
    "relay_maintenance.py": "01556901a0ba4f8acf5560b25555646f1fc045cd03a723b7c6e1683dc35bb0f0",
    "relay_policy.py": "847e5d0925eba5ed64d947e706dbec6931b0fd75f4278cf1801ea20bc2ab0788",
    "relay_warp.py": "266f55a8196a927e6cb2677ace7f198e64dde859335eea1c59fd016383651600",
    "relay_parallel.py": "4891e137361aede2e8158942c863cdcb224de094e0706bb4b021a959a924ccf2",
    "relay_warp_entry.sh": "4c69f3a2a4456cea5ee1966d808d44722946a7161ba0687584fcbe5eb11996cf",
    "sermake-parallel-link.service": "c65af8b973c6d8f32bb9e660ecbce0e9ba13ada4d67c0ad860ad507aeb09a08e",
    "sermake-parallel.service": "aada32c227824c74306880431075fa5a8fa6619ae8dfe868d9c079b30932fb88",
    "sermake-relay-core.warp.service": "51d3b62ab5badac01f13335027d212daca882437478b032e24ad2c9937e5be99",
    "sermake-warp-full.service": "7d4735a6cec330960fd173880e32644523ab74fb8e559489af734135fff12adf",
    "panel_node.py": "5102e38aef7e50f6f7561d68aa1f3a44efcfd6f47fe791cce03248ac62599a5b",
    "panel_setup.py": "1c147a82f6815eea1681a3e69f2104350f9401b99f0f443bda9c457cd8c03047",
    "panel_direct.py": "2434db4c97e02597adfbb915a4355e8e7d015205ca9dc8b3db3cafeb8330717a",
    "panel_certs.py": "6cd93304fb3212384c5eca7aaffe03ee089b203cc20b9e7692631aea9c451a51",
    "sermake_profiles.py": "7358f530c6cc7fc0ad67540a99d87ad310e214498581d4b370b3dfeb17803a24",
}
PAIR_BASE = ("pairing.py", "relay_parallel.py", "sermake-parallel-link.service", "sermake-parallel.service")


def country_role(address):
    """Use country agreement only, independent of city naming and the host locale."""
    address = valid_public_ipv4(address)
    require(address, "Invalid public IPv4.")
    votes = []
    for url, field in ((f"https://ipwho.is/{address}", "country_code"),
                       (f"https://ipinfo.io/{address}/json", "country"),
                       (f"https://ipapi.co/{address}/json/", "country_code")):
        try:
            record = request(url, timeout=6)
        except (Failure, OSError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("error") or record.get("success", True) is not True:
            continue
        country = record.get(field)
        if (record.get("ip", address) == address and isinstance(country, str)
                and re.fullmatch("[a-zA-Z]{2}", country) and country.upper() not in ("XX", "ZZ")):
            votes.append(country.upper())
    for country in votes:
        if votes.count(country) >= 2:
            return ("iran" if country == "IR" else "exit"), country
    return None, None


def choose_role(ip, pair_only=False):
    role, country = country_role(ip)
    banner("Choose this server's role")
    if role:
        note(f"Estimated country {country}. Suggested role: {role}. Override if needed.")
    else:
        note("Country unavailable or conflicting. Select the role explicitly.", important=True)
    options = [("1", "Iran gateway  /  receive a one-time invitation"),
               ("2", "Foreign exit  /  issue a one-time invitation")]
    if not pair_only:
        options.append(("3", "Standalone Cloudflare installation"))
        options.append(("4", "Independent 3x-ui panels / automatic Direct and WARP selection"))
    options.append(("0", "Cancel"))
    return {"1": "iran", "2": "exit", "3": "standalone", "4": "panels", "0": None}[
        choose(options, default={"iran": "1", "exit": "2"}.get(role))]


def pair_preflight(address, override="auto"):
    suggested, country = country_role(address)
    role = suggested if override == "auto" else override
    require(role in (None, "iran", "exit"), "Unknown pair role.")
    assigned = json.loads(run("ip", "-j", "-4", "address", "show", capture=True, timeout=8))
    local = any(x.get("local") == address for dev in assigned for x in dev.get("addr_info", []))
    busy = set()
    for row in run("ss", "-Hltun", capture=True, timeout=8).splitlines():
        parts = row.split()
        if len(parts) >= 5 and parts[4].split(":")[-1].isdigit():
            busy.add(int(parts[4].split(":")[-1]))
    ports = {"iran": {24443, 24445, 24446, *range(30273, 30280), 31506, 31508, 31606, 31608, 31620, 31621},
             "exit": {18443, 19443, 19444, 28473, 28474, 30273, 31502, 31504, 31509,
                      31580, 31604, 31620, 31621, 31630, 31631}}
    if role == "exit" and not STATE.exists():
        ports["exit"].update({80, 443, 81, 2053})
    conflicts = sorted(busy.intersection(ports.get(role, set())))
    occupied = any(p.exists() or p.is_symlink() for p in (
        WG_LINK_CONFIG, Path("/sys/class/net/sm-pair"), Path("/opt/sermake-relay"),
        Path("/etc/sermake-split"), Path("/usr/local/lib/sermake-link"), TOKEN_DIR / "relay.json"))
    blockers = []
    if not role:
        blockers.append("role requires manual selection")
    if not local:
        blockers.append("public IPv4 not assigned to a local interface")
    if occupied or PAIR_STATE.exists():
        blockers.append("existing pair or relay")
    if conflicts:
        blockers.append("pair port conflict")
    if role == "iran" and ROOT.exists():
        blockers.append("existing primary installation")
    if os.uname().machine != "x86_64":
        blockers.append("amd64 required for pair helpers")
    if role == "exit" and not Path("/dev/net/tun").exists():
        blockers.append("WARP needs /dev/net/tun")
    if PENDING.exists():
        blockers.append("security transaction pending")
    return dict(country=country, suggested=suggested, role=role, locally_assigned=local,
                occupied=occupied, conflicts=conflicts, blockers=blockers)


def pair_state():
    require(not PAIR_HOME.is_symlink() and PAIR_HOME.resolve() == PAIR_HOME, "Unsafe pair directory.")
    if not PAIR_STATE.exists() and not PAIR_STATE.is_symlink():
        return None
    private_directory(PAIR_HOME)
    obj = json.loads(read_private_text(PAIR_STATE))
    require(isinstance(obj, dict) and obj.get("version") == 1 and obj.get("role") in ("iran", "exit")
            and type(obj.get("full")) is bool and obj.get("phase") in
            ("preparing", "waiting", "connecting", "connected"), "Unrecognized pair state.")
    return obj


def pair_status(current):
    require(current, "No automatic pair on this host.")
    if current.get("recommended"):
        print("  Recommended at installation:", current["recommended"])
    print("  Role: " + current["role"] + "   Enrollment: " + current["phase"])
    if current["phase"] != "connected":
        note("Interrupted setup. Run sermake --unpair on this host before retrying.", important=True)
        return False
    link = wireguard_status(probe=True)
    print("  WireGuard: " + wireguard_summary(link))
    ok = bool(link and link["state"] == "recent" and link["probe"])
    if current["role"] == "iran" and link and link.get("probe"):
        peers = run("wg", "show", "sm-pair", "endpoints", capture=True, quiet=True, timeout=4).split()
        parallel = len(peers) == 2 and peers[1] == "127.0.0.1:30277"
        print("  WireGuard endpoint: " + ("parallel" if parallel else "parallel inactive"))
        ok = ok and parallel
    for name in current.get("started", []):
        require(re.fullmatch(r"(?:wg-quick@sm-pair|sermake-[a-z0-9-]+)\.(service|timer|socket)", name),
                "Unknown service name.")
        p = subprocess.run(["systemctl", "is-active", "--quiet", name], timeout=10)
        print(f"  {name}: " + ("active" if p.returncode == 0 else "inactive"))
        ok = ok and p.returncode == 0
    return ok


def pair_modules(full, download=True, *, home=None):
    import importlib
    home = home or PAIR_HOME
    private_directory(home)
    names = tuple(PAIR_ASSETS) if full else PAIR_BASE
    for name in names:
        path = home / name
        require(not path.is_symlink(), "Unsafe pair helper.")
        if path.exists():
            require(path.is_file() and path.stat().st_uid == os.geteuid()
                    and not path.stat().st_mode & 0o022, "Unsafe pair helper.")
            if hashlib.sha256(path.read_bytes()).hexdigest() == PAIR_ASSETS[name]:
                continue
        require(download, "Unexpected pair helper. Use the same verified release to unpair.")
        with tempfile.TemporaryDirectory(dir=home) as tmp:
            candidate = Path(tmp) / name
            run("curl", "-q", "--proto", "=https", "-fsS", "--max-time", "50",
                "--max-filesize", "500000", REPO_RAW + name + "?v=" + VERSION, "-o", candidate, quiet=True)
            blob = candidate.read_bytes()
            require(hashlib.sha256(blob).hexdigest() == PAIR_ASSETS[name],
                    f"Checksum mismatch for {name}. Fetch the matching SERMAKE release.")
            if name.endswith(".py"):
                compile(blob, name, "exec")
            atomic_bytes(path, blob)
    sys.path.insert(0, str(home))
    sys.dont_write_bytecode = True
    return importlib.import_module("pairing"), importlib.import_module("pair_route") if full else None


def panels_action(release, address=None, *, status=False, sync=False):
    require(os.uname().machine == "x86_64", "The pinned standalone panel build requires amd64.")
    require(not any(x.exists() or x.is_symlink() for x in
                    (ROOT, PAIR_STATE, WG_LINK_CONFIG, TOKEN_DIR / "relay.json", PENDING, PROFILE_HOME)),
            "Use a fresh standalone server for independent panels. No migration of existing services.")
    require(FLEET_HOME.resolve() == FLEET_HOME, "Unsafe panel directory.")
    existing = (FLEET_HOME / "state.json").exists()
    require(existing or not (status or sync), "No independent panels configured.")
    private_directory(FLEET_HOME)
    # The installed launcher has no .py suffix. Use the already verified module.
    sys.modules.setdefault("servermaker", sys.modules[__name__])
    module, _ = pair_modules(True, download=not existing, home=FLEET_HOME / "code")
    import fleet_install as fleet
    fleet.rt.ROOT = FLEET_HOME
    fleet.rt.configure()
    try:
        if status:
            fleet.show(fleet.load())
        elif sync:
            fleet.reconcile(fleet.load())
        else:
            fleet.interactive(release, address)
    except module.PairError as exc:
        raise Failure(str(exc)) from None
    except (RuntimeError, ValueError, OSError, KeyError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        raise Failure("Independent panel operation failed: " + type(exc).__name__) from None


def pair_action(release, role, address, full=True, remove=False):
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Use a private interactive terminal for pairing.")
    require(not PENDING.exists(), "A security transaction is pending.")
    existing = pair_state()
    if existing and not remove:
        require(existing["role"] == role and existing["full"] == full,
                "This server already has a different role or pair. No changes were made.")
        require(pair_status(existing), "Pair not ready. Check the existing services before retrying.")
        return
    if remove:
        require(existing, "No automatic pair on this host.")
        if existing.get("panel4"):
            note("Unpairing deletes this worker, its users and keys. On the exit it also removes the four native inbounds from the central panel.",important=True)
        if not yes("Stop and remove this host's automatic pair, including its private keys and mobile profile?"):
            return
        full = existing["full"]
    else:
        require(role in ("iran", "exit") and valid_public_ipv4(address), "Invalid pair role or address.")
        require(os.uname().machine == "x86_64", "Automatic pairs currently require Ubuntu amd64.")
        if full:
            plan = pair_preflight(address, role)
            require(not plan["blockers"], "Cannot pair this host: " + ", ".join(plan["blockers"]))
        require(not WG_LINK_CONFIG.exists() and not WG_LINK_CONFIG.is_symlink()
                and not Path("/sys/class/net/sm-pair").exists()
                and not (TOKEN_DIR / "relay.json").exists(), "A private pair already exists. It will not be replaced.")
        if role == "iran":
            require(not STATE.exists() and not ROOT.exists(), "Use a separate Iran entry without a primary stack.")
        if full and role == "exit":
            if not STATE.exists() or read_state().get("phase") != "complete":
                note("Complete the Cloudflare setup first. Choose Finish in its copy menu to continue pairing.")
                if not provision(release, address, panel4=True):
                    return
            s = read_state()
            require(s.get("panel4") and s["images"]["xui"] == XUI_IMAGE,
                    "The four native profiles require a fresh 4.0 pair install. No migration of existing panels.")
            configure_runtime(s)
            register_secrets(s)
            require(s["public_ip"] == address and not s.get("cleanup_started") and not PENDING.exists()
                    and origin_guard_status(), "Complete origin protection before pairing.")
            verify_origin(s)
            verify_public(s, data=True)
            require(yes("Accept https://www.cloudflare.com/application/terms/ and register a separate personal WARP exit?"),
                    "No WARP registration or direct fallback was created.")
        check_launcher_paths()
        install_local_command()
        install_alias()
    module, route = pair_modules(full, download=not remove)
    try:
        if remove:
            module.remove(existing,sys.modules[__name__])
            note("Local pair removed. Unpair the other host separately. The primary stack is unchanged.")
            return
        def invitation():
            require(os.isatty(sys.stdin.fileno()), "A secure terminal is required.")
            code = prompt_secret("  Paste the foreign server's SM1 invitation (hidden): ").strip()
            REDACTIONS.add(code)
            endpoint, _, _, _, kind = module.parse_code(code, time.time())
            require(kind == full and endpoint != address, "Wrong pairing mode or same server.")
            return code
        def display(value):
            REDACTIONS.add(value)
            print("\n  Private one-time invitation. Expires in 15 minutes. Keep this terminal open.\n")
            print(value, flush=True)
            print("\n  Waiting for the Iran server on TCP 28474 ...", flush=True)
        note("Preparing the isolated pair. Existing host routes and other services will be preserved.")
        module.setup(dict(role=role, ip=address, full=full, panel4=full),
                     invitation if role == "iran" else None, display, route, sys.modules[__name__])
        note("Pair connected. Both sides verified the private data path.")
        if full:
            note("Manage Direct, Direct IP, Relay and Relay WARP in 3x-ui on the foreign server. Open Inbounds for clients and QR codes.")
    except module.PairError as exc:
        raise Failure(str(exc)) from None
    except Exception as exc:
        raise Failure(f"Pair setup stopped ({type(exc).__name__}). Check sermake --pair-status on both hosts.") from None




def configure_hostname(s):
    if s.get("hostname") == socket.gethostname():
        return
    ip = str(ipaddress.IPv4Address(s["public_ip"]))
    reports = []
    for endpoint, key in ((f"https://ipwho.is/{ip}", "country_code"),
                          (f"https://ipinfo.io/{ip}/json", "country"),
                          (f"https://ipapi.co/{ip}/json/", "country_code")):
        try:
            report = request(endpoint, timeout=7)
            country, city = report.get(key), report.get("city")
            if (isinstance(country, str) and re.fullmatch(r"[a-zA-Z]{2}", country)
                    and isinstance(city, str) and 0 < len(city.strip()) <= 80
                    and report.get("success", True) is not False and not report.get("error")):
                city = "".join(ch for ch in city if ch.isprintable()).strip()
                if city:
                    reports.append((country.upper(), city))
        except (Failure, OSError, ValueError):
            pass
    if not reports:
        note("IP location unavailable; hostname left unchanged.")
        return
    identity = Path("/etc/machine-id").read_text().strip() + ":" + ip
    # Prefer agreement of two independent providers. One usable report is an
    # estimate; conflicting reports with no majority are not used.
    names = [geographic_name(c, city, identity) for c, city in reports]
    best = max(set(names), key=names.count)
    if len(names) > 1 and names.count(best) <= len(names)//2:
        note("IP location providers disagree; hostname left unchanged.")
        return
    country, city = reports[names.index(best)]
    name = geographic_name(country, city, identity)
    hosts = Path("/etc/hosts")
    require(hosts.is_file() and not hosts.is_symlink(), "Unsafe /etc/hosts file.")
    before = hosts.read_text()
    old = socket.gethostname()
    # The old name remains a local alias; never overwrite existing host entries.
    lines = before.splitlines()
    for i, line in enumerate(lines):
        data, sep, comment = line.partition("#")
        parts = data.split()
        if parts and parts[0] == "127.0.1.1":
            lines[i] = "127.0.1.1 " + " ".join(dict.fromkeys([name, old] + parts[1:])) + (" #" + comment if sep else "")
            break
    else:
        lines.append(f"127.0.1.1 {name} {old}")
    cloud = Path("/etc/cloud/cloud.cfg.d")
    cfg = cloud / "99-sermake-hostname.cfg"
    require(not cfg.is_symlink() and (not cfg.exists() or cfg.read_text() == "preserve_hostname: true\n"), "Hostname cloud-init configuration conflicts.")
    atomic_text(hosts, "\n".join(lines)+"\n", hosts.stat().st_mode & 0o777)
    try:
        run("hostnamectl", "set-hostname", name)
        if cloud.is_dir():
            atomic_text(cfg, "preserve_hostname: true\n", 0o644)
    except (Failure, OSError):
        atomic_text(hosts, before, hosts.stat().st_mode & 0o777)
        run("hostnamectl", "set-hostname", old)
        raise
    s["hostname"], s["location"] = name, f"{city}, {country} (IP estimate)"
    save_state(s)
    note(f"Hostname: {name}")

def provision(release, public_ip=None, *, panel4=False):
    require(not PENDING.exists(), "A security transaction is pending. Wait for confirmation or rollback.")
    if STATE.exists():
        s = read_state()
        configure_runtime(s)
        register_secrets(s)
        require(not s.get("cleanup_started"), "Cleanup was interrupted. Finish cleanup from the management menu.")
        if (ROOT / ".tls-migration").exists():
            recover_tls_transaction(s)
        if s["phase"] == "complete":
            install_local_command()
            install_alias(s)
            with stage(1, 2, "Configuring secure panel and inbound TLS"):
                enable_backend_tls(s)
            with stage(2, 2, "Detecting server location and name"):
                try:
                    configure_hostname(s)
                except (Failure, OSError, ValueError) as exc:
                    log("Hostname unchanged: " + type(exc).__name__)
            with stage(1, 1, "Protecting origin and updating mobile transport"):
                secure_mobile_migration(s)
            with stage(1, 1, "Enabling SERMAKE web dashboard"):
                ensure_web_dashboard(s)
            if not CONFIRMED.exists():
                try:
                    secure_host(s, approved=True, interactive_keys=False)
                except Failure as exc:
                    show_failure(exc)
            note("Existing installation updated; applications and credentials preserved.")
            return True
        banner("Resume installation")
        note(f"Resuming phase: {s['phase']}; existing settings and client will be retained.")
    else:
        require(not ROOT.exists(), f"{ROOT} exists without managed state; inspect manually.")
        mode = install_mode()
        if mode is None:
            return False
        banner("Simple installation" if mode == "simple" else "Advanced installation")
        configure_runtime({})
        s = new_state(public_ip, mode)
        if panel4:
            s.update(panel4=True,ssh_guard=True)
        configure_runtime(s)
        register_secrets(s)
        check_ports()
    check_launcher_paths()
    token, zone_id = dns_token_for(s["zone"])
    resolve_admin_email(s, token)
    dns_plan(s, token, zone_id)
    ssl_plan = cloudflare_ssl_plan(s, token, zone_id)
    if not STATE.exists():
        print("\n" + style("  Installation plan", "bold"))
        print(f"  Public IPv4       {s['public_ip']} (detected)")
        print(f"  Panel             https://{s['panel']}")
        print(f"  Client            {s['proxy']}  |  VLESS + WS + TLS")
        print("  Cloudflare        Proxied panel + client / Full (strict)")
        print(f"  Private ports     Panel {PANEL_PORT} / NPM {NPM_PORT} / Inbound {INBOUND_PORT}")
        print(f"  Fail2ban          {'Enabled' if s['ssh_guard'] else 'Skipped'}")
        print("  SSH / Firewall    Preserve SSH ports, automatic local checks and rollback")
        print("  Certificates      Let's Encrypt DNS-01 / automatic renewal")
        if s.get("mode") != "simple":
            require(yes("Start installation?"), "Installation cancelled before creating state.")
        ROOT.mkdir(mode=0o700)
        save_state(s)
    install_local_command()
    banner("Installing server")
    with stage(1, 8, "Installing Docker and Compose"):
        install_docker(release)
    with stage(2, 8, "Protecting origin and starting services"):
        install_origin_guard()
        prepare_stack(s)
    with stage(3, 8, "Configuring 3x-ui and initial client"):
        if s["phase"] in ("prepared", "panel-configured"):
            setup_xui(s)
    with stage(4, 8, "Configuring Nginx Proxy Manager and certificates"):
        if s["phase"] in ("inbound-configured", "proxy-configured"):
            setup_npm(s, token)
    with stage(5, 8, "Enabling and checking end-to-end TLS"):
        wait_for("HTTPS and WebSocket origin", lambda: verify_origin(s), seconds=120)
        enable_backend_tls(s)
        mobile_xray_upgrade(s)
    with stage(6, 8, "Configuring Cloudflare SSL and DNS"):
        cloudflare_ssl_apply(s, zone_id, ssl_plan)
        ensure_cloudflare_websockets(ssl_plan["token"] if ssl_plan else token, zone_id)
        create_dns_records(s, s, token, zone_id)
        audit_origin_dns(s, s, token, zone_id)
    with stage(7, 8, "Setting up Fail2ban"):
        optional_ssh_guard(s)
    with stage(8, 8, "Saving configuration and shell alias"):
        install_alias(s)
        try:
            configure_hostname(s)
        except (Failure, OSError, ValueError) as exc:
            log("Hostname unchanged: " + type(exc).__name__)
        write_results(s)
        s["phase"] = "complete"
        save_state(s)
    print(style("  ✓ Application installed", "green"))
    print("\n" + style("  Host security", "bold"))
    try:
        secure_host(s, approved=True, interactive_keys=False)
    except Failure as exc:
        show_failure(exc)
    # UFW changes may recreate hooks; restore from the validated cache.
    origin_guard_apply()
    try:
        wait_for("Cloudflare public route", lambda: verify_public(s, data=True), seconds=90)
    except Failure as exc:
        note("Public Cloudflare data test not verified: " + str(exc), important=True)
    with stage(1, 1, "Enabling SERMAKE web dashboard"):
        ensure_web_dashboard(s)
    print("\n" + style("  Installation summary", "bold"))
    print("  " + style("✓", "green") + " Applications / HTTPS / DNS: ready")
    print("  " + style("✓", "green") + " Panel & inbound TLS: verified")
    print(f"  Hostname: {socket.gethostname()}")
    security_verified = CONFIRMED.exists()
    print("  " + style("✓" if security_verified else "!", "green" if security_verified else "yellow")
          + (" SSH / firewall: " + security_label() if security_verified else " SSH / firewall: not verified — retry from menu"))
    guard = s.get("ssh_guard_status", "not verified")
    print("  " + style("✓" if guard == "active" else "!", "green" if guard == "active" else "yellow")
          + f" Fail2ban: {guard}")
    print(f"  Panel  https://{s['panel']}{s['panel_path']}")
    print("  Command: sermake   |   Alias: c")
    print("  A changed server hostname will refresh the interactive shell after exiting setup.")
    copy_items_menu([("panel URL", f"https://{s['panel']}{s['panel_path']}"),
                     ("VLESS import link", client_uri(s)),
                     ("SERMAKE command", "sermake")], back_label="Finish", browser_state=s)
    return True


def list_domains(s):
    print(f"  {'Primary':12} {s['panel']}  |  {s['proxy']}")
    for d in s.get("domains", []):
        print(f"  {d.get('phase', '?'):12} {d.get('panel') or '-'}  |  {d.get('proxy') or '-'}")


def section(title):
    print("\n  " + style("╭─ " + title + " " + "─" * max(2, 43-len(title)), "blue"))

def field(label, value):
    print("  " + style("│", "blue") + f"  {label:<15} {value}")

def end_section():
    print("  " + style("╰" + "─" * 46, "blue"))

def details(s, target):
    require(s["phase"] == "complete", "Complete installation first.")
    banner("3x-ui access" if target == "xui" else "Nginx Proxy Manager access")
    copyable = []
    if target == "xui":
        section("PANEL")
        panel_url = f"https://{s['panel']}{s['panel_path']}"
        field("URL", panel_url)
        field("Username", s["panel_user"])
        field("Password", s["panel_password"])
        field("TLS", "End-to-end" if s.get("backend_tls") else "At reverse proxy")
        copyable.extend([("panel URL", panel_url), ("panel username", s["panel_user"]),
                         ("panel password", s["panel_password"])])
        for d in s.get("domains", []):
            if d.get("phase") == "complete" and d.get("panel"):
                alias = f"https://{d['panel']}{s['panel_path']}"
                field("Panel alias", alias)
                copyable.append(("panel alias", alias))
        end_section()
        section("CLIENT CONNECTIONS")
        nodes = [s["proxy"]] + [d["proxy"] for d in s.get("domains", [])
                                 if d.get("phase") == "complete" and d.get("proxy")]
        field("Transport", "VLESS / WebSocket / TLS")
        field("Certificate", "Verified by client (no insecure mode)")
        for node in nodes:
            field("Hostname", node)
            print("  " + style("│  Import link", "dim"))
            uri = client_uri(s, node)
            print("  " + uri)
            copyable.append((f"VLESS link for {node}", uri))
        end_section()
    else:
        section("ADMIN ACCOUNT")
        field("Local URL", "http://127.0.0.1:8181/")
        field("Email", s["email"])
        field("Password", s["npm_password"])
        copyable.extend([("NPM local URL", "http://127.0.0.1:8181/"),
                         ("NPM email", s["email"]), ("NPM password", s["npm_password"])])
        end_section()
        section("PRIVATE SSH TUNNEL")
        user = os.environ.get("SUDO_USER") or "root"
        conn = os.environ.get("SSH_CONNECTION", "").split()
        port = conn[3] if len(conn) == 4 and conn[3].isdigit() else "22"
        tunnel = f"ssh -N -L 8181:127.0.0.1:{NPM_PORT} -p {port} {user}@{s['public_ip']}"
        print("  " + tunnel)
        copyable.append(("NPM SSH tunnel command", tunnel))
        end_section()
    print("\n  " + style("Private credentials — do not share.", "yellow"))
    print()
    actions = [("1", "Copy a displayed link, credential or command")]
    if target == "xui":
        actions.append(("2", "Create one-time panel login link"))
    actions.append(("0", "Back"))
    action = choose(actions, default="0")
    if action == "1":
        copy_items_menu(copyable, back_label="Back", browser_state=s)
    elif action == "2":
        quick_panel_login(s)
        prompt_input("\n  Press Enter to return to the menu...")

def usage_bar(used, total):
    percent = min(100, max(0, round(100 * used / max(total, 1))))
    filled = percent * 14 // 100
    return style("━" * filled, "yellow" if percent >= 85 else "green") + style("─" * (14-filled), "dim") + f" {percent:3}%"

def container_states(raw):
    try:
        values = json.loads(raw)
        if isinstance(values, dict):
            values = [values]
    except ValueError:
        values = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return {r.get("Service"): r for r in values if isinstance(r, dict)}

def host_status(s):
    banner("Server overview")
    mem = Path("/proc/meminfo").read_text()
    m = {a: int(b) for a, b in re.findall(r"^(MemTotal|MemAvailable):\s+(\d+)", mem, re.M)}
    disk = shutil.disk_usage("/")
    used, total = m.get("MemTotal", 0)-m.get("MemAvailable", 0), m.get("MemTotal", 0)
    section("SYSTEM")
    field("Hostname", socket.gethostname())
    field("Location", s.get("location", "Not detected"))
    field("Public IPv4", s["public_ip"])
    field("CPU", f"{os.cpu_count()} cores")
    field("Memory", f"{usage_bar(used,total)}  {used/1024**2:.1f}/{total/1024**2:.1f} GiB")
    field("Disk", f"{usage_bar(disk.used,disk.total)}  {disk.used/1024**3:.1f}/{disk.total/1024**3:.1f} GiB")
    end_section()
    section("SERVICES & SECURITY")
    rows = {}
    if COMPOSE.exists() and shutil.which("docker"):
        try:
            rows = container_states(compose("ps", "--all", "--format", "json", capture=True))
        except (Failure, ValueError):
            pass
    for svc, label in (("xui", "3x-ui"), ("npm", "Nginx Proxy")):
        row = rows.get(svc, {})
        running = row.get("State") == "running" and row.get("Health") != "unhealthy"
        field(label, style("● Running" if running else "● " + str(row.get("State") or "Unknown").title(), "green" if running else "yellow"))
    field("UFW / SSH", security_label())
    link = wireguard_status()
    if link:
        field("WireGuard", wireguard_summary(link))
    field("Fail2ban", "Active" if ok("systemctl", "is-active", "--quiet", "fail2ban") else "Inactive / unknown")
    field("Backend TLS", "Enabled" if s.get("backend_tls") else "Reverse proxy only")
    field("Origin guard", "Installed (Cloudflare only)" if origin_guard_status() else "Missing / unverified")
    if s["phase"] == "complete":
        try:
            verify_origin(s)
            field("HTTPS / WS", style("● Verified locally", "green"))
        except Failure:
            field("HTTPS / WS", style("● Check failed", "yellow"))
    else:
        field("Setup", s["phase"])
    end_section()
    print("  " + style("External SSH authentication and client traffic are not tested here.", "dim"))

def managed_backups():
    dest = ROOT / "backups"
    if not dest.exists():
        return []
    require(not dest.is_symlink() and dest.is_dir() and dest.stat().st_uid == os.geteuid(),
            "Backup directory is not safe.")
    return sorted([path for path in dest.iterdir()
                   if re.fullmatch(r"servermaker-\d{8}T\d{6}Z\.tar\.gz", path.name)
                   and not path.is_symlink() and path.is_file()
                   and path.stat().st_uid == os.geteuid()], reverse=True)

def backup_menu(s):
    while True:
        banner("Backup manager")
        files = managed_backups()
        section("SAVED BACKUPS")
        if not files:
            field("Archives", "None")
        for i, path in enumerate(files, 1):
            field(f"{i:02d}", f"{path.name}  ·  {path.stat().st_size/1024**2:.2f} MiB")
        end_section()
        options = [("1", "Create backup (brief downtime)")]
        if files:
            options += [("2", "Delete a backup"), ("3", "Delete all listed backups")]
        options += [("0", "Back")]
        choice = choose(options)
        if choice == "0":
            return
        require(not PENDING.exists(), "Wait for security rollback.")
        if choice == "1":
            with stage(1, 1, "Creating a consistent backup"):
                backup(s)
            note("Backup saved.")
        elif choice == "2":
            selected = choose([(str(i), path.name) for i, path in enumerate(files, 1)] + [("0", "Back")], "Choose backup")
            if selected != "0":
                path = files[int(selected)-1]
                if yes(f"Delete {path.name}?"):
                    require(path in managed_backups(), "Backup changed; refresh the list.")
                    path.unlink()
                    note("Backup deleted.")
        elif choice == "3" and yes(f"Permanently delete all {len(files)} listed backups?"):
            current = managed_backups()
            require(all(path in current for path in files), "Backup list changed.")
            for path in files:
                path.unlink()
            note("Backups deleted.")
        prompt_input("\n  Press Enter to continue...")


def xui_menu(s):
    require(s["phase"] == "complete", "Complete installation first.")
    while True:
        banner("3x-ui management")
        choice = choose([("1", "Show panel and client credentials"),
                         ("2", "Native 3x-ui settings (read-only)"),
                         ("3", "Start panel"), ("4", "Stop panel"), ("5", "Restart panel"),
                         ("6", "View panel logs (last 100 lines)"),
                         ("7", "Open native x-ui terminal menu, if supported by the image"),
                         ("0", "Back")])
        if choice == "0":
            return
        if choice == "1":
            details(s, "xui")
            continue
        elif choice == "2":
            # Native binary output may contain private credentials; display only, never log it.
            settings_output = compose("exec", "-T", "xui", "/app/x-ui", "setting", "-show", capture=True)
            print(settings_output)
            copy_items_menu([("displayed 3x-ui settings", settings_output)], back_label="Back", browser_state=s)
        elif choice in {"3", "4", "5"}:
            require(not PENDING.exists(), "Wait for SSH security confirmation or rollback.")
            action = {"3": "start", "4": "stop", "5": "restart"}[choice]
            if action == "stop" and not yes("Stop 3x-ui and disconnect clients?"):
                continue
            with stage(1, 1, action.capitalize() + " 3x-ui"):
                compose(action, "xui")
            note("Done.")
        elif choice == "6":
            print(compose("logs", "--tail", "100", "xui", capture=True))
        elif choice == "7":
            require(not PENDING.exists(), "Wait for SSH security confirmation or rollback.")
            path = compose("exec", "-T", "xui", "sh", "-c", "command -v x-ui || true", capture=True).strip()
            if path in ("/usr/bin/x-ui", "/usr/local/bin/x-ui", "/usr/local/sbin/x-ui"):
                note("The native menu may change settings managed by SERMAKE. Changing credentials, ports or paths can break automation.")
                if yes("Open the native menu?"):
                    subprocess.run(["docker", "compose", "-p", "servermaker", "-f", str(COMPOSE),
                                    "exec", "xui", path], check=False)
            else:
                note("This container image does not provide the native system-service shell menu. Use the Docker-aware options above.")
        prompt_input("\n  Press Enter to continue...")


def repair(s):
    require(s["phase"] == "complete" and not PENDING.exists(), "Complete installation and security verification first.")
    verify_managed_compose(s)
    if not yes("Recreate only managed containers using current pinned images and existing databases? Brief downtime"):
        return
    with stage(1, 3, "Pulling pinned images"):
        compose("pull")
    with stage(2, 3, "Recreating managed containers"):
        compose("up", "-d", "--force-recreate")
    with stage(3, 3, "Checking origin"):
        wait_for("origin", lambda: verify_origin(s), seconds=120)
        secure_mobile_migration(s)
    note("Repair finished. Existing client UUIDs, certificates and configuration retained.")


def verify_managed_compose(s):
    require(COMPOSE.is_file() and not COMPOSE.is_symlink() and
            COMPOSE.read_text() == json.dumps(compose_spec(s), indent=2) + "\n",
            "Compose file differs from the managed template; refusing destructive action.")


def remove_owned_dns(s):
    records = s.get("owned_dns", [])
    if not records:
        note("No recorded DNS ownership; existing Cloudflare records will be preserved.", important=True)
        return []
    remaining = []
    groups = {}
    for entry in records:
        groups.setdefault((entry["zone"], entry["zone_id"]), []).append(entry)
    for (zone, zone_id), entries in groups.items():
        try:
            token, _ = dns_token_for(zone, allow_prompt=False, expected_zone_id=zone_id)
        except (Failure, OSError, ValueError):
            token = None
        if not token:
            remaining.extend(entries)
            note(f"WARNING: no valid saved DNS credential for {zone}; its DNS records remain unchanged.", important=True)
            continue
        for entry in entries:
            path = f"/zones/{entry['zone_id']}/dns_records/{entry['id']}"
            name = entry["record"]["name"]
            try:
                current = cf(token, path)
                if not all(current.get(k) == v for k, v in entry["record"].items()):
                    remaining.append(entry)
                    note(f"DNS record {name} was modified; left unchanged.", important=True)
                    continue
                cf(token, path, "DELETE")
                note(f"Removed managed DNS record {name}")
            except Failure as exc:
                # A missing ID is already removed; other errors are preserved for review.
                if "HTTP 404" in str(exc):
                    continue
                remaining.append(entry)
                note(f"Could not remove DNS record {name}; left unchanged ({exc}).", important=True)
    return remaining


def safe_cleanup_root():
    require(ROOT.is_dir() and not ROOT.is_symlink() and ROOT.stat().st_uid == 0,
            "Managed directory is missing or unsafe.")
    allowed = {"state.json", "compose.json", "credentials.txt", "client.txt", "npm", "xui", "security", "backups",
               "ios-compatibility.json", "xhttp-compatibility.json"}
    require(not ({item.name for item in ROOT.iterdir()} - allowed),
            "Unknown files exist in the managed directory; move them before cleanup.")
    # Never traverse bind mounts or separately mounted disks during a recursive deletion.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = line.split()[4]
        mount = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), mount)
        require(not (mount == str(ROOT) or mount.startswith(str(ROOT) + "/")),
                "A filesystem is mounted inside the managed directory; unmount it before cleanup.")


def uninstall_manager_files():
    try:
        forget_tokens()
    except (Failure, OSError, ValueError):
        note("WARNING: credential store could not be removed safely; inspect /etc/sermake.", important=True)
    if MENU_COMMAND.is_symlink() and MENU_COMMAND.readlink() == INSTALL:
        MENU_COMMAND.unlink()
    if INSTALL.is_file() and not INSTALL.is_symlink() and INSTALL.read_text().startswith('#!/usr/bin/env python3\n"""ServerMaker'):
        INSTALL.unlink()


def residual_project_resources():
    """Detect only Compose resources bearing SERMAKE's project label."""
    if not shutil.which("docker"):
        return []
    label = "label=com.docker.compose.project=servermaker"
    findings = []
    for command, kind in [(("ps", "-a"), "container"), (("network", "ls"), "network"), (("volume", "ls"), "volume")]:
        result = run("docker", *command, "--filter", label, "--format", "{{.ID}}" if kind == "container" else "{{.Name}}",
                     capture=True, timeout=30)
        findings.extend(kind + ": " + line for line in result.splitlines() if line.strip())
    return findings


def cleanup_without_state(reset=False):
    """Reset is idempotent when a prior cleanup already removed the whole stack."""
    require(not STATE.exists() and not STATE.is_symlink(),
            "State exists or is unsafe; use the verified cleanup path.")
    require(not PENDING.exists(), "Security confirmation or rollback must finish before cleanup.")
    require(not ROOT.is_symlink(), f"Unsafe managed directory symlink: {ROOT}")
    if ROOT.exists():
        require(ROOT.is_dir() and ROOT.stat().st_uid == os.geteuid(),
                f"Unsafe managed directory: {ROOT}")
        # A nonempty managed directory without state may contain real client
        # databases or unrelated data. Do not silently erase that ambiguous ownership.
        contents = [entry.name for entry in ROOT.iterdir()]
        require(not contents, f"State is missing but {ROOT} still contains data ({', '.join(sorted(contents)[:12])}). "
                              "No data was removed; inspect the residual installation before cleanup.")
    resources = residual_project_resources()
    require(not resources, "State is missing but managed Docker resources remain: " +
            ", ".join(resources[:12]) + ". No resources were removed; inspect ownership first.")
    require(not DOCKER_FIREWALL_UNIT.exists() and not DOCKER_FIREWALL_UNIT.is_symlink(),
            "State is missing but a Docker firewall persistence unit remains. Inspect before cleanup.")
    require(not any(path.exists() or path.is_symlink() for path in origin_units()),
            "Origin firewall unit remains without managed state; inspect manually.")
    if WEB_UNIT.exists() or WEB_UNIT.is_symlink():
        stop_web_dashboard()
    if ROOT.exists():
        # Empty directories are safe to remove; rmdir fails closed if new data appears.
        ROOT.rmdir()
    if reset:
        install_local_command()
        install_alias()
        note("No managed installation remains. Server is already reset.")
        note("SERMAKE launcher and Bash alias c are ready. For the current shell: source ~/.bashrc")
        note("Existing Cloudflare credentials and previously archived DNS records are preserved.")
    else:
        remove_alias({})
        uninstall_manager_files()
        note("No managed installation remains. SERMAKE uninstall complete.")
    return True


def cleanup(s, reset=False, confirmed=False):
    require(not pair_state(), "Run sermake --unpair before removing a paired installation.")
    require(not PENDING.exists(), "Security confirmation or rollback must finish before cleanup.")
    safe_cleanup_root()
    if COMPOSE.exists():
        verify_managed_compose(s)
    else:
        require(not shutil.which("docker") or not run("docker", "ps", "-a", "--filter",
                "label=com.docker.compose.project=servermaker", "--format", "{{.ID}}", capture=True).strip(),
                "Managed containers exist but Compose configuration is missing.")
    print(style("  DESTRUCTIVE ACTION", "red"))
    print("  Deletes only the managed 3x-ui/NPM containers, clients, databases and certificates.")
    print("  Preserves OS, SSH access, UFW, shared packages/images, other projects and backup archives.")
    print("  Cloudflare SSL settings are never reverted globally.")
    print("  Deletes unchanged DNS records created by SERMAKE using saved credentials.")
    if reset:
        print("  Retains the SERMAKE launcher, Bash c alias and root-only Cloudflare credentials for a future install.")
    else:
        print("  Removes the SERMAKE launcher and its local Cloudflare credential store.")
    phrase = "RESET SERVERMAKER" if reset else "UNINSTALL"
    if not confirmed and ask(f"Type {phrase} to continue") != phrase:
        note("Cancelled. Nothing deleted.")
        return False
    s["cleanup_started"] = True
    save_state(s)
    with stage(1, 4, "Removing managed Cloudflare DNS records"):
        remaining_dns = remove_owned_dns(s)
        s["owned_dns"] = remaining_dns
        save_state(s)
        if reset:
            # Even old installations without recorded DNS ownership may have usable
            # credentials in the soon-to-be-removed NPM volume.
            for zone in {d["zone"] for d in [s] + s.get("domains", [])}:
                try:
                    dns_token_for(zone, allow_prompt=False)
                except (Failure, OSError, ValueError):
                    note(f"Could not preserve a usable Cloudflare credential for {zone}.", important=True)
    with stage(2, 4, "Removing managed containers"):
        stop_web_dashboard()
        if CERT_TIMER.exists() or CERT_SERVICE.exists():
            stop_tls_timer()
        if COMPOSE.exists():
            compose("down")
        remove_origin_guard()
    with stage(3, 4, "Removing managed Docker ingress configuration"):
        if DOCKER_FIREWALL_UNIT.exists():
            require(CONFIRMED.exists() and DOCKER_FIREWALL_UNIT.is_file() and not DOCKER_FIREWALL_UNIT.is_symlink()
                    and "ExecStart=/usr/local/sbin/servermaker --docker-firewall" in DOCKER_FIREWALL_UNIT.read_text(),
                    "Unknown firewall unit; inspect before continuing.")
            run("systemctl", "disable", "--now", "servermaker-docker-firewall.service")
            DOCKER_FIREWALL_UNIT.unlink()
            run("systemctl", "daemon-reload")
        if CONFIRMED.exists():
            if ok("iptables", "-w", "10", "-S", DOCKER_CHAIN):
                rules = [line for line in ipt("-S", DOCKER_CHAIN, capture=True).splitlines() if line.startswith("-A ")]
                expected = [["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"],
                            ["-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "RETURN"],
                            ["-j", "DROP"]]
                require(len(rules) == len(expected) and all(ok("iptables", "-w", "10", "-C", DOCKER_CHAIN, *r) for r in expected),
                        "Managed firewall chain has changed; refusing to remove it.")
            docker_firewall_remove()
        # The SSH drop-in, UFW and Fail2ban are intentionally retained. Restoring an old
        # whole-host firewall snapshot could overwrite newer rules or lock out the operator.
    with stage(4, 4, "Archiving backups and deleting managed data"):
        private_directory(ARCHIVE_DIR)
        archived = ARCHIVE_DIR / ("cleanup-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3))
        archived.mkdir(mode=0o700)
        for name in ("backups", "security"):
            if (ROOT / name).exists():
                require(not (ROOT / name).is_symlink(), f"Unsafe managed archive: {name}")
                shutil.move(str(ROOT / name), str(archived / name))
        atomic_text(archived / "dns-records.json", json.dumps(s.get("owned_dns", []), indent=2))
        # Reset keeps the shell convenience even when no application is installed.
        if reset:
            install_alias(s)
        else:
            remove_alias(s)
        shutil.rmtree(ROOT)
        if not reset:
            uninstall_manager_files()
    print(style("  ✓ Managed cleanup complete", "green"))
    if remaining_dns:
        note(f"WARNING: {len(remaining_dns)} DNS record(s) were not removed. IDs saved in {archived / 'dns-records.json'}.")
    if reset:
        note("Ready for a new installation. Run sermake and choose Install server; no installation was started.")
        note("Bash alias c is retained. For the current shell: source ~/.bashrc")
    note(f"Cleanup complete. Saved backups/security records: {archived}")
    note("SSH hardening, UFW, Fail2ban and shared Docker dependencies were preserved deliberately.")
    return True


def update_program():
    require(not PENDING.exists(), "Wait for security confirmation or rollback before updating.")
    if not yes("Download the pinned SERMAKE v4.1.0 build?"):
        return False
    with tempfile.TemporaryDirectory(prefix="sermake-update-") as directory:
        folder = Path(directory)
        candidate = folder / "servermaker.py"
        digest = folder / "servermaker.sha256"
        with stage(1, 3, "Downloading update"):
            cache_bust = f"{time.time_ns()}-{secrets.token_hex(4)}"
            for name, target in (("servermaker.py", candidate), ("servermaker.sha256", digest)):
                url = REPO_RAW + name + "?" + urllib.parse.urlencode({"v": cache_bust})
                run("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                    "--max-time", "120", "--header", "Cache-Control: no-cache", url, "-o", target)
        with stage(2, 3, "Verifying checksum and self-test"):
            parts = digest.read_text().split()
            require(bool(parts), "Missing release checksum.")
            wanted = parts[0]
            require(re.fullmatch(r"[a-f0-9]{64}", wanted) and hashlib.sha256(candidate.read_bytes()).hexdigest() == wanted,
                    "Downloaded checksum does not match; retry after release publication.")
            compile(candidate.read_text(), str(candidate), "exec")
            run(sys.executable, candidate, "--self-test")
        with stage(3, 3, "Installing updated launcher"):
            require(INSTALL.is_file() and not INSTALL.is_symlink() and
                    INSTALL.read_text().startswith('#!/usr/bin/env python3\n"""ServerMaker'),
                    "Installed launcher is missing or unsafe.")
            private_directory(ARCHIVE_DIR)
            atomic_text(ARCHIVE_DIR / "previous-servermaker.py", INSTALL.read_text(), 0o700)
            atomic_text(INSTALL, candidate.read_text(), 0o755)
    note("Update installed. Run sermake again; your containers and data were not modified.")
    return True


PROFILE_PROGRAM = Path("/usr/local/sbin/sermake-profiles")
PROFILE_HOME = Path("/etc/sermake-profiles")
RENEW_PROGRAM = Path("/opt/sermake-renew/sermake_renew.py")
RENEW_HOME = Path("/etc/sermake-renew")


def native_profiles():
    current = pair_state()
    if not current or not current.get("panel4"):
        return False
    require(current["phase"] == "connected", "Pair incomplete. See sermake --pair-status.")
    pair_modules(True, download=False)
    require(subprocess.run(["/usr/bin/python3", "-B", str(PAIR_HOME / "panel_setup.py"), "status"],
                           timeout=70).returncode == 0, "Review the local profile services and certificates.")
    return True


def certificate_overview():
    """Inspect installed timers and the actual TLS listeners without starting a renewal."""
    if native_profiles():
        return
    require(RENEW_HOME.is_dir(), "Profile renewal is not installed. See CERTIFICATES.md.")
    for path in (RENEW_PROGRAM.parent, RENEW_PROGRAM, RENEW_HOME, RENEW_HOME / "scope.json"):
        require(path.exists() and not path.is_symlink() and path.stat().st_uid == 0
                and not path.stat().st_mode & 0o022, "Unsafe certificate manager path.")
    expected = json.loads((RENEW_HOME / "scope.json").read_bytes()).get("digest")
    require(RENEW_PROGRAM.is_file() and hashlib.sha256(RENEW_PROGRAM.read_bytes()).hexdigest() == expected,
            "Certificate manager checksum mismatch.")
    healthy = True
    try:
        for unit in ("sermake-renew", "sermake-profiles-refresh"):
            timer = unit + ".timer"
            for action in ("is-active", "is-enabled"):
                healthy &= subprocess.run(["systemctl", action, "--quiet", timer], timeout=10).returncode == 0
            print("  " + timer, flush=True)
            healthy &= subprocess.run(["systemctl", "list-timers", "--all", "--no-pager", timer],
                                      timeout=10).returncode == 0
            last = subprocess.run(["systemctl", "show", "-p", "Result", "--value", unit + ".service"],
                                  timeout=10, capture_output=True, text=True)
            ok = last.returncode == 0 and last.stdout.strip() == "success"
            print("  Service result " + ("OK" if ok else "unhealthy"), flush=True)
            healthy &= ok
        healthy &= subprocess.run(["/usr/bin/python3", "-I", "-B", str(RENEW_PROGRAM), "status"],
                                  timeout=45).returncode == 0
    except subprocess.TimeoutExpired as exc:
        raise Failure("Certificate status timed out.") from exc
    require(healthy, "Check the profile timers, services and TLS listeners. See CERTIFICATES.md.")


def profile_overview(tests=False):
    """Keep the management surface read-only. Secrets are exported only on the workstation."""
    if tests:
        print("  Diagnostics only / no TLS")
        for n, label in ((1, "Direct IP"), (3, "Direct domain"), (5, "Relay"), (7, "Relay WARP")):
            print(f"  {n}   {label}")
        print("  Windows: route_lab_windows.py --test-routes --accept-plain-test (see PROFILES.md)")
        return
    print("  SERMAKE profiles / TLS")
    if native_profiles():
        return
    for n, label in ((4, "Direct"), (2, "Direct IP"), (8, "Relay WARP"), (6, "Relay")):
        print(f"  {n}   {label}")
    if not PROFILE_HOME.is_dir():
        print("  No local profile service. See PROFILES.md for the two-host setup.")
        return
    require(PROFILE_PROGRAM.is_file() and not PROFILE_PROGRAM.is_symlink() and
            PROFILE_PROGRAM.stat().st_uid == 0 and not PROFILE_PROGRAM.stat().st_mode & 0o022,
            "Profile manager is unavailable or has unsafe permissions.")
    require(subprocess.run([str(PROFILE_PROGRAM), "status"], timeout=25).returncode == 0,
            "Cannot read profile status.")


def menu(release, public_ip=None):
    while True:
        s = read_state() if STATE.exists() else None
        if s:
            configure_runtime(s)
            register_secrets(s)
        banner(f"{socket.gethostname()}  |  " + ("Installed" if s and s["phase"] == "complete" else "Setup required"))
        if s:
            print(f"  IPv4: {s['public_ip']}     Phase: {s['phase']}     Security: " +
                  security_label())
            print()
        if not s:
            options = [("1", "Install server"), ("9", "Update SERMAKE"), ("0", "Exit")]
        elif s.get("cleanup_started"):
            options = [("11", "Resume clean uninstall"), ("12", "Resume managed reset"), ("0", "Exit")]
        elif s["phase"] != "complete":
            options = [("1", "Resume installation"), ("8", "View server status"),
                       ("9", "Update SERMAKE"), ("11", "Clean uninstall"), ("12", "Reset managed setup"),
                       ("0", "Exit")]
        else:
            options = [("1", "Server status & health"), ("2", "View 3x-ui details"), ("3", "View NPM details"),
                       ("4", "3x-ui terminal management"), ("5", "Manage domains"),
                       ("6", "SSH & firewall security"), ("7", "Create / list backups"),
                       ("8", "Reinstall / repair services"), ("9", "Update SERMAKE"),
                       ("10", "View latest diagnostic log"), ("11", "Clean uninstall"),
                       ("12", "Reset managed setup"), ("13", "Apply origin protection / mobile compatibility"),
                       ("14", "Cloudflare / mobile diagnostics"), ("15", "iOS compatibility test"),
                       ("16", "Physical iPhone browser test"), ("17", "XHTTP iPhone / Android test"),
                       ("18", "Open SERMAKE web dashboard"), ("19", "Pair an Iran gateway / check pair"),
                       ("0", "Exit")]
        if PROFILE_HOME.is_dir():
            options[-1:-1] = [("20", "Profiles / TLS"), ("21", "Diagnostics / test routes")]
        if RENEW_HOME.is_dir():
            options.insert(-1, ("22", "Certificates / renewal status"))
        choice = choose(options)
        if choice == "0":
            return
        try:
            if choice in ("20", "21") and PROFILE_HOME.is_dir():
                profile_overview(choice == "21")
            elif choice == "22" and RENEW_HOME.is_dir():
                certificate_overview()
            elif choice == "9":
                if update_program():
                    return
            elif choice == "19" and s and s["phase"] == "complete":
                current = pair_state()
                if current:
                    pair_status(current)
                else:
                    pair_action(release, "exit", s["public_ip"])
            elif choice in {"11", "12"}:
                if cleanup(s, reset=choice == "12"):
                    if choice == "11":
                        return
                    configure_runtime({})
                    return
            elif not s or s["phase"] != "complete":
                if choice == "1":
                    provision(release, public_ip)
                elif choice == "8":
                    host_status(s)
            elif choice == "1":
                host_status(s)
            elif choice == "2":
                details(s, "xui")
                continue
            elif choice == "3":
                details(s, "npm")
            elif choice == "4":
                xui_menu(s)
            elif choice == "5":
                list_domains(s)
                if choose([("1", "Add panel and/or client domain"), ("0", "Back")]) == "1":
                    require(not PENDING.exists(), "Wait for SSH security confirmation or rollback.")
                    add_domain(s)
            elif choice == "6":
                if s.get("ssh_guard") and s.get("ssh_guard_status") != "active":
                    with stage(1, 1, "Verifying Fail2ban"):
                        optional_ssh_guard(s)
                secure_host(s)
            elif choice == "7":
                backup_menu(s)
                continue
            elif choice == "8":
                repair(s)
            elif choice == "13":
                secure_mobile_migration(s)
            elif choice == "14":
                mobile_diagnostics(s)
            elif choice == "15":
                ios_compatibility_menu(s)
            elif choice == "16":
                physical_iphone_probe(s)
            elif choice == "17":
                xhttp_compatibility_menu(s)
            elif choice == "18":
                # Always reconcile and restart the persistent daemon.  This
                # makes option 18 a self-healing entry point after upgrades,
                # even when older state already says `web_ready`.
                ensure_web_dashboard(s)
                web_dashboard_details(s)
            elif choice == "10":
                logs = sorted(LOG_DIR.glob("*.log"), key=lambda f: f.stat().st_mtime, reverse=True)
                if logs:
                    recent = next((f for f in logs if f != LOG_FILE), logs[0])
                    print(f"  {recent}")
                    print("\n".join(recent.read_text(errors="replace").splitlines()[-80:]))
                else:
                    note("No diagnostic logs found.")
        except KeyboardInterrupt:
            print("\n  Cancelled.")
        except (Failure, OSError, ValueError) as exc:
            show_failure(exc)
        prompt_input("\n  Press Enter to return to the menu...")


def main():
    parser = argparse.ArgumentParser(description="SERMAKE — Ubuntu server provisioning and management")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--install", action="store_true", help="install, resume or migrate an existing setup")
    modes.add_argument("--pair", action="store_true", help="pair a new Iran entry and foreign exit")
    modes.add_argument("--pair-status", action="store_true", help="check the local pair and its private data path")
    modes.add_argument("--panels", action="store_true", help="set up and manage independent 3x-ui panels")
    modes.add_argument("--panels-status", action="store_true", help="list panels and latest platform checks")
    modes.add_argument("--panels-sync", action="store_true", help="maintain panel TLS and WARP connectivity")
    modes.add_argument("--profiles", action="store_true", help="show the four TLS profiles and local status")
    modes.add_argument("--certificates", action="store_true", help="check the profile renewal timers and live TLS certificates")
    modes.add_argument("--route-tests", action="store_true", help="list the four temporary tests without TLS")
    modes.add_argument("--pair-check", action="store_true", help="estimate role and identify conflicts without installing")
    modes.add_argument("--unpair", action="store_true", help="remove only the local automatic pair after confirmation")
    parser.add_argument("--role", choices=("auto", "iran", "exit", "standalone", "panels"), default="auto")
    parser.add_argument("--link-only", action="store_true", help="explicitly pair only the private tunnel")
    modes.add_argument("--reset", action="store_true", help="delete managed stack and DNS without prompting; retain launcher and Cloudflare credentials")
    modes.add_argument("--uninstall", action="store_true", help="delete managed stack, DNS, launcher and stored Cloudflare credentials without prompting")
    modes.add_argument("--check", action="store_true", help="read-only host preflight")
    modes.add_argument("--status", action="store_true", help="show stack status and verify origin")
    modes.add_argument("--backup", action="store_true", help="consistent backup (brief downtime)")
    modes.add_argument("--self-test", action="store_true", help="run offline tests")
    modes.add_argument("--add-domain", action="store_true", help="add additional panel and/or client domain")
    modes.add_argument("--list-domains", action="store_true", help="list primary and additional managed domains")
    modes.add_argument("--security", action="store_true", help="harden SSH and firewall with verified rollback")
    modes.add_argument("--confirm-security", metavar="TOKEN", help=argparse.SUPPRESS)
    modes.add_argument("--rollback-security", metavar="TOKEN", help=argparse.SUPPRESS)
    modes.add_argument("--docker-firewall", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--sync-tls", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--origin-guard", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--refresh-origin-guard", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--mobile-diagnostics", action="store_true", help="test Cloudflare DNS/TLS/WS and authenticated VLESS data")
    modes.add_argument("--wireguard-check", action="store_true", help="test only the private sm-pair link")
    modes.add_argument("--protect-origin", action="store_true", help="apply Cloudflare-only ingress and mobile settings to existing stack")
    modes.add_argument("--ios-compatibility", action="store_true", help="open physical-iPhone compatibility test")
    modes.add_argument("--web-daemon", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--public-ip", metavar="IP", help="explicit override only if IPv4 autodetection cannot work")
    args = parser.parse_args()
    if args.role != "auto" and not (args.pair or args.install or args.pair_check):
        parser.error("--role requires --install, --pair or --pair-check")
    if ((args.pair or args.pair_check) and args.role in ("standalone", "panels")) or (args.link_only and not args.pair):
        parser.error("Use --pair for --link-only and --install for standalone mode")
    if args.self_test:
        self_test()
        return
    if args.route_tests:
        profile_overview(True)
        return
    if args.web_daemon:
        require(os.geteuid() == 0, "SERMAKE web daemon requires root.")
        web_daemon()
        return
    if os.geteuid() != 0 and not (args.check or args.confirm_security or args.rollback_security or args.docker_firewall or args.sync_tls):
        # Preserve the SSH connection metadata, not arbitrary caller environment variables.
        os.execvp("sudo", ["sudo", "env", "SSH_CONNECTION=" + os.environ.get("SSH_CONNECTION", ""),
                          sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]])
    require(os.geteuid() == 0, "Run with sudo or as root.")
    fleet_exists = (FLEET_HOME / "state.json").exists()
    if fleet_exists and (args.reset or args.uninstall or args.pair or args.unpair
                         or args.role not in ("auto", "panels") and args.install):
        raise Failure("Independent panels configured. Use sermake --panels. No takeover.")
    if (args.panels or args.panels_status or args.panels_sync or args.role == "panels"
            or fleet_exists and (len(sys.argv) == 1 or args.install or args.status)):
        with main_lock():
            status = args.panels_status or args.status
            release = check_os(require_resources=not (fleet_exists or status or args.panels_sync))
            address = None if fleet_exists or status or args.panels_sync else detect_public_ipv4(args.public_ip)
            panels_action(release, address, status=status, sync=args.panels_sync)
        return
    if args.profiles:
        profile_overview()
        return
    if args.certificates:
        certificate_overview()
        return
    if PROFILE_HOME.exists() and (args.reset or args.unpair or args.uninstall):
        raise Failure("Remove the isolated profile services before removing their dependencies. See PROFILES.md.")
    if args.confirm_security:
        confirm_security(args.confirm_security)
        return
    if args.rollback_security:
        rollback_security(args.rollback_security)
        return
    if args.docker_firewall:
        require(CONFIRMED.exists(), "No confirmed managed security settings.")
        with security_lock():
            docker_firewall_apply(allow_existing=True)
        return
    if args.origin_guard or args.refresh_origin_guard:
        require(STATE.exists(), "No managed state for origin protection.")
        if read_state().get("cleanup_started"):
            return
        start_log()
        try:
            origin_guard_apply(refresh=args.refresh_origin_guard)
        except (Failure, OSError, ValueError):
            if args.refresh_origin_guard and origin_ranges_file().is_file():
                origin_guard_apply()
                note("Cloudflare range refresh failed; restored last verified allowlist.", important=True)
            else:
                raise
        return
    if args.sync_tls:
        if not STATE.exists():
            return
        start_log()
        try:
            with main_lock():
                s = read_state()
                configure_runtime(s)
                register_secrets(s)
                if not PENDING.exists() and not (ROOT / ".tls-migration").exists():
                    sync_backend_cert(s)
        except Failure as exc:
            if "Another SERMAKE process" not in str(exc):
                raise
        return
    if args.wireguard_check:
        link = wireguard_status(probe=True)
        print("WireGuard: " + wireguard_summary(link))
        if not link or link["state"] != "recent" or link["probe"] is not True:
            raise SystemExit(1)
        return
    if args.pair_check:
        check_os(require_resources=False)
        report = pair_preflight(detect_public_ipv4(args.public_ip), args.role)
        print("  Country estimate:", report["country"] or "unknown", " Role:", report["role"] or "undetermined")
        for issue in report["blockers"]:
            print("  -", issue)
        if report["conflicts"]:
            print("  Occupied ports:", ", ".join(map(str, report["conflicts"])))
        if report["blockers"]:
            raise SystemExit(1)
        note("Pair host checks passed. No changes were made.")
        return
    if args.pair_status:
        if not PAIR_STATE.exists() and WG_LINK_CONFIG.is_file():
            print("  Independently provisioned pair. Automatic enrollment is disabled.")
            link = wireguard_status(probe=True)
            print("  WireGuard: " + wireguard_summary(link))
            if not link or not link.get("probe"):
                raise SystemExit(1)
            return
        if not pair_status(pair_state()):
            raise SystemExit(1)
        return
    release = check_os(require_resources=not (args.reset or args.uninstall or args.unpair))
    if (args.install or args.pair) and not PAIR_STATE.exists() and (
            WG_LINK_CONFIG.exists() or (TOKEN_DIR / "relay.json").exists()):
        raise Failure("An independently managed pair exists. Use --pair-check or --pair-status. No takeover.")
    if args.check:
        if STATE.exists():
            s = read_state()
            note(f"Managed stack exists: {s['phase']}; no mutations made.")
        else:
            require(not ROOT.exists(), f"{ROOT} exists without managed state; inspect manually.")
            check_ports()
            note("Host preflight passed. No changes were made.")
        return
    start_log()
    with main_lock(takeover=args.reset or args.uninstall or args.security or args.install):
        current_pair = pair_state()
        if args.unpair:
            pair_action(release, None, None, remove=True)
            return
        if current_pair and (args.reset or args.uninstall):
            raise Failure("Unpair this host first with sermake --unpair.")
        if current_pair and (args.pair or args.install or (len(sys.argv) == 1 and not STATE.exists())):
            require(args.role in ("auto", current_pair["role"]), "This host is already paired in a different role.")
            require(not args.pair or args.link_only != current_pair["full"],
                    "This host is already paired in a different mode. Check --pair-status.")
            if not pair_status(current_pair):
                raise SystemExit(1)
            return
        fresh = not STATE.exists() and not ROOT.exists()
        if args.pair or (args.install and (fresh or args.role in ("iran", "exit"))):
            role = args.role
            if role != "standalone":
                managed = read_state() if STATE.exists() else None
                address = managed["public_ip"] if managed else detect_public_ipv4(args.public_ip)
                if role == "auto":
                    role = "exit" if managed else choose_role(address, args.pair)
                if role is None:
                    return
                if role == "panels":
                    panels_action(release, address)
                    return
                if role in ("exit", "iran"):
                    pair_action(release, role, address, full=not args.link_only)
                    return
                args.public_ip = address
        if args.reset or args.uninstall:
            if args.reset:
                # The shell convenience must survive reset and any interrupted installation.
                install_alias()
            if not STATE.exists() and not STATE.is_symlink():
                cleanup_without_state(reset=args.reset)
                return
            s = read_state()
            configure_runtime(s)
            register_secrets(s)
            if args.reset:
                install_local_command()
            cleanup(s, reset=args.reset, confirmed=True)
            return
        if args.install or Path(__file__).resolve() == INSTALL.resolve():
            install_alias()
        direct = args.status or args.backup or args.list_domains or args.add_domain or args.security or args.mobile_diagnostics or args.protect_origin or args.ios_compatibility
        if direct:
            s = read_state()
            configure_runtime(s)
            register_secrets(s)
            require(s["phase"] == "complete" and not s.get("cleanup_started"),
                    "Provisioning or cleanup incomplete. Run sermake to resume.")
            if args.status:
                host_status(s)
            elif args.list_domains:
                list_domains(s)
            elif args.mobile_diagnostics:
                mobile_diagnostics(s)
            elif args.protect_origin:
                install_local_command()
                secure_mobile_migration(s)
            elif args.ios_compatibility:
                ios_compatibility_menu(s)
            else:
                require(not PENDING.exists(), "Wait for security confirmation or rollback.")
                if args.backup:
                    backup(s)
                elif args.add_domain:
                    install_local_command()
                    add_domain(s)
                else:
                    install_local_command()
                    if s.get("ssh_guard") and s.get("ssh_guard_status") != "active":
                        with stage(1, 1, "Verifying Fail2ban"):
                            optional_ssh_guard(s)
                    secure_host(s, approved=True, interactive_keys=s.get("mode") != "simple")
            return
        # Bootstrap, or the legacy downloaded Python script, starts/resumes the wizard.
        # Installed CLI opens the persistent menu instead.
        provisioned = False
        if args.install or Path(__file__).resolve() != INSTALL.resolve():
            if not STATE.exists() and not ROOT.exists():
                install_local_command()
                install_alias()
            if STATE.exists() and read_state().get("cleanup_started"):
                install_local_command()
                note("Cleanup is incomplete. Use the management menu to resume.")
            elif not provision(release, args.public_ip):
                return
            else:
                provisioned = True
        if STATE.exists() and not provisioned:
            current = read_state()
            if (current.get("phase") == "complete" and not current.get("cleanup_started")
                    and (args.install or not current.get("web_ready") or not current.get("safari_path"))):
                configure_runtime(current)
                register_secrets(current)
                with stage(1, 1, "Enabling SERMAKE web dashboard"):
                    ensure_web_dashboard(current)
        if sys.stdin.isatty():
            menu(release, args.public_ip)
        else:
            require(args.install or STATE.exists(), "Use a terminal to open the interactive menu.")


if __name__ == "__main__":
    try:
        main()
    except SessionReplaced:
        print("\n  SERMAKE session replaced by a newer maintenance request.", flush=True)
        sys.exit(0)
    except (Failure, KeyboardInterrupt, EOFError, ValueError, OSError, SyntaxError) as exc:
        show_failure(exc)
        if STATE.exists():
            print("  Managed state retained. Run sermake to resume or inspect status.", file=sys.stderr)
        sys.exit(1)
