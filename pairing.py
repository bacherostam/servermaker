#!/usr/bin/env python3
"""Single-use, pinned enrollment for one private SERMAKE pair."""
import base64
import contextlib
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

HOME = Path('/var/lib/sermake-pair')
UNITS = Path('/etc/systemd/system')
LINK = Path('/usr/local/lib/sermake-link')
WG = Path('/etc/wireguard/sm-pair.conf')
WS = Path('/opt/sermake-link')
WG_UNIT = 'wg-quick@sm-pair.service'
CARRIER = 'sermake-carrier.service'
PAIR_PORT = 28474
VERSION = 1
TTL = 900
WS_URL = 'https://github.com/erebe/wstunnel/releases/download/v11.1.0/wstunnel_11.1.0_linux_amd64.tar.gz'
WS_SHA = '512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23'
STATE = HOME / 'pair.json'


class PairError(Exception):
    pass


def check(ok, message='Pair validation failed.'):
    if not ok:
        raise PairError(message)


def cmd(*args, data=None, timeout=30, optional=False, env=None, cwd=None):
    try:
        p = subprocess.run([str(x) for x in args], input=data or b'', timeout=timeout,
                           capture_output=True, env=env, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        raise PairError('Could not run ' + Path(args[0]).name) from None
    if not optional:
        check(p.returncode == 0, Path(args[0]).name + ' failed. Check prerequisites and service status.')
    return p


def out(*args, **kw):
    return cmd(*args, **kw).stdout.decode().strip()


def put(path, data, mode=0o600):
    check(not path.is_symlink())
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def fetch(url, digest, cap):
    check(url.startswith('https://'))
    blob = cmd('curl', '-q', '--proto', '=https', '--proto-redir', '=https', '-fsSL',
               '--max-filesize', cap, '--connect-timeout', 15, '--max-time', 160, url, timeout=170).stdout
    check(0 < len(blob) <= cap and hashlib.sha256(blob).hexdigest() == digest,
          'Unexpected package checksum. No unverified binary will run.')
    return blob


def binary_tar(blob, name):
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as archive:
        members = [x for x in archive if x.isfile() and Path(x.name).name == name]
        check(len(members) == 1 and members[0].size < 160_000_000)
        return archive.extractfile(members[0]).read()


def public(text):
    try:
        ip = ipaddress.IPv4Address(text)
    except (TypeError, ValueError):
        return False
    return str(ip) == text and ip.is_global and not ip.is_multicast and not ip.is_reserved


def key(value):
    check(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9+/]{43}=', value)
          and base64.b64decode(value) != bytes(32), 'Invalid peer key.')
    return value


def invitation(address, fingerprint, secret, expiry, full):
    check(public(address) and len(fingerprint) == len(secret) == 32)
    raw = struct.pack('!BBI4s32s32s', VERSION, int(full), expiry, socket.inet_aton(address), fingerprint, secret)
    return 'SM1-' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


def parse_code(code, now):
    check(isinstance(code, str) and re.fullmatch(r'SM1-[A-Za-z0-9_-]{99}', code), 'Invalid pairing code.')
    raw = base64.urlsafe_b64decode(code[4:] + '=')
    ver, full, expiry, addr, pin, secret = struct.unpack('!BBI4s32s32s', raw)
    host = socket.inet_ntoa(addr)
    check(ver == VERSION and full in (0, 1) and public(host)
          and now < expiry <= now + TTL + 60 and code == invitation(host, pin, secret, expiry, full),
          'Expired or invalid pairing code. Check both clocks.')
    return host, pin, secret, expiry, bool(full)


def send(sock, obj):
    blob = json.dumps(obj, separators=(',', ':')).encode()
    check(len(blob) <= 48000)
    sock.sendall(struct.pack('!I', len(blob)) + blob)


def recv(sock, deadline=None):
    def exact(n):
        buf = bytearray()
        while len(buf) < n:
            if deadline is not None:
                left = deadline - time.monotonic()
                check(left > 0, 'Invitation request timed out.')
                sock.settimeout(min(5, left))
            part = sock.recv(n - len(buf))
            check(part, 'Peer disconnected.')
            buf.extend(part)
        return bytes(buf)
    length, = struct.unpack('!I', exact(4))
    check(1 <= length <= 48000)
    obj = json.loads(exact(length))
    check(isinstance(obj, dict))
    return obj


def tls_server(folder, ip):
    pem, private = folder / 'invite.pem', folder / 'invite.key'
    cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-noenc', '-keyout', private, '-out', pem, '-days', 1, '-subj', '/CN=SERMAKE enrollment',
        '-addext', 'subjectAltName=IP:' + ip, '-addext', 'basicConstraints=critical,CA:FALSE',
        '-addext', 'extendedKeyUsage=serverAuth')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(pem, private)
    return ctx, hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).digest()


def dial(host, pin, port, expiry):
    # First connection fetches only the public certificate. Verify the pin and
    # perform a fresh authenticated handshake before transmitting anything.
    pem = ssl.get_server_certificate((host, port), timeout=12)
    actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()
    check(hmac.compare_digest(actual, pin) and time.time() < expiry, 'Invitation certificate or expiry mismatch.')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=pem)
    s = socket.create_connection((host, port), timeout=12)
    try:
        tls = ctx.wrap_socket(s, server_hostname=host)
        check(hmac.compare_digest(hashlib.sha256(tls.getpeercert(binary_form=True)).digest(), pin))
        return tls
    except BaseException:
        s.close()
        raise


def accept_one(listener, ctx, secret, expiry, own):
    deadline = time.monotonic() + TTL
    while time.time() < expiry and time.monotonic() < deadline:
        listener.settimeout(1.0)
        try:
            raw, (ip, _) = listener.accept()
        except socket.timeout:
            continue
        client = raw
        try:
            raw.settimeout(5)
            check(public(ip) and ip != own)
            client = ctx.wrap_socket(raw, server_side=True)
            data = recv(client, min(deadline, time.monotonic() + 5))
            token = data.get('token')
            check(type(token) is str and hmac.compare_digest(token.encode(), secret.hex().encode()))
            check(time.time() < expiry and time.monotonic() < deadline and data.get('ip') == ip)
            check(data.get('version') == VERSION and data.get('role') == 'iran')
            listener.close()
            return client, ip
        except (PairError, OSError, ValueError, RecursionError):
            client.close()
    raise PairError('Invitation expired. Generate a new code.')


def request_key(folder, role):
    name = 'sm-pair-' + role
    cmd('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-noenc', '-keyout', folder / 'host.key', '-subj', '/CN=' + name, '-out', folder / 'host.csr')
    return (folder / 'host.csr').read_text()


def issue(folder, ip, csr):
    check(isinstance(csr, str) and 128 < len(csr) < 4096)
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        t = Path(temp)
        ca = folder / 'ca.pem'
        put(t / 'peer.csr', csr)
        cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-noenc', '-keyout', t / 'ca.key', '-subj', '/CN=SERMAKE private pair', '-days', 3650,
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', ca)
        request_key(folder, 'exit')
        for side in ('exit', 'iran'):
            server = side == 'exit'
            req = folder / 'host.csr' if server else t / 'peer.csr'
            check(out('openssl', 'req', '-in', req, '-noout', '-verify', '-subject', '-nameopt', 'RFC2253')
                  == 'subject=CN=sm-pair-' + side)
            put(t / 'ext', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=' +
                ('serverAuth\nsubjectAltName=IP:' + ip if server else 'clientAuth\nsubjectAltName=DNS:sm-pair-iran') + '\n')
            dest = folder / 'host.pem' if server else t / 'client.pem'
            cmd('openssl', 'x509', '-req', '-in', req, '-CA', ca, '-CAkey', t / 'ca.key',
                '-CAcreateserial', '-CAserial', t / 'serial', '-days', 1825, '-sha256',
                '-extfile', t / 'ext', '-out', str(dest))
            cmd('openssl', 'verify', '-purpose', 'sslserver' if server else 'sslclient', '-CAfile', ca, dest)
        return ca.read_text(), (t / 'client.pem').read_text()


def install_client_cert(folder, ca, client):
    for name, data in [('ca.pem', ca), ('host.pem', client)]:
        check(isinstance(data, str) and 256 <= len(data) <= 4096 and data.count('BEGIN CERTIFICATE') == 1)
        put(folder / name, data)
    cmd('openssl', 'verify', '-purpose', 'sslclient', '-CAfile', folder / 'ca.pem', folder / 'host.pem')
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(folder / 'host.pem', folder / 'host.key')


def private_pair(block):
    net = ipaddress.IPv4Network(block)
    check(str(net) == block and net.prefixlen == 30 and net.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')))
    return str(net[1]), str(net[2])


def available(block):
    routes = json.loads(out('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
    return not any(ipaddress.ip_network(x['dst'], strict=False).overlaps(ipaddress.ip_network(block))
                   for x in routes if x.get('dst', 'default') != 'default')


def choose_block():
    for _ in range(32):
        block = '10.%d.%d.%d/30' % (secrets.randbelow(256), secrets.randbelow(256), 4 * secrets.randbelow(64))
        if available(block):
            return block
    raise PairError('No free /30 network for the private link.')


def wg_config(iran, block, private, peer):
    outer, inner = private_pair(block)
    here, other = (inner, outer) if iran else (outer, inner)
    check(key(private) != key(peer))
    return (f'[Interface]\nAddress = {here}/32\nListenPort = 30273\nMTU = 1280\nPrivateKey = {private}\n\n'
            f'[Peer]\nPublicKey = {peer}\nAllowedIPs = {other}/32\n' +
            ('Endpoint = 127.0.0.1:30274\nPersistentKeepalive = 20\n' if iran else ''))


def carrier(iran):
    transport = ('client --tls-verify-certificate --connection-retry-max-backoff 10s '
                 '--websocket-ping-frequency 20s -L udp://127.0.0.1:30274:127.0.0.1:30273?timeout_sec=0'
                 if iran else 'server --restrict-to 127.0.0.1:30273 --tls-client-ca-certs %d/ca.crt')
    template = (HOME / 'sermake-parallel-link.service').read_text()
    start = next(l for l in template.splitlines() if l.startswith('ExecStart='))
    result = template.replace('sermake-dual', 'sermake-carrier').replace('two private WSS transports', 'private WSS carrier')
    result = result.replace('StopWhenUnneeded=yes', 'PartOf=' + WG_UNIT).replace('Restart=no', 'Restart=always\nRestartSec=5')
    return result.replace(start, 'ExecStart=/opt/sermake-link/wstunnel ' + transport +
                          ' --log-lvl ERROR --tls-certificate %d/host.crt --tls-private-key %d/host.key $' + '{WG_URL}')


def addresses(s):
    outside, inside = private_pair(s['block'])
    return (inside, outside) if s['role'] == 'iran' else (outside, inside)


def rules(s):
    here, other = addresses(s)
    host, peer = s['ip'], s['peer']
    check(public(host) and public(peer) and host != peer)
    text = ('create table inet sm_autopair\n'
            'add chain inet sm_autopair input { type filter hook input priority -10; policy accept; }\n'
            'add rule inet sm_autopair input iifname != "lo" udp dport 30273 drop\n'
            'add chain inet sm_autopair forward { type filter hook forward priority -10; policy accept; }\n'
            'add rule inet sm_autopair forward iifname "sm-pair" drop\n'
            'add rule inet sm_autopair forward oifname "sm-pair" drop\n')
    prefix = 'add rule inet sm_autopair input '
    match = 'iifname "sm-pair" ip saddr ' + other + ' ip daddr ' + here
    text += prefix + match + ' icmp type { echo-request, echo-reply } accept\n'
    if s['role'] == 'exit':
        text += prefix + f'ip daddr {host} tcp dport 28473 ip saddr != {peer} drop\n'
        if s['full']:
            text += prefix + match + ' tcp dport 18443 accept\n'
            if s.get('panel4'):
                text += prefix + match + ' tcp dport 31509 accept\n'
                text += prefix + match + ' tcp sport 31620 ct state established accept\n'
                text += prefix + f'ip daddr {here} tcp dport 31509 drop\n'
    elif s['full']:
        text += prefix + match + ' tcp sport 18443 ct state established accept\n'
        if s.get('panel4'):
            text += prefix + match + ' tcp sport 31509 ct state established accept\n'
            text += prefix + match + ' tcp dport 31620 accept\n'
            text += prefix + f'iifname != "lo" ip daddr {here} tcp dport 31620 drop\n'
        text += ('add chain inet sm_autopair output { type filter hook output priority -10; policy accept; }\n'
                 f'add rule inet sm_autopair output ip daddr {other} tcp dport 18443 oifname != "sm-pair" drop\n')
    if s.get('panel4'):
        if s['role']=='exit':
            text += 'add chain inet sm_autopair output { type filter hook output priority -10; policy accept; }\n'
        port=31620 if s['role']=='exit' else 31509
        text += f'add rule inet sm_autopair output ip daddr {other} tcp dport {port} oifname != "sm-pair" drop\n'
    return text + prefix + 'iifname "sm-pair" drop\n'


def allow(rule, up):
    args = ['INPUT', *rule, '-m', 'comment', '--comment', 'sermake-autopair-v1', '-j', 'ACCEPT']
    present = cmd('iptables', '-w', '8', '-C', *args, optional=True).returncode == 0
    if present != up:
        cmd('iptables', '-w', '8', '-I' if up else '-D', *args)


def filter_link(s, up):
    here, other = addresses(s)
    policy = rules(s)
    args = [['-i', 'sm-pair', '-s', other, '-d', here, '-p', 'icmp']]
    if s['role'] == 'exit':
        args.append(['-s', s['peer'], '-d', s['ip'], '-p', 'tcp', '--dport', '28473'])
        if s['full']:
            args.append(['-i', 'sm-pair', '-s', other, '-d', here, '-p', 'tcp', '--dport', '18443'])
    if up:
        cmd('nft', '-f', '-', data=policy.encode())
    for line in args:
        allow(line, up)
    if not up:
        cmd('nft', 'delete', 'table', 'inet', 'sm_autopair', optional=True)


def invite_rule(host):
    check(public(host))
    return ['-d', host, '-p', 'tcp', '--dport', str(PAIR_PORT)]


@contextlib.contextmanager
def issuer(s, display):
    with tempfile.TemporaryDirectory(dir=HOME) as temp, socket.socket() as listener:
        ctx, pin = tls_server(Path(temp), s['ip'])
        listener.bind((s['ip'], PAIR_PORT))
        listener.listen(8)
        expires, secret = int(time.time()) + TTL, secrets.token_bytes(32)
        rule = invite_rule(s['ip'])
        timer = 'sermake-invite-' + secrets.token_hex(6)
        cmd('systemd-run', '--quiet', '--on-active=16min', '--unit=' + timer,
            '/usr/bin/python3', '-I', '-B', HOME / 'pairing.py', 'close', s['ip'])
        try:
            allow(rule, True)
            display(invitation(s['ip'], pin, secret, expires, s['full']))
            channel, peer = accept_one(listener, ctx, secret, expires, s['ip'])
        finally:
            allow(rule, False)
            cmd('systemctl', 'stop', timer + '.timer', optional=True)
        with channel:
            s['peer'] = peer
            channel.settimeout(900)
            yield channel


def join(code, s):
    host, pin, secret, expiry, full = parse_code(code, time.time())
    check(host != s['ip'] and full == s['full'], 'Wrong role or invitation mode.')
    sock = dial(host, pin, PAIR_PORT, expiry)
    s['peer'] = host
    sock.settimeout(900)
    send(sock, dict(role='iran', ip=s['ip'], version=VERSION, token=secret.hex()))
    return sock



def save(s):
    put(STATE, json.dumps(s, sort_keys=True))


def vacant(paths):
    for path in paths:
        check(not path.exists() and not path.is_symlink() and path.parent.resolve() == path.parent,
              f'Existing or unsafe {path}. No takeover attempted.')


def own(s, path, body=None, mode=0o600):
    vacant([path])
    if body is None:
        path.mkdir(mode=mode)
        path.chmod(mode)
    else:
        with path.open('xb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(body if isinstance(body, bytes) else body.encode())
    s['files'].append(str(path))
    save(s)


def unit(s, name, content):
    check(re.fullmatch(r'sermake-[a-z0-9-]+\.(service|timer|socket)', name))
    check(out('systemctl', 'show', '-p', 'LoadState', '--value', name, optional=True) == 'not-found',
          'A service with this name already exists.')
    own(s, UNITS / name, content, 0o644)
    s['units'].append(name)
    save(s)


def up(s, name):
    check(name == WG_UNIT or name in s['units'])
    s['started'].append(name)
    save(s)
    cmd('systemctl', 'daemon-reload', timeout=60)
    cmd('systemctl', 'start', name, timeout=220)
    cmd('systemctl', 'is-active', name)


def remove(s, sm=None):
    check(s['version'] == VERSION and s['role'] in ('iran', 'exit'))
    if s.get('panel4'):
        import panel_setup
        panel_setup.remove(s,sm)
    if 'sermake-pair-refresh.timer' in s['started']:
        cmd('systemctl', 'stop', 'sermake-pair-refresh.timer', 'sermake-pair-refresh.service',
            timeout=90, optional=True)
    for name in reversed(s['started']):
        check(name == WG_UNIT or re.fullmatch(r'sermake-[a-z0-9-]+\.(service|timer|socket)', name))
        cmd('systemctl', 'disable', '--now', name, timeout=140, optional=True)
        check(cmd('systemctl', 'is-active', '--quiet', name, optional=True).returncode != 0,
              'A managed unit is still running. Files retained.')
    if s.get('published'):
        for name, digest in s['published'].items():
            check(name in ('relay.json', 'relay-warp.json', 'relay-split.json'))
            p = Path('/etc/sermake') / name
            if p.exists():
                check(not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest() == digest,
                      'A relay file was edited. Inspect it before removing this pair.')
                p.unlink()
    if s.get('public_entry'):
        allow(entry_rule(s['ip']), False)
    if WG_UNIT in s['started']:
        filter_link(s, False)
    for item in reversed(s['files']):
        p = Path(item)
        check(p.is_absolute() and p.resolve() == p and p != HOME and p != UNITS)
        if p.is_dir():
            check(p in (LINK, WS, Path('/usr/local/lib/sermake-parallel'), Path('/etc/sermake-split'),
                        Path('/etc/sermake-relay'), Path('/opt/sermake-relay'), UNITS / (WG_UNIT + '.d')))
            if p == UNITS / (WG_UNIT + '.d'):
                (p / 'autopair.conf').unlink(missing_ok=True)
                p.rmdir()
            else:
                shutil.rmtree(p)
        elif p.exists():
            check(p == WG or p.parent == UNITS and p.name in s['units'] or
                  s.get('panel4') and str(p) in ('/etc/fail2ban/jail.d/sermake-v4.local',
                                                 '/etc/fail2ban/filter.d/sermake-v4.conf'))
            p.unlink()
    if s.get('panel4') and shutil.which('fail2ban-client'):
        cmd('fail2ban-client','reload',optional=True)
    cmd('systemctl', 'daemon-reload', timeout=60)
    STATE.unlink(missing_ok=True)


def entry_rule(ip):
    check(public(ip))
    return ['-d', ip, '-p', 'tcp', '--dport', '24443']


def prepare(s):
    check(os.uname().machine == 'x86_64', 'Pair packages are currently pinned for Ubuntu amd64.')
    check(public(s['ip']) and s['role'] in ('exit', 'iran'))
    check(not Path('/sys/class/net/sm-pair').exists())
    vacant([STATE, WG, LINK, WS, UNITS / (WG_UNIT + '.d'), UNITS / CARRIER,
            Path('/etc/sermake/relay.json'), Path('/etc/sermake/relay-warp.json'),
            Path('/etc/sermake/relay-split.json'), Path('/etc/sermake-relay'),
            Path('/opt/sermake-relay'), Path('/etc/sermake-split')])
    check(any(addr.get('local') == s['ip'] for dev in json.loads(out('ip', '-j', '-4', 'addr'))
              for addr in dev.get('addr_info', [])), 'Pairing requires a directly assigned public IPv4.')
    iran = s['role'] == 'iran'
    ports = [30273, 30274, 30275, 30276, 30277, 30278, 30279] if iran else [30273, 28473, PAIR_PORT]
    if s['full']:
        ports += [24443, 24445, 24446] if iran else [18443, 19443, 19444]
    if s.get('panel4'):
        ports += [31620,31621] + ([31506,31508,31606,31608] if iran else
                                 [31502,31504,31509,31604,31630,31631,31580])
    for port in ports:
        check(not out('ss', '-Hltun', 'sport', '=', port), f'Port {port} is already occupied.')
    if iran:
        vacant([Path('/usr/local/lib/sermake-parallel'), UNITS / 'sermake-parallel.service',
                UNITS / 'sermake-parallel-link.service'])
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
    cmd('apt-get', 'update', timeout=400, env=env)
    cmd('apt-get', 'install', '-y', '--no-install-recommends', 'wireguard-tools', 'nftables',
        'iptables', 'iproute2', 'iputils-ping', 'openssl', 'ca-certificates',
        *(['fail2ban','python3-systemd'] if s.get('panel4') else []), timeout=420, env=env)
    check(cmd('nft', 'list', 'table', 'inet', 'sm_autopair', optional=True).returncode != 0)
    cmd('systemctl', 'daemon-reload', timeout=60)
    check(out('systemctl', 'is-enabled', WG_UNIT, optional=True) == 'disabled',
          'Existing or unavailable WireGuard service.')
    s.update(version=VERSION, files=[], units=[], started=[], phase='preparing',
             default=out('ip', '-4', 'route', 'show', 'default'))
    save(s)
    own(s, LINK, mode=0o700)
    own(s, WS, mode=0o755)
    (LINK / 'tls').mkdir(mode=0o700)
    put(WS / 'wstunnel', binary_tar(fetch(WS_URL, WS_SHA, 6000000), 'wstunnel'), 0o755)
    check('11.1.0' in out(WS / 'wstunnel', '--version'))


def start_link(s, private, peerkey):
    iran = s['role'] == 'iran'
    check(available(s['block']), 'Private route conflicts with an existing network.')
    cfg = wg_config(iran, s['block'], private, peerkey)
    cmd('nft', '-c', '-f', '-', data=rules(s).encode())
    save(s)
    own(s, WG, cfg)
    cmd('wg-quick', 'strip', 'sm-pair')
    dest = s['peer'] if iran else s['ip']
    put(LINK / 'carrier.env', f'WG_URL=wss://{dest}:28473\n')
    unit(s, CARRIER, carrier(iran))
    drop = UNITS / (WG_UNIT + '.d')
    own(s, drop, mode=0o755)
    script = '/usr/bin/python3 -I -B /var/lib/sermake-pair/pairing.py '
    put(drop / 'autopair.conf', '[Unit]\nWants=' + CARRIER + '\nBefore=' + CARRIER +
        '\nAfter=ufw.service\n[Service]\nExecStartPre=' + script + 'up\nExecStopPost=' + script + 'down\n', 0o644)
    up(s, WG_UNIT)
    cmd('systemctl', 'start', CARRIER)


def verify(s):
    local, other = addresses(s)
    check(out('ip', '-4', 'route', 'show', 'default') == s['default'], 'Default route changed.')
    check(json.loads(out('ip', '-j', 'route', 'get', other))[0]['dev'] == 'sm-pair')
    check(out('wg', 'show', 'sm-pair', 'allowed-ips').split()[1:] == [other + '/32'])
    for _ in range(10):
        p = cmd('ping', '-n', '-I', 'sm-pair', '-M', 'do', '-c', 2, '-i', '0.5',
                '-s', 1200, '-w', 4, other, optional=True)
        if not p.returncode:
            hs = out('wg', 'show', 'sm-pair', 'latest-handshakes').split()
            if len(hs) == 2 and 0 <= time.time() - int(hs[1]) < 190:
                cmd('systemctl', 'is-active', CARRIER)
                return
        time.sleep(1)
    raise PairError('WireGuard handshake or private data probe failed.')


def confirm_parallel(s, peerkey):
    """A late authenticated packet on the old socket can move the WG endpoint back."""
    import relay_parallel as distributor
    for attempt in range(3):
        verify(s)
        endpoint = out('wg', 'show', 'sm-pair', 'endpoints').split()
        if endpoint == [peerkey, distributor.PARALLEL]:
            return
        check(endpoint == [peerkey, distributor.ORIGINAL], 'Unexpected WireGuard peer or endpoint.')
        check(attempt < 2, 'The private endpoint would not stay on the parallel channels.')
        cmd('systemctl', 'is-active', 'sermake-parallel.service')
        # Reuse the privileged hook's peer, route and socket checks.
        distributor.endpoint(True)


def parallel(s, peerkey):
    base = Path('/usr/local/lib/sermake-parallel')
    own(s, base, mode=0o755)
    put(base / 'relay_parallel.py', (HOME / 'relay_parallel.py').read_bytes(), 0o644)
    put(base / 'initial.json', json.dumps(dict(day=int(time.time() // 86400), reserved=0)), 0o644)
    for name in ('sermake-parallel-link.service', 'sermake-parallel.service'):
        unit(s, name, (HOME / name).read_bytes())
    up(s, 'sermake-parallel.service')
    confirm_parallel(s, peerkey)
    counts = Path('/run/sermake-parallel/counts.json')
    for _ in range(8):
        cmd('ping', '-n', '-c', 5, '-i', '0.25', '-w', 3, '-I', 'sm-pair', addresses(s)[1], optional=True)
        if counts.is_file():
            state = json.loads(counts.read_bytes())
            if state['down1'] and state['down2'] and state['peak'] <= 16384:
                confirm_parallel(s, peerkey)
                return
        time.sleep(1)
    raise PairError('Both parallel channels must return private traffic.')


def exchange(s, sock, route, sm):
    iran = s['role'] == 'iran'
    if s.get('panel4'):
        send(sock, {'profiles': 4, 'direct_test': 1, 'role':s['role']})
        check(recv(sock) == {'profiles': 4, 'direct_test': 1, 'role': 'exit' if iran else 'iran'},
              'Use matching SERMAKE 4.0.1 installers on both servers.')
        import panel_setup
        panel_setup.select_direct(s, sock, sm)
    tls = LINK / 'tls'
    private = key(out('wg', 'genkey'))
    pub = key(out('wg', 'pubkey', data=(private + '\n').encode()))
    if iran:
        send(sock, dict(pub=pub, csr=request_key(tls, 'iran')))
        offer = recv(sock)
        s['block'] = offer['block']
        private_pair(s['block'])
        install_client_cert(tls, offer['ca'], offer['cert'])
    else:
        offer = recv(sock)
        s['block'] = choose_block()
        ca, cert = issue(tls, s['ip'], offer['csr'])
        send(sock, dict(pub=pub, ca=ca, cert=cert, block=s['block']))
    check(key(offer['pub']) != pub)
    start_link(s, private, offer['pub'])
    send(sock, {'step': 'ready'})
    check(recv(sock) == {'step': 'ready'})
    verify(s)
    if iran:
        # Let the exit finish its single-channel probes before changing the endpoint.
        check(recv(sock) == {'step': 'verified'})
        parallel(s, offer['pub'])
        send(sock, {'step': 'verified'})
    else:
        send(sock, {'step': 'verified'})
        check(recv(sock) == {'step': 'verified'})
    if s['full']:
        route.activate(s, sock, sm)
    if s.get('panel4'):
        import panel_setup
        panel_setup.activate(s,sock,sm)
    verify(s)
    for name in s['started']:
        # The socket adapter is a static dependency of the relay web unit.
        if name != 'sermake-relay-core.service':
            cmd('systemctl', 'enable', name, timeout=60)
    send(sock, {'step': 'enabled'})
    check(recv(sock) == {'step': 'enabled'})
    if not iran and s['full']:
        route.publish(s, sm)
    send(sock, {'step': 'done'})
    check(recv(sock) == {'step': 'done'})
    s['phase'] = 'connected'
    save(s)


def setup(s, code, display, route, sm):
    check(not STATE.exists())
    try:
        if s.get('panel4'):
            import panel_setup
            params=panel_setup.preview(s,sm)
        prepare(s)
        if s['full']:
            route.prepare_route(s, sm)
        if s.get('panel4'):
            panel_setup.prepare(s,sm,params)
        s['phase'] = 'waiting'
        save(s)
        if s['role'] == 'iran' and callable(code):
            code = code()
        with (issuer(s, display) if s['role'] == 'exit' else join(code, s)) as sock:
            s['phase'] = 'connecting'
            save(s)
            exchange(s, sock, route, sm)
    except BaseException:
        if s.get('version') == VERSION and STATE.exists():
            if s.get("panel4"):
                remove(s,sm)
            else:
                remove(s)
        raise


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1] == 'refresh-cert':
        path = Path('/etc/sermake-relay/certificate.json')
        cert = json.loads(path.read_bytes())
        pem = Path(cert['path'])
        check(pem.resolve().is_relative_to('/opt/servermaker'))
        digest = hashlib.sha256(pem.read_bytes()).hexdigest()
        if digest != cert['sha256']:
            host = json.loads(Path('/etc/sermake/relay.json').read_bytes())['sni']
            cmd('openssl', 'verify', '-verify_hostname', host, '-purpose', 'sslserver', '-untrusted', pem, pem)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(pem, pem.with_name('privkey.pem'))
            cmd('systemctl', 'try-restart', 'sermake-relay-web.service')
            cert['sha256'] = digest
            put(path, json.dumps(cert))
    elif sys.argv[1] in ('open-entry', 'close-entry'):
        state = json.loads(STATE.read_bytes())
        check(state['role'] == 'iran' and state['full'] and state['public_entry'])
        allow(entry_rule(state['ip']), sys.argv[1] == 'open-entry')
    elif sys.argv[1] == 'close':
        allow(invite_rule(sys.argv[2]), False)
    elif sys.argv[1] in ('up', 'down'):
        filter_link(json.loads(STATE.read_bytes()), sys.argv[1] == 'up')
    else:
        raise SystemExit(2)
