"""Fresh, opt-in SERMAKE Mobile gateway. No direct foreign fallback."""
import hashlib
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
import subprocess
import tempfile
import time
import uuid
import zipfile

from pairing import (HOME, STATE, WG_UNIT, addresses, binary_tar, check, cmd, fetch,
                     out, own, put, recv, save, send, unit, up)
import relay_policy as policy
import relay_warp as warp

SPLIT = Path('/etc/sermake-split')
BIN = Path('/opt/sermake-relay')
DE = Path('/etc/sermake-relay')
NAMES = ['ext:sermake-domain.dat:ir']
XRAY = 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip'
XRAY_SHA = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
SB = 'https://github.com/SagerNet/sing-box/releases/download/v1.12.12/sing-box-1.12.12-linux-amd64.tar.gz'
SB_SHA = '7c103cb2f9a7dc54cb82962043596718ed27989a478d6405f0939a9b775f889f'
SOURCES = 'https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/6dfc808de56044087fe8a392d829ac4d4e1bfa06/'
DATA = {'geoip-ir': '33d4d8dfec130a76a8c325fa90bd13b385a759a24d50ab2536500832b13debc4',
        'geosite-ir': '59ad4f15d78b27017315da1de79ebb3250ad1ba7a870b2424319285f7864cbe0'}


def install_binaries():
    with tempfile.TemporaryDirectory(dir=HOME) as temp:
        t = Path(temp)
        for package in ('nginx', 'nginx-core'):
            cmd('apt-get', 'download', package, cwd=t, timeout=150)
            archive, = t.glob(package + '_*.deb')
            cmd('dpkg-deb', '-x', archive, t / 'pkg')
            binary = t / 'pkg/usr/sbin/nginx'
            if binary.is_file():
                put(BIN / 'nginx', binary.read_bytes(), 0o755)
                break
        cmd(BIN / 'nginx', '-v')
        data = cmd('curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
                   '--max-time', 160, '--max-filesize', 60000000, XRAY, timeout=170).stdout
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            check(z.getinfo('xray').file_size < 50000000)
            raw = z.read('xray')
            check(hashlib.sha256(raw).hexdigest() == XRAY_SHA, 'Unexpected Xray binary.')
            put(BIN / 'xray', raw, 0o755)
        put(t / 'sb', binary_tar(fetch(SB, SB_SHA, 60000000), 'sing-box'), 0o700)
        for name, digest in DATA.items():
            put(t / name, fetch(SOURCES + name + '.srs', digest, 2000000))
            cmd(t / 'sb', 'rule-set', 'decompile', t / name, '-o', t / 'list.json')
            record = json.loads((t / 'list.json').read_bytes())['rules'][0]
            (t / 'list.json').unlink()
            if name == 'geoip-ir':
                base = policy.validate_ranges([x for x in record['ip_cidr'] if ipaddress.ip_network(x).is_global])
                put(SPLIT / 'baseline.json', json.dumps(base))
            else:
                names = [x.lower().lstrip('.') for x in record['domain_suffix']]
                names = [x for x in names if '.' in x]
                check(len(names) > 50000)
                put(BIN / 'sermake-domain.dat', policy.domain_asset(names), 0o644)


def warp_image():
    check(Path('/dev/net/tun').exists(), 'The isolated WARP exit needs /dev/net/tun.')
    for name in (warp.TUNNEL, warp.CLIENT):
        check(cmd('docker', 'inspect', '--type', 'container', name, optional=True).returncode != 0,
              'A WARP container already exists.')
    root = warp.ROOT
    root.mkdir(mode=0o700)
    for name in ('app', 'client', 'build', 'data', 'io'):
        (root / name).mkdir(mode=0o700)
    (root / 'client').chmod(0o711)
    for name in ('xray', 'sermake-domain.dat'):
        shutil.copy2(BIN / name, root / 'client' / name)
    put(root / 'app/entry.sh', (HOME / 'relay_warp_entry.sh').read_bytes(), 0o700)
    put(root / 'build/Dockerfile', (HOME / 'pair-warp.Dockerfile').read_bytes())
    cmd('docker', 'build', '--quiet', '--iidfile', root / 'image-id', root / 'build', timeout=900)
    image = warp.image()
    register = """set -eu
mkdir -p /run/dbus
dbus-uuidgen --ensure
dbus-daemon --system --fork --nopidfile
warp-svc >/dev/null 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in {1..30}; do
    if warp-cli --accept-tos status >/dev/null 2>&1; then break; fi
    sleep 1
done
warp-cli --accept-tos registration new
warp-cli --accept-tos registration show
test -s /var/lib/cloudflare-warp/reg.json
"""
    cmd('docker', 'run', '--rm', '--init', '--network=bridge', '--memory=420m', '--cpus=0.55',
        '--pids-limit=160', '--cap-add=NET_ADMIN', '--device=/dev/net/tun', '--log-driver=none',
        '-v', str(root / 'data') + ':/var/lib/cloudflare-warp', '--entrypoint=/bin/bash',
        image, '-c', register, timeout=150)


def prepare_route(s, sm):
    own(s, SPLIT, mode=0o700)
    own(s, BIN, mode=0o711)
    for f in ('relay_policy.py', 'relay_maintenance.py'):
        put(SPLIT / f, (HOME / f).read_bytes())
    install_binaries()
    if s['role'] == 'exit':
        own(s, DE, mode=0o700)
        (BIN / 'publish').mkdir(mode=0o755)
        (BIN / 'publish').chmod(0o755)
        for f in ('relay_warp.py', 'relay_issue.py'):
            put(SPLIT / f, (HOME / f).read_bytes())
        baseline = json.loads((SPLIT / 'baseline.json').read_bytes())
        data = cmd('curl', '-q', '-fsS', '--proto', '=https', '--max-time', 40,
                   '--max-filesize', 2000000, policy.RIPE_URL, timeout=50).stdout
        networks = policy.ripe_ranges(data, baseline)
        put(BIN / 'publish/ranges.json', json.dumps(networks), 0o644)
        put(SPLIT / 'ranges.json', json.dumps(networks))
        warp_image()


def generate_csr(host):
    key, req = SPLIT / 'key.pem', SPLIT / 'request.pem'
    cmd('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-noenc', '-keyout', key, '-subj', '/CN=' + host, '-addext', 'subjectAltName=DNS:' + host, '-out', req)
    return req.read_text()


def validate_csr(csr, host):
    check(isinstance(csr, str) and len(csr) <= 4096 and csr.count('BEGIN CERTIFICATE REQUEST') == 1)
    raw = csr.encode('ascii')
    check(out('openssl', 'req', '-noout', '-verify', '-subject', '-nameopt', 'RFC2253', data=raw)
          == 'subject=CN=' + host)
    text = out('openssl', 'req', '-noout', '-text', data=raw)
    ext = text.split('Requested Extensions:')[-1].split('Signature Algorithm:')[0]
    check(' '.join(ext.split()) == 'X509v3 Subject Alternative Name: DNS:' + host,
          'The entry certificate must contain only the managed client name.')


def exit_config(row, networks, protected):
    # Build only the WARP-bound form for the isolated process. Never start a host exit.
    source = policy.iran_gateway(row, '10.0.0.1', networks, protected, NAMES)
    source['inbounds'][0].pop('sniffing')
    source['outbounds'] = [
        dict(protocol='freedom', tag='direct-de', settings=dict(
            targetStrategy='ForceIP', finalRules=[dict(action='block', ip=policy.DENY + protected),
                                                  dict(action='allow')])),
        dict(protocol='blackhole', tag='reject')]
    source['routing'] = dict(domainStrategy='AsIs', rules=[
        policy.rule('reject', ip=policy.DENY + protected),
        policy.rule('reject', port='25,465,587'),
        policy.rule('direct-de', network='tcp,udp')])
    return warp.profile(policy.german_guard(source, networks, NAMES))


def validate_row(r, entry):
    check(set(r) == {'entry', 'path', 'client_id', 'port', 'sni', 'split', 'enabled', 'direct_udp'})
    check(r['entry'] == entry and r['port'] == 24443 and r['enabled'] is True
          and r['split'] is True and r['direct_udp'] is True)
    check(re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]', r['sni']) and '.' in r['sni']
          and '..' not in r['sni'] and re.fullmatch(r'/[A-Za-z0-9_-]{32,80}', r['path']))
    u = uuid.UUID(r['client_id'])
    check(u.version == 4 and str(u) == r['client_id'])


def nginx_conf(iran, row, ip):
    name = 'sermake-split-web' if iran else 'sermake-relay-web'
    tmp = '/run/' + name
    creds = '/run/credentials/' + name + '.service/'
    endpoint = ip + (':24443' if iran else ':18443')
    backend = 24445 if iran else 19443
    downloads = '' if iran else ''.join(
        'location = /sermake-internal/' + k + ' { alias /opt/sermake-relay/publish/' + k + '; }\n'
        for k in ('chain.pem', 'ranges.json'))
    return f"""worker_processes 1;
pid {tmp}/nginx.pid;
error_log stderr crit;
events {{ worker_connections 512; }}
http {{
    access_log off;
    server_tokens off;
    client_body_temp_path {tmp}/body;
    proxy_temp_path {tmp}/proxy;
    fastcgi_temp_path {tmp}/fastcgi;
    scgi_temp_path {tmp}/scgi;
    uwsgi_temp_path {tmp}/uwsgi;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    client_header_timeout 10s;
    server {{
        listen {endpoint} ssl;
        server_name {row['sni']};
        ssl_certificate {creds}cert;
        ssl_certificate_key {creds}key;
        if ($ssl_server_name != {row['sni']}) {{ return 404; }}
        if ($host != {row['sni']}) {{ return 404; }}
        location = {row['path']} {{
            if ($request_method != GET) {{ return 404; }}
            proxy_pass http://127.0.0.1:{backend};
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host $host;
            proxy_buffering off;
            proxy_read_timeout 1h;
            proxy_send_timeout 1h;
        }}
        {downloads}
        location / {{ return 404; }}
    }}
}}
"""


def service(name, start, extra='', dep=''):
    return f"""[Unit]
Description=SERMAKE isolated {name}
After=network-online.target {dep}
Wants=network-online.target {dep}
[Service]
DynamicUser=yes
RuntimeDirectory={name}
RuntimeDirectoryMode=0700
{extra}
ExecStart={start}
Restart=on-failure
RestartSec=5
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
LimitCORE=0
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
"""


def web(s, row, cert, priv):
    iran = s['role'] == 'iran'
    name = 'sermake-split-web' if iran else 'sermake-relay-web'
    conf = (SPLIT if iran else DE) / 'nginx.conf'
    put(conf, nginx_conf(iran, row, s['ip'] if iran else addresses(s)[0]))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, priv)
    cmd('openssl', 'verify', '-verify_hostname', row['sni'], '-purpose', 'sslserver',
        '-untrusted', cert, cert)
    binary = f'/opt/sermake-relay/nginx -e stderr -p /run/{name} -c %d/nginx.conf'
    options = (f'LoadCredential=nginx.conf:{conf}\nLoadCredential=cert:{cert}\nLoadCredential=key:{priv}\n'
               f'ExecStartPre={binary} -t\n')
    if iran:
        script = '/usr/bin/python3 -I -B /var/lib/sermake-pair/pairing.py '
        options += f'ExecStartPost=+{script}open-entry\nExecStopPost=+{script}close-entry\n'
        s['public_entry'] = True
        save(s)
    dep = 'sermake-split-core.service' if iran else WG_UNIT + ' sermake-relay-core.service'
    unit(s, name + '.service', service(name, binary + ' -g "daemon off;"', options, dep))
    up(s, name + '.service')


def refresh(s, iran):
    name = 'sermake-pair-refresh'
    action = 'sync' if iran else 'publish'
    follow = '' if iran else 'ExecStartPost=/usr/bin/python3 -I -B /var/lib/sermake-pair/pairing.py refresh-cert\n'
    unit(s, name + '.service', '[Unit]\nDescription=Refresh isolated SERMAKE certificate and country data\n'
         '[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=480\n'
         'ExecStart=/usr/bin/python3 -B /etc/sermake-split/relay_maintenance.py ' + action + '\n' + follow)
    unit(s, name + '.timer', '[Unit]\nDescription=Daily SERMAKE pair maintenance\n[Timer]\n'
         'OnCalendar=*-*-* ' + ('06' if iran else '02') + ':00:00 UTC\nRandomizedDelaySec=15min\n'
         'Persistent=true\n[Install]\nWantedBy=timers.target\n')
    up(s, name + '.timer')



def check_config(cfg):
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(BIN))
    raw = json.dumps(cfg).encode()
    check(len(raw) < 800000)
    cmd(BIN / 'xray', 'run', '-test', '-config', 'stdin:', data=raw, env=env)
    return raw


def counters():
    stats = json.loads(out(BIN / 'xray', 'api', 'statsquery', '--server=127.0.0.1:24446'))
    return tuple(sum(int(x.get('value', 0)) for x in stats.get('stat', [])
                     if x['name'].startswith('outbound>>>' + name + '>>>'))
                 for name in ('direct-ir', 'to-de'))


def udp_probe(port):
    """RFC 1928 UDP association and a STUN binding reply through that association."""
    import struct
    with socket.create_connection(('127.0.0.1', port), 8) as tcp, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.sendall(b'\x05\x01\x00')
        with tcp.makefile('rb') as stream:
            check(stream.read(2) == b'\x05\x00')
            tcp.sendall(b'\x05\x03\x00\x01' + bytes(6))
            response = stream.read(10)
            check(response[:4] == b'\x05\x00\x00\x01')
            dest = ('127.0.0.1', int.from_bytes(response[-2:], 'big'))
            udp.settimeout(6)
            name = b'stun.cloudflare.com'
            address = bytes([3, len(name)]) + name + struct.pack('!H', 3478)
            for _ in range(3):
                packet = bytes.fromhex('000100002112a442') + secrets.token_bytes(12)
                udp.sendto(bytes(3) + address + packet, dest)
                try:
                    data, src = udp.recvfrom(4096)
                except socket.timeout:
                    continue
                if src != dest or len(data) < 30 or data[:3] != bytes(3):
                    continue
                start = {1: 10, 4: 22, 3: 7 + data[4]}.get(data[3], 0)
                if start and data[start:start+2] == b'\x01\x01' and data[start+4:start+20] == packet[4:]:
                    return
            check(False, 'No authenticated-path UDP reply.')


def smoke(row):
    with socket.socket() as test:
        test.bind(('127.0.0.1', 0))
        port = test.getsockname()[1]
    stream = dict(network='ws', security='tls',
                  tlsSettings=dict(serverName=row['sni'], alpn=['http/1.1'], allowInsecure=False),
                  wsSettings=dict(host=row['sni'], path=row['path']))
    upstream = dict(address=row['entry'], port=row['port'],
                    users=[dict(id=row['client_id'], encryption='none')])
    conf = dict(log=dict(loglevel='none'),
                inbounds=[dict(listen='127.0.0.1', port=port, protocol='socks', settings=dict(udp=True))],
                outbounds=[dict(protocol='vless', streamSettings=stream, settings=dict(vnext=[upstream]))])
    client = subprocess.Popen([BIN / 'xray', 'run', '-config', 'stdin:'], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        client.stdin.write(json.dumps(conf).encode())
        client.stdin.close()
        time.sleep(1)
        check(client.poll() is None)
        def get(url):
            return cmd('curl', '-q', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                       '--connect-timeout', 12, '--max-time', 32, '--max-filesize', 2097152,
                       '-fsS', url, timeout=37).stdout
        before = counters()
        check(len(get('https://www.time.ir/')) > 1024, 'Iran HTTPS probe failed.')
        local = counters()
        check(local[0] > before[0] and local[1] == before[1], 'Domestic routing check failed.')
        check(re.search(rb'(?m)^warp=(on|plus)\r?$', get('https://www.cloudflare.com/cdn-cgi/trace')),
              'WARP trace failed.')
        check(counters()[1] > local[1], 'Foreign counters did not move.')
        udp_probe(port)
        result = cmd('curl', '-q', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                     '--max-time', 20, '-sS', '-o', '/dev/null', '-w', '%{http_code}',
                     'https://www.instagram.com/', optional=True).stdout
        status = 'page' if result == b'200' else 'redirect' if result.startswith(b'3') else 'unverified'
        print('  Instagram HTTPS: ' + status, flush=True)
    finally:
        client.terminate()
        try:
            client.wait(5)
        except subprocess.TimeoutExpired:
            client.kill()
            client.wait()


def activate(s, sock, sm):
    import relay_maintenance as maintenance
    protected = [s['ip'] + '/32', s['peer'] + '/32']
    local, other = addresses(s)
    if s['role'] == 'exit':
        state = sm.read_state()
        host = state['proxy']
        row = dict(entry=s['peer'], port=24443, sni=host, path='/' + secrets.token_urlsafe(32),
                   client_id=str(uuid.uuid4()), split=True, enabled=True, direct_udp=True)
        validate_row(row, s['peer'])
        put(DE / 'candidate.json', json.dumps(row))
        send(sock, row)
        csr = recv(sock)['csr']
        validate_csr(csr, host)
        put(SPLIT / 'request.pem', csr)
        import relay_issue
        relay_issue.issue(host)
        networks = json.loads((SPLIT / 'ranges.json').read_bytes())
        put(DE / 'xray.json', check_config(exit_config(row, networks, protected)))
        for name in ('sermake-warp-full', 'sermake-relay-core'):
            source = name + ('.warp.service' if name.endswith('core') else '.service')
            unit(s, name + '.service', (HOME / source).read_bytes())
            up(s, name + '.service')
        hosts = sm.npm_call('/nginx/proxy-hosts', sm.npm_auth(state))
        targets = [x for x in hosts if host in x['domain_names']]
        check(len(targets) == 1 and int(targets[0]['certificate_id']) > 0)
        mounts = json.loads(out('docker', 'inspect', 'servermaker-npm-1'))[0]['Mounts']
        root, = [Path(m['Source']) for m in mounts if m['Destination'] == '/etc/letsencrypt']
        check(root.resolve().is_relative_to(sm.ROOT))
        cert = root / 'live' / ('npm-' + str(int(targets[0]['certificate_id'])))
        web(s, row, cert / 'fullchain.pem', cert / 'privkey.pem')
        put(DE / 'certificate.json', json.dumps(dict(path=str(cert / 'fullchain.pem'),
            sha256=hashlib.sha256((cert / 'fullchain.pem').read_bytes()).hexdigest())))
        refresh(s, False)
        send(sock, {'step': 'exit-ready'})
        check(recv(sock) == {'step': 'gateway-tested'})
        warp.guarded()
        warp.trace()
    else:
        row = recv(sock)
        validate_row(row, s['ip'])
        send(sock, dict(csr=generate_csr(row['sni'])))
        check(recv(sock) == {'step': 'exit-ready'})
        chain = maintenance.fetch(other, row['sni'], 'chain.pem')
        ranges = policy.validate_ranges(json.loads(maintenance.fetch(other, row['sni'], 'ranges.json')))
        put(SPLIT / 'chain.pem', chain)
        put(SPLIT / 'ranges.json', json.dumps(ranges))
        cfg = policy.iran_gateway(row, other, ranges, protected, NAMES)
        put(SPLIT / 'xray.json', check_config(cfg))
        name = 'sermake-split-core'
        unit(s, name + '.service', service(name, '/opt/sermake-relay/xray run -config %d/config.json',
            'Environment=XRAY_LOCATION_ASSET=/opt/sermake-relay\n'
            'LoadCredential=config.json:/etc/sermake-split/xray.json', WG_UNIT))
        up(s, name + '.service')
        web(s, row, SPLIT / 'chain.pem', SPLIT / 'key.pem')
        smoke(row)
        refresh(s, True)
        send(sock, {'step': 'gateway-tested'})


def publish(s, sm):
    """Write the enabled profile last. A failed stage cannot publish an untested node."""
    row = json.loads((DE / 'candidate.json').read_bytes())
    validate_row(row, s['peer'])
    from urllib.parse import urlencode
    host = row['sni']
    query = urlencode(dict(encryption='none', security='tls', sni=host, type='ws',
                           host=host, path=row['path'], alpn='http/1.1'))
    uri = f"vless://{row['client_id']}@{row['entry']}:24443?{query}#SERMAKE-Mobile"
    receipt = json.dumps(dict(enabled=True, node_sha256=hashlib.sha256(uri.encode()).hexdigest()))
    s['published'] = {}
    for name in ('relay-split.json', 'relay-warp.json', 'relay.json'):
        data = json.dumps(dict(row, automatic_pair=True)) if name == 'relay.json' else receipt
        with (sm.TOKEN_DIR / name).open('x') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
        s['published'][name] = hashlib.sha256(data.encode()).hexdigest()
        save(s)
    visible = sm.relay_profile(sm.read_state())
    check(visible and visible['uri'] == uri and visible['server_split'] and visible['warp_only'])
