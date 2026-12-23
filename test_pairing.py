"""Offline enrollment tests. No network except ephemeral loopback TLS."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock
import contextlib
import sys

import servermaker as sm
import pairing as p
import pair_route as route


class Roles(unittest.TestCase):
    def cli(self, args):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(sm, STATE=tmp / "state", ROOT=tmp / "root",
            PAIR_HOME=tmp / "home", PAIR_STATE=tmp / "home/pair.json",
            WG_LINK_CONFIG=tmp / "wg.conf", TOKEN_DIR=tmp / "tokens"))
        stack.enter_context(patch.object(sys, "argv", ["sermake", *args]))
        stack.enter_context(patch.object(sm.os, "geteuid", return_value=0))
        stack.enter_context(patch.object(sm, "check_os", return_value={"ID": "ubuntu"}))
        stack.enter_context(patch.object(sm, "main_lock", return_value=contextlib.nullcontext()))
        stack.enter_context(patch.object(sm, "start_log"))
        stack.enter_context(patch.object(sm, "install_alias"))
        stack.enter_context(patch.object(sm, "install_local_command"))
        stack.enter_context(patch.object(sm, "detect_public_ipv4", return_value="1.1.1.1"))
        return stack

    def test_default_install_routes_iran_before_cloudflare(self):
        self.cli(["--install"])
        with patch.object(sm, "choose_role", return_value="iran"), patch.object(sm, "pair_action") as pair, \
                patch.object(sm, "provision") as regular:
            sm.main()
            pair.assert_called_once_with({"ID": "ubuntu"}, "iran", "1.1.1.1", full=True)
            regular.assert_not_called()

    def test_existing_link_prevents_installer_takeover(self):
        self.cli(["--install"])
        sm.WG_LINK_CONFIG.write_text("untouched")
        with patch.object(sm, "pair_action") as pair, patch.object(sm, "provision") as regular:
            with self.assertRaises(sm.Failure):
                sm.main()
            self.assertEqual(sm.WG_LINK_CONFIG.read_text(), "untouched")
            pair.assert_not_called()
            regular.assert_not_called()

    def test_explicit_foreign_invitation_and_link_only(self):
        self.cli(["--pair", "--role", "exit", "--link-only"])
        with patch.object(sm, "pair_action") as pair, patch.object(sm, "choose_role") as select:
            sm.main()
            pair.assert_called_once_with({"ID": "ubuntu"}, "exit", "1.1.1.1", full=False)
            select.assert_not_called()

    def test_connected_repeat_uses_status(self):
        self.cli(["--install"])
        with patch.object(sm, "pair_state", return_value=dict(role="iran", full=True)), \
                patch.object(sm, "pair_status", return_value=True) as status, patch.object(sm, "pair_action") as pair:
            sm.main()
            status.assert_called_once()
            pair.assert_not_called()

    def test_preflight_leaves_iran_web_ports_alone(self):
        self.cli(["--pair-check"])
        ip = "1.1.1.1"
        def fake(program, *args, **opts):
            if program == "ip":
                return json.dumps([dict(addr_info=[dict(local=ip)])])
            return "tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\ntcp LISTEN 0 128 [::]:443 [::]:*"
        with patch.object(sm, "run", side_effect=fake), patch.object(sm, "country_role", return_value=("iran", "IR")):
            self.assertEqual(sm.pair_preflight(ip)["conflicts"], [])
            self.assertEqual(sm.pair_preflight(ip, "exit")["conflicts"], [80, 443])

    def test_invitation_redaction(self):
        code = p.invitation('1.1.1.1', bytes(32), bytes(32), 800, True)
        self.assertNotIn(code, sm.redact("invitation=" + code))

    def test_votes_ignore_city(self):
        for codes, expected in [(('IR', 'ir', 'DE'), ('iran', 'IR')),
                                (('GB', 'DE', 'GB'), ('exit', 'GB')),
                                (('IR', 'DE', 'NL'), (None, None))]:
            answers = [dict(country=code, country_code=code) for code in codes]
            with patch.object(sm, 'request', side_effect=answers):
                self.assertEqual(sm.country_role('1.1.1.1'), expected)

    def test_bad_lookup_never_defaults_to_exit(self):
        for wrong in [None, dict(error=True, country='IR'), dict(ip='8.8.8.8', country='IR'),
                      dict(country='xx'), dict(country='1!'), sm.Failure('offline')]:
            with patch.object(sm, 'request', side_effect=[{'country_code': 'IR'}, wrong, {}]):
                self.assertEqual(sm.country_role('1.1.1.1'), (None, None))

    def test_override_and_cancel(self):
        for value, role in [('2', 'exit'), ('1', 'iran'), ('3', 'standalone'), ('0', None)]:
            with patch.object(sm, 'country_role', return_value=('iran', 'IR')), \
                    patch.object(sm, 'choose', return_value=value) as menu:
                self.assertEqual(sm.choose_role('1.1.1.1'), role)
                self.assertEqual(menu.call_args.kwargs['default'], '1')

    def test_link_only_and_full_helpers_match_launcher(self):
        self.assertTrue(set(sm.PAIR_BASE) < set(sm.PAIR_ASSETS))
        for filename, digest in sm.PAIR_ASSETS.items():
            raw = Path(sm.__file__).with_name(filename).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest, filename)

    def test_change_role_does_not_replace_existing_pair(self):
        with patch.object(sm.sys.stdin, 'isatty', return_value=True), \
                patch.object(sm.sys.stdout, 'isatty', return_value=True), \
                patch.object(sm, 'pair_state', return_value=dict(role='iran', full=True)), \
                patch.object(sm, 'pair_modules') as modules, patch.object(sm, 'PENDING', Path('/.unused-sm-test')):
            with self.assertRaises(sm.Failure):
                sm.pair_action({}, 'exit', '1.1.1.1')
            modules.assert_not_called()


class Enrollment(unittest.TestCase):
    def test_old_channel_packet_recovered_on_expected_peer(self):
        with patch.object(p, 'verify') as probe, patch.object(p, 'cmd') as command, \
                patch.object(p, 'out', side_effect=['key 127.0.0.1:30274', 'key 127.0.0.1:30277']), \
                patch('relay_parallel.endpoint') as activate:
            p.confirm_parallel({}, 'key')
        self.assertEqual(probe.call_count, 2)
        command.assert_called_once_with('systemctl', 'is-active', 'sermake-parallel.service')
        activate.assert_called_once_with(True)

    def test_parallel_recovery_refuses_wrong_or_extra_peers(self):
        for value in ('wrong 127.0.0.1:30274', 'key 127.0.0.1:123', 'key 127.0.0.1:30277 extra', ''):
            with patch.object(p, 'verify'), patch.object(p, 'out', return_value=value), \
                    patch('relay_parallel.endpoint') as activate, self.assertRaises(p.PairError):
                p.confirm_parallel({}, 'key')
            activate.assert_not_called()

    def test_parallel_recovery_bounded(self):
        with patch.object(p, 'verify'), patch.object(p, 'cmd'), \
                patch.object(p, 'out', return_value='key 127.0.0.1:30274'), \
                patch('relay_parallel.endpoint') as activate, self.assertRaises(p.PairError):
            p.confirm_parallel({}, 'key')
        self.assertEqual(activate.call_count, 2)

    def test_status_checks_actual_endpoint(self):
        for port, expected in ((30274, False), (30277, True)):
            with patch.object(sm, 'wireguard_status', return_value=dict(state='recent', probe=True)), \
                    patch.object(sm, 'wireguard_summary', return_value='ok'), \
                    patch.object(sm, 'run', return_value='key 127.0.0.1:' + str(port)):
                self.assertEqual(sm.pair_status(dict(role='iran', phase='connected')), expected)

    def test_code_round_trip_and_expiry(self):
        pin, secret = secrets.token_bytes(32), secrets.token_bytes(32)
        code = p.invitation('1.1.1.1', pin, secret, 1510, True)
        self.assertEqual(p.parse_code(code, 610), ('1.1.1.1', pin, secret, 1510, True))
        for token, epoch in [(code, 1510), (code, 1511), (code, 1), ('bad', 610),
                             (code[:-1], 610), (code + 'A', 610), (code.replace('SM1', 'SM2'), 610)]:
            with self.assertRaises(p.PairError):
                p.parse_code(token, epoch)

    def test_forbid_private_and_local_targets(self):
        for bad in ('127.0.0.1', '169.254.169.254', '10.0.0.1', '::1', 'localhost', '224.0.0.1'):
            self.assertFalse(p.public(bad))
        code = p.invitation('1.1.1.1', bytes(32), bytes(32), int(time.time()) + 20, True)
        with patch.object(p, 'dial') as dial:
            for ip, full in [('1.1.1.1', True), ('8.8.8.8', False)]:
                with self.assertRaises(p.PairError):
                    p.join(code, dict(ip=ip, full=full))
            dial.assert_not_called()

    def test_partial_or_oversized_frame_fails(self):
        for data in (b'\0\0\0\5[]', b'\0\0\0\2[]', b'\xff\xff\xff\xff'):
            a, b = socket.socketpair()
            with a, b, self.assertRaises(p.PairError):
                a.sendall(data)
                a.shutdown(socket.SHUT_WR)
                p.recv(b)

    def test_real_pinned_tls_wrong_pin_wrong_token_then_once(self):
        with tempfile.TemporaryDirectory() as d, socket.socket() as listener:
            ctx, pin = p.tls_server(Path(d), '127.0.0.1')
            expiry = int(time.time()) + 15
            secret = secrets.token_bytes(32)
            listener.bind(('127.0.0.1', 0))
            listener.listen(6)
            host, port = listener.getsockname()
            result = []
            def accept():
                peer, ip = p.accept_one(listener, ctx, secret, expiry, '1.1.1.1')
                with peer:
                    result.append(ip)
                    p.send(peer, {'ok': True})
            with patch.object(p, 'public', return_value=True):
                thread = threading.Thread(target=accept, daemon=True)
                thread.start()
                with self.assertRaises(p.PairError):
                    p.dial(host, bytes(32), port, expiry)
                for token, role in [('bad', 'iran'), (secret.hex(), 'exit'), (secret.hex(), 'iran')]:
                    with p.dial(host, pin, port, expiry) as sock:
                        p.send(sock, dict(ip=host, role=role, version=p.VERSION, token=token))
                        if token == 'bad' or role == 'exit':
                            self.assertEqual(sock.recv(10), b'')
                        else:
                            self.assertEqual(p.recv(sock), {'ok': True})
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result, [host])
                with self.assertRaises(OSError):
                    socket.create_connection((host, port), timeout=1)

    def test_independent_private_keys(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            ir, ex = Path(a), Path(b)
            ca, cert = p.issue(ex, '1.1.1.1', p.request_key(ir, 'iran'))
            self.assertNotIn('PRIVATE KEY', ca + cert)
            p.install_client_cert(ir, ca, cert)
            self.assertNotEqual((ir / 'host.key').read_bytes(), (ex / 'host.key').read_bytes())
            self.assertEqual(list(ex.glob('ca.key')), [])

    def test_private_route_only(self):
        for iran in (True, False):
            a, b = (base64.b64encode(secrets.token_bytes(32)).decode() for _ in range(2))
            cfg = p.wg_config(iran, '10.16.0.0/30', a, b)
            self.assertEqual(cfg.count('/32'), 2)
            self.assertNotIn('0.0.0.0/0', cfg)
            self.assertNotIn('DNS', cfg)
            self.assertEqual('Endpoint = 127.0.0.1:' in cfg, iran)
        for block in ['10.0.0.0/8', '0.0.0.0/0', '8.8.8.8/30', '169.254.0.0/30']:
            with self.assertRaises(p.PairError):
                p.private_pair(block)

    def test_filter_and_carrier(self):
        with patch.object(p, 'HOME', Path(__file__).parent):
            for iran in (True, False):
                unit = p.carrier(iran)
                self.assertIn('--tls-verify-certificate' if iran else '--tls-client-ca-certs', unit)
                self.assertIn('127.0.0.1:30273', unit)
                self.assertNotIn('30276', unit)
                r = p.rules(dict(role='iran' if iran else 'exit', block='10.1.1.0/30',
                                 ip='1.1.1.1', peer='8.8.8.8', full=True))
                self.assertIn('forward iifname "sm-pair" drop', r)
                self.assertIn('iifname != "lo" udp dport 30273 drop', r)
                self.assertEqual('ip saddr != 8.8.8.8 drop' in r, not iran)

    def test_collision(self):
        with patch.object(p, 'out', return_value='[{"dst":"10.12.0.0/16"},{"dst":"default"}]'):
            self.assertFalse(p.available('10.12.1.0/30'))
            self.assertTrue(p.available('10.13.1.0/30'))

    def test_conflict_does_not_touch_existing_configuration(self):
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / 'config'
            old.write_text('existing')
            with self.assertRaises(p.PairError):
                p.own(dict(files=[]), old, 'overwrite')
            self.assertEqual(old.read_text(), 'existing')

    def test_failed_activation_rolls_back(self):
        data = dict(role='iran', full=True, ip='1.1.1.1')
        with tempfile.TemporaryDirectory() as d, patch.object(p, 'STATE', Path(d) / 'state'), \
                patch.object(p, 'prepare', side_effect=lambda s: s.update(version=1)), \
                patch.object(p, 'join', side_effect=p.PairError('expired')), patch.object(p, 'remove') as undo:
            with self.assertRaises(p.PairError):
                p.setup(data, '', None, Mock(), None)
            undo.assert_called_once_with(data)


class Mobile(unittest.TestCase):
    def setUp(self):
        self.row = dict(entry='1.1.1.1', sni='edge.example.org', port=24443,
                        client_id='7fec2815-d042-4b1f-ba37-28c8ddd763cb',
                        path='/' + 'a' * 40, split=True, enabled=True, direct_udp=True)

    def test_single_name_csr(self):
        with tempfile.TemporaryDirectory() as d, patch.object(route, 'SPLIT', Path(d)):
            csr = route.generate_csr('edge.example.org')
            route.validate_csr(csr, 'edge.example.org')
            with self.assertRaises(p.PairError):
                route.validate_csr(csr, 'another.example.org')

    def test_gateway_validated_before_use(self):
        route.validate_row(self.row, self.row['entry'])
        for changes in (dict(path='/a;'), dict(port=443), dict(sni='bad;host'), dict(entry='8.8.8.8'),
                        dict(split=False), dict(enabled=False), dict(direct_udp=False)):
            with self.assertRaises(p.PairError):
                route.validate_row(dict(self.row, **changes), self.row['entry'])

    def test_mobile_has_no_direct_foreign_fallback(self):
        networks = ['8.8.8.0/24'] * 1001
        cfg = route.exit_config(self.row, networks, ['1.1.1.1/32'])
        self.assertEqual([x['tag'] for x in cfg['outbounds']], ['warp-only', 'reject'])
        self.assertEqual(cfg['outbounds'][0]['streamSettings']['sockopt']['interface'], 'CloudflareWARP')
        self.assertIn('domain:ir', cfg['routing']['rules'][0]['domain'])
        self.assertEqual(cfg, route.warp.profile(cfg))

    def test_receipts_bound_to_real_mobile_uri(self):
        with tempfile.TemporaryDirectory() as d, patch.object(route, 'DE', Path(d)), \
                patch.object(sm, 'TOKEN_DIR', Path(d)), patch.object(route, 'save'):
            state = dict(proxy=self.row['sni'], client_uuid='other', ws_path='/other', public_ip='8.8.8.8',
                         safari_path='/sermake-device-' + 'b' * 32 + '/')
            (Path(d) / 'candidate.json').write_text(json.dumps(self.row))
            with patch.object(sm, 'read_state', return_value=state):
                route.publish(dict(peer=self.row['entry']), sm)
                relay = sm.relay_profile(state)
                self.assertTrue(relay['server_split'] and relay['warp_only'])
                self.assertNotIn('8.8.8.8', relay['uri'])
                self.assertIn('#SERMAKE-Mobile', relay['uri'])


if __name__ == '__main__':
    unittest.main()
