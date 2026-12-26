"""Direct selection across an actual local TLS socket and a simulated enrollment channel."""
import concurrent.futures
import contextlib
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch, call

import panel_certs as cert
import panel_direct as d
import panel_setup as setup
import pairing as p
import servermaker as sm

NAMES = ["one.example.test", "two.example.test", "node.provider.test"]
IP = "1.1.1.1"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def plan():
    return dict(role="exit", ip=IP, peer="8.8.8.8", direct_candidates={
        NAMES[0]: dict(name=NAMES[0], zone="example.test", zone_id="a"*32),
        NAMES[1]: dict(name=NAMES[1], zone="example.test", zone_id="a"*32),
        NAMES[2]: dict(name=NAMES[2], zone=None, zone_id=None, provider=True),
    })


class DirectTests(unittest.TestCase):
    def test_instagram_login_rate_limit_and_transfer(self):
        result = Mock(returncode=0, stdout=b"<html>Instagram" + b" " * 2048)
        with patch.object(p, "cmd", return_value=result) as curl:
            result.stderr = b"\nSM-IG 429 https://www.instagram.com/accounts/login/?next=private"
            self.assertEqual(setup.instagram_check(1234), "HTTP 429 at login")
            self.assertIn("--location", curl.call_args.args)
            self.assertIn("socks5h://127.0.0.1:1234", curl.call_args.args)
            result.stderr = b"\nSM-IG 200 https://www.instagram.com/accounts/login/"
            self.assertEqual(setup.instagram_check(1234), "login page only")
            result.stderr = b"\nSM-IG 200 https://www.instagram.com/"
            self.assertEqual(setup.instagram_check(1234), "public HTML received")
            result.returncode = 28
            self.assertEqual(setup.instagram_check(1234), "incomplete transfer")
            result.stderr = b"\nSM-IG 200 https://other.example.test/"
            self.assertEqual(setup.instagram_check(1234), "unverified redirect")
            curl.side_effect = p.PairError()
            self.assertEqual(setup.instagram_check(1234), "unverified")

    def test_scoring(self):
        rows = dict(zip(NAMES, [[1, None, 2], [160, 800, 140], [45, 50, 900]]))
        self.assertEqual(d.ranking(NAMES, rows), [NAMES[2], NAMES[1], NAMES[0]])
        same = dict.fromkeys(NAMES, [110, 150, 100])
        self.assertEqual(d.ranking(NAMES, same), NAMES)

    def test_bad_samples_cannot_win(self):
        for v in ([None, 42, None], [True, 1, 2], [0, 1, 2], [1, 2], [1, "2", None],
                  [2, 1, 999999], [3, 5, 1, 6], [None] * 3):
            with self.assertRaises(p.PairError):
                d.ranking(NAMES, dict.fromkeys(NAMES, v))
        with self.assertRaises(p.PairError):
            d.ranking(NAMES, {"injected.test": [1, 1, 1]})

    def test_invalid_names(self):
        for value in ([], [IP], ["x"], ["a.test,IP:1.1.1.1"], ["*.a.test"], [NAMES[0]]*2,
                      ["a" * 64 + ".test"], ["x%d.test" % i for i in range(7)]):
            with self.assertRaises(p.PairError):
                d.validate(value)

    def test_local_control_channel_and_real_tls_sample(self):
        s = plan()
        s.update(ip="127.0.0.1", peer="127.0.0.1")
        s["direct_candidates"].pop(NAMES[2])
        iran = dict(role="iran", peer="127.0.0.1")
        a, b = socket.socketpair()
        with a, b:
            a.settimeout(8)
            b.settimeout(8)
            with concurrent.futures.ThreadPoolExecutor(1) as pool, patch.object(d, "PORT", free_port()), \
                    patch.object(d, "rule", return_value=["test"]), patch.object(p, "save"), \
                    patch.object(p, "allow") as allow:
                job = pool.submit(d.compare, iran, a, None)
                ranked = d.compare(s, b, NAMES[:2])
                job.result(timeout=10)
                self.assertEqual(iran["direct_choices"], ranked)
                self.assertEqual(set(ranked), set(NAMES[:2]))
                self.assertEqual(allow.call_args_list, [call(["test"], True), call(["test"], False)])
                self.assertNotIn("direct_probe", s)
                self.assertNotIn("pem", json.dumps(s))
                with socket.socket() as probe:
                    self.assertNotEqual(probe.connect_ex(("127.0.0.1", d.PORT)), 0)

    def test_hash_and_dns_guard(self):
        with patch.object(d, "PORT", free_port()), d.serve("127.0.0.1", "127.0.0.1", NAMES) as offer:
            offer["existing"] = [NAMES[0]]
            offer["digest"] = "0"*64
            with patch.object(d, "resolve4", side_effect=p.PairError()), patch.object(d, "sample", wraps=d.sample) as probes:
                rows = d.measure("127.0.0.1", offer)
                self.assertEqual(probes.call_count, 6)
                self.assertTrue(all(v == [None]*3 for v in rows.values()))
                with self.assertRaises(p.PairError):
                    d.ranking(NAMES, rows)

    def test_channel_loss_cleans_rule(self):
        s = plan()
        with patch.object(d, "serve", return_value=contextlib.nullcontext({})), \
                patch.object(p, "allow") as allow, patch.object(p, "save"), patch.object(p, "send"), \
                patch.object(p, "recv", side_effect=p.PairError()):
            with self.assertRaises(p.PairError):
                d.compare(s, None, NAMES)
            self.assertEqual(allow.call_args_list, [call(d.rule(s), True), call(d.rule(s), False)])
            self.assertNotIn("direct_probe", s)

    def test_reject_unrelated_dns_before_connect(self):
        with patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 31504))]), \
                patch.object(socket, "create_connection") as connect:
            with self.assertRaises(p.PairError):
                d.verify_live(NAMES[0], IP, attempts=1)
            connect.assert_not_called()

    def test_input_skips_occupied_and_filters_secrets(self):
        mock = Mock(fqdn=sm.fqdn)
        mock.read_state.return_value = dict(zone="example.test", panel="panel.example.test", proxy="p.example.test")
        mock.ask.side_effect = ["example.test", ",".join(NAMES)]
        mock.dns_token_for.return_value = ("T"*36, "a"*32)
        mock.cf.side_effect = [[dict(proxied=True)], []]
        with patch.object(cert, "provider_addresses", return_value=[]):
            choices = cert.direct_input(mock, IP)
        self.assertEqual(list(choices), NAMES[1:])
        self.assertTrue(choices[NAMES[2]]["provider"])
        self.assertNotIn("T"*36, json.dumps(choices))

    def test_provider_is_never_written_to_dns(self):
        s = plan()
        mock = Mock()
        mock.read_state.return_value = dict(email="fixture@example.test")
        with patch.object(d, "compare", return_value=[NAMES[2]]), patch.object(cert, "provider_addresses"), \
                patch.object(cert, "deploy") as deploy, patch.object(p, "save"):
            setup.select_direct(s, None, mock)
            cert.unpublish(mock, s)
        mock.cf.assert_not_called()
        mock.dns_token_for.assert_not_called()
        self.assertEqual(deploy.call_count, 1)
        self.assertTrue(deploy.call_args.args[0]["provider"])
        self.assertEqual(s["direct"]["name"], NAMES[2])

    def test_changed_name_skipped_only_one_issued_and_published(self):
        s = plan()
        mock = Mock()
        mock.dns_token_for.return_value = ("token", "a" * 32)
        mock.read_state.return_value = dict(email="fixture@example.test")
        with patch.object(d, "compare", return_value=NAMES[:2]), patch.object(cert, "deploy") as deploy, \
                patch.object(cert, "records", side_effect=[[dict(proxied=True)], []]), \
                patch.object(cert, "publish") as publish, patch.object(p, "save"):
            setup.select_direct(s, None, mock)
        self.assertEqual(deploy.call_count, 1)
        self.assertEqual(deploy.call_args.args[0]["name"], NAMES[1])
        self.assertEqual(s["direct"]["name"], NAMES[1])
        self.assertNotIn("token", json.dumps(s))
        publish.assert_called_once_with(mock, s, "token")

    def test_no_winner_no_publication(self):
        with patch.object(d, "compare", side_effect=p.PairError()), patch.object(cert, "deploy") as deploy, \
                patch.object(cert, "publish") as publish:
            with self.assertRaises(p.PairError):
                setup.select_direct(plan(), None, Mock())
        deploy.assert_not_called()
        publish.assert_not_called()

    def test_external_http01_and_scope(self):
        cfg = dict(public=IP, provider=True, name=NAMES[2], email="fixture@example.test")
        args = cert.acme_args("domain", cfg, None, dual=True)
        self.assertIn("--standalone", args)
        self.assertIn(NAMES[2], args)
        self.assertNotIn("--dns-cloudflare", args)
        self.assertNotIn("--http-01-address", args)
        self.assertIn("--http-01-address", cert.acme_args("domain", cfg, None))
        self.assertIn("--ip-address", cert.acme_args("ip", cfg, None))
        rules = cert.v6_rules(["2606:4700::1111"], ["2001:4860::/32"]).decode()
        self.assertIn("ip6 saddr != { 2001:4860::/32 } tcp dport 80", rules)
        self.assertNotIn("443", rules)
        with self.assertRaises(p.PairError):
            cert.v6_rules(["::1"], ["2001:4860::/32"])

    def test_provider_aaaa_must_be_local(self):
        row = (socket.AF_INET6, 1, 6, "", ("2606:4700::1111", 80, 0, 0))
        with patch.object(d, "resolve4"), patch.object(socket, "getaddrinfo", return_value=[row]), \
                patch.object(p, "out", return_value="[]"):
            with self.assertRaises(p.PairError):
                cert.provider_addresses(NAMES[2], IP)

    def test_external_http_cleanup_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)/"ranges"
            cache.write_text(json.dumps(dict(ipv4_cidrs=["8.8.8.0/24"], ipv6_cidrs=["2001:4860::/32"])))
            with patch.object(cert, "ROOT", Path(tmp)), patch.object(cert, "CACHE", cache), \
                    patch.object(p, "out", return_value=""), patch.object(p, "cmd", return_value=Mock(returncode=1)), \
                    patch.object(p, "allow") as v4, patch.object(cert, "allow6") as v6:
                with self.assertRaises(RuntimeError):
                    with cert.http_validation(IP, ["2606:4700::1111"]):
                        raise RuntimeError()
                self.assertEqual([x.args[1] for x in v6.call_args_list], [True, False])
                self.assertEqual([x.args[1] for x in v4.call_args_list], [True, False])
                self.assertFalse((Path(tmp)/"http-active").exists())
