import copy
import errno
import unittest
from unittest import mock
import route_lab as lab
import route_lab_windows as win


class TestComparison(unittest.TestCase):
    def test_socks_port_requires_both_protocols(self):
        tcp, udp = mock.MagicMock(), mock.MagicMock()
        tcp.__enter__.return_value = tcp
        udp.__enter__.return_value = udp
        tcp.getsockname.side_effect = [("127.0.0.1", n) for n in (52777, 53778, 55000)]
        udp.bind.side_effect = [PermissionError(errno.EACCES, "reserved"),
                                OSError(errno.EADDRINUSE, "in use"), None]
        with mock.patch.object(win.socket, "socket", side_effect=[tcp, udp] * 3):
            self.assertEqual(win.loopback_port(), 55000)
        self.assertEqual([x.args[0][1] for x in udp.bind.call_args_list], [52777, 53778, 55000])
        self.assertEqual(tcp.__exit__.call_count, 3)
        self.assertEqual(udp.__exit__.call_count, 3)

    def test_port_retry_is_bounded_and_unexpected_errors_propagate(self):
        with mock.patch.object(win.socket, "socket", side_effect=OSError(errno.EADDRINUSE, "busy")) as sock:
            with self.assertRaises(RuntimeError):
                win.loopback_port()
            self.assertEqual(sock.call_count, 32)
        with mock.patch.object(win.socket, "socket", side_effect=OSError(errno.EMFILE, "no descriptors")):
            with self.assertRaises(OSError):
                win.loopback_port()

    def setUp(self):
        self.plan = lab.make_plan(list(range(1, 9)))
        self.peer = '10.19.0.2'
        self.local = '10.19.0.1'
        self.pub = '192.0.2.33'
        self.certs = {i: {"key": ["mock"], "certificate": ["mock"]} for i in [2, 4, 6, 8]}
        self.ir = dict(dns={}, outbounds=[
            {"tag": "to-de", "streamSettings": {"security": "tls", "tlsSettings": {}},
             "settings": {"vnext": [{"address": self.peer}]}},
            {"tag": "direct-ir"}],
            routing={"rules": [lab.rule(["profile"], "direct-ir", domain=["domain:ir"]),
                               lab.rule(["profile"], "reject", ip=["10.0.0.0/8"])]})
        self.de = dict(dns={}, outbounds=[{"tag": "warp-only", "streamSettings": {"sockopt": {}},
            "settings": {"finalRules": [{"action": "block", "ip": ["127.0.0.1"] * 1001},
                                        {"action": "allow"}]}}],
            routing={"rules": [lab.rule(["profile"], "reject", domain=["domain:ir"])]})

    def build(self, role):
        return lab.config(role, self.de if role == "de" else self.ir, self.plan, self.pub,
                          self.local, self.peer, self.certs)

    def test_allowed_routes(self):
        self.assertEqual(lab.sets("de", self.plan["ids"]), [1, 2, 3, 4])
        self.assertEqual(lab.sets("ir", self.plan["ids"]), [5, 6, 7, 8])
        for n in self.plan["ids"]:
            c = lab.outbound(n, self.plan, self.pub, "example.net")
            self.assertEqual(c["settings"]["vnext"][0]["address"], self.pub if n < 3 else "example.net")
            self.assertEqual(c["streamSettings"]["security"], "tls" if n % 2 == 0 else "none")
            self.assertFalse(c["mux"]["enabled"])
            if n % 2 == 0:
                tls = c["streamSettings"]["tlsSettings"]
                self.assertFalse(tls["allowInsecure"])
                self.assertEqual(tls["serverName"], self.pub if n == 2 else "example.net")

    def test_live_config_not_mutated(self):
        for role, base in (("de", self.de), ("ir", self.ir)):
            prev = copy.deepcopy(base)
            cfg = self.build(role)
            self.assertEqual(cfg["outbounds"][0]["protocol"], "blackhole")
            self.assertEqual(base, prev)
            self.assertNotIn("api", cfg)
            self.assertEqual(cfg["log"]["loglevel"], "none")

    def test_private_exit_and_warp(self):
        cfg = self.build("ir")
        self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"], "direct-ir")
        rules = cfg["routing"]["rules"][-4:]
        self.assertEqual([x["outboundTag"] for x in rules], ["private-exit"] * 2 + ["to-de"] * 2)
        self.assertEqual([x["inboundTag"] for x in rules], [["r5"], ["r6"], ["r7"], ["r8"]])
        self.assertEqual(cfg["outbounds"][-1], self.ir["outbounds"][0])
        self.assertEqual(cfg["outbounds"][-2]["settings"]["vnext"][0]["address"], self.peer)
        de = self.build("de")
        self.assertEqual(de["inbounds"][-1]["listen"], self.local)
        self.assertEqual(de["inbounds"][-1]["port"], lab.WGPORT)
        self.assertNotIn("streamSettings", de["outbounds"][-1])
        self.assertEqual(de["routing"]["rules"][-1]["domain"], lab.HOSTS)

    def test_no_private_exit_for_warp_only(self):
        self.plan = lab.make_plan([7, 8])
        self.assertEqual([o["tag"] for o in self.build("ir")["outbounds"]], ["reject", "direct-ir", "to-de"])

    def test_no_cross_server_inbound_for_direct(self):
        self.plan = lab.make_plan([1, 4])
        self.assertEqual(len(self.build("de")["inbounds"]), 2)

    def test_wrong_peer(self):
        self.peer = "10.19.0.3"
        with self.assertRaises(RuntimeError):
            self.build("ir")

    def test_reject_insecure_and_missing_cert(self):
        self.certs.pop(2)
        with self.assertRaises(RuntimeError):
            self.build("de")
        self.ir["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = True
        with self.assertRaises(RuntimeError):
            self.build("ir")

    def test_reject_invalid_or_duplicate_identity(self):
        with self.assertRaises(RuntimeError):
            lab.make_plan([0, 9])
        self.plan["keys"]["1"] = self.plan["keys"]["2"]
        with self.assertRaises(RuntimeError):
            lab.check_plan(self.plan)

    def test_firewall_scope(self):
        m = dict(pub=self.pub, client="203.0.113.8", ports=[32751, 32752], wg=self.local,
                 peer=self.peer, private=True, tag=self.plan["run"])
        rules = lab.nft_inbound(m).decode()
        self.assertIn("ip saddr != 203.0.113.8 drop", rules)
        self.assertIn('iifname != "sm-pair" drop', rules)
        self.assertIn("ip saddr != " + self.peer + " drop", rules)
        self.assertNotIn("flush", rules)
        self.assertIn("32751,32752", lab.ipt(m))

    def test_reject_proxied_or_multi_address_dns(self):
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, 0, ("192.0.2.1", 443))]):
            with self.assertRaises(RuntimeError):
                win.resolve("test.example", self.pub)

    def test_start_failure_cleans_both_sides(self):
        steps = []
        def call(cfg, role, plan, action):
            steps.append((role, action))
            if role == "ir" and action == "start":
                raise RuntimeError("timeout")
        cfg = {k: {"ip": self.pub, "name": "example.net"} for k in ("ir", "de")}
        with mock.patch.object(win, "call", call), mock.patch.object(win, "resolve"):
            with self.assertRaises(RuntimeError):
                with win.isolated(cfg, self.plan):
                    self.fail("unreachable")
        self.assertEqual(steps[-2:], [("ir", "stop"), ("de", "stop")])
