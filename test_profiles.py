import copy
import contextlib
import io
import unittest
from unittest import mock
import urllib.parse
import sermake_profiles as pf
import sermake_profiles_windows as op
import servermaker as sm


class ProfileTests(unittest.TestCase):
    def setUp(self):
        keys = pf.new_keys()
        self.cfg = {"de": {"ip": "8.8.8.8", "name": "exit.example.com"},
                    "ir": {"ip": "1.1.1.1", "name": "entry.example.com"}}
        self.s = {}
        for role, host in self.cfg.items():
            n = 1 if role == "ir" else 2
            self.s[role] = dict(role=role, run="c" * 24, public=host["ip"], name=host["name"],
                                mode="sni", local="10.0.0." + str(n), peer="10.0.0." + str(3 - n),
                                keys={str(i): keys[str(i)] for i in set(pf.ids(role) + [9])})
        self.pair = dict(certificate=["test"], key=["test"])
        self.ir = dict(dns={}, outbounds=[
            {"tag": "to-de", "settings": {"vnext": [{"address": "10.0.0.2", "port": 18443}]},
             "streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": False}}},
            {"tag": "direct-ir", "protocol": "freedom", "settings": {"finalRules": [{"action": "block"}]}},
            {"tag": "reject", "protocol": "blackhole"}],
            routing={"domainStrategy": "IPIfNonMatch", "rules": [
                self.rule("reject", port="25"), self.rule("direct-ir", domain=["domain:ir"]),
                self.rule("direct-ir", ip=["test"] * 1001), self.rule("reject", ip=["test"] * 21)]})
        self.de = dict(dns={}, outbounds=[
            {"tag": "warp-only", "streamSettings": {"sockopt": {"mark": 5}}, "settings": {
                "finalRules": [{"action": "block", "ip": ["test"] * 1022}, {"action": "allow"}]}},
            {"tag": "reject", "protocol": "blackhole"}], routing={"rules": [
                self.rule("reject", domain=["domain:ir"]), self.rule("reject", ip=["test"] * 1001),
                self.rule("reject", ip=["test"] * 21), self.rule("reject", port="25"),
                self.rule("warp-only", network="tcp,udp")]})

    @staticmethod
    def rule(tag, **kw):
        return dict(type="field", inboundTag=["profile"], outboundTag=tag, **kw)

    def test_insecure_choices_never_enter_primary_profiles(self):
        self.assertEqual(list(pf.MAIN), [4, 2, 8, 6])
        self.assertEqual(set(pf.TEST), {1, 3, 5, 7})
        for i in [*pf.TEST, 9]:
            with self.assertRaises(RuntimeError):
                pf.profile_uri(self.s["de"], i)

    def test_qr_roundtrip_ip_plus_name(self):
        for i in pf.MAIN:
            role = "de" if i <= 4 else "ir"
            value = pf.profile_uri(self.s[role], i)
            cfg = op.outbound(self.cfg, i, value)
            self.assertEqual(cfg["settings"]["vnext"][0]["address"], self.cfg[role]["ip"])
            tls = cfg["streamSettings"]["tlsSettings"]
            self.assertEqual(tls["serverName"], self.cfg[role]["ip" if i == 2 else "name"])
            self.assertFalse(tls["allowInsecure"])
            self.assertFalse(cfg["mux"]["enabled"])

    def test_reject_tls_downgrade(self):
        value = pf.profile_uri(self.s["ir"], 8)
        for v in (value + "&other", value.replace("tls", "none"),
                  value.replace("allowInsecure=0", "allowInsecure=1"), value.replace("31508", "31506")):
            with self.assertRaises(RuntimeError):
                op.outbound(self.cfg, 8, v)

    def test_selectable_dns_mode(self):
        self.s["ir"]["mode"] = "dns"
        u = urllib.parse.urlsplit(pf.profile_uri(self.s["ir"], 6))
        self.assertEqual(u.hostname, self.cfg["ir"]["name"])

    def test_direct_dns_changes_only_the_direct_address(self):
        self.cfg["mode"] = "direct-dns"
        with mock.patch.object(op.transport, "resolve") as resolve:
            for n in pf.MAIN:
                role = "de" if n in (2, 4) else "ir"
                old = pf.profile_uri(self.s[role], n)
                state = dict(self.s[role], mode=op.destination_mode(self.cfg, role))
                value = pf.profile_uri(state, n)
                target = self.cfg[role]
                if n == 4:
                    self.assertEqual(value, old.replace("@" + target["ip"] + ":", "@" + target["name"] + ":"))
                else:
                    self.assertEqual(value, old)
                outbound = op.outbound(self.cfg, n, value)
                self.assertEqual(outbound["settings"]["vnext"][0]["address"],
                                 target["name"] if n == 4 else target["ip"])
                self.assertEqual(outbound["streamSettings"]["tlsSettings"],
                                 dict(serverName=target["ip" if n == 2 else "name"], allowInsecure=False))
            resolve.assert_called_once_with("exit.example.com", "8.8.8.8")

    def test_direct_migration_fails_before_writing_on_bad_dns_or_tls(self):
        self.cfg["mode"] = "direct-dns"
        with mock.patch.object(op, "remote") as remote, mock.patch.object(op.transport, "resolve") as dns, \
                mock.patch.object(op.socket, "create_connection") as sock, \
                mock.patch.object(op.ssl, "create_default_context") as ctx:
            dns.side_effect = RuntimeError("wrong address")
            with self.assertRaises(RuntimeError):
                op.direct_address(self.cfg)
            sock.assert_not_called()
            dns.side_effect = None
            ctx.return_value.wrap_socket.side_effect = op.ssl.SSLError("wrong host")
            with self.assertRaises(op.ssl.SSLError):
                op.direct_address(self.cfg)
            remote.assert_not_called()

    def test_direct_export_migration_only_targets_exit(self):
        self.cfg["mode"] = "direct-dns"
        state = dict(self.s["de"], mode="dns")
        cards = {str(n): pf.profile_uri(state, n) for n in (4, 2)}
        with mock.patch.object(op, "remote", return_value={"ready": True, "cards": cards}) as remote, \
                mock.patch.object(op.transport, "resolve"), mock.patch.object(op.socket, "create_connection"), \
                mock.patch.object(op.ssl, "create_default_context"):
            self.assertEqual(op.direct_address(self.cfg), cards)
            remote.assert_called_once_with(self.cfg, "de", "direct-address")
            for mode in ("dns", "unspecified", None):
                with self.assertRaises(RuntimeError):
                    op.direct_address(dict(self.cfg, mode=mode))
            remote.assert_called_once()

    def test_direct_dns_requires_domain_and_rejects_mixed_relay(self):
        self.cfg["mode"] = "direct-dns"
        ip_link = pf.profile_uri(self.s["de"], 4)
        ir_domain = pf.profile_uri(dict(self.s["ir"], mode="dns"), 8)
        with mock.patch.object(op.transport, "resolve"):
            for n, link in ((4, ip_link), (8, ir_domain)):
                with self.assertRaises(RuntimeError):
                    op.outbound(self.cfg, n, link)
        with self.assertRaises(RuntimeError):
            op.destination_mode({"mode": "bad"}, "de")

    def test_independent_credentials(self):
        self.s["de"]["keys"]["4"] = self.s["de"]["keys"]["2"]
        with self.assertRaises(RuntimeError):
            pf.validate(self.s["de"])

    def test_warp_handoff_without_plain_fallback(self):
        src = copy.deepcopy(self.ir)
        for n, tag in [(8, "to-de"), (6, "private-exit")]:
            c = pf.build(self.s["ir"], n, self.ir, self.pair)
            self.assertEqual(c["inbounds"][0]["streamSettings"]["security"], "tls")
            self.assertEqual([o["tag"] for o in c["outbounds"]], [tag, "direct-ir", "reject"])
            self.assertEqual(c["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "sm-pair")
            self.assertEqual(c["routing"], src["routing"])
            self.assertEqual(self.ir, src)

    def test_wrong_tunnel_or_insecure_warp_rejected(self):
        self.ir["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = True
        with self.assertRaises(RuntimeError):
            pf.build(self.s["ir"], 8, self.ir, self.pair)
        self.ir["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = False
        self.ir["outbounds"][0]["settings"]["vnext"][0]["address"] = "8.8.4.4"
        with self.assertRaises(RuntimeError):
            pf.build(self.s["ir"], 8, self.ir, self.pair)

    def test_preserve_address_guard_and_private_handoff(self):
        src = copy.deepcopy(self.de)
        for i in (4, 2, 9):
            c = pf.build(self.s["de"], i, self.de, self.pair)
            listener = c["inbounds"][0]
            self.assertEqual(listener["listen"], self.s["de"]["local" if i == 9 else "public"])
            self.assertEqual(listener["streamSettings"]["security"], "none" if i == 9 else "tls")
            self.assertEqual(c["outbounds"][1]["settings"]["finalRules"],
                             src["outbounds"][0]["settings"]["finalRules"])
            self.assertNotIn("streamSettings", c["outbounds"][1])
            self.assertEqual(src, self.de)
        with self.assertRaises(RuntimeError):
            pf.build(self.s["de"], 4, self.de, None)

    def test_unknown_policy_denied(self):
        self.ir["routing"]["rules"].pop(1)
        with self.assertRaises(RuntimeError):
            pf.build(self.s["ir"], 8, self.ir, self.pair)
        self.de["outbounds"][0]["settings"]["finalRules"][0]["ip"] = []
        with self.assertRaises(RuntimeError):
            pf.build(self.s["de"], 4, self.de, self.pair)

    def test_scope_and_service_ownership(self):
        self.assertIn("ct state established", pf.guard(self.s["ir"]))
        self.assertIn("tcp dport 31509", pf.guard(self.s["de"]))
        self.assertIn('oifname != "sm-pair" drop', pf.extra_table(self.s["ir"]).decode())
        self.assertIn('iifname != "sm-pair" drop', pf.extra_table(self.s["de"]).decode())
        self.assertNotIn("18443", str(pf.ipt(self.s["ir"])))
        self.assertEqual(len(pf.dependencies(self.s["de"])), 1)
        self.assertIn("DynamicUser=yes", pf.units()[pf.UNITS[0]])

    def test_test_menu_does_not_read_production_users(self):
        with mock.patch.object(sm.subprocess, "run") as call, contextlib.redirect_stdout(io.StringIO()) as buff:
            sm.profile_overview(True)
        call.assert_not_called()
        self.assertIn("no TLS", buff.getvalue())
        self.assertNotIn("vless://", buff.getvalue())
