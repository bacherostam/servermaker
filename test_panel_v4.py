"""Offline release and failure-path checks for the native 3x-ui pair."""

import contextlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

import pairing as p
import panel_certs as cert
import panel_node as node
import panel_setup as setup
import servermaker as sm


def plan(role="exit"):
    return dict(
        role=role,
        public="1.1.1.1" if role == "exit" else "8.8.8.8",
        name=role + ".example.test",
        internal={str(i): node.secret() for i in (4, 6, 8)},
    )


class PanelTests(unittest.TestCase):
    def test_pinned_launcher(self):
        launcher = Path(sm.__file__).with_name("install.sh").read_text()
        self.assertIn('local release="' + sm.VERSION + '"', launcher)
        self.assertIn(sm.REPO_RAW.rstrip("/"), launcher)
        self.assertTrue(
            {"panel_node.py", "panel_setup.py", "panel_certs.py", "sermake_profiles.py"}.issubset(
                sm.PAIR_ASSETS
            )
        )
        self.assertFalse(any(f.startswith("panel_") for f in sm.PAIR_BASE))

    def test_native_inbounds_are_independently_addressed(self):
        seen = set()
        for role in node.ROLES:
            cfg = plan(role)
            for n in node.ROLES[role]:
                client = node.secret()
                inbound = node.inbound(cfg, n, client)
                self.assertEqual(inbound["listen"], cfg["public"])
                self.assertEqual(inbound["shareAddr"], cfg["name"] if n == 4 else cfg["public"])
                (user,) = json.loads(inbound["settings"])["clients"]
                self.assertEqual((user["id"], user["limitIp"]), (client, 0))
                seen.add(user["email"])
                stream = json.loads(inbound["streamSettings"])
                self.assertEqual(stream["security"], "tls")
                self.assertFalse(stream["tlsSettings"]["settings"]["allowInsecure"])
                self.assertEqual(
                    stream["tlsSettings"]["serverName"], cfg["public"] if n == 2 else cfg["name"]
                )
        self.assertEqual(len(seen), 4)

    def test_no_unknown_worker_fallback(self):
        for role in node.ROLES:
            cfg = plan(role)
            tpl = node.template(cfg)
            self.assertEqual(tpl["outbounds"][0]["protocol"], "blackhole")
            self.assertEqual(tpl["routing"]["rules"][-1]["outboundTag"], "blocked")
            for out in tpl["outbounds"][1:]:
                self.assertEqual(out["protocol"], "vless")
                (target,) = out["settings"]["vnext"]
                self.assertEqual(target["address"], "127.0.0.1")
                self.assertEqual(target["users"][0]["id"], cfg["internal"][str(target["port"] - 31600)])
            self.assertNotIn("freedom", json.dumps(tpl))

    def test_panel_ui_enabled_only_for_full_install(self):
        for enabled in (True, False):
            state = dict(images=dict(npm="npm", xui="xui"), panel4=enabled)
            spec = sm.compose_spec(state)["services"]["xui"]
            self.assertEqual(spec["environment"]["XUI_ENABLE_FAIL2BAN"], str(enabled).lower())
            self.assertNotIn("privileged", spec)
            self.assertNotIn("network_mode", spec)
        with self.assertRaises(p.PairError):
            setup.check_panel(lambda path: dict(usable=False))

    def test_native_qr_must_not_use_management_ip_or_insecure_tls(self):
        links = []
        plans = [plan("exit"), plan("iran")]
        for cfg in plans:
            for n in node.ROLES[cfg["role"]]:
                q = urlencode(dict(type="tcp", sni=node.sni(cfg, n), security="tls"))
                links.append(f"vless://{node.secret()}@{node.address(cfg,n)}:{31500+n}?{q}")
        self.assertEqual(set(setup.verify_links(lambda path: links, plans)), set(node.NAMES))
        for bad in (links[0] + "&allowInsecure=1", links[0].replace("exit.example.test", "10.0.0.1", 1)):
            with self.assertRaises(p.PairError):
                setup.verify_links(lambda path: [bad] + links[1:], plans)

    def test_worker_firewall_scopes(self):
        for role in node.ROLES:
            s = dict(
                block="10.1.0.0/30",
                ip="1.1.1.1",
                peer="8.8.8.8",
                role=role,
                bridge="172.24.0.1",
                full=True,
                panel4=True,
            )
            rules = list(setup.firewall_rules(s))
            self.assertEqual(rules[0][-1], "31504,31502" if role == "exit" else "31506,31508")
            self.assertEqual(rules[-1][:2], ["-i", "sm-pair"])
            self.assertIn('oifname != "sm-pair" drop', p.rules(s))
            if role == "exit":
                self.assertEqual(rules[1][:2], ["-i", "br-servermaker"])
            self.assertNotIn("443", set(rules[0]))
            unit = setup.worker_unit(role)
            self.assertIn("DynamicUser=yes", unit)
            self.assertIn("XUI_ENABLE_FAIL2BAN=true", unit)
            self.assertEqual("LoadCredential=ip.key:" in unit, role == "exit")

    def test_unrelated_node_cannot_be_removed(self):
        call = Mock(return_value=[dict(id=3, address="172.20.0.1", name="unrelated")])
        with self.assertRaises(RuntimeError):
            node.unregister(call, None, "exit", 3, "172.20.0.1", "f" * 64)
        call.assert_called_once_with(node.PREFIX + "nodes/list")

    def test_prepare_before_invitation_and_rollback(self):
        steps = []
        s = dict(role="iran", ip="1.1.1.1", full=True, panel4=True)

        def prepare(state):
            state.update(version=p.VERSION)

        with tempfile.TemporaryDirectory() as d, patch.object(
            p, "STATE", Path(d) / "pair.json"
        ), patch.object(p, "prepare", side_effect=prepare), patch.object(setup, "preview"), patch.object(
            setup, "prepare", side_effect=lambda *a: steps.append("packages")
        ), patch.object(
            p, "join", return_value=contextlib.nullcontext(None)
        ), patch.object(
            p, "exchange", side_effect=p.PairError("fixture")
        ), patch.object(
            p, "remove"
        ) as undo:
            with self.assertRaises(p.PairError):
                p.setup(s, lambda: steps.append("code"), None, Mock(), sm)
            undo.assert_called_once_with(s, sm)
            self.assertEqual(steps, ["packages", "code"])


class CertTests(unittest.TestCase):
    def test_only_owned_dns(self):
        service = Mock()
        s = dict(ip="1.1.1.1", direct=dict(zone="example.test", zone_id="f" * 32, name="direct.example.test"))
        record = dict(id="a" * 32, name=s["direct"]["name"], type="A", proxied=False, content=s["ip"])
        service.dns_token_for.return_value = ("test", "f" * 32)
        with patch.object(p, "save"):
            service.cf.return_value = [record]
            cert.publish(service, s, "test")
            cert.unpublish(service, s)
            self.assertNotIn("marker", s["direct"])
            self.assertFalse(any(len(x.args) > 2 for x in service.cf.call_args_list))
            s["direct"].update(marker="owned", id=record["id"])
            with self.assertRaises(p.PairError):
                cert.unpublish(service, s)
            service.cf.return_value = [dict(record, comment="owned")]
            cert.unpublish(service, s)
            self.assertEqual(service.cf.call_args.args[-1], "DELETE")
            self.assertNotIn("marker", s["direct"])

    def test_ip_challenge_is_temporary_and_narrow(self):
        text = cert.ip_rules("1.1.1.1", ["8.8.8.0/24"]).decode()
        self.assertIn("priority -165", text)
        self.assertIn("ip saddr != { 8.8.8.0/24 } tcp dport 80 dnat to 1.1.1.1:31580", text)
        self.assertNotIn("443", text)
        with self.assertRaises(p.PairError):
            cert.ip_rules("127.0.0.1", ["8.8.8.0/24"])
        cfg = dict(plan(), email="test@example.test")
        ip = cert.acme_args("ip", cfg, "/run/fixture")
        self.assertIn("--ip-address", ip)
        self.assertIn("shortlived", ip)
        self.assertNotIn("--dns-cloudflare-credentials", ip)
        self.assertIn("--dns-cloudflare-credentials", cert.acme_args("domain", cfg, "/run/fixture"))

    def test_independent_renewal(self):
        with tempfile.TemporaryDirectory() as d, patch.object(cert, "ROOT", Path(d)), patch.object(
            cert, "deploy", side_effect=[RuntimeError(), None]
        ) as fn:
            with self.assertRaises(p.PairError):
                cert.refresh(plan())
            self.assertEqual([x.args[1] for x in fn.call_args_list], ["ip", "domain"])

    def test_failed_listener_reverts_previous_material(self):
        material = {"ip.key": b"new-key", "ip.pem": b"new-chain"}
        with tempfile.TemporaryDirectory() as d, patch.object(cert, "ROOT", Path(d)), patch.object(
            cert, "bundle", return_value=material
        ), patch.object(p, "cmd") as cmd, patch.object(node, "retry", side_effect=RuntimeError()):
            for name in material:
                (Path(d) / name).write_bytes(b"old")
            with self.assertRaises(RuntimeError):
                cert.deploy(plan(), "ip", False)
            for name in material:
                self.assertEqual((Path(d) / name).read_bytes(), b"old")
            self.assertEqual(cmd.call_count, 2)


if __name__ == "__main__":
    unittest.main()
