"""Offline checks for the optional two-gateway routing policy."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import relay_maintenance as maintenance
import relay_policy as rp
import servermaker as sm


class CountryPolicy(unittest.TestCase):
    def setUp(self):
        row = dict(sni="test.example.net", path="/mock", client_id="fake")
        self.networks = ["1.2.3.0/24", "2001:4860::/32"]
        self.cfg = rp.iran_gateway(row, "10.0.0.1", self.networks, [], [])

    def test_route_order_and_dns_second_pass(self):
        route = self.cfg["routing"]
        self.assertEqual(route["domainStrategy"], "IPIfNonMatch")
        rules = route["rules"]
        self.assertEqual([x["outboundTag"] for x in rules], ["reject", "direct-ir", "direct-ir", "reject"])
        self.assertIn("domain:ir", rules[1]["domain"])
        self.assertIn("domain:xn--mgba3a4f16a", rules[1]["domain"])
        self.assertEqual(rules[2]["ip"], self.networks)
        self.assertTrue(all({"ip", "domain", "port"}.intersection(r) for r in rules))
        self.assertTrue(self.cfg["dns"]["servers"][0]["skipFallback"])
        self.assertTrue(all(s["address"].startswith("https+local://") for s in self.cfg["dns"]["servers"][1:]))

    def test_local_listener_and_verified_tunnel(self):
        self.assertEqual(self.cfg["inbounds"][0]["listen"], "127.0.0.1")
        upstream, local, _ = self.cfg["outbounds"]
        self.assertEqual(upstream["tag"], "to-de")
        self.assertFalse(upstream["streamSettings"]["tlsSettings"]["allowInsecure"])
        self.assertEqual(upstream["settings"]["vnext"][0]["address"], "10.0.0.1")
        self.assertEqual(local["settings"]["targetStrategy"], "ForceIPv4")
        self.assertIn("127.0.0.0/8", local["settings"]["finalRules"][0]["ip"])
        with self.assertRaises(ValueError):
            rp.iran_gateway({}, "8.8.8.8", [], [], [])

    def test_guard_rechecks_resolved_ips_without_mutating_source(self):
        base = dict(inbounds=[dict(tag="profile")], routing=dict(rules=[]),
                    outbounds=[dict(tag="direct-de", protocol="freedom", settings=dict(
                        finalRules=[dict(action="block", ip=["127.0.0.0/8"]), dict(action="allow")]))])
        guard = rp.german_guard(base, self.networks, [])
        self.assertFalse(base["routing"]["rules"])
        self.assertEqual(maintenance.active_ranges(guard, False), self.networks)
        self.assertEqual(maintenance.active_ranges(self.cfg, True), self.networks)
        self.assertIn("domain:ir", guard["routing"]["rules"][0]["domain"])
        self.assertEqual(guard["outbounds"][0]["settings"]["finalRules"][0]["ip"],
                         ["127.0.0.0/8"] + self.networks)
        base["inbounds"][0]["tag"] = "primary"
        with self.assertRaises(ValueError):
            rp.german_guard(base, self.networks, [])

    def test_reject_bad_networks_and_incomplete_updates(self):
        for bad in ["127.0.0.0/8", "192.168.1.0/24", "0.0.0.0/0", "::/0", "224.1.1.1/32",
                    "2001:db8::/32", "1.2.3.4/24", "1.2.3.4", 123]:
            with self.subTest(net=bad), self.assertRaises(ValueError):
                rp.canonical([bad])
        self.assertEqual(rp.canonical(["1.2.3.0/25", "1.2.3.128/25"]), ["1.2.3.0/24"])
        with self.assertRaises(ValueError):
            rp.validate_ranges(self.networks)
        for doc in [{}, dict(status="ok", data_call_name="country-resource-list", parameters={"resource": "de"})]:
            with self.assertRaises(ValueError):
                rp.ripe_ranges(json.dumps(doc), [])

    def test_domain_list_is_deterministic(self):
        self.assertEqual(rp.domain_asset(["a.example", "b.example"]),
                         rp.domain_asset(["b.example", "a.example", "a.example"]))
        with self.assertRaises(ValueError):
            rp.domain_asset(["com"])

    def test_failed_service_restart_restores_old_file(self):
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "config"
            f.write_bytes(b"old")
            with patch.object(maintenance, "command", side_effect=[None, RuntimeError(), None]):
                with self.assertRaises(RuntimeError):
                    maintenance.reload_file("test", f, b"new")
            self.assertEqual(f.read_bytes(), b"old")

    def test_node_receipt_is_not_inferred_from_client_split(self):
        node = "vless://test"
        data = {"node_sha256": hashlib.sha256(node.encode()).hexdigest(), "enabled": True}
        with patch.object(sm, "read_private_text", return_value=json.dumps(data)):
            self.assertTrue(sm.relay_split_configured(node))
            self.assertFalse(sm.relay_split_configured(node + "-rotated"))
        for bad in ("{}", "null", "broken", json.dumps(dict(data, enabled=1))):
            with patch.object(sm, "read_private_text", return_value=bad):
                self.assertFalse(sm.relay_split_configured(node))
        with patch.object(sm, "read_private_text", side_effect=FileNotFoundError()):
            self.assertFalse(sm.relay_split_configured(node))
        self.assertIn("p?.server_split", sm.web_dashboard_html())
        self.assertIn("p.server_split", sm.safari_test_html())
