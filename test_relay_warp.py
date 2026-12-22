"""Offline checks for an optional WARP-only relay. No real network or systemd."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import relay_maintenance as maintenance
import relay_warp as warp
import servermaker as sm


def isolated():
    nets = ["sample-cidr"] * 1100
    return {
        "inbounds": [{"tag": "profile", "listen": "127.0.0.1", "port": 19443,
                      "streamSettings": {"network": "ws", "wsSettings": {"path": "/test"}},
                      "protocol": "vless", "settings": {"clients": [{"id": "test"}]}}],
        "outbounds": [{"tag": "direct-de", "protocol": "freedom",
                       "settings": {"targetStrategy": "ForceIP", "finalRules": [
                           {"action": "block", "ip": ["geoip:private", *nets]}, {"action": "allow"}]}},
                      {"tag": "reject", "protocol": "blackhole"}],
        "routing": {"rules": [
            {"domain": ["domain:ir", "domain:xn--mgba3a4f16a"], "outboundTag": "reject"},
            {"ip": nets, "outboundTag": "reject"}, {"outboundTag": "direct-de"}]},
        "api": {"listen": "127.0.0.1:19444"},
    }


class WarpRelayTests(unittest.TestCase):
    def test_isolated_profile_preserves_identity_and_iran_policy(self):
        src = isolated()
        before = copy.deepcopy(src)
        cfg = warp.profile(src)
        self.assertEqual(src, before)
        self.assertEqual(warp.profile(cfg), cfg)
        self.assertEqual(cfg["inbounds"][0]["settings"], src["inbounds"][0]["settings"])
        self.assertEqual(cfg["routing"]["rules"][:2], src["routing"]["rules"][:2])
        self.assertEqual(cfg["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "CloudflareWARP")
        self.assertEqual(cfg["outbounds"][0]["settings"], src["outbounds"][0]["settings"])
        self.assertNotIn("direct-de", json.dumps(cfg))
        self.assertTrue(all(s.startswith("https+local://") for s in cfg["dns"]["servers"]))

    def test_wrong_listener_extra_exit_or_missing_guard_are_rejected(self):
        for edit in (
            lambda c: c["outbounds"].append({"tag": "direct"}),
            lambda c: c["inbounds"][0].update(listen="0.0.0.0"),
            lambda c: c["routing"]["rules"][0].update(domain=["domain:com"]),
            lambda c: c["routing"]["rules"][1].update(ip=[]),
            lambda c: c["outbounds"][0]["settings"]["finalRules"][0].update(ip=[]),
            lambda c: c["routing"]["rules"][-1].update(outboundTag="other"),
        ):
            cfg = isolated()
            edit(cfg)
            with self.assertRaises(RuntimeError):
                warp.profile(cfg)

    def test_no_client_without_both_route_barriers(self):
        ok = "11700: from all uidrange 63387-63387 lookup 65743\n11710: from all uidrange 63387-63387 unreachable"
        nft = 'meta skuid 63387 oifname "CloudflareWARP" accept\nmeta skuid 63387 reject'
        def result(s):
            return SimpleNamespace(stdout=s.encode())
        for rules in ([nft, ok, ok.splitlines()[0]], [nft, ok.splitlines()[1]], [nft.replace("reject", "")]):
            with patch.object(warp, "inside", side_effect=[result(x) for x in rules]), \
                    patch.object(warp, "docker") as start, self.assertRaises(RuntimeError):
                warp.load_client()
            start.assert_not_called()

    def test_restricted_container(self):
        args = warp.client_args()
        self.assertIn("--network=container:" + warp.TUNNEL, args)
        self.assertIn("--cap-drop=ALL", args)
        self.assertIn("--read-only", args)
        self.assertIn(f"{warp.UID}:{warp.UID}", args)
        self.assertNotIn("--privileged", args)
        self.assertNotIn("--network=host", args)

    def test_warp_update_reloads_isolated_client_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy"
            p.write_bytes(b"old")
            with patch.object(maintenance, "command") as call, patch.object(maintenance.time, "sleep"):
                maintenance.reload_file("sermake-warp-full", p, b"new")
                call.assert_any_call("systemctl", "reload", "sermake-warp-full")
                self.assertFalse(any("restart" in c.args for c in call.call_args_list))
                self.assertEqual(p.read_bytes(), b"new")

    def test_receipt_is_bound_to_the_node_and_health_is_admin_only(self):
        node = "vless://sample"
        data = {"node_sha256": hashlib.sha256(node.encode()).hexdigest(), "enabled": True}
        with patch.object(sm, "read_private_text", return_value=json.dumps(data)):
            self.assertTrue(sm.relay_feature_configured(node, "relay-warp.json"))
            self.assertFalse(sm.relay_feature_configured(node + "x", "relay-warp.json"))
        with patch.object(sm.subprocess, "run") as call:
            self.assertIsNone(sm.warp_service_state({"direct_udp": True}))
            call.assert_not_called()
            for value, label in ((b"active", "active"), (b"failed", "stopped"),
                                 (b"activating", "starting"), (b"unexpected", "unknown")):
                call.return_value = SimpleNamespace(stdout=value)
                self.assertEqual(sm.warp_service_state({"warp_only": True}), label)
        self.assertIn("warp_service", sm.web_dashboard_html())
        self.assertNotIn("warp_service", sm.safari_test_html())
        self.assertIn("p.warp_only", sm.safari_test_html())
