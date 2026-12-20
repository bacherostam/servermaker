"""Offline behavior checks. No system changes, Docker, credentials or network."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import servermaker as sm


def state():
    return {
        "schema": 1, "phase": "panel-configured", "zone": "example.com",
        "panel": "panel.example.com", "proxy": "node.example.com",
        "public_ip": "203.0.113.8", "email": "admin@example.com", "proxied": False,
        "panel_user": "admin", "panel_password": "test-not-real", "panel_path": "/random/",
        "npm_password": "test-not-real", "ws_path": "/ws-test",
        "client_uuid": "5e8ae0a6-ce60-407e-9f2d-2f7292f88411", "client_email": "initial",
        "images": {"xui": sm.XUI_IMAGE, "npm": sm.NPM_IMAGE},
    }


class OfflineTests(unittest.TestCase):
    def test_dns_new_idempotent_conflict(self):
        s = state()
        with patch.object(sm, "dns_records", return_value=[]):
            self.assertEqual(len(sm.dns_plan(s, "fake", "zone")), 2)
        def identical(s, token, zone_id, name):
            return [{"type": "A", "content": s["public_ip"], "proxied": False, "name": name}]
        with patch.object(sm, "dns_records", side_effect=identical):
            self.assertEqual(sm.dns_plan(s, "fake", "zone"), [])
        with patch.object(sm, "dns_records", return_value=[{"type": "CNAME", "content": "other.example.com"}]):
            with self.assertRaises(sm.Failure):
                sm.dns_plan(s, "fake", "zone")
        with patch.object(sm, "dns_records", return_value=[{"type": "A", "content": "192.0.2.1", "proxied": False}]):
            with self.assertRaises(sm.Failure):
                sm.dns_plan(s, "fake", "zone")

    def test_cf_zone_scope(self):
        s = state()
        with patch.object(sm, "cf", return_value=[{"name": "example.com", "id": "test-zone"}]), patch.object(sm, "dns_plan"):
            self.assertEqual(sm.cloudflare_preflight(s, "fake"), "test-zone")
        with patch.object(sm, "cf", return_value=[]):
            with self.assertRaises(sm.Failure):
                sm.cloudflare_preflight(s, "fake")

    def test_atomic_credentials_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch.object(sm, "ROOT", root):
                sm.write_results(state())
                self.assertEqual((root / "credentials.txt").stat().st_mode & 0o777, 0o600)
                self.assertIn("vless://", (root / "client.txt").read_text())
                self.assertIn("security=tls", (root / "client.txt").read_text())
                self.assertNotIn("Cloudflare token", (root / "credentials.txt").read_text())

    def test_npm_create_then_resume(self):
        s = state()
        certs, hosts, calls = [], [], []
        def mock(path, token=None, method="GET", data=None, timeout=30):
            calls.append((path, method))
            if path == "/":
                return {"status": "OK", "setup": True}
            if path == "/tokens":
                return {"token": "fake"}
            if path == "/nginx/certificates":
                if method == "POST":
                    certs.append({"id": 12, "provider": "letsencrypt", "domain_names": data["domain_names"]})
                    return certs[0]
                return certs
            if path == "/nginx/proxy-hosts":
                if method == "POST":
                    hosts.append(dict(data, id=len(hosts) + 1))
                    return hosts[-1]
                return hosts
            raise AssertionError(path)
        with patch.object(sm, "npm_call", side_effect=mock), patch.object(sm, "compose"), patch.object(sm, "save_state"):
            sm.setup_npm(s, "fake")
            self.assertEqual(s["phase"], "proxy-configured")
            self.assertEqual(len(certs), 1)
            self.assertEqual(len(hosts), 2)
            count = sum(method == "POST" and path.startswith("/nginx/") for path, method in calls)
            sm.setup_npm(s, "fake")
            self.assertEqual(sum(method == "POST" and path.startswith("/nginx/") for path, method in calls), count)
            hosts[0]["forward_port"] = 12345
            with self.assertRaises(sm.Failure):
                sm.setup_npm(s, "fake")

    def test_xui_inbound_host_idempotency(self):
        s = state()
        inbound, host = [], []
        def mock(url, method="GET", data=None, **kw):
            path = url.split(s["panel_path"].rstrip("/"), 1)[1]
            obj = None
            if path == "/csrf-token":
                obj = "fake-csrf"
            elif path == "/panel/api/inbounds/list":
                obj = inbound
            elif path == "/panel/api/inbounds/add":
                inbound.append(dict(data, id=1))
            elif path == "/panel/api/hosts/raw":
                obj = host
            elif path == "/panel/api/hosts/add":
                host.append({"inboundId": data["inboundIds"][0], "address": data["hosts"][0],
                             **{k: data[k] for k in ("remark", "port", "security", "sni",
                                                      "hostHeader", "path", "allowInsecure")}})
            elif path not in ("/login", "/logout", "/panel/api/server/restartXrayService"):
                raise AssertionError(path)
            return {"success": True, "obj": obj}
        with patch.object(sm, "request", side_effect=mock), patch.object(sm, "save_state"):
            sm.setup_xui(s)
            self.assertEqual(s["phase"], "inbound-configured")
            self.assertEqual(len(inbound), 1)
            self.assertEqual(len(host), 1)
            self.assertEqual(json.loads(inbound[0]["settings"])["clients"][0]["id"], s["client_uuid"])
            sm.setup_xui(s)
            self.assertEqual(len(inbound), 1)
            self.assertEqual(len(host), 1)
            inbound[0]["enable"] = False
            with self.assertRaises(sm.Failure):
                sm.setup_xui(s)

    def test_compose_private_admin(self):
        spec = sm.compose_spec(state())["services"]
        self.assertIn("127.0.0.1:81:81", spec["npm"]["ports"])
        self.assertEqual(spec["xui"]["ports"], ["127.0.0.1:2053:2053"])
        self.assertFalse(any("10000" in port for service in spec.values() for port in service["ports"]))
        self.assertEqual(spec["xui"]["environment"]["XUI_ENABLE_FAIL2BAN"], "false")
        self.assertNotIn("password", str(spec).lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
