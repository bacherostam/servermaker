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

    def test_auto_ipv4_quorum_and_override(self):
        def answer(*args, **kwargs):
            if args[0] == "ip":
                return json.dumps([{"prefsrc": "10.0.0.3"}])
            return "8.8.8.8\n"
        with patch.object(sm, "run", side_effect=answer) as run:
            self.assertEqual(sm.detect_public_ipv4(), "8.8.8.8")
            self.assertEqual(run.call_count, 3)
        self.assertEqual(sm.detect_public_ipv4("1.1.1.1"), "1.1.1.1")
        with self.assertRaises(sm.Failure):
            sm.detect_public_ipv4("192.168.1.1")
        with patch.object(sm, "run", side_effect=sm.Failure("unreachable")):
            with self.assertRaises(sm.Failure):
                sm.detect_public_ipv4()

    def test_added_domain_uses_same_client(self):
        s = state()
        s["domains"] = [{"panel":"admin.other.example.com", "proxy":"node.other.example.com",
                         "phase":"complete"}]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch.object(sm, "ROOT", root):
                sm.write_results(s)
                uris = (root / "client.txt").read_text().splitlines()
                self.assertEqual(len(uris), 2)
                self.assertTrue(all(s["client_uuid"] in u for u in uris))
                self.assertIn("@node.other.example.com:443", uris[1])
                self.assertIn("admin.other.example.com", (root/"credentials.txt").read_text())
        d = {"panel":None, "proxy":"node.other.example.com", "public_ip":"8.8.8.8","proxied":False}
        with patch.object(sm, "dns_records", return_value=[]):
            self.assertEqual([x["name"] for x in sm.dns_plan(d, "fake", "zone")], [d["proxy"]])
        self.assertEqual(sm.domain_targets(d), [(d["proxy"], sm.INBOUND_PORT)])

    def test_add_domain_pending_resume_no_duplicate(self):
        s = state()
        s.update(phase="complete", domains=[])
        existing = [{"id":1, "port":sm.INBOUND_PORT, "remark":"servermaker-ws", "enable":True,
                     "protocol":"vless", "streamSettings":json.dumps({"network":"ws","wsSettings":{"path":s["ws_path"]}}),
                     "settings":json.dumps({"clients":[{"id":s["client_uuid"],"enable":True}]})}]
        def call(path, *args):
            if path == "/panel/api/inbounds/list":
                return existing
            return None
        answers = ["example.net", "panel.example.net", "node.example.net"]
        with patch.object(sm, "ask", side_effect=answers), patch.object(sm, "yes", side_effect=[False, True]), \
             patch.object(sm.getpass, "getpass", return_value="fake"), \
             patch.object(sm, "cloudflare_preflight", return_value="zone"), \
             patch.object(sm, "xui_session", return_value=(call, "csrf")), \
             patch.object(sm, "ensure_xui_host") as host, patch.object(sm, "ensure_npm_hosts") as npm, \
             patch.object(sm, "verify_panel"), patch.object(sm, "verify_ws"), \
             patch.object(sm, "dns_plan", return_value=[]), patch.object(sm, "save_state"), patch.object(sm, "write_results"):
            sm.add_domain(s)
            self.assertEqual(len(s["domains"]), 1)
            self.assertEqual(s["domains"][0]["phase"], "complete")
            self.assertEqual(host.call_args.args[4], "node.example.net")
            self.assertEqual(npm.call_args.args[2], [("panel.example.net", sm.PANEL_PORT), ("node.example.net", sm.INBOUND_PORT)])
        self.assertEqual(s["panel"], "panel.example.com")
        self.assertEqual(s["proxy"], "node.example.com")

    def test_confirm_security_rejects_same_ssh_connection(self):
        d = {"nonce":"abc", "stage":"awaiting-confirmation", "connection":["1.1.1.1","34889","8.8.8.8","22"],
             "ports":[22]}
        from contextlib import nullcontext
        with patch.object(sm, "security_lock", return_value=nullcontext()), \
             patch.object(sm, "pending_security", return_value=d), \
             patch.object(sm, "ssh_connection", return_value=d["connection"]), \
             patch.object(sm, "write_docker_unit") as write:
            with self.assertRaises(sm.Failure):
                sm.confirm_security("abc")
            write.assert_not_called()

    def test_security_arms_rollback_before_firewall(self):
        s = state()
        s["phase"] = "complete"
        from contextlib import nullcontext
        conn = ["1.1.1.1", "34000", "8.8.8.8", "2222"]
        call_log = []
        def run(*a, **kw):
            call_log.append(a)
            if a[:2] == ("ufw", "status"):
                return "Status: inactive"
            if a[:2] == ("ufw", "insert"):
                raise sm.Failure("simulated firewall error")
            return ""
        def ok(*args):
            return args[:2] == ("systemctl", "is-active") and (
                "ssh.service" in args or str(args[-1]).endswith(".timer"))
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with patch.object(sm, "SECURITY_DIR", d), patch.object(sm, "PENDING", d/"pending.json"), \
                patch.object(sm, "CONFIRMED", d/"confirmed.json"), patch.object(sm, "SSH_DROPIN", d/"sshd"), \
                patch.object(sm, "DOCKER_FIREWALL_UNIT", d/"unit"), patch.object(sm, "ssh_connection", return_value=conn), \
                patch.object(sm, "security_lock", return_value=nullcontext()), patch.object(sm, "ssh_effective", return_value={"port":["22"]}), \
                patch.object(sm, "docker_bridge", return_value="br-servermaker"), patch.object(sm, "ipt"), patch.object(sm, "ok", side_effect=ok), \
                patch.object(sm, "yes", return_value=True), patch.object(sm, "public_key_setup", return_value=False), \
                patch.object(sm.shutil, "which", return_value="/usr/bin/ufw"), patch.object(sm.shutil, "copytree"), \
                patch.object(sm.shutil, "copy2"), patch.object(sm, "run", side_effect=run), patch.object(sm, "rollback_security") as rollback:
                with self.assertRaises(sm.Failure):
                    sm.secure_host(s)
                rollback.assert_called_once()
                pending = json.loads((d/"pending.json").read_text())
                self.assertEqual(pending["ports"], [22, 2222])
                timer = next(i for i, a in enumerate(call_log) if a[0] == "systemd-run")
                firewall = next(i for i, a in enumerate(call_log) if a[:2] == ("ufw", "insert"))
                self.assertLess(timer, firewall)
                self.assertFalse((d/"sshd").exists())

    def test_new_compose_bridge_is_fixed_ipv4(self):
        s = state()
        s["bridge_name"] = "br-servermaker"
        network = sm.compose_spec(s)["networks"]["default"]
        self.assertEqual(network["driver_opts"]["com.docker.network.bridge.name"], "br-servermaker")
        self.assertFalse(network["enable_ipv6"])

    def test_ssl_mode_dns_only_skips_cf_settings(self):
        s = state()
        s["proxied"] = False
        with patch.object(sm, "cf") as cf:
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            sm.cloudflare_ssl_apply(s, "zone", plan)
            cf.assert_not_called()

    def test_ssl_strict_no_patch(self):
        s = state()
        s["proxied"] = True
        with patch.object(sm, "cf", return_value={"value": "strict"}) as cf, patch.object(sm, "yes") as ask:
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(cf.call_count, 2)
            self.assertTrue(all(len(c.args) == 2 for c in cf.call_args_list))
            ask.assert_not_called()

    def test_ssl_automatic_mode_change_deferred_and_verified(self):
        s = state()
        s["proxied"] = True
        values = {"ssl":"flexible", "ssl_automatic_mode":"auto"}
        writes = []
        def mock(token, path, method="GET", body=None):
            name = path.rsplit("/", 1)[-1]
            if method == "PATCH":
                writes.append((name, body["value"]))
                values[name] = body["value"]
            return {"value": values[name], "editable":True}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm, "yes", return_value=True):
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            self.assertEqual(writes, [])
            sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(writes, [("ssl_automatic_mode","custom"), ("ssl","strict")])
            self.assertEqual(values["ssl"], "strict")
            sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(len(writes), 2)

    def test_ssl_plan_declined_is_read_only(self):
        s = state()
        s["proxied"] = True
        def mock(token, path, method="GET", body=None):
            self.assertEqual(method, "GET")
            return {"value":"full" if path.endswith("/ssl") else "custom"}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm, "yes", return_value=False):
            with self.assertRaises(sm.Failure):
                sm.cloudflare_ssl_plan(s, "fake", "zone")

    def test_ssl_failed_update_restores_automatic_if_original_unchanged(self):
        s = state()
        s["proxied"] = True
        values = {"ssl":"full","ssl_automatic_mode":"auto"}
        def mock(token, path, method="GET", data=None):
            name = path.rsplit("/", 1)[-1]
            if method == "PATCH":
                if name == "ssl":
                    raise sm.Failure("mock denied edit")
                values[name] = data["value"]
            return {"value":values[name], "editable":True}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm, "yes", return_value=True):
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            with self.assertRaises(sm.Failure):
                sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(values, {"ssl":"full","ssl_automatic_mode":"auto"})

    def test_ssl_separate_settings_token(self):
        s = state()
        s["proxied"] = True
        def mock(token, path, method="GET", body=None):
            if token == "dns":
                raise sm.Failure("HTTP 403")
            self.assertEqual(token, "settings")
            return {"value":"strict"}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm.getpass,"getpass",return_value="settings"):
            plan = sm.cloudflare_ssl_plan(s, "dns", "zone")
            self.assertEqual(plan["token"], "settings")
            sm.cloudflare_ssl_apply(s, "zone", plan)

    def test_xui_live_native_json_inbound_resume(self):
        # Real v3.12.0 GET /inbounds/list returns decoded objects, despite
        # accepting strings on POST. An interrupted install must reuse the row.
        s = state()
        s["phase"] = "panel-configured"
        b = {"id": 14, "port": sm.INBOUND_PORT, "remark": "servermaker-ws",
             "protocol": "vless", "enable": True,
             "settings": {"decryption": "none", "clients": [
                 {"id": s["client_uuid"], "enable": True}]},
             "streamSettings": {"network": "ws", "security": "none",
                                "wsSettings": {"path": s["ws_path"]}}}
        calls = []
        def call(path, method="GET", data=None, csrf=None):
            calls.append((path, method))
            if path == "/panel/api/inbounds/list":
                return [b]
            if path == "/panel/api/inbounds/add":
                raise AssertionError("existing inbound must not be duplicated")
            return None
        with patch.object(sm, "xui_session", return_value=(call, "csrf")), \
                patch.object(sm, "ensure_xui_host") as host, patch.object(sm, "save_state"):
            sm.setup_xui(s)
            self.assertEqual(s["phase"], "inbound-configured")
            self.assertNotIn(("/panel/api/inbounds/add","POST"), calls)
            host.assert_called_once_with(s, call, "csrf", 14, s["proxy"], "servermaker-public-tls")
            # A mixed return format also works.
            b["settings"] = json.dumps(b["settings"])
            sm.setup_xui(s)
            # Mismatched client data still fails closed.
            b["settings"] = {"clients":[{"id":"wrong","enable":True}]}
            with self.assertRaises(sm.Failure):
                sm.setup_xui(s)

    def test_xui_object_validation_rejects_bad_shapes(self):
        self.assertEqual(sm.xui_json_object({"foo":1}, "test"), {"foo":1})
        self.assertEqual(sm.xui_json_object('{"foo":1}', "test"), {"foo":1})
        for v in (None, [], "[]", "broken", 123):
            with self.assertRaises(sm.Failure):
                sm.xui_json_object(v, "test")


if __name__ == "__main__":
    unittest.main(verbosity=2)
