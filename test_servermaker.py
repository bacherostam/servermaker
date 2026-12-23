"""Offline behavior checks. No system changes, Docker, credentials or network."""
import json
import tempfile
import unittest
from types import SimpleNamespace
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


class RelayProfileTests(unittest.TestCase):
    def row(self):
        return dict(entry="1.1.1.1", port=24443, sni="node.example.com", path="/"+"u"*36,
                    client_id="1823dfb3-2a69-42be-8d75-9c0b316a3419", enabled=True)

    def test_isolated_uri_and_qr_allowlist(self):
        row = self.row()
        s = state()
        with patch.object(sm,"read_private_text",return_value=json.dumps(row)), \
                patch.object(sm,"read_ios_test",return_value=None), patch.object(sm,"read_xhttp_test",return_value=None):
            p = sm.relay_profile(s)
            self.assertEqual(set(p), {"title", "uri"})
            u = sm.urllib.parse.urlsplit(p["uri"])
            self.assertEqual((u.username,u.hostname,u.port,u.fragment),(row["client_id"],row["entry"],24443,"SERMAKE-IR-DE"))
            q = sm.urllib.parse.parse_qs(u.query)
            self.assertEqual(q,dict(security=["tls"],type=["ws"],sni=[s["proxy"]],host=[s["proxy"]],
                                     path=[row["path"]],encryption=["none"],alpn=["http/1.1"]))
            self.assertNotIn(s["public_ip"],p["uri"])
            self.assertIn(p["uri"],sm.web_allowed_config_uris(s))
            self.assertIn(sm.client_uri(s),sm.web_allowed_config_uris(s))
            for v in (row["entry"],row["client_id"],row["path"]):
                self.assertNotIn(v,sm.redact(v))

    def test_reject_origin_or_reused_identity_and_bad_input(self):
        s=dict(state(),public_ip="8.8.8.8")
        for changes in (dict(entry=s["public_ip"]),dict(entry="127.0.0.1"),dict(entry="10.0.0.1"),
                        dict(entry="ff02::1"),dict(enabled=1),dict(enabled=False),dict(port=True),
                        dict(port=443),dict(port=65536),dict(sni=s["panel"]),dict(sni="127.0.0.1"),
                        dict(client_id=s["client_uuid"]),dict(client_id="abc"),dict(path="bad?evil"),
                        dict(path=s["ws_path"]),dict(path=[])):
            with self.subTest(changes=changes),patch.object(sm,"read_private_text",return_value=json.dumps(dict(self.row(),**changes))):
                self.assertIsNone(sm.relay_profile(s))

    def test_optional_private_file_and_rotation(self):
        with patch.object(sm,"read_private_text",side_effect=[FileNotFoundError(),sm.Failure("unsafe"),"null","!", "{}"]):
            for _ in range(5):
                self.assertIsNone(sm.relay_profile(state()))
        with patch.object(sm,"read_private_text",return_value=json.dumps(self.row())):
            uri=sm.relay_profile(state())["uri"]
        with patch.object(sm,"read_private_text",return_value=json.dumps(dict(self.row(),enabled=False))), \
                patch.object(sm,"read_ios_test",return_value=None), patch.object(sm,"read_xhttp_test",return_value=None):
            self.assertNotIn(uri,sm.web_allowed_config_uris(state()))

    def test_dashboard_and_phone_render_optional_profile(self):
        self.assertIn('data-qr-id="relayUri"',sm.web_dashboard_html())
        self.assertIn("renderRelay(d.relay)",sm.web_dashboard_html())
        self.assertIn("card(d.relay.title,d.relay.uri",sm.safari_test_html())
        self.assertNotIn("api/qr",sm.safari_test_html())


    def routed(self, name=None, **changes):
        secret=dict(self.row(),split=True,networks=["192.0.2.0/24"])
        secret.update(changes)
        s=dict(state(),safari_path="/sermake-device-"+"d"*32+"/")
        with patch.object(sm,"read_private_text",return_value=json.dumps(secret)):
            return sm.relay_profile(s,export=name)

    def test_single_mobile_node_and_advanced_links(self):
        p=self.routed()
        self.assertEqual(p["uri"],self.routed(direct_udp=True)["uri"])
        self.assertEqual(p["uri"].count("vless://"),1)
        self.assertNotIn("sermake-device-",p["uri"])
        self.assertNotIn(state()["client_uuid"],p["uri"])
        u=sm.urllib.parse.urlsplit(p["uri"])
        self.assertEqual((u.scheme,u.username,u.hostname,u.port,u.fragment),
                         ("vless",self.row()["client_id"],self.row()["entry"],24443,"SERMAKE-Mobile"))
        self.assertEqual(sm.urllib.parse.parse_qs(u.query,keep_blank_values=True,strict_parsing=True),
                         dict(encryption=["none"],security=["tls"],type=["ws"],host=[self.row()["sni"]],
                              sni=[self.row()["sni"]],path=[self.row()["path"]],alpn=["http/1.1"]))
        self.assertEqual(len(p["links"]),5)
        for key in ["sing-box","xray","mihomo"]:
            self.assertTrue(p["links"][key].startswith("https://node.example.com/sermake-device-"))
            self.assertNotIn(self.row()["client_id"],p["links"][key])
        uri=sm.urllib.parse.urlsplit(p["links"]["sing_qr"])
        self.assertEqual(sm.urllib.parse.parse_qs(uri.query)["url"],[p["links"]["sing-box"]])
        self.assertIsNone(self.routed("unknown"))
        self.assertIsNone(self.routed("sing-box.json",split=False))
        self.assertIsNone(self.routed("sing-box.json",networks=["0.0.0.0/0"]))
        self.assertIsNone(self.routed("sing-box.json",enabled=False))

    def test_mobile_qr_tracks_relay_changes_and_preserves_full_profiles(self):
        s=dict(state(),safari_path="/sermake-device-"+"d"*32+"/")
        row=dict(self.row(),split=True,direct_udp=True,networks=["192.0.2.0/24"])
        p=self.routed(direct_udp=True)
        with patch.object(sm,"read_ios_test",return_value=None), patch.object(sm,"read_xhttp_test",return_value=None), \
                patch.object(sm,"read_private_text",return_value=json.dumps(row)) as read:
            allowed=sm.web_allowed_config_uris(s)
            self.assertIn(p["uri"],allowed)
            self.assertTrue(set(p["links"].values()).issubset(allowed))
            self.assertNotIn(p["uri"].replace("security=tls","security=none"),allowed)
            self.assertNotIn(p["uri"],sm.redact(p["uri"]))
            for change in (dict(enabled=False),dict(path="/"+"v"*36),dict(networks=["0.0.0.0/0"])):
                read.return_value=json.dumps(dict(row,**change))
                self.assertNotIn(p["uri"],sm.web_allowed_config_uris(s))

    def test_mobile_ui_separates_the_node_from_optional_routing(self):
        dashboard=sm.web_dashboard_html()
        phone=sm.safari_test_html()
        self.assertEqual(dashboard.count('data-qr-id="relayUri"'),1)
        self.assertLess(dashboard.index('data-qr-id="relayUri"'),dashboard.index('<details id="splitCard"'))
        self.assertIn("$('#relayUri').value=p?.uri",dashboard)
        self.assertIn("SERMAKE-Mobile',p.uri",phone)
        self.assertIn('<details id="fullProfiles"',phone)
        for html in (dashboard,phone):
            self.assertIn("مسیریابی ایران",html)
            self.assertIn("DIRECT",html)

    def test_tun_uses_local_rules_before_remote_and_no_tls_optout(self):
        c=self.routed("sing-box.json")
        self.assertEqual(c["inbounds"][0]["type"],"tun")
        self.assertEqual(c["route"]["final"],"SERMAKE-IR-DE")
        rules=c["route"]["rules"]
        self.assertEqual(rules[2]["outbound"],"local")
        self.assertIn("ir",rules[2]["domain_suffix"])
        self.assertIn("192.0.2.0/24",rules[-2]["ip_cidr"])
        self.assertEqual(rules[-1],{"network":"udp","action":"reject"})
        self.assertEqual(c["outbounds"][1]["server"],self.row()["entry"])
        self.assertFalse(c["outbounds"][1]["tls"]["insecure"])

    def test_desktop_profiles_bind_local_and_route_ir_first(self):
        c=self.routed("xray.json")
        self.assertEqual(c["inbounds"][0]["listen"],"127.0.0.1")
        self.assertEqual(c["outbounds"][0]["protocol"],"vless")
        self.assertIn("geosite:ir",c["routing"]["rules"][0]["domain"])
        self.assertIn("geoip:ir",c["routing"]["rules"][1]["ip"])
        c=self.routed("mihomo.yaml")
        self.assertFalse(c["allow-lan"])
        self.assertFalse(c["proxies"][0]["skip-cert-verify"])
        self.assertEqual(c["rules"][-1],"MATCH,SERMAKE-IR-DE")
        self.assertIn("DOMAIN-SUFFIX,ir,DIRECT",c["rules"])

    def test_explicit_direct_udp_links_and_validation(self):
        p=self.routed(direct_udp=True)
        self.assertTrue(p["direct_udp"])
        self.assertIn("IR-DE-UDP",p["title"])
        self.assertIn("/api/ir-de/udp/sing-box.json",p["links"]["sing-box"])
        self.assertIn("#SERMAKE-IR-DE-UDP",p["links"]["sing_qr"])
        self.assertIn("&name=SERMAKE-IR-DE-UDP",p["links"]["clash_qr"])
        self.assertIsNone(self.routed(direct_udp=1))
        self.assertIsNone(self.routed(direct_udp="false"))
        self.assertIsNone(self.routed(direct_udp=True,split=False))
        with patch.object(sm,"read_private_text",return_value=json.dumps(self.row())):
            self.assertIsNone(sm.relay_profile(state(),"xray.json",require_udp=True))

    def test_udp_configs_keep_local_exceptions_and_tls(self):
        for name in sm.RELAY_FORMATS:
            cfg=self.routed(name,direct_udp=True)
            data=json.dumps(cfg)
            self.assertNotIn(state()["public_ip"],data)
            self.assertIn("SERMAKE-IR-DE-UDP",data)
            self.assertIn("192.0.2.0/24",data)
            self.assertNotIn("UDP,REJECT",data)
        c=self.routed("sing-box.json",direct_udp=True)
        self.assertEqual(c["outbounds"][1]["packet_encoding"],"xudp")
        self.assertFalse(c["outbounds"][1]["tls"]["insecure"])
        self.assertFalse(any(r.get("action")=="reject" for r in c["route"]["rules"]))
        self.assertEqual(c["route"]["final"],c["outbounds"][1]["tag"])
        self.assertIn("ir",c["route"]["rules"][2]["domain_suffix"])
        self.assertEqual(c["route"]["rules"][2]["outbound"],"local")
        c=self.routed("xray.json",direct_udp=True)
        self.assertTrue(c["inbounds"][0]["settings"]["udp"])
        self.assertEqual(c["outbounds"][0]["protocol"],"vless")
        self.assertEqual([r["outboundTag"] for r in c["routing"]["rules"]],["local","local"])
        self.assertIn("geoip:ir",c["routing"]["rules"][1]["ip"])
        c=self.routed("mihomo.yaml",direct_udp=True)
        self.assertTrue(c["proxies"][0]["udp"])
        self.assertEqual(c["proxies"][0]["packet-encoding"],"xudp")
        self.assertEqual(c["rules"][-1],"MATCH,SERMAKE-IR-DE-UDP")
        self.assertIn("DOMAIN-SUFFIX,ir,DIRECT",c["rules"])

    def test_proxy_mode_still_blocks_foreign_udp(self):
        self.assertFalse(self.routed()["direct_udp"])
        self.assertNotIn("/udp/",self.routed()["links"]["xray"])
        self.assertIn("NETWORK,UDP,REJECT",self.routed("mihomo.yaml")["rules"])
        self.assertEqual(self.routed("xray.json")["routing"]["rules"][-1]["outboundTag"],"block")

class WireGuardTests(unittest.TestCase):
    def observe(self, *, probe=True, address="10.1.2.3/32", dev="sm-pair", hs="990",
                transfer="peer 20 30", ping="3 packets transmitted, 3 received, 0% packet loss"):
        calls = []
        def fake(*args, **kwargs):
            self.assertTrue(kwargs["capture"] and kwargs["quiet"])
            calls.append(args)
            if args[0] == "wg":
                return {"allowed-ips": "peer " + address, "latest-handshakes": "peer " + hs,
                        "transfer": transfer}[args[-1]]
            if args[0] == "ip":
                return json.dumps([{"dev":dev}])
            self.assertEqual(args[0], "ping")
            self.assertEqual(args[args.index("-I")+1], "sm-pair")
            self.assertEqual(args[-1], "10.1.2.3")
            return ping
        with patch.object(sm,"WG_LINK_CONFIG",Path(__file__)), patch.object(sm,"run",side_effect=fake), \
             patch.object(sm.time,"time",return_value=1000):
            return sm.wireguard_status(probe=probe), calls

    def test_dedicated_link_counts_are_redacted_and_probe_is_explicit(self):
        passive,calls=self.observe(probe=False)
        self.assertEqual(passive, {"state":"recent","rx":20,"tx":30,"age":10,"probe":None})
        self.assertFalse(any(c[0]=="ping" for c in calls))
        active,_=self.observe()
        self.assertTrue(active["probe"])
        self.assertNotIn("peer",sm.wireguard_summary(active))
        self.assertNotIn("10.1.2.3",json.dumps(active))

    def test_no_recent_handshake_or_incomplete_echo(self):
        self.assertEqual(self.observe(hs="0")[0]["state"],"waiting")
        self.assertEqual(self.observe(hs="1")[0]["state"],"stale")
        self.assertEqual(self.observe(hs="1010")[0]["state"],"stale")
        self.assertFalse(self.observe(ping="3 packets transmitted, 2 received,")[0]["probe"])
        self.assertEqual(self.observe(transfer="different 1 2")[0]["state"],"unavailable")

    def test_timing_of_small_echoes_and_partial_responses(self):
        body = "3 packets transmitted, 3 received,\n" + "\n".join(
            "reply from 10.1.2.3 time=" + value + " ms" for value in ("86.2", "86.4", "700", "200"))
        row, calls = self.observe(ping=body)
        self.assertEqual(row["small_echo"], {"received": 4, "median": 143.2, "max": 700.0})
        self.assertIn("small echo 4/12", sm.wireguard_summary(row))
        self.assertNotIn("10.1.2.3", str(row))
        self.assertEqual(sum(call[0] == "ping" for call in calls), 2)
        failed, calls = self.observe(ping="3 packets transmitted, 1 received,")
        self.assertFalse(failed["probe"])
        self.assertEqual(sum(call[0] == "ping" for call in calls), 1)

    def test_explicit_rtt_summary_does_not_copy_addresses(self):
        body = ("from 10.1.2.3\n3 packets transmitted, 3 received, 0% packet loss\n"
                "rtt min/avg/max/mdev = 86.224/152.950/371.945/21.543 ms")
        status, _ = self.observe(ping=body)
        self.assertTrue(status["probe"])
        self.assertIn("RTT min/avg/max 86.2/152.9/371.9 ms", sm.wireguard_summary(status))
        self.assertNotIn("10.1.2.3", str(status))
        self.assertFalse(self.observe(ping="13 packets transmitted, 3 received,")[0]["probe"])
        self.assertNotIn("rtt_ms", self.observe(ping=body.replace("371.945", "15"))[0])

    def test_no_public_or_default_route_probes(self):
        for item in ({"address":"0.0.0.0/0"},{"address":"203.0.113.8/32"},
                     {"address":"10.1.2.0/24"},{"address":"10.1.2.3/32\nsecond 10.1.2.4/32"},
                     {"dev":"eth0"}):
            report,calls=self.observe(**item)
            self.assertEqual(report["state"],"unavailable")
            self.assertFalse(any(c[0]=="ping" for c in calls))

    def test_unconfigured_link_is_optional_and_admin_only(self):
        with tempfile.TemporaryDirectory() as d, patch.object(sm,"WG_LINK_CONFIG",Path(d)/"missing"), \
                patch.object(sm,"run") as call:
            self.assertIsNone(sm.wireguard_status())
            call.assert_not_called()
        self.assertIn("renderLink(d.wireguard)",sm.web_dashboard_html())
        self.assertNotIn("wireguard",sm.safari_test_html().lower())


class InstagramCheckTests(unittest.TestCase):
    def check_exit(self, output="200 0.125000 512 0", bad_rule=False, active=True, guard=True):
        calls = []

        def fake(*args, **kwargs):
            self.assertTrue(kwargs["capture"] and kwargs["quiet"])
            self.assertEqual(args[0], "docker")
            calls.append(args)
            if args[1] == "inspect":
                return "b" * 64
            self.assertIn("b" * 64, args)
            if "nft" in args:
                return 'meta skuid 63387 oifname "CloudflareWARP" accept\nmeta skuid 63387 reject' if guard else ""
            if "ip" in args:
                return ("" if bad_rule and "-6" in args else
                        "11700: from all uidrange 63387-63387 lookup 65743\n"
                        "11710: from all uidrange 63387-63387 unreachable")
            self.assertEqual(args[2:4], ("--user", "63387:63387"))
            self.assertEqual(args[-1], "https://www.instagram.com/")
            self.assertIn("if!CloudflareWARP", args)
            self.assertIn("--doh-url", args)
            self.assertFalse({"--location", "-L", "--insecure", "-k"} & set(args))
            if output is None:
                raise sm.Failure("private detail")
            return output
        with patch.object(sm, "run", side_effect=fake), patch.object(
                sm, "warp_service_state", return_value="active" if active else "stopped"):
            row = sm.instagram_exit_check({"warp_only": True})
        return row, calls

    def test_inactive_or_unprotected_never_opens_connections(self):
        self.assertIsNone(sm.instagram_exit_check(None))
        self.assertIsNone(sm.instagram_exit_check({"warp_only": False}))
        for kwargs in ({"bad_rule": True}, {"guard": False}, {"active": False}):
            row, calls = self.check_exit(**kwargs)
            self.assertFalse(row["ok"])
            self.assertFalse(any("curl" in c for c in calls))

    def test_page_and_non_page_results(self):
        row, _ = self.check_exit()
        self.assertTrue(row["ok"])
        self.assertIn("125 ms", row["detail"])
        for result in ("302 0.120000 0 0", "200 0.100000 0 0", "200 0.100000 12 1",
                       "429 0.200000 45 0", "private detail", None):
            row, _ = self.check_exit(result)
            self.assertFalse(row["ok"])
            self.assertNotIn("private detail", str(row))


class OfflineTests(unittest.TestCase):
    def test_dns_new_idempotent_conflict(self):
        s = state()
        with patch.object(sm, "dns_records", return_value=[]):
            self.assertEqual(len(sm.dns_plan(s, "fake", "zone")), 2)
        def identical(s, token, zone_id, name):
            return [{"type": "A", "content": s["public_ip"], "proxied": True, "name": name}]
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
        with patch.object(sm, "ask", side_effect=answers), patch.object(sm, "yes", return_value=True), \
             patch.object(sm.getpass, "getpass", return_value="fake"), \
             patch.object(sm, "dns_token_for", return_value=("fake", "zone")), \
             patch.object(sm, "xui_session", return_value=(call, "csrf")), \
             patch.object(sm, "ensure_xui_host") as host, patch.object(sm, "ensure_npm_hosts") as npm, \
             patch.object(sm, "verify_panel"), patch.object(sm, "verify_ws"), \
             patch.object(sm, "dns_plan", return_value=[]), patch.object(sm, "save_state"), patch.object(sm, "write_results"), \
             patch.object(sm, "origin_guard_status", return_value=True), patch.object(sm, "cloudflare_ssl_plan"), \
             patch.object(sm, "cloudflare_ssl_apply"), patch.object(sm, "ensure_cloudflare_websockets"), patch.object(sm, "audit_origin_dns"):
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
            if a[:2] == ("ufw", "prepend"):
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
                patch.object(sm, "yes", return_value=True), \
                patch.object(sm.shutil, "which", return_value="/usr/bin/ufw"), patch.object(sm.shutil, "copytree"), \
                patch.object(sm.shutil, "copy2"), patch.object(sm, "run", side_effect=run), patch.object(sm, "rollback_security") as rollback:
                with self.assertRaises(sm.Failure):
                    sm.secure_host(s)
                rollback.assert_called_once()
                pending = json.loads((d/"pending.json").read_text())
                self.assertEqual(pending["ports"], [22, 2222])
                timer = next(i for i, a in enumerate(call_log) if a[0] == "systemd-run")
                firewall = next(i for i, a in enumerate(call_log) if a[:2] == ("ufw", "prepend"))
                self.assertLess(timer, firewall)
                self.assertFalse((d/"sshd").exists())

    def test_new_compose_bridge_is_fixed_ipv4(self):
        s = state()
        s["bridge_name"] = "br-servermaker"
        network = sm.compose_spec(s)["networks"]["default"]
        self.assertEqual(network["driver_opts"]["com.docker.network.bridge.name"], "br-servermaker")
        self.assertFalse(network["enable_ipv6"])

    def test_legacy_dns_only_still_checks_ssl_settings(self):
        s = state()
        s["proxied"] = False
        with patch.object(sm, "cf", return_value={"value":"strict"}) as cf:
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(cf.call_count, 2)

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

    def test_simple_ssl_automatically_upgrades_only_after_origin_stage(self):
        s = state()
        s.update(mode="simple", proxied=True)
        values = {"ssl": "full", "ssl_automatic_mode": "auto"}
        writes = []
        def mock(token, path, method="GET", body=None):
            name = path.rsplit("/", 1)[-1]
            if name.startswith("dns_records?"):
                return [{"type": "A", "name": s["proxy"], "content": s["public_ip"], "proxied": True}]
            if method == "PATCH":
                writes.append((name, body["value"]))
                values[name] = body["value"]
            return {"value": values[name], "editable": True}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm, "yes") as ask:
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            self.assertEqual(writes, [])
            sm.cloudflare_ssl_apply(s, "zone", plan)
            self.assertEqual(writes, [("ssl_automatic_mode", "custom"), ("ssl", "strict")])
            ask.assert_not_called()

    def test_simple_ssl_does_not_change_other_proxied_hosts(self):
        s = state()
        s.update(mode="simple", proxied=True)
        records = [{"type": "CNAME", "name": "other.example.com", "content": "other.net", "proxied": True}]
        def mock(token, path, method="GET", body=None):
            self.assertEqual(method, "GET")
            if "dns_records?" in path:
                return records
            return {"value": "full" if path.endswith("/ssl") else "auto", "editable": True}
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm, "yes") as ask:
            with self.assertRaisesRegex(sm.Failure, "other proxied DNS"):
                sm.cloudflare_ssl_plan(s, "fake", "zone")
            records.clear()
            plan = sm.cloudflare_ssl_plan(s, "fake", "zone")
            records.append({"type": "A", "name": "*.example.com", "content": "192.0.2.1", "proxied": True})
            with self.assertRaisesRegex(sm.Failure, "other proxied DNS"):
                sm.cloudflare_ssl_apply(s, "zone", plan)
            ask.assert_not_called()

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
        with patch.object(sm, "cf", side_effect=mock), patch.object(sm.getpass,"getpass",return_value="settings"), \
             patch.object(sm, "token_cache", return_value={}), patch.object(sm, "remember_token") as remember:
            plan = sm.cloudflare_ssl_plan(s, "dns", "zone")
            self.assertEqual(plan["token"], "settings")
            remember.assert_called_once_with(s["zone"], "settings", "settings")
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


class SermakeTests(unittest.TestCase):
    def tearDown(self):
        sm.configure_runtime({})
        sm.REDACTIONS.clear()

    def test_simple_mode_asks_only_essential_fields(self):
        with patch.object(sm, "ask", return_value="example.com") as ask, \
             patch.object(sm, "detect_public_ipv4", return_value="8.8.8.8"), \
             patch.object(sm, "yes") as yes:
            s = sm.new_state(mode="simple")
            ask.assert_called_once_with("Cloudflare zone (example.com)")
            self.assertRegex(s["panel"], r"^panel-[a-f0-9]{8}\.example\.com$")
            self.assertRegex(s["proxy"], r"^node-[a-f0-9]{8}\.example\.com$")
            yes.assert_not_called()
            self.assertTrue(s["proxied"] and s["ssh_guard"])
            self.assertEqual(s["public_ip"], "8.8.8.8")
            self.assertEqual(s["mode"], "simple")
            self.assertEqual(s["ports"], {})
            second = sm.new_state(mode="simple")
            self.assertNotEqual(second["panel"], s["panel"])
            self.assertNotEqual(second["proxy"], s["proxy"])

    def test_simple_install_skips_redundant_start_confirmation(self):
        s = state()
        s.update(mode="simple", phase="prepared", ssh_guard=True, proxied=True)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/"managed"
            with patch.multiple(sm, ROOT=root, STATE=root/"state.json", PENDING=root/"pending.json"), \
                 patch.object(sm, "install_mode", return_value="simple"), patch.object(sm, "new_state", return_value=s), \
                 patch.object(sm, "check_ports"), patch.object(sm, "check_launcher_paths"), \
                 patch.object(sm, "dns_token_for", return_value=("fake", "zone")), patch.object(sm, "resolve_admin_email"), \
                 patch.object(sm, "dns_plan"), patch.object(sm, "cloudflare_ssl_plan"), patch.object(sm, "save_state") as save, \
                 patch.object(sm, "yes") as ask, patch.object(sm, "install_local_command", side_effect=sm.Failure("stop before install")):
                with self.assertRaisesRegex(sm.Failure, "stop before install"):
                    sm.provision({})
                ask.assert_not_called()
                save.assert_called_once_with(s)

    def test_advanced_ports_drive_compose_and_local_npm(self):
        with patch.object(sm, "ask", side_effect=["example.com", "panel.example.com", "node.example.com",
                                                  "n", "8443", "8180", "12000"]), \
             patch.object(sm, "detect_public_ipv4", return_value="8.8.8.8"), \
             patch.object(sm, "yes", return_value=False):
            s = sm.new_state(mode="advanced")
        sm.configure_runtime(s)
        spec = sm.compose_spec(s)["services"]
        self.assertIn("127.0.0.1:8180:81", spec["npm"]["ports"])
        self.assertEqual(spec["xui"]["ports"], ["127.0.0.1:8443:8443"])
        self.assertEqual(sm.INBOUND_PORT, 12000)
        self.assertEqual(sm.NPM, "http://127.0.0.1:8180/api")
        self.assertTrue(s["proxied"])
        self.assertFalse(s["ssh_guard"])

    def test_advanced_disallows_conflicting_ports(self):
        for conf in ({"panel":443}, {"panel":10000}, {"inbound":65536}, {"npm":22}, {"panel":80}):
            with self.assertRaises(sm.Failure):
                sm.configure_runtime({"ports": conf})

    def test_bashrc_alias_is_idempotent_and_removable(self):
        import os
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            rc = Path(d) / ".bashrc"
            orig = "# user customization\nalias c='custom'\n"
            rc.write_text(orig)
            account = SimpleNamespace(pw_dir=d, pw_uid=os.getuid(), pw_gid=os.getgid())
            sm.update_bashrc(account)
            sm.update_bashrc(account)
            self.assertEqual(rc.read_text().count(sm.ALIAS_BLOCK), 1)
            self.assertEqual(rc.read_text().count(sm.SHELL_REFRESH_BLOCK), 1)
            self.assertTrue(rc.read_text().endswith(sm.ALIAS_BLOCK))
            sm.update_bashrc(account, remove=True)
            self.assertEqual(rc.read_text(), orig)
            target = Path(d) / "target"
            target.write_text("unchanged")
            rc.unlink()
            rc.symlink_to(target)
            with self.assertRaises(sm.Failure):
                sm.update_bashrc(account)
            self.assertEqual(target.read_text(), "unchanged")

    def test_bootstrap_source_isolated_and_refreshes_only_interactive_success(self):
        import hashlib
        import os
        import pty
        import subprocess
        import tty
        import errno
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            bin_dir=folder/"bin"
            bin_dir.mkdir()
            host=folder/"hostname"
            payload=folder/"servermaker.py"
            checksum=folder/"servermaker.sha256"
            scratch=folder/"tmp"
            scratch.mkdir()
            payload.write_text(f'VERSION = "{sm.VERSION}"\n'
                               "import os, pathlib, sys\n"
                               "pathlib.Path(os.environ['SM_TEST_HOST']).write_text('de-fra-test')\n"
                               "sys.exit(int(os.environ.get('SM_TEST_EXIT','0')))\n")
            checksum.write_text(hashlib.sha256(payload.read_bytes()).hexdigest()+"  servermaker.py\n")
            scripts = {
                "hostname": '#!/bin/bash\ncat "$SM_TEST_HOST"\n',
                "sudo": '#!/bin/bash\nexec "$@"\n',
                "curl": '#!/bin/bash\n[[ "${SM_TEST_CURL_FAIL:-0}" == 0 ]] || exit 23\n'
                        'while (( $# )); do case "$1" in *servermaker.py?*) src=servermaker.py ;; '
                        '*servermaker.sha256?*) src=servermaker.sha256 ;; -o) shift; dst="$1" ;; esac; shift; done\n'
                        'cp "$SM_TEST_FIXTURES/$src" "$dst"\n',
            }
            for name, script in scripts.items():
                item=bin_dir/name
                item.write_text(script)
                item.chmod(0o755)
            env={**os.environ,"PATH":str(bin_dir)+":"+os.environ["PATH"],"SM_TEST_HOST":str(host),
                 "SM_TEST_FIXTURES":str(folder),"TMPDIR":str(scratch),
                 "SM_TEST_LAUNCHER":str(Path(__file__).with_name("install.sh").resolve())}
            shell = 'HOSTNAME=srv-old; umask 022; set -- untouched; exec(){ printf "REFRESH:%s\\n" "$*"; }; ' +                    'source "$SM_TEST_LAUNCHER" "$SM_MODE"; rc=$?; ' +                    'printf "RESULT:%s:%s:%s\\n" "$rc" "$1" "$(umask)"; ' +                    'declare -F __sermake_install __sermake_entry >/dev/null && exit 99; exit "$rc"'
            def invoke(mode, interactive, **extra):
                host.write_text("srv-old")
                run_env={**env,"SM_MODE":mode,**extra}
                if not interactive:
                    p=subprocess.run(["bash","-c",shell],env=run_env,capture_output=True,text=True,
                                     start_new_session=True,timeout=10)
                    return p.returncode,p.stdout+p.stderr
                master,slave=pty.openpty()
                tty.setraw(slave)
                try:
                    p=subprocess.Popen(["bash","-c",shell],env=run_env,stdin=slave,stdout=slave,stderr=slave)
                    os.close(slave)
                    slave=None
                    p.wait(timeout=10)
                    chunks=[]
                    while True:
                        try: data=os.read(master,65536)
                        except OSError as exc:
                            if exc.errno==errno.EIO: break
                            raise
                        if not data: break
                        chunks.append(data)
                    return p.returncode,b"".join(chunks).decode(errors="replace")
                finally:
                    if slave is not None: os.close(slave)
                    os.close(master)
            rc,out=invoke("--install",True)
            self.assertEqual(rc,0,out)
            self.assertIn("REFRESH:/bin/bash -l",out)
            self.assertIn("RESULT:0:untouched:0022",out)
            rc,out=invoke("--install",False)
            self.assertEqual(rc,1,out)
            self.assertNotIn("REFRESH:",out)
            rc,out=invoke("--check",False)
            self.assertEqual(rc,0,out)
            self.assertNotIn("REFRESH:",out)
            rc,out=invoke("--check",True)
            self.assertEqual(rc,0,out)
            self.assertNotIn("REFRESH:",out)
            rc,out=invoke("--install",True,SM_TEST_EXIT="7")
            self.assertEqual(rc,7,out)
            self.assertNotIn("REFRESH:",out)
            rc,out=invoke("--install",False,SM_TEST_CURL_FAIL="1")
            self.assertEqual(rc,23,out)
            self.assertEqual(host.read_text(),"srv-old")
            self.assertFalse(list(scratch.iterdir()))
            payload.write_text(payload.read_text().replace(sm.VERSION, "0.0.1"))
            checksum.write_text(hashlib.sha256(payload.read_bytes()).hexdigest()+"  servermaker.py\n")
            rc,out=invoke("--install",True)
            self.assertNotEqual(rc,0)
            self.assertIn("versions differ",out)
            self.assertEqual(host.read_text(),"srv-old")
            checksum.write_text("0"*64+"  servermaker.py\n")
            rc,out=invoke("--install",True)
            self.assertNotEqual(rc,0)
            self.assertIn("checksum verification failed",out)

    def test_managed_launcher_and_symlink_are_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            install = Path(d) / "servermaker"
            menu = Path(d) / "sermake"
            with patch.object(sm, "INSTALL", install), patch.object(sm, "MENU_COMMAND", menu):
                sm.install_local_command()
                sm.install_local_command()
                self.assertEqual(install.stat().st_mode & 0o777, 0o755)
                self.assertEqual(menu.readlink(), install)
                menu.unlink()
                menu.write_text("another project")
                with self.assertRaises(sm.Failure):
                    sm.install_local_command()
                self.assertEqual(menu.read_text(), "another project")

    def test_redaction_and_quiet_stage_log(self):
        import io
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "test.log"
            sm.REDACTIONS.add("credential123")
            with patch.object(sm, "LOG_FILE", file), contextlib.redirect_stdout(io.StringIO()) as output:
                with sm.stage(1, 2, "Installing"):
                    sm.run("printf", "%s", "credential123 ordinary command output")
                self.assertNotIn("ordinary command output", output.getvalue())
                self.assertIn("Installing", output.getvalue())
            self.assertNotIn("credential123", file.read_text())
            self.assertIn("[redacted] ordinary command output", file.read_text())

    def test_migration_of_completed_stack_never_reprovisions(self):
        s = state()
        s["phase"] = "complete"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            path.touch()
            with patch.object(sm, "STATE", path), patch.object(sm, "PENDING", Path(d)/"pending"), \
                 patch.object(sm, "read_state", return_value=s), patch.object(sm, "install_local_command") as install, \
                 patch.object(sm, "install_alias") as alias, patch.object(sm, "write_results"), \
                 patch.object(sm, "enable_backend_tls") as tls, patch.object(sm, "configure_hostname") as hostname, \
                 patch.object(sm, "secure_mobile_migration") as protect, \
                 patch.object(sm, "ensure_web_dashboard") as dashboard, \
                 patch.object(sm, "secure_host"), patch.object(sm, "CONFIRMED", Path(d)/"confirmed"), \
                 patch.object(sm, "install_docker") as docker, patch.object(sm, "setup_xui") as xui:
                self.assertTrue(sm.provision({}))
                install.assert_called_once()
                alias.assert_called_once_with(s)
                docker.assert_not_called()
                xui.assert_not_called()
                tls.assert_called_once_with(s)
                hostname.assert_called_once_with(s)
                protect.assert_called_once_with(s)
                dashboard.assert_called_once_with(s)

    def test_dns_ownership_only_records_created(self):
        s = state()
        record = {"type":"A", "name":s["proxy"], "content":s["public_ip"], "ttl":1, "proxied":True}
        with patch.object(sm, "dns_plan", return_value=[record]), patch.object(sm, "cf", return_value={"id":"created"}), \
             patch.object(sm, "save_state") as save:
            sm.create_dns_records(s, s, "token", "zone")
            self.assertGreaterEqual(save.call_count, 1)
        self.assertEqual(s["owned_dns"][0]["id"], "created")
        self.assertEqual(s["owned_dns"][0]["record"], record)

    def test_cleanup_refuses_unknown_compose_and_requires_exact_confirmation(self):
        s = state()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            compose = p / "compose.json"
            compose.write_text("unmanaged")
            with patch.object(sm, "COMPOSE", compose), patch.object(sm, "PENDING", p/"pending"), \
                 patch.object(sm, "safe_cleanup_root"), patch.object(sm, "run") as run:
                with self.assertRaises(sm.Failure):
                    sm.cleanup(s)
                run.assert_not_called()
                compose.write_text(json.dumps(sm.compose_spec(s), indent=2) + "\n")
                with patch.object(sm, "ask", return_value="yes"), patch.object(sm, "save_state") as save:
                    self.assertFalse(sm.cleanup(s))
                    save.assert_not_called()
                    run.assert_not_called()

    def test_dns_cleanup_preserves_modified_and_untracked_records(self):
        s = state()
        want = {"type":"A", "name":"node.example.com", "content":"8.8.8.8", "ttl":1, "proxied":False}
        s["owned_dns"] = [{"zone":"example.com", "zone_id":"z", "id":"a", "record":want},
                          {"zone":"example.com", "zone_id":"z", "id":"b", "record":want}]
        calls = []
        def cf(token, path, method="GET"):
            calls.append((path, method))
            if method == "GET":
                return want if path.endswith("/a") else dict(want, content="1.1.1.1")
        with patch.object(sm, "dns_token_for", return_value=("fake", "z")) as credentials, \
             patch.object(sm.getpass, "getpass") as prompt, patch.object(sm, "cf", side_effect=cf):
            remaining = sm.remove_owned_dns(s)
            self.assertEqual([x["id"] for x in remaining], ["b"])
            credentials.assert_called_once_with("example.com", allow_prompt=False, expected_zone_id="z")
            prompt.assert_not_called()
        self.assertEqual(calls, [("/zones/z/dns_records/a", "GET"), ("/zones/z/dns_records/a", "DELETE"),
                                 ("/zones/z/dns_records/b", "GET")])

    def test_menu_routes_credentials_and_exits(self):
        s = state()
        s["phase"] = "complete"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"state").touch()
            with patch.object(sm, "STATE", p/"state"), patch.object(sm, "PENDING", p/"pending"), \
                 patch.object(sm, "CONFIRMED", p/"confirmed"), patch.object(sm, "read_state", return_value=s), \
                 patch.object(sm, "choose", side_effect=["2", "0"]), patch("builtins.input", return_value=""), \
                 patch.object(sm, "details") as details:
                sm.menu({})
                details.assert_called_once_with(s, "xui")

    def test_menu_accepts_persian_digit(self):
        with patch.object(sm, "ask", return_value="۳"):
            self.assertEqual(sm.choose([("3", "Test")]), "3")

    def test_location_name_stable(self):
        a = sm.geographic_name("GB", "London", "stable")
        self.assertRegex(a, r"^uk-lon-[a-f0-9]{6}$")
        self.assertEqual(a, sm.geographic_name("GB", "London", "stable"))
        self.assertNotEqual(a, sm.geographic_name("GB", "London", "different"))
        self.assertEqual(sm.geographic_name("DE", "Frankfurt", "stable"),
                         sm.geographic_name("DE", "Frankfurt am Main", "stable"))

    def test_backup_filtering(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            folder = root / "backups"
            folder.mkdir()
            valid = folder / "servermaker-20261220T123456Z.tar.gz"
            valid.touch()
            (folder / "other.tar.gz").touch()
            (folder / "servermaker-20261221T123456Z.tar.gz").symlink_to(valid)
            with patch.object(sm, "ROOT", root):
                self.assertEqual(sm.managed_backups(), [valid])

    def test_status_json_formats(self):
        row = {"Service": "xui", "State": "running"}
        self.assertEqual(sm.container_states(json.dumps([row]))["xui"], row)
        self.assertEqual(sm.container_states(json.dumps(row)+"\n"+json.dumps({"Service":"npm"}))["xui"], row)

    def test_backend_tls_upstream_sni(self):
        s = state()
        config = sm.upstream_tls_config(s, sm.INBOUND_PORT)
        self.assertIn("proxy_ssl_name node.example.com;", config)
        self.assertIn("proxy_ssl_verify on;", config)
        self.assertIn("proxy_ssl_name panel.example.com;", sm.upstream_tls_config(s, sm.PANEL_PORT))

    def test_local_probe_no_second_login_no_secret(self):
        s = state()
        conn = ["1.1.1.1", "34000", "8.8.8.8", "22"]
        calls = []
        def run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("ufw","status"):
                return "Status: active\n22/tcp ALLOW Anywhere\n80/tcp ALLOW Anywhere\n443/tcp ALLOW Anywhere\n"
            if args[0] == "ssh-keyscan":
                return "8.8.8.8 ssh-ed25519 AAAABBBB"
            return ""
        with patch.object(sm, "run", side_effect=run), patch.object(sm,"ok",return_value=True), \
             patch.object(sm,"docker_firewall_apply"), patch.object(sm,"verify_origin"):
            sm.local_security_probe(conn,[22],s)
            self.assertTrue(any(x[0]=="ssh-keyscan" for x in calls))
            self.assertFalse(any(x[0]=="ssh" for x in calls))

    def test_cloudflare_template_link_never_contains_credentials(self):
        from urllib.parse import urlsplit, parse_qs
        url = sm.cf_token_url("example.com")
        parts = urlsplit(url)
        self.assertEqual(parts.scheme, "https")
        self.assertEqual(parts.netloc, "dash.cloudflare.com")
        self.assertEqual(parts.path, "/profile/api-tokens")
        params = parse_qs(parts.query)
        permissions = json.loads(params["permissionGroupKeys"][0])
        self.assertEqual({(p["key"], p["type"]) for p in permissions},
                         {("zone","read"), ("dns","edit"), ("zone_settings","edit")})
        self.assertNotIn("api_tokens", params["permissionGroupKeys"][0])
        self.assertIn("example.com", params["name"][0])
        settings = parse_qs(urlsplit(sm.cf_token_url("example.com", settings_only=True)).query)
        self.assertEqual(json.loads(settings["permissionGroupKeys"][0]), [{"key":"zone_settings","type":"edit"}])

    def test_email_resolved_without_prompt(self):
        s = state()
        s["email"] = None
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"secrets"
            with patch.object(sm,"TOKEN_DIR",folder), patch.object(sm,"TOKEN_FILE",folder/"cloudflare.json"), \
                 patch.object(sm,"cf",return_value={"email":"owner@example.com"}) as cf, patch.object(sm,"ask") as ask:
                sm.resolve_admin_email(s,"test-token")
                cf.assert_called_once_with("test-token","/user")
                self.assertEqual(sm.token_cache()[s["zone"]]["email"],"owner@example.com")
                s["email"] = None
                sm.resolve_admin_email(s,"test-token")
                cf.assert_called_once()
                ask.assert_not_called()
        self.assertEqual(s["email"],"owner@example.com")

    def test_email_fallback_and_existing_email_preserved(self):
        s = state()
        with patch.object(sm,"cf",side_effect=sm.Failure("HTTP 403")) as cf, patch.object(sm,"ask",return_value="manual@example.com") as ask, \
             patch.object(sm,"remember_token") as remember, patch.object(sm,"token_cache",return_value={}), \
             patch.object(sm,"legacy_cloudflare_email",return_value=None):
            sm.resolve_admin_email(s,"test-token")
            cf.assert_not_called()
            ask.assert_not_called()
            s["email"] = None
            sm.resolve_admin_email(s,"test-token")
            ask.assert_called_once()
            self.assertEqual(s["email"],"manual@example.com")
            remember.assert_called_with(s["zone"],"dns","test-token",email="manual@example.com")

    def test_legacy_oauth_email_migrated_without_prompt_only_for_matching_zone(self):
        s = state()
        s["email"] = None
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"secrets"
            logs=Path(d)/"logs"
            logs.mkdir(mode=0o700)
            sm.atomic_text(logs/"20261220-120000-test.log",
                           "SERMAKE 2.2.0\nCloudflare account email detected: owner@example.com\n"
                           "Cloudflare SSL mode for example.com: full\n")
            sm.atomic_text(logs/"20261220-130000-wrong.log",
                           "SERMAKE 2.2.0\nCloudflare account email detected: wrong@example.net\n"
                           "Cloudflare SSL mode for unrelated.net: strict\n")
            with patch.object(sm,"TOKEN_DIR",folder),patch.object(sm,"TOKEN_FILE",folder/"cloudflare.json"), \
                 patch.object(sm,"LOG_DIR",logs), patch.object(sm,"cf",side_effect=sm.Failure("HTTP 403")), \
                 patch.object(sm,"ask",side_effect=AssertionError("unexpected email prompt")):
                sm.remember_token(s["zone"],"dns","legacy-token")
                sm.resolve_admin_email(s,"legacy-token")
                self.assertEqual(s["email"],"owner@example.com")
                self.assertEqual(sm.token_cache()[s["zone"]]["email"],"owner@example.com")
                self.assertIsNone(sm.legacy_cloudflare_email("missing.example.com"))

    def test_npm_502_checks_committed_host_before_repeating_put(self):
        s = state()
        target = {"forward_scheme":"https","advanced_config":sm.upstream_tls_config(s,sm.PANEL_PORT)}
        calls = []
        def npm(path, token=None, method="GET", data=None, timeout=30):
            calls.append((path,method))
            if path == "/":
                return {"status":"OK"}
            if method == "PUT":
                raise sm.Failure("HTTP 502", http_status=502)
            return target if any(m == "PUT" for _,m in calls) else {"forward_scheme":"http","advanced_config":""}
        with patch.object(sm,"npm_call",side_effect=npm), patch.object(sm.time,"sleep"):
            sm.update_npm_tls(s,1,sm.PANEL_PORT,"test-token")
        self.assertEqual(sum(m=="PUT" for _,m in calls),1)

    def test_npm_502_retries_if_host_unmodified(self):
        s = state()
        puts=[]
        def npm(path, token=None, method="GET", data=None, timeout=30):
            if path == "/":
                return {"status":"OK"}
            if method == "PUT":
                puts.append(data)
                if len(puts)==1:
                    raise sm.Failure("HTTP 502", http_status=502)
                return data
            return {"forward_scheme":"http","advanced_config":""}
        with patch.object(sm,"npm_call",side_effect=npm), patch.object(sm.time,"sleep"):
            sm.update_npm_tls(s,1,sm.PANEL_PORT,"test-token")
        self.assertEqual(len(puts),2)

    def test_diagnostics_distinguish_rate_limit_from_proxy_gateway(self):
        rate = "urn:ietf:params:acme:error:rateLimited: too many certificates already issued"
        with patch.object(sm,"compose",return_value=rate), patch.object(sm,"npm_diag_files",return_value=[]):
            marker=(sm.time.time(),{})
            reason=sm.npm_diag("certificate",marker,sm.Failure("HTTP 429",http_status=429))
            self.assertIn("Let's Encrypt rate limit",reason)
        with patch.object(sm,"compose",return_value=""), patch.object(sm,"npm_diag_files",return_value=[]):
            reason=sm.npm_diag("proxy",marker,sm.Failure("HTTP 502",http_status=502))
            self.assertIn("local HTTP API gateway",reason)
            self.assertNotIn("rate limit",reason)


class CredentialResetTests(unittest.TestCase):
    def tearDown(self):
        sm.REDACTIONS.clear()

    def test_private_token_store_and_reuse(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "secrets"
            with patch.object(sm, "TOKEN_DIR", folder), patch.object(sm, "TOKEN_FILE", folder/"cloudflare.json"), \
                 patch.object(sm, "legacy_npm_tokens", return_value=[]), \
                 patch.object(sm, "resolve_cloudflare_zone", return_value="zone-id"), \
                 patch.object(sm, "cf", return_value=[]), patch.object(sm.getpass, "getpass") as password:
                sm.remember_token("example.com", "dns", "test-token")
                self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
                self.assertEqual((folder/"cloudflare.json").stat().st_mode & 0o777, 0o600)
                self.assertEqual(sm.dns_token_for("example.com", allow_prompt=False), ("test-token", "zone-id"))
                password.assert_not_called()
                sm.forget_tokens()
                self.assertFalse((folder/"cloudflare.json").exists())

    def test_legacy_npm_token_recovered_without_prompt(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            root = p/"servermaker"
            credentials = root/"npm"/"letsencrypt"/"credentials"
            credentials.mkdir(parents=True)
            sm.atomic_text(credentials/"credentials-3", "# Cloudflare\ndns_cloudflare_api_token = previous-token\n")
            sm.atomic_text(credentials/"credentials-4", "dns_cloudflare_api_token = wrong-zone\n")
            (credentials/"credentials-6").symlink_to(credentials/"credentials-3")
            folder = p/"store"
            with patch.object(sm, "ROOT", root), patch.object(sm, "TOKEN_DIR", folder), \
                 patch.object(sm, "TOKEN_FILE", folder/"cloudflare.json"), \
                 patch.object(sm, "resolve_cloudflare_zone", return_value="zone"), \
                 patch.object(sm, "cf", return_value=[]), patch.object(sm.getpass, "getpass") as prompt:
                self.assertEqual(sm.legacy_npm_tokens(), ["previous-token","wrong-zone"])
                self.assertEqual(sm.dns_token_for("example.com", allow_prompt=False, expected_zone_id="zone"), ("previous-token","zone"))
                self.assertEqual(sm.token_cache()["example.com"]["dns"], "previous-token")
                prompt.assert_not_called()

    def test_legacy_npm_sqlite_fallback(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/"servermaker"
            root.mkdir(mode=0o700)
            data = root/"npm"/"data"
            data.mkdir(parents=True)
            with sqlite3.connect(data/"database.sqlite") as db:
                db.execute("CREATE TABLE certificate (provider TEXT,is_deleted INTEGER,meta TEXT)")
                for deleted, provider, token in [(0,"cloudflare","database-token"),(1,"cloudflare","deleted-token"),(0,"other","unrelated")]:
                    db.execute("INSERT INTO certificate VALUES (?,?,?)", ("letsencrypt",deleted,json.dumps(
                        {"dns_provider":provider,"dns_provider_credentials":f"dns_cloudflare_api_token = {token}"})))
            with patch.object(sm,"ROOT",root):
                self.assertEqual(sm.legacy_npm_tokens(), ["database-token"])

    def test_bad_cached_token_does_not_prompt_in_cleanup(self):
        with patch.object(sm, "token_cache", return_value={"example.com":{"dns":"expired"}}), \
             patch.object(sm, "legacy_npm_tokens", return_value=[]), \
             patch.object(sm, "resolve_cloudflare_zone", side_effect=sm.Failure("HTTP 403")), \
             patch.object(sm.getpass, "getpass") as prompt:
            self.assertEqual(sm.dns_token_for("example.com", allow_prompt=False), (None,None))
            prompt.assert_not_called()

    def test_dns_cleanup_continues_if_no_valid_cached_token(self):
        s = state()
        row = {"zone":"example.com","zone_id":"z","id":"a","record":{"name":"node.example.com"}}
        s["owned_dns"] = [row]
        with patch.object(sm, "dns_token_for", return_value=(None,None)), patch.object(sm, "cf") as cf, \
             patch.object(sm.getpass, "getpass") as prompt:
            self.assertEqual(sm.remove_owned_dns(s), [row])
            cf.assert_not_called()
            prompt.assert_not_called()

    def test_fail2ban_retries_socket_startup(self):
        s = state()
        s.update(ssh_guard=True, ssh_guard_started=True)
        with tempfile.TemporaryDirectory() as d:
            jail = Path(d)/"jail.local"
            jail.write_text(sm.FAIL2BAN_CONFIG)
            attempted = []
            def run(*a, **kw):
                if a[:2] == ("fail2ban-client","ping"):
                    attempted.append(1)
                    if len(attempted) == 1:
                        raise sm.Failure("Socket not ready")
                return ""
            with patch.object(sm, "FAIL2BAN_JAIL", jail), patch.object(sm.shutil, "which", return_value="/usr/bin/fail2ban-client"), \
                 patch.object(sm, "run", side_effect=run), patch.object(sm, "save_state"), patch.object(sm.time, "sleep"):
                self.assertTrue(sm.optional_ssh_guard(s))
                self.assertEqual(s["ssh_guard_status"], "active")
                self.assertEqual(len(attempted), 2)

    def test_fail2ban_failure_does_not_abort_application(self):
        s = state()
        s.update(ssh_guard=True, ssh_guard_started=True)
        with tempfile.TemporaryDirectory() as d:
            jail = Path(d)/"jail.local"
            jail.write_text(sm.FAIL2BAN_CONFIG)
            with patch.object(sm, "FAIL2BAN_JAIL", jail), patch.object(sm.shutil, "which", return_value="/usr/bin/fail2ban-client"), \
                 patch.object(sm, "run", return_value=""), patch.object(sm, "save_state"), \
                 patch.object(sm, "wait_for", side_effect=sm.Failure("no socket")):
                self.assertFalse(sm.optional_ssh_guard(s))
                self.assertEqual(s["ssh_guard_status"], "failed")

    def test_confirmed_reset_no_prompt_or_reinstall(self):
        s = state()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            root = p/"servermaker"
            root.mkdir()
            compose = root/"compose.json"
            compose.write_text(json.dumps(sm.compose_spec(s), indent=2) + "\n")
            (root/"state.json").write_text("{}")
            with patch.object(sm, "ROOT", root), patch.object(sm, "COMPOSE", compose), \
                 patch.object(sm, "PENDING", p/"pending"), patch.object(sm, "CONFIRMED", p/"confirmed"), \
                 patch.object(sm, "DOCKER_FIREWALL_UNIT", p/"unit"), patch.object(sm, "ARCHIVE_DIR", p/"archive"), \
                 patch.object(sm, "safe_cleanup_root"), patch.object(sm, "save_state"), patch.object(sm, "compose") as command, \
                 patch.object(sm, "remove_alias") as remove_alias, patch.object(sm, "install_alias") as install_alias, patch.object(sm, "remove_owned_dns", return_value=[]) as dns, \
                 patch.object(sm, "dns_token_for", return_value=("fake","zone")), patch.object(sm, "ask") as ask, \
                 patch.object(sm.getpass, "getpass") as getpass, patch.object(sm, "forget_tokens") as forget:
                self.assertTrue(sm.cleanup(s, reset=True, confirmed=True))
                self.assertFalse(root.exists())
                command.assert_called_once_with("down")
                dns.assert_called_once()
                ask.assert_not_called()
                getpass.assert_not_called()
                forget.assert_not_called()
                remove_alias.assert_not_called()
                install_alias.assert_called_once_with(s)


class SessionHandoffTests(unittest.TestCase):
    def spawn_legacy(self, folder, marker=True):
        import subprocess
        import sys
        script = folder/"servermaker.py"
        prefix = '#!/usr/bin/env python3\n"""ServerMaker test legacy process"""\n# servermaker\n' if marker else "#!/usr/bin/env python3\n"
        script.write_text(prefix + 'import sys, fcntl, os\nos.umask(0o077)\nwith open(sys.argv[1],"w") as lock:\n fcntl.flock(lock,fcntl.LOCK_EX)\n print("READY",flush=True)\n try: input("Token: ")\n except KeyboardInterrupt: input("Press Enter: ")\n')
        proc = subprocess.Popen([sys.executable,str(script),str(folder/"servermaker.lock")],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.addCleanup(self.close_process, proc)
        self.assertEqual(proc.stdout.readline().strip(),"READY")
        return proc

    @staticmethod
    def close_process(proc):
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for f in (proc.stdin,proc.stdout,proc.stderr):
            f.close()

    def test_real_legacy_lock_holder_is_replaced_including_stopped_prompt(self):
        import os
        import signal
        import time
        if not hasattr(os,"pidfd_open") or not hasattr(signal,"pidfd_send_signal"):
            self.skipTest("pidfd unavailable")
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            proc=self.spawn_legacy(folder)
            os.kill(proc.pid,signal.SIGSTOP)
            deadline=time.monotonic()+2
            while not sm.stopped_process(proc.pid) and time.monotonic()<deadline:
                time.sleep(.02)
            with patch.object(sm,"MAIN_LOCK",folder/"servermaker.lock"),patch.object(sm,"PENDING",folder/"pending"):
                with sm.main_lock(takeover=True):
                    self.assertEqual(sm.lock_holder(sm.LOCK_HANDLE),os.getpid())
                self.assertIsNotNone(proc.wait(timeout=3))
            self.close_process(proc)

    def test_other_program_holding_lock_is_never_signalled(self):
        import signal
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            proc=self.spawn_legacy(folder,marker=False)
            with patch.object(sm,"MAIN_LOCK",folder/"servermaker.lock"),patch.object(sm,"PENDING",folder/"pending"), \
                 patch.object(signal,"pidfd_send_signal") as send:
                with self.assertRaisesRegex(sm.Failure,"Another program holds"):
                    with sm.main_lock(takeover=True):
                        self.fail("Unexpected lock acquisition")
                send.assert_not_called()
                self.assertIsNone(proc.poll())
            self.close_process(proc)

    def test_pending_security_transaction_blocks_takeover(self):
        import signal
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            proc=self.spawn_legacy(folder)
            (folder/"pending").touch()
            with patch.object(sm,"MAIN_LOCK",folder/"servermaker.lock"),patch.object(sm,"PENDING",folder/"pending"), \
                 patch.object(signal,"pidfd_send_signal") as send:
                with self.assertRaisesRegex(sm.Failure,"SSH security transaction"):
                    with sm.main_lock(takeover=True):
                        self.fail("Unexpected takeover")
                send.assert_not_called()
                self.assertIsNone(proc.poll())
            self.close_process(proc)

    def test_busy_process_is_not_force_killed(self):
        import signal
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            proc=self.spawn_legacy(folder)
            with (folder/"servermaker.lock").open("r+") as lock, \
                 patch.object(sm,"PENDING",folder/"pending"),patch.object(sm,"holder_has_children",return_value=True), \
                 patch.object(sm.time,"sleep"),patch.object(signal,"pidfd_send_signal") as send:
                with self.assertRaisesRegex(sm.Failure,"still performing work"):
                    sm.replace_previous_session(lock,timeout=.05)
                send.assert_not_called()
                self.assertIsNone(proc.poll())
            self.close_process(proc)


class IdempotentResetTests(unittest.TestCase):
    def no_state_paths(self, folder):
        from contextlib import ExitStack
        stack = ExitStack()
        root = folder/"servermaker"
        stack.enter_context(patch.object(sm,"ROOT",root))
        stack.enter_context(patch.object(sm,"STATE",root/"state.json"))
        stack.enter_context(patch.object(sm,"PENDING",root/"security"/"pending.json"))
        stack.enter_context(patch.object(sm,"DOCKER_FIREWALL_UNIT",folder/"service"))
        return stack, root

    def test_reset_when_already_clean_reinstalls_launcher_and_alias(self):
        with tempfile.TemporaryDirectory() as d:
            stack,root=self.no_state_paths(Path(d))
            with stack,patch.object(sm,"residual_project_resources",return_value=[]), \
                 patch.object(sm,"install_local_command") as launcher,patch.object(sm,"install_alias") as alias, \
                 patch.object(sm,"remove_alias") as remove,patch.object(sm,"forget_tokens") as forget:
                for _ in range(2):
                    self.assertTrue(sm.cleanup_without_state(reset=True))
                self.assertFalse(root.exists())
                self.assertEqual(launcher.call_count,2)
                self.assertEqual(alias.call_count,2)
                remove.assert_not_called()
                forget.assert_not_called()

    def test_reset_removes_empty_residue_only(self):
        with tempfile.TemporaryDirectory() as d:
            stack,root=self.no_state_paths(Path(d))
            root.mkdir()
            with stack,patch.object(sm,"residual_project_resources",return_value=[]), \
                 patch.object(sm,"install_local_command"),patch.object(sm,"install_alias"):
                self.assertTrue(sm.cleanup_without_state(reset=True))
                self.assertFalse(root.exists())

    def test_missing_state_does_not_destroy_nonempty_residue(self):
        with tempfile.TemporaryDirectory() as d:
            stack,root=self.no_state_paths(Path(d))
            root.mkdir()
            important=root/"unknown-file"
            important.write_text("data")
            with stack,patch.object(sm,"install_local_command") as launcher:
                with self.assertRaisesRegex(sm.Failure,"still contains data"):
                    sm.cleanup_without_state(reset=True)
                self.assertEqual(important.read_text(),"data")
                launcher.assert_not_called()

    def test_missing_state_with_docker_residue_refuses_untracked_deletion(self):
        with tempfile.TemporaryDirectory() as d:
            stack,root=self.no_state_paths(Path(d))
            with stack,patch.object(sm,"residual_project_resources",return_value=["container: abandoned"]), \
                 patch.object(sm,"install_local_command") as launcher:
                with self.assertRaisesRegex(sm.Failure,"Docker resources remain"):
                    sm.cleanup_without_state(reset=True)
                launcher.assert_not_called()

    def test_uninstall_after_prior_reset_removes_retained_manager(self):
        with tempfile.TemporaryDirectory() as d:
            stack,root=self.no_state_paths(Path(d))
            with stack,patch.object(sm,"residual_project_resources",return_value=[]), \
                 patch.object(sm,"remove_alias") as alias,patch.object(sm,"uninstall_manager_files") as manager:
                self.assertTrue(sm.cleanup_without_state(reset=False))
                alias.assert_called_once_with({})
                manager.assert_called_once()


class QuietUiAndUfwTests(unittest.TestCase):
    def test_prepend_rules_on_empty_inactive_firewall(self):
        with patch.object(sm,"run") as run:
            sm.configure_ufw_ingress([22,2222],active=False)
        calls=[c.args for c in run.call_args_list]
        expected=[("ufw","prepend","allow",f"{port}/tcp","comment","ServerMaker")
                  for port in (22,80,443,2222)]
        self.assertEqual(calls[:4],expected)
        self.assertEqual(calls[-3:],[("ufw","default","deny","incoming"),("ufw","default","allow","outgoing"),("ufw","--force","enable")])

    def test_existing_active_ufw_keeps_policy_and_rules(self):
        with patch.object(sm,"run") as run:
            sm.configure_ufw_ingress([22],active=True)
        calls=[c.args for c in run.call_args_list]
        self.assertFalse(any(c[:2]==("ufw","default") for c in calls))
        self.assertEqual(calls[:3],[("ufw","prepend","allow",f"{port}/tcp","comment","ServerMaker")
                                    for port in (22,80,443)])
        self.assertEqual(calls[-1],("ufw","--force","enable"))

    def test_live_progress_reuses_one_row(self):
        import io
        import contextlib
        import time
        class Terminal(io.StringIO):
            def isatty(self):
                return True
        out=Terminal()
        with contextlib.redirect_stdout(out),patch.dict(sm.os.environ,{"TERM":"xterm"}):
            with sm.stage(1,2,"Installing Docker"):
                time.sleep(.28)
            with sm.stage(2,2,"Configuring SSL"):
                time.sleep(.28)
        screen=out.getvalue()
        self.assertGreaterEqual(screen.count("\r\033[2K"),4)
        self.assertEqual(screen.count("\n"),1)
        self.assertNotIn("still working",screen)
        self.assertIn("100%",screen)

    def test_error_screen_shows_reason_without_log_tail(self):
        import io
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            log=Path(d)/"diagnostic.log"
            log.write_text("apt stdout that must not appear\n")
            stderr=io.StringIO()
            with patch.object(sm,"LOG_FILE",log),patch.object(sm,"REDACTIONS",set()),contextlib.redirect_stderr(stderr):
                error=sm.Failure("SSH/firewall security could not be applied.",detail="ERROR: Invalid position '1'",recovery="Previous settings restored.")
                sm.show_failure(error)
            shown=stderr.getvalue()
            self.assertIn("Invalid position '1'",shown)
            self.assertIn("Previous settings restored.",shown)
            self.assertIn(str(log),shown)
            self.assertNotIn("apt stdout that must not appear",shown)
            self.assertNotIn("Recent diagnostic log",shown)
            self.assertIn("apt stdout that must not appear",log.read_text())

    def test_command_error_extracts_one_reason_and_not_all_output(self):
        import subprocess
        import io
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            log=Path(d)/"diagnostic.log"
            with patch.object(sm,"LOG_FILE",log),patch.object(sm.subprocess,"run",return_value=subprocess.CompletedProcess(
                    ["ufw"],1,stdout="ordinary output\n",stderr="ERROR: Invalid position '1'\n")):
                with self.assertRaises(sm.Failure) as raised:
                    sm.run("ufw","prepend","allow","22/tcp")
                self.assertEqual(raised.exception.detail,"ERROR: Invalid position '1'")
                self.assertIn("ordinary output",log.read_text())


class QuickLoginTests(unittest.TestCase):
    @staticmethod
    def exchange(server, method, *, host="panel.example.com", origin=None, key=None):
        # Exercise the real HTTP parser/handler and its exact response bytes
        # without requiring socket privileges in a restricted test environment.
        import http.client
        import io
        headers = {"Host": host, "Connection":"close"}
        if origin is not None:
            headers["Origin"] = origin
        body = b""
        if key is not None:
            body = json.dumps({"key":key}).encode()
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        wire=(f"{method} /login HTTP/1.1\r\n"+"".join(f"{k}: {v}\r\n" for k,v in headers.items())+"\r\n").encode()+body
        class MemorySocket:
            def __init__(self):
                self.output = io.BytesIO()
            def makefile(self, mode, *args):
                return io.BytesIO(wire)
            def sendall(self, data):
                self.output.write(data)
        sock=MemorySocket()
        sm.QuickLoginHandler(sock,"",server)
        class ResponseSocket:
            def makefile(self, mode, *args):
                return io.BytesIO(sock.output.getvalue())
        res=http.client.HTTPResponse(ResponseSocket())
        res.begin()
        return res.status,res.getheader("Set-Cookie"),res.read().decode()

    def test_http_handler_only_accepts_correct_single_use_fragment(self):
        import hashlib
        import threading
        import time
        from types import SimpleNamespace
        s = state()
        key = "a"*43
        server=SimpleNamespace(panel=s["panel"],state=s,key_digest=hashlib.sha256(key.encode()).digest(),
                               deadline=time.monotonic()+60,consumed=False,succeeded=False,finished=threading.Event())
        with patch.object(sm,"native_browser_cookie",return_value="3x-ui=example; Secure; HttpOnly; Path=/random/") as login:
            code,cookie,body=self.exchange(server,"GET")
            self.assertEqual(code,200)
            self.assertIsNone(cookie)
            self.assertNotIn(key,body)
            self.assertIn("history.replaceState",body)
            self.assertEqual(self.exchange(server,"POST",origin="https://evil.example",key=key)[0],403)
            self.assertEqual(self.exchange(server,"POST",origin="https://panel.example.com",key="b"*43)[0],410)
            login.assert_not_called()
            server.deadline=time.monotonic()-1
            self.assertEqual(self.exchange(server,"POST",origin="https://panel.example.com",key=key)[0],410)
            server.deadline=time.monotonic()+60
            code,cookie,_=self.exchange(server,"POST",origin="https://panel.example.com",key=key)
            self.assertEqual(code,200)
            self.assertIn("HttpOnly",cookie)
            self.assertTrue(server.finished.wait(2))
            self.assertEqual(self.exchange(server,"POST",origin="https://panel.example.com",key=key)[0],410)
            login.assert_called_once_with(s)

    def test_native_signed_cookie_preserves_security_attributes(self):
        import http.cookiejar
        import time
        s=state()
        def fake_login(state, *, cookie_jar, **kw):
            cookie_jar.set_cookie(http.cookiejar.Cookie(0,"3x-ui","signed_session_value",
                None,False,s["panel"],False,False,s["panel_path"],True,
                True,int(time.time())+600,False,None,None,{"HttpOnly":None},False))
        with patch.object(sm,"xui_session",side_effect=fake_login):
            value=sm.native_browser_cookie(s)
            self.assertIn("3x-ui=signed_session_value;",value)
            self.assertIn("Path=/random/; Secure; HttpOnly; SameSite=Lax",value)
            self.assertIn("Max-Age=",value)
            self.assertNotIn("Domain=",value)
        with patch.object(sm,"xui_session",return_value=None):
            with self.assertRaisesRegex(sm.Failure,"secure session"):
                sm.native_browser_cookie(s)

    def test_proxy_refuses_access_lists_and_custom_configuration(self):
        s=state()
        row={"id":7,"domain_names":[s["panel"]],"forward_host":"xui","forward_port":sm.PANEL_PORT,
             "forward_scheme":"https","ssl_forced":True,"enabled":True,"access_list_id":0,
             "locations":[],"advanced_config":sm.upstream_tls_config(s,sm.PANEL_PORT)}
        with patch.object(sm,"npm_call",return_value=[row]):
            self.assertEqual(sm.quick_login_proxy(s,"fake"),"/nginx/proxy-hosts/7")
            row["access_list_id"]=1
            with self.assertRaises(sm.Failure): sm.quick_login_proxy(s,"fake")
            row["access_list_id"]=0
            row["advanced_config"]+="\ncustom;"
            with self.assertRaises(sm.Failure): sm.quick_login_proxy(s,"fake")

    def test_quick_login_flow_copies_and_restores_proxy(self):
        import urllib.parse
        from contextlib import nullcontext
        s=state()
        s.update(phase="complete",backend_tls=True)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"managed"
            root.mkdir(mode=0o700)
            (root/"npm/data").mkdir(parents=True,mode=0o700)
            sock=root/"npm/data"/sm.QUICK_LOGIN_SOCKET
            base=sm.upstream_tls_config(s,sm.PANEL_PORT)
            temporary=sm.quick_login_config(s)
            row={"id":7,"domain_names":[s["panel"]],"forward_host":"xui","forward_port":sm.PANEL_PORT,
                 "forward_scheme":"https","ssl_forced":True,"enabled":True,"access_list_id":0,
                 "locations":[],"advanced_config":base}
            writes=[]
            def npm(path,token,method="GET",data=None):
                if path == "/nginx/proxy-hosts": return [row]
                if method=="PUT":
                    row.update(data)
                    writes.append(data["advanced_config"])
                return row
            import threading
            active={}
            class FakeServer:
                def __init__(self,path,handler):
                    Path(path).touch()
                    self.stop=threading.Event()
                    active["server"]=self
                def serve_forever(self): self.stop.wait(10)
                def shutdown(self): self.stop.set()
                def server_close(self): pass
            def probe(*args,**kwargs):
                return self.exchange(active["server"],"GET")[2]
            def copy(url):
                parts=urllib.parse.urlsplit(url)
                self.assertEqual(parts.path,sm.quick_login_path(s))
                self.assertNotIn(s["panel_password"],url)
                self.assertEqual(self.exchange(active["server"],"POST",origin="https://panel.example.com",key=parts.fragment)[0],200)
                return True
            with patch.multiple(sm,ROOT=root,PENDING=root/"pending"),patch.object(sm,"QuickLoginServer",FakeServer),patch.object(sm,"stage",return_value=nullcontext()), \
                patch.object(sm,"npm_auth",return_value="fake"),patch.object(sm,"npm_call",side_effect=npm), \
                patch.object(sm,"npm_ready",return_value={"setup":True}),patch.object(sm,"compose"), \
                patch.object(sm,"verify_panel"),patch.object(sm,"run",side_effect=probe), \
                patch.object(sm,"choose",return_value="1"), \
                patch.object(sm,"live_terminal",return_value=True), \
                patch.object(sm,"copy_public_link",side_effect=copy) as copied, \
                patch.object(sm,"native_browser_cookie",return_value="3x-ui=example; Secure; HttpOnly"):
                sm.quick_panel_login(s)
                copied.assert_called_once()
            self.assertEqual(writes,[temporary,base])
            self.assertFalse(sock.exists())

    def test_details_one_time_link_option(self):
        s=state()
        s["phase"]="complete"
        with patch.object(sm,"choose",return_value="2"),patch.object(sm,"quick_panel_login") as login,patch.object(sm,"prompt_input"):
            sm.details(s,"xui")
            login.assert_called_once_with(s)
        with patch.object(sm,"choose",return_value="0"),patch.object(sm,"quick_panel_login") as login:
            sm.details(s,"xui")
            login.assert_not_called()

    def test_osc52_copy_reports_request_not_confirmed_success(self):
        import io
        import contextlib
        out=io.StringIO()
        with patch.object(sm,"live_terminal",return_value=True), \
             patch.dict(sm.os.environ,{"SSH_CONNECTION":"client server 22","TERM":"xterm"},clear=True), \
             contextlib.redirect_stdout(out):
            result=sm.copy_public_link("vless://example")
        self.assertEqual(result,"requested")
        self.assertIn("\x1b]52;c;",out.getvalue())
        self.assertNotIn("vless://example",out.getvalue())

    def test_clipboard_menu_does_not_claim_unacknowledged_ssh_copy(self):
        with patch.object(sm,"live_terminal",return_value=True), \
             patch.object(sm,"choose",return_value="1"), \
             patch.object(sm,"copy_public_link",return_value="requested"), \
             patch.object(sm,"note") as note:
            sm.copy_items_menu([("import link","vless://example")])
        messages=" ".join(call.args[0] for call in note.call_args_list)
        self.assertIn("request sent",messages)
        self.assertNotIn(" copied "," "+messages+" ")

    def test_clipboard_menu_uses_browser_fallback_for_blocking_ssh_client(self):
        s=state();s.update(phase="complete",backend_tls=True)
        with patch.object(sm,"live_terminal",return_value=True), \
             patch.object(sm,"choose",return_value="1"), \
             patch.object(sm,"copy_public_link",return_value="requested"), \
             patch.object(sm,"browser_clipboard_copy") as browser:
            sm.copy_items_menu([("import link","vless://example")],browser_state=s)
        browser.assert_called_once_with(s,"import link","vless://example")

    def test_browser_clipboard_page_never_receives_fragment_value(self):
        import http.client
        import io
        import threading
        import time
        from types import SimpleNamespace
        server=SimpleNamespace(panel="panel.example.com",deadline=time.monotonic()+60,
                               copied=False,finished=threading.Event())
        def exchange(method, *, origin=None, body=b""):
            headers={"Host":"panel.example.com","Connection":"close"}
            if origin is not None: headers["Origin"]=origin
            if body:
                headers["Content-Type"]="application/json"
                headers["Content-Length"]=str(len(body))
            wire=(f"{method} /copy HTTP/1.1\r\n"+"".join(f"{k}: {v}\r\n" for k,v in headers.items())+"\r\n").encode()+body
            class MemorySocket:
                def __init__(self): self.output=io.BytesIO()
                def makefile(self,mode,*args): return io.BytesIO(wire)
                def sendall(self,data): self.output.write(data)
            sock=MemorySocket();sm.BrowserClipboardHandler(sock,"",server)
            class ResponseSocket:
                def makefile(self,mode,*args): return io.BytesIO(sock.output.getvalue())
            res=http.client.HTTPResponse(ResponseSocket());res.begin()
            return res.status,res.read().decode()
        secret="vless://secret-value"
        code,page=exchange("GET")
        self.assertEqual(code,200)
        self.assertNotIn(secret,page)
        self.assertIn("location.hash.slice(1)",page)
        self.assertIn("history.replaceState",page)
        self.assertEqual(exchange("POST",origin="https://evil.example",body=b'{"done":true}')[0],403)
        self.assertEqual(exchange("POST",origin="https://panel.example.com",body=b'{"done":true}')[0],204)
        self.assertTrue(server.copied)
        self.assertTrue(server.finished.is_set())

    def test_browser_clipboard_proxy_is_private_unix_route(self):
        s=state()
        config=sm.browser_clipboard_config(s)
        self.assertIn("access_log off",config)
        self.assertIn("unix:/data/.sermake-clipboard.sock:/copy",config)
        self.assertNotIn(s["public_ip"],config)


class WebDashboardTests(unittest.TestCase):
    @staticmethod
    def dashboard_state():
        s=state()
        s.update(phase="complete",backend_tls=True,proxied=True,web_enabled=True,
                 web_ready=True,web_path="/sermake-0123456789abcdef/",
                 safari_path="/sermake-device-"+"a"*32+"/",
                 web_user="sermake-admin",web_password="correct horse battery staple",
                 web_session_secret="s"*43)
        return s

    @staticmethod
    def exchange(server,method,path,*,host=None,origin=None,body=None,cookie=None,csrf=None):
        import http.client
        import io
        headers={"Host":host or server.state["panel"],"Connection":"close"}
        if origin is not None: headers["Origin"]=origin
        if cookie is not None: headers["Cookie"]=cookie
        if csrf is not None: headers["X-CSRF-Token"]=csrf
        raw=b""
        if body is not None:
            raw=json.dumps(body).encode()
            headers["Content-Type"]="application/json"
            headers["Content-Length"]=str(len(raw))
        wire=(f"{method} {path} HTTP/1.1\r\n"+
              "".join(f"{key}: {value}\r\n" for key,value in headers.items())+
              "\r\n").encode()+raw
        class MemorySocket:
            def __init__(self): self.output=io.BytesIO()
            def makefile(self,mode,*args): return io.BytesIO(wire)
            def sendall(self,data): self.output.write(data)
        sock=MemorySocket();sm.SermakeWebHandler(sock,"",server)
        class ResponseSocket:
            def makefile(self,mode,*args): return io.BytesIO(sock.output.getvalue())
        response=http.client.HTTPResponse(ResponseSocket());response.begin()
        return response.status,dict(response.getheaders()),response.read().decode(errors="replace")

    def server(self):
        import threading
        return SimpleNamespace(state=self.dashboard_state(),login_failures=[],
                               login_lock=threading.Lock(),job={"state":"idle"},
                               job_lock=threading.Lock(),device_result=None)

    def test_dashboard_proxy_is_random_path_private_unix_socket(self):
        s=self.dashboard_state();config=sm.panel_proxy_config(s)
        self.assertIn("location ^~ /sermake-0123456789abcdef/",config)
        self.assertIn("proxy_pass http://unix:/data/.sermake-web.sock:/;",config)
        self.assertIn('proxy_set_header X-Forwarded-For "";',config)
        self.assertNotIn(s["public_ip"],config)
        self.assertNotIn("listen ",config)

    def test_safari_panel_is_separate_capability_route_on_client_host(self):
        s=self.dashboard_state();config=sm.client_proxy_config(s)
        self.assertIn("location ^~ /sermake-device-"+"a"*32+"/",config)
        self.assertIn("proxy_pass http://unix:/data/.sermake-web.sock:/;",config)
        self.assertIn('proxy_set_header Cookie "";',config)
        self.assertNotIn(s["public_ip"],config)
        self.assertNotIn("listen ",config)

    def test_safari_route_coexists_with_active_xhttp_and_legacy_is_recognized(self):
        s=self.dashboard_state();session={"path":"/sermake-xhttp-"+"b"*12+"/","port":10001}
        current=sm.xhttp_proxy_config(s,session)
        previous=sm.xhttp_proxy_config(s,session,include_safari=False)
        self.assertIn(s["safari_path"],current)
        self.assertIn(session["path"],current)
        self.assertTrue(sm.managed_xhttp_proxy_config(s,current))
        self.assertTrue(sm.managed_xhttp_proxy_config(s,previous))

    def test_dashboard_session_is_signed_expiring_and_tamper_evident(self):
        s=self.dashboard_state()
        with patch.object(sm.time,"time",return_value=1000): token=sm.web_session_token(s)
        with patch.object(sm.time,"time",return_value=1001): self.assertTrue(sm.web_session_valid(s,token))
        with patch.object(sm.time,"time",return_value=1000+sm.WEB_SESSION_TTL+1):
            self.assertFalse(sm.web_session_valid(s,token))
        self.assertFalse(sm.web_session_valid(s,token[:-1]+("A" if token[-1]!="A" else "B")))

    def test_dashboard_login_cookie_authentication_and_csrf(self):
        server=self.server()
        code,headers,page=self.exchange(server,"GET","/")
        self.assertEqual(code,200)
        self.assertIn("Content-Security-Policy",headers)
        self.assertNotIn(server.state["web_password"],page)
        self.assertEqual(self.exchange(server,"GET","/api/status")[0],401)
        self.assertEqual(self.exchange(server,"POST","/api/login",origin="https://evil.example",
                                       body={"username":server.state["web_user"],"password":server.state["web_password"]})[0],403)
        self.assertEqual(self.exchange(server,"POST","/api/login",origin="https://panel.example.com",
                                       body={"username":server.state["web_user"],"password":"wrong"})[0],401)
        code,headers,_=self.exchange(server,"POST","/api/login",origin="https://panel.example.com",
                                     body={"username":server.state["web_user"],"password":server.state["web_password"]})
        self.assertEqual(code,200)
        cookie=headers["Set-Cookie"]
        self.assertIn("Secure",cookie);self.assertIn("HttpOnly",cookie);self.assertIn("SameSite=Strict",cookie)
        self.assertIn("Path=/sermake-0123456789abcdef/",cookie)
        cookie_header=cookie.split(";",1)[0]
        with patch.object(sm,"web_status_payload",return_value={"ok":True}):
            self.assertEqual(self.exchange(server,"GET","/api/status",cookie=cookie_header)[0],200)
        self.assertEqual(self.exchange(server,"POST","/api/job",origin="https://panel.example.com",
                                       cookie=cookie_header,body={"kind":"server"})[0],403)
        token=cookie_header.split("=",1)[1]
        with patch.object(sm.threading,"Thread") as worker:
            self.assertEqual(self.exchange(server,"POST","/api/job",origin="https://panel.example.com",
                                           cookie=cookie_header,csrf=sm.web_csrf(server.state,token),
                                           body={"kind":"server"})[0],202)
            worker.return_value.start.assert_called_once()

    def test_dashboard_health_is_machine_readable_and_does_not_require_login(self):
        server=self.server()
        code,headers,body=self.exchange(server,"GET","/healthz")
        self.assertEqual(code,200)
        self.assertEqual(headers["Cache-Control"],"no-store, max-age=0")
        self.assertEqual(json.loads(body),{"ok":True,"version":sm.VERSION})

    def test_dashboard_service_has_no_tcp_listener(self):
        unit=sm.web_service_text()
        self.assertIn("--web-daemon",unit)
        self.assertNotIn("ListenStream=",unit)
        self.assertNotIn("0.0.0.0",unit)

    def test_dashboard_update_restarts_resident_daemon(self):
        import inspect
        source=inspect.getsource(sm.ensure_web_dashboard)
        self.assertIn('run("systemctl", "restart", WEB_UNIT.name',source)
        self.assertNotIn('run("systemctl", "enable", "--now", WEB_UNIT.name',source)
        main_source=inspect.getsource(sm.main)
        self.assertIn('args.install or not current.get("web_ready") or not current.get("safari_path")', main_source)

    def test_existing_dashboard_without_safari_path_upgrades_in_place(self):
        s = self.dashboard_state()
        del s["safari_path"]
        rows = [
            {"id": 1, "domain_names": [s["panel"]], "forward_host": "xui",
             "forward_port": sm.PANEL_PORT, "forward_scheme": "https", "enabled": True,
             "advanced_config": sm.panel_proxy_config(s)},
            {"id": 2, "domain_names": [s["proxy"]], "forward_host": "xui",
             "forward_port": sm.INBOUND_PORT, "forward_scheme": "https", "enabled": True,
             "allow_websocket_upgrade": True, "advanced_config": sm.client_proxy_config(s),
             "locations": [{"path": "/existing/", "forward_port": 10001}]},
        ]

        def npm(path, token, method="GET", data=None):
            if method == "PUT":
                rows[int(path.rsplit("/", 1)[1]) - 1].update(data)
            return rows

        def check_health(label, check, **kwargs):
            if label == "SERMAKE web socket":
                return
            if label == "SERMAKE Safari test panel HTTPS":
                with patch.object(sm, "run", return_value='{"ok":true}'):
                    with self.assertRaisesRegex(sm.Failure, "version is not ready"):
                        check()
            health = {"ok": True, "version": sm.VERSION}
            if label == "SERMAKE Safari test panel HTTPS":
                health["surface"] = "device"
            with patch.object(sm, "run", return_value=json.dumps(health)):
                self.assertTrue(check())

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch.object(sm, "ROOT", root), patch.object(sm, "STATE", root / "state.json"), \
                 patch.object(sm, "WEB_UNIT", root / "sermake-web.service"), \
                 patch.object(sm, "ensure_web_assets"), patch.object(sm.shutil, "which", return_value="qrencode"), \
                 patch.object(sm, "run"), patch.object(sm, "compose"), patch.object(sm, "npm_auth"), \
                 patch.object(sm, "npm_call", side_effect=npm), patch.object(sm, "wait_for", side_effect=check_health):
                # The origin/mobile migration writes credentials before dashboard setup.
                sm.write_results(s)
                previous = (root / "credentials.txt").read_text()
                self.assertIn("SERMAKE web URL:", previous)
                self.assertNotIn("iPhone Safari test URL:", previous)
                sm.ensure_web_dashboard(s)
                safari_url = sm.safari_test_url(s)
                self.assertIn(s["safari_path"], rows[1]["advanced_config"])
                self.assertIn(safari_url, (root / "credentials.txt").read_text())
                self.assertTrue((root / "credentials.txt").read_text().startswith(previous))
                self.assertEqual(json.loads((root / "state.json").read_text())["safari_path"], s["safari_path"])
                sm.ensure_web_dashboard(s)
                self.assertEqual(sm.safari_test_url(s), safari_url)
                self.assertEqual(rows[1]["locations"], [{"path": "/existing/", "forward_port": 10001}])

    def test_interrupted_safari_migration_recovers_only_exact_route(self):
        for xhttp in (None, {"path": "/sermake-xhttp-"+"a"*12+"/", "port": 10002}):
            s = self.dashboard_state()
            old = s["safari_path"]
            config = sm.xhttp_proxy_config(s, xhttp) if xhttp else sm.client_proxy_config(s)
            row = {"domain_names": [s["proxy"]], "forward_host": "xui", "enabled": True,
                   "forward_scheme": "https", "forward_port": sm.INBOUND_PORT,
                   "allow_websocket_upgrade": True, "advanced_config": config}
            with patch.object(sm, "npm_auth"), patch.object(sm, "npm_call", return_value=[row]) as api, \
                 patch.object(sm, "read_xhttp_test", return_value=xhttp), patch.object(sm,"save_state") as save:
                for bad in (None, 42, "legacy", []):
                    s["safari_path"] = bad
                    sm.recover_safari_path(s)
                    self.assertEqual(s["safari_path"], old)
                self.assertEqual(save.call_count,4)
                sm.recover_safari_path(s)
                self.assertEqual(api.call_count,4)
                s["safari_path"] = "legacy"
                for custom in (config+"\n# custom", config+config, "", "location /custom {}"):
                    row["advanced_config"] = custom
                    with self.assertRaises(sm.Failure):
                        sm.recover_safari_path(s)
                    self.assertEqual(s["safari_path"], "legacy")
                with self.assertRaises(sm.Failure):
                    sm.safari_test_url(s)
                self.assertEqual(save.call_count,4)

    def test_safari_report_distinguishes_deadline_and_partial_failure_without_secrets(self):
        marker = "sensitive-marker"
        report = sm.web_device_report(dict(ua="iPhone "+marker, bytes=0, http_ms=15001, ok=False,
            echoes=6, rtt_ms=300, close_code=0, network="wifi", vpn="off", ws_sent=12,
            ws_end="deadline", http_attempts=[dict(status=200, bytes=64000, error="timeout"),
                                             dict(error="TypeError "+marker)],
            visibility=marker, connection={"type":marker}))
        self.assertNotIn(marker,json.dumps(report))
        self.assertEqual(report["ws_end"],"deadline")
        self.assertEqual(report["http_attempts"][0]["bytes"],64000)
        self.assertEqual(report["http_attempts"][0]["error"],"timeout")
        self.assertEqual(report["http_attempts"][1]["error"],"network")
        self.assertEqual((report["ua"],report["vpn"],report["network"]),("iPhone","off","wifi"))

    def test_dashboard_safely_takes_over_only_idle_sermake_prompt(self):
        import inspect
        source=inspect.getsource(sm.web_operation_lock)
        self.assertIn("replace_previous_session(lock, timeout=8)",source)
        self.assertIn("یک عملیات واقعی SERMAKE هنوز در حال اجراست",source)

    def test_dashboard_readiness_does_not_depend_on_persian_page_copy(self):
        import inspect
        source=inspect.getsource(sm.ensure_web_dashboard)
        self.assertIn('web_dashboard_path(s)}healthz',source)
        self.assertIn('wait_for("SERMAKE web dashboard HTTPS", https_ready',source)
        self.assertNotIn('"مدیریت سرور و آزمایش اتصال" in page',source)

    def test_dashboard_is_vazirmatn_rtl_and_iphone_first(self):
        page=sm.web_dashboard_html()
        self.assertIn('lang="fa" dir="rtl"',page)
        self.assertIn("font-family:Vazirmatn",page)
        self.assertIn("vazirmatn-arabic-400-normal.woff2",page)
        self.assertIn("مرکز تشخیص و اصلاح اتصال آیفون",page)
        self.assertIn("پنل مستقل Safari آیفون",page)
        self.assertIn("آخرین گزارش فنی Safari",page)
        self.assertIn('data-job="ios-start"',page)
        self.assertIn('data-job="repair-mobile"',page)
        self.assertIn('data-job="results-reset"',page)
        self.assertIn("فقط نتایج و شمارندهٔ این دور پاک شوند؟",page)
        self.assertIn("edge-intermittent",page)
        self.assertIn("Math.floor(Number(d.bytes||0)/262144)",page)
        self.assertNotIn("fonts.googleapis.com",page)

    def test_passwordless_safari_surface_exposes_only_device_workflow(self):
        server=self.server();host=server.state["proxy"]
        code,headers,page=self.exchange(server,"GET","/",host=host)
        self.assertEqual(code,200)
        self.assertIn("آزمایش فیزیکی آیفون",page)
        self.assertIn("api/device-status",page)
        self.assertIn("api/device-result",page)
        self.assertNotIn("ورود به مدیریت",page)
        self.assertNotIn(server.state["web_password"],page)
        self.assertEqual(headers["X-Robots-Tag"],"noindex, nofollow, noarchive")
        with patch.object(sm,"web_device_status_payload",return_value={"version":sm.VERSION}):
            code,_,body=self.exchange(server,"GET","/api/device-status",host=host)
        self.assertEqual(code,200);self.assertEqual(json.loads(body),{"version":sm.VERSION})
        self.assertEqual(self.exchange(server,"GET","/api/status",host=host)[0],404)

    def test_safari_result_posts_without_login_but_requires_device_origin(self):
        import tempfile
        server=self.server();host=server.state["proxy"]
        body={"schema":2,"ua":"iPhone","bytes":786432,"http_ms":2100,
              "http_errors":1,"http_attempts":[],"echoes":15,"rtt_ms":217,
              "close_code":1006,"clean":False,"duration_ms":25000,"ok":False}
        with tempfile.TemporaryDirectory() as d, \
             patch.object(sm,"WEB_DEVICE_RESULT",Path(d)/"device.json"), \
             patch.object(sm,"WEB_DEVICE_REPORTS",Path(d)/"reports.json"):
            self.assertEqual(self.exchange(server,"POST","/api/device-result",host=host,
                                           origin="https://evil.example",body=body)[0],403)
            code,_,_=self.exchange(server,"POST","/api/device-result",host=host,
                                   origin="https://"+host,body=body)
            self.assertEqual(code,200)
            self.assertEqual(sm.web_device_reports_read()[0]["echoes"],15)
            self.assertEqual(sm.web_device_reports_read()[0]["close_code"],1006)

    def test_device_report_retry_after_lost_ack_keeps_newest_sample(self):
        server = self.server()
        host = server.state["proxy"]
        def post(run_id, echoes):
            body = dict(schema=2, run_id=run_id, ok=False, bytes=0, http_ms=60000, http_errors=4,
                        echoes=echoes, rtt_ms=100, close_code=0, duration_ms=90000)
            code,_,_ = self.exchange(server, "POST", "/api/device-result", host=host,
                                     origin="https://"+host, body=body)
            self.assertEqual(code, 200)
        with tempfile.TemporaryDirectory() as d, \
             patch.object(sm,"WEB_DEVICE_RESULT",Path(d)/"device.json"), \
             patch.object(sm,"WEB_DEVICE_REPORTS",Path(d)/"reports.json"):
            post("a"*16, 4)
            first = sm.web_device_result_read()
            post("a"*16, 4)
            self.assertEqual(sm.web_device_result_read(), first)
            post("b"*16, 3)
            post("a"*16, 4)
            self.assertEqual(server.device_result["echoes"], 3)
            self.assertEqual(sm.web_device_result_read(), server.device_result)
            self.assertEqual([r["echoes"] for r in sm.web_device_reports_read()], [3,4])
            post(None, 1)
            post(None, 2)
            self.assertEqual(len(sm.web_device_reports_read()), 4)

    def test_bundled_vazirmatn_assets_match_pinned_checksums(self):
        import base64,hashlib
        folder=Path(__file__).with_name("assets")
        for name,expected in sm.WEB_FONT_ASSETS.items():
            encoded=(folder/(name+".b64")).read_text()
            raw=base64.b64decode("".join(encoded.split()),validate=True)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),expected)
        self.assertIn("SIL OPEN FONT LICENSE",(folder/"Vazirmatn-OFL.txt").read_text())

    def test_dashboard_installs_and_serves_pinned_font_locally(self):
        import tempfile,re
        source=Path(__file__).with_name("assets")
        calls=[]
        def download(*args,**kwargs):
            url=next(x for x in args if isinstance(x,str) and "/assets/" in x)
            name=re.search(r"/assets/([^?]+)\.b64",url).group(1)
            calls.append(name)
            return (source/(name+".b64")).read_text()
        with tempfile.TemporaryDirectory() as d,patch.object(sm,"WEB_ASSET_DIR",Path(d)),patch.object(sm,"run",side_effect=download):
            sm.ensure_web_assets();sm.ensure_web_assets()
            self.assertEqual(sorted(calls),sorted(sm.WEB_FONT_ASSETS))
            server=self.server();name=next(iter(sm.WEB_FONT_ASSETS))
            code,headers,body=self.exchange(server,"GET","/assets/"+name)
            self.assertEqual(code,200);self.assertEqual(headers["Content-Type"],"font/woff2")
            self.assertTrue(body)

    def test_iphone_recommendation_distinguishes_edge_xray_and_winner(self):
        unstable={"bytes":1048576,"http_errors":0,"echoes":9,"close_code":1006,"ok":False}
        self.assertEqual(sm.web_recommendation(unstable,None,None)["code"],"prefer-xhttp")
        partial={"bytes":786432,"http_errors":1,"echoes":15,"close_code":1006,"ok":False}
        result=sm.web_recommendation(partial,None,None)
        self.assertEqual(result["code"],"edge-intermittent")
        self.assertEqual(result["tone"],"warn")
        self.assertIn("3 از ۴",result["detail"])
        self.assertIn("15 از ۲۰",result["detail"])
        unreachable={"bytes":0,"http_errors":4,"echoes":0,"close_code":0,"ok":False}
        self.assertEqual(sm.web_recommendation(unreachable,None,None)["code"],"https-edge")
        stable={"bytes":1048576,"http_errors":0,"echoes":20,"close_code":1000,"ok":True}
        xhttp={"traffic":{"total":9000},"result":"unstable"}
        self.assertEqual(sm.web_recommendation(stable,None,xhttp)["code"],"after-xray")
        xhttp["result"]="works"
        self.assertEqual(sm.web_recommendation(stable,None,xhttp)["code"],"xhttp-winner")

    def test_dashboard_persists_structured_device_result(self):
        import tempfile
        server=self.server();token=sm.web_session_token(server.state)
        cookie="sermake_web="+token
        body={"schema":2,"ua":"iPhone","bytes":1048576,"http_ms":900,
              "http_errors":0,"echoes":20,"rtt_ms":120,"close_code":1000,
              "clean":True,"duration_ms":24000,"ok":True}
        with tempfile.TemporaryDirectory() as d, \
             patch.object(sm,"WEB_DEVICE_RESULT",Path(d)/"device.json"), \
             patch.object(sm,"WEB_DEVICE_REPORTS",Path(d)/"reports.json"):
            code,_,_=self.exchange(server,"POST","/api/device-result",
                                   origin="https://panel.example.com",cookie=cookie,
                                   csrf=sm.web_csrf(server.state,token),body=body)
            self.assertEqual(code,200)
            saved=sm.web_device_result_read()
            self.assertEqual(saved["echoes"],20)
            self.assertEqual(saved["close_code"],1000)
            self.assertTrue(saved["ok"])

    def test_dashboard_reset_clears_observations_without_deleting_profiles(self):
        import tempfile
        server=self.server();server.device_result={"ok":False,"echoes":15}
        ios={"schema":1,"phase":"active","profiles":[{
            "key":"safe-1280","id":"ios-uuid","email":"ios@example",
            "result":"unstable","note":"old result",
        }]}
        xhttp={"schema":2,"phase":"active","client_id":"xhttp-uuid",
               "email":"xhttp@example","result":"fails","note":"old result"}
        with tempfile.TemporaryDirectory() as d:
            result_path=Path(d)/"device.json";result_path.write_text("{}")
            reports_path=Path(d)/"reports.json";reports_path.write_text("[]")
            with patch.object(sm,"WEB_DEVICE_RESULT",result_path), \
                 patch.object(sm,"WEB_DEVICE_REPORTS",reports_path), \
                 patch.object(sm,"read_ios_test",return_value=ios), \
                 patch.object(sm,"read_xhttp_test",return_value=xhttp), \
                 patch.object(sm,"ios_live_stats",return_value={"ios@example":{"up":120,"down":880}}), \
                 patch.object(sm,"xhttp_stats",return_value=(300,1700)), \
                 patch.object(sm,"write_ios_test") as save_ios, \
                 patch.object(sm,"write_xhttp_test") as save_xhttp:
                sm.web_reset_test_results(server.state,server)
        self.assertEqual(ios["profiles"][0]["id"],"ios-uuid")
        self.assertEqual(xhttp["client_id"],"xhttp-uuid")
        self.assertEqual(ios["profiles"][0]["result"],"not-tested")
        self.assertEqual(ios["profiles"][0]["note"],"")
        self.assertEqual(ios["profiles"][0]["traffic_baseline"],{"up":120,"down":880})
        self.assertEqual(xhttp["result"],"not-tested")
        self.assertEqual(xhttp["note"],"")
        self.assertEqual(xhttp["traffic_baseline"],{"up":300,"down":1700})
        self.assertIsNone(server.device_result)
        self.assertFalse(result_path.exists())
        self.assertFalse(reports_path.exists())
        save_ios.assert_called_once_with(ios);save_xhttp.assert_called_once_with(xhttp)

    def test_dashboard_reset_traffic_baseline_never_goes_negative(self):
        self.assertEqual(sm.traffic_since_baseline(100,50,{"up":60,"down":40}),(40,10))
        self.assertEqual(sm.traffic_since_baseline(5,2,{"up":60,"down":40}),(0,0))

    def test_dashboard_records_ios_profile_result_without_touching_uuid(self):
        server=self.server();token=sm.web_session_token(server.state);cookie="sermake_web="+token
        session={"schema":1,"phase":"active","profiles":[{"key":"safe-1280","id":"a","result":"not-tested"}]}
        with patch.object(sm,"read_ios_test",return_value=session),patch.object(sm,"write_ios_test") as save:
            code,_,_=self.exchange(server,"POST","/api/ios-result",
                                   origin="https://panel.example.com",cookie=cookie,
                                   csrf=sm.web_csrf(server.state,token),
                                   body={"key":"safe-1280","result":"works","note":""})
        self.assertEqual(code,200);self.assertEqual(session["profiles"][0]["id"],"a")
        self.assertEqual(session["profiles"][0]["result"],"works");save.assert_called_once_with(session)

    def test_qr_refuses_arbitrary_unmanaged_value(self):
        with self.assertRaisesRegex(sm.Failure,"متعلق به پروفایل فعال"):
            sm.web_qr_png(self.dashboard_state(),"vless://attacker.example")

    def test_qr_accepts_only_current_managed_uri_and_stays_local(self):
        s=self.dashboard_state();uri=sm.client_uri(s)
        png=SimpleNamespace(returncode=0,stdout=b"\x89PNG\r\n\x1a\nlocal",stderr=b"")
        with patch.object(sm,"read_ios_test",return_value=None),patch.object(sm,"read_xhttp_test",return_value=None), \
             patch.object(sm.shutil,"which",return_value="/usr/bin/qrencode"), \
             patch.object(sm.subprocess,"run",return_value=png) as execute:
            self.assertTrue(sm.web_qr_png(s,uri).startswith(b"\x89PNG"))
        command=execute.call_args.args[0]
        self.assertEqual(command[0],"qrencode");self.assertNotIn(uri,command);self.assertEqual(execute.call_args.kwargs["input"],uri.encode())
        self.assertNotIn("curl",command)


    def test_ios_profile_matrix_is_safe_standard_ws(self):
        from urllib.parse import urlsplit,parse_qs
        s=state();self.assertEqual(len(sm.IOS_TEST_PROFILES),4)
        for p in sm.IOS_TEST_PROFILES:
            q=parse_qs(urlsplit(sm.ios_profile_uri(s,p,str(sm.uuid.uuid4()))).query)
            self.assertEqual(q["security"],["tls"]);self.assertEqual(q["type"],["ws"]);self.assertEqual(q["path"],[s["ws_path"]])
            self.assertNotIn("mtu",q);self.assertNotIn("allowInsecure",q);self.assertNotIn("ed",q);self.assertNotIn("mux",q)


    def test_ios_managed_inbound_accepts_renamed_owned_inbound(self):
        s=state()
        row={"id":9,"port":sm.INBOUND_PORT,"remark":"renamed-by-user","protocol":"vless","enable":True,
             "settings":json.dumps({"clients":[{"id":s["client_uuid"],"enable":True}]}),
             "streamSettings":json.dumps({"network":"ws","security":"tls",
                                          "wsSettings":{"path":s["ws_path"]}})}
        self.assertIs(sm.ios_managed_inbound(s,[row]),row)
        row["streamSettings"]=json.dumps({"network":"ws","wsSettings":{"path":"/wrong"}})
        with self.assertRaises(sm.Failure): sm.ios_managed_inbound(s,[row])



    def test_ios_resume_completes_existing_or_partial_transaction(self):
        s=state();session={"phase":"preparing","profiles":[{"id":"a"},{"id":"b"}]}
        with patch.object(sm,"ios_test_presence",return_value=2),patch.object(sm,"verify_origin"),patch.object(sm,"verify_ios_profiles"),patch.object(sm,"write_ios_test") as save,patch.object(sm,"ios_xui_update") as update:
            self.assertEqual(sm.resume_ios_test(s,session)["phase"],"active");update.assert_not_called();save.assert_called_once()
        session["phase"]="preparing"
        with patch.object(sm,"ios_test_presence",return_value=1),patch.object(sm,"verify_origin"),patch.object(sm,"verify_ios_profiles"),patch.object(sm,"write_ios_test"),patch.object(sm,"ios_xui_update") as update:
            sm.resume_ios_test(s,session);self.assertEqual([x.args[2] if len(x.args)>2 else False for x in update.call_args_list],[True,False])



    def test_ios_profile_verification_uses_each_temporary_uuid(self):
        s=state();session={"profiles":[{"id":"11111111-1111-4111-8111-111111111111"},
                                      {"id":"22222222-2222-4222-8222-222222222222"}]}
        seen=[]
        with patch.object(sm,"ios_test_presence",return_value=2),patch.object(sm,"edge_test",side_effect=lambda state,host,data=False:seen.append((state["client_uuid"],host,data))),patch.object(sm,"write_ios_test"):
            sm.verify_ios_profiles(s,session)
        self.assertEqual([x[0] for x in seen],[p["id"] for p in session["profiles"]])
        self.assertTrue(all(x[1:]==(s["proxy"],True) for x in seen))
        self.assertTrue(all(p["server_verified"] for p in session["profiles"]))



    def test_ios_clients_use_dedicated_xui_client_endpoints(self):
        s=state();client_id="33333333-3333-4333-8333-333333333333"
        session={"profiles":[{"id":client_id,"email":"sermake-ios-safe-1280-abc123"}]}
        row={"id":9,"port":sm.INBOUND_PORT,"protocol":"vless","enable":True,
             "settings":json.dumps({"clients":[{"id":s["client_uuid"],"email":"main","enable":True}]}),
             "streamSettings":json.dumps({"network":"ws","wsSettings":{"path":s["ws_path"]}})}
        calls=[]
        def call(path,method="GET",data=None,csrf=None):
            calls.append((path,method,data))
            if path.endswith("/inbounds/list"): return [row]
        with patch.object(sm,"xui_session",return_value=(call,"csrf")),patch.object(sm,"verify_origin"),patch.object(sm,"compose"):
            sm.ios_xui_update(s,session)
        add=next(x for x in calls if x[0].endswith("/clients/add"))
        self.assertEqual(add[2]["inboundIds"],[9])
        self.assertEqual(add[2]["client"]["id"],client_id)
        calls.clear()
        row["settings"]=json.dumps({"clients":[{"id":s["client_uuid"],"enable":True},
                                                {"id":client_id,"email":session["profiles"][0]["email"],"enable":True}]})
        with patch.object(sm,"xui_session",return_value=(call,"csrf")),patch.object(sm,"verify_origin"),patch.object(sm,"compose"):
            sm.ios_xui_update(s,session,True)
        self.assertTrue(any(x[0].endswith("/clients/del/sermake-ios-safe-1280-abc123") for x in calls))



    def test_ios_verification_repairs_missing_clients_before_probe(self):
        s=state();session={"profiles":[{"id":"44444444-4444-4444-8444-444444444444"}]}
        presence=iter([0,1]);events=[]
        with patch.object(sm,"ios_test_presence",side_effect=lambda *a:next(presence)),patch.object(sm,"ios_xui_update",side_effect=lambda *a:events.append("repair")),patch.object(sm,"edge_test",side_effect=lambda *a,**k:events.append("probe")),patch.object(sm,"write_ios_test"):
            sm.verify_ios_profiles(s,session)
        self.assertEqual(events,["repair","probe"])



    def test_updater_uses_cache_busting_query_and_header(self):
        import inspect
        source=inspect.getsource(sm.update_program)
        self.assertIn("cache_bust",source)
        self.assertIn("Cache-Control",source)
        self.assertIn("urllib.parse.urlencode",source)


if __name__ == "__main__":
    unittest.main(verbosity=2)

class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.zone_id = 'a'*32
        self.account_id = 'b'*32
        self.groups = [{'id':c*32,'name':name,'scopes':['com.cloudflare.api.account.zone'],'is_selectable':True}
                       for c,name in [('c','Zone Read'),('d','DNS Write'),('e','Zone Settings Write')]]

    def test_oauth_pkce_url(self):
        from urllib.parse import urlsplit, parse_qs
        import hashlib, base64
        state = 's'*43; verifier = 'v'*86
        parts = urlsplit(sm.oauth_authorize_url(state, verifier)); q=parse_qs(parts.query)
        self.assertEqual(parts.netloc,'dash.cloudflare.com')
        self.assertEqual(q['redirect_uri'],['https://sermake-auth.pages.dev/callback'])
        self.assertEqual(q['code_challenge_method'],['S256'])
        self.assertEqual(q['code_challenge'],[base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')])
        self.assertNotIn(verifier,parts.query)
        self.assertEqual(set(q['scope'][0].split()),{'account-api-tokens.write','zone.read','dns.write','zone-settings.write','user-details.read'})

    def test_policy_exact_zone_only(self):
        policy=sm.oauth_zone_policy(self.groups,self.zone_id)
        self.assertEqual(policy['resources'],{'com.cloudflare.api.account.zone.'+self.zone_id:'*'})
        self.assertEqual(policy['permission_groups'],[{'id':g['id']} for g in self.groups])
        self.assertTrue(sm.oauth_policy_matches([policy],policy))
        bad={**policy,'resources':{'com.cloudflare.api.account.'+self.account_id:'*'}}
        self.assertFalse(sm.oauth_policy_matches([bad],policy))
        self.assertFalse(sm.oauth_policy_matches([policy,policy],policy))
        self.groups[0]['is_selectable']=False
        with self.assertRaises(sm.Failure): sm.oauth_zone_policy(self.groups,self.zone_id)

    def test_persistent_token_has_exact_policy(self):
        zone='example.com'; endpoint=f'/accounts/{self.account_id}/tokens'; policy=sm.oauth_zone_policy(self.groups,self.zone_id)
        zone_row={'name':zone,'status':'active','id':self.zone_id,'account':{'id':self.account_id}}
        calls=[]
        def cf(token,path,method='GET',body=None):
            calls.append((token,path,method,body))
            if path.startswith('/zones?'):return [zone_row]
            if path==endpoint+'/permission_groups':return self.groups
            if path=='/user':return {'email':'owner@example.com'}
            if path==endpoint and method=='POST':return {'value':'scoped-token','id':'f'*32,'policies':[policy]}
            if path.startswith('/zones/'):return []
            self.fail(path)
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/'secrets'
            with patch.object(sm,'TOKEN_DIR',folder),patch.object(sm,'TOKEN_FILE',folder/'cloudflare.json'),patch.object(sm,'cf',side_effect=cf),patch.object(sm,'resolve_cloudflare_zone',return_value=self.zone_id):
                self.assertEqual(sm.oauth_create_zone_token('temporary-oauth',zone),("scoped-token",self.zone_id))
                self.assertEqual(sm.token_cache()[zone]['dns'],'scoped-token')
                self.assertEqual(sm.token_cache()[zone]['email'],'owner@example.com')
                self.assertNotIn('temporary-oauth',(folder/'cloudflare.json').read_text())
                payload=next(c[3] for c in calls if c[2]=='POST')
                self.assertEqual(payload['policies'],[policy])

    def test_oauth_rejects_broader_token_policy_and_revokes(self):
        zone='example.com'; endpoint=f'/accounts/{self.account_id}/tokens'; policy=sm.oauth_zone_policy(self.groups,self.zone_id)
        zone_row={'name':zone,'status':'active','id':self.zone_id,'account':{'id':self.account_id}}
        calls=[]
        def cf(token,path,method='GET',body=None):
            calls.append((path,method))
            if path.startswith('/zones?'):return [zone_row]
            if path==endpoint+'/permission_groups':return self.groups
            if path=='/user':return {}
            if path==endpoint and method=='POST':return {'value':'scoped-token','id':'f'*32,'policies':[{**policy,'resources':{'com.cloudflare.api.account.*':'*'}}]}
            if path==endpoint+'/'+'f'*32 and method=='DELETE':return {}
            self.fail(path)
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/'secrets'
            with patch.object(sm,'TOKEN_DIR',folder),patch.object(sm,'TOKEN_FILE',folder/'cloudflare.json'),patch.object(sm,'cf',side_effect=cf):
                with self.assertRaisesRegex(sm.Failure,'revoked'):sm.oauth_create_zone_token('temporary-oauth',zone)
                self.assertFalse((folder/'cloudflare.json').exists())
        self.assertIn((endpoint+'/'+'f'*32,'DELETE'),calls)


class OriginMobileTests(unittest.TestCase):
    ranges = {"ipv4_cidrs": ["173.245.48.0/20"], "ipv6_cidrs": ["2606:4700::/32"]}

    def test_dns_legacy_records_migrate_both_hosts_without_adoption(self):
        s = state()
        rows = {name: {"id": str(i), "type": "A", "name": name, "content": s["public_ip"],
                       "ttl": 300, "proxied": False} for i, name in enumerate((s["panel"], s["proxy"]), 1)}
        s["owned_dns"] = [{"zone": s["zone"], "zone_id": "zone", "id": "1", "record": dict(rows[s["panel"]])}]
        writes = []
        def cf(token, path, method="GET", body=None):
            row = next(r for r in rows.values() if path.endswith("/" + r["id"]))
            if method == "PATCH":
                writes.append((row["name"], body))
                row.update(body)
            return dict(row)
        with patch.object(sm, "dns_records", side_effect=lambda s,t,z,n:[dict(rows[n])]), \
             patch.object(sm, "cf", side_effect=cf), patch.object(sm, "save_state"):
            sm.create_dns_records(s,s,"fake","zone")
            self.assertEqual(len(writes), 2)
            self.assertTrue(all(body == {"proxied":True,"ttl":1} for _, body in writes))
            self.assertEqual(len(s["owned_dns"]), 1)
            self.assertTrue(s["owned_dns"][0]["record"]["proxied"])
            sm.create_dns_records(s,s,"fake","zone")
            self.assertEqual(len(writes), 2)

    def test_new_dns_never_creates_dns_only_even_on_legacy_state(self):
        s = state()
        with patch.object(sm, "dns_records", return_value=[]):
            self.assertTrue(all(r["proxied"] is True for r in sm.dns_plan(s,"fake","zone")))

    def test_cf_ranges_require_both_global_families(self):
        self.assertEqual(sm.cf_networks(self.ranges), self.ranges)
        for bad in ({}, {"ipv4_cidrs": ["0.0.0.0/0"], "ipv6_cidrs": ["2606:4700::/32"]},
                    {"ipv4_cidrs": ["10.0.0.0/8"], "ipv6_cidrs": ["2606:4700::/32"]},
                    {"ipv4_cidrs": ["173.245.48.0/20"], "ipv6_cidrs": []}):
            with self.assertRaises((sm.Failure,ValueError)):
                sm.cf_networks(bad)

    def test_origin_guard_scopes_web_ports_before_dnat(self):
        with patch.object(sm,"origin_chain_owned",return_value=False), patch.object(sm,"ok",return_value=False):
            body=sm.origin_rules("iptables",self.ranges["ipv4_cidrs"])
        self.assertIn("*mangle",body)
        self.assertIn("-I PREROUTING 1 ! -i lo -p tcp -m multiport --dports 80,443",body)
        self.assertIn("--dst-type LOCAL",body)
        self.assertIn("-s 173.245.48.0/20",body)
        self.assertTrue(body.strip().endswith("-j DROP\nCOMMIT"))
        self.assertNotIn("-F PREROUTING",body)
        self.assertNotIn("--dports 22",body)

    def test_origin_guard_refresh_prevalidates_both_families(self):
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"ranges.json"; calls=[]
            def run(*a,**kw):
                if a[0].endswith("-restore"):
                    calls.append((a[0],"--test" in a,"--noflush" in a))
                return ""
            with patch.object(sm,"security_lock",return_value=nullcontext()), patch.object(sm,"origin_ranges_file",return_value=path), \
                 patch.object(sm,"request",return_value={"success":True,"result":self.ranges}), patch.object(sm.shutil,"which",return_value="/bin/tool"), \
                 patch.object(sm,"origin_rules",return_value="*mangle\nCOMMIT\n"), patch.object(sm,"ok",return_value=True), patch.object(sm,"run",side_effect=run):
                sm.origin_guard_apply(refresh=True)
            self.assertEqual(calls,[("iptables-restore",True,True),("ip6tables-restore",True,True),("iptables-restore",False,True),("ip6tables-restore",False,True)])
            self.assertEqual(json.loads(path.read_text()),self.ranges)

    def test_edge_resolution_never_uses_origin(self):
        def answer(ip): return (2,1,6,"",(ip,443))
        with patch.object(sm.socket,"getaddrinfo",return_value=[answer("173.245.48.10")]):
            self.assertEqual(str(sm.edge_addresses("node.example.com",self.ranges)[0]),"173.245.48.10")
        with patch.object(sm.socket,"getaddrinfo",return_value=[answer("173.245.48.10"),answer("203.0.113.8")]):
            with self.assertRaisesRegex(sm.Failure,"no direct connection attempted"):
                sm.edge_addresses("node.example.com",self.ranges)

    def test_vless_data_probe_checks_authenticated_http_response(self):
        import io
        s=state(); sent=[]
        class Socket:
            def sendall(self,frame): sent.append(frame)
        response=b"\x00\x00HTTP/1.1 200 OK\r\n"
        sock=Socket()
        self.assertEqual(sm.probe_vless_data(sock,io.BytesIO(bytes([0x82,len(response)])+response),s["client_uuid"]),"HTTP/1.1 200 OK")
        frame=sent[0];mask=frame[2:6];decoded=bytes(x^mask[i%4] for i,x in enumerate(frame[6:]))
        self.assertEqual(decoded[1:17],sm.uuid.UUID(s["client_uuid"]).bytes)
        self.assertIn(b"example.com",decoded)
        self.assertIn(b"GET / HTTP/1.1",decoded)

    def test_mobile_uri_remains_standard_tls_ws(self):
        from urllib.parse import urlsplit, parse_qs
        s=state(); u=urlsplit(sm.client_uri(s)); q=parse_qs(u.query)
        self.assertEqual(u.hostname,s["proxy"])
        self.assertEqual(q["security"],["tls"])
        self.assertEqual(q["type"],["ws"])
        self.assertEqual(q["alpn"],["http/1.1"])
        self.assertNotIn("allowInsecure",q)
        self.assertNotIn("flow",q)
        self.assertEqual(q["path"],[s["ws_path"]])

    def test_xhttp_route_and_uri_keep_origin_private(self):
        s=state();session={"path":"/sermake-xhttp-"+"a"*12+"/","port":10001,
                           "client_id":"11111111-1111-1111-1111-111111111111"}
        config=sm.xhttp_proxy_config(s,session)
        self.assertIn("grpc_pass grpcs://xui:10001;",config)
        self.assertNotIn("proxy_http_version 1.1",config)
        self.assertNotIn(s["public_ip"],config)
        ios_uri=sm.xhttp_test_uri(s,session,"ios-h2")
        android_uri=sm.xhttp_test_uri(s,session,"android-h3")
        stream_uri=sm.xhttp_test_uri(s,session,"stream-h2")
        self.assertIn("type=xhttp",ios_uri)
        self.assertIn("mode=packet-up",ios_uri)
        self.assertIn("alpn=h2",ios_uri)
        self.assertIn("alpn=h3",android_uri)
        self.assertIn("mode=stream-up",stream_uri)
        self.assertNotIn(s["public_ip"],ios_uri+android_uri+stream_uri)

    def test_xhttp_persisted_uuid_and_transport_are_verified(self):
        s=state();session={"path":"/sermake-xhttp-"+"a"*12+"/","port":10001,
                           "client_id":"11111111-1111-4111-8111-111111111111",
                           "email":"sermake-xhttp-aaaaaaaaaaaa"}
        row={"enable":True,"protocol":"vless","port":10001,
             "settings":json.dumps({"clients":[{"id":session["client_id"],
                                                "email":session["email"],
                                                "enable":True,"expiryTime":0}]}),
             "streamSettings":json.dumps({"network":"xhttp","security":"tls",
                 "tlsSettings":{"alpn":["h2"]},
                 "xhttpSettings":{"path":session["path"]}})}
        sm.validate_xhttp_inbound(s,session,row)
        self.assertTrue(session["client_verified"])
        bad=dict(row);bad["settings"]=json.dumps({"clients":[]})
        with self.assertRaises(sm.Failure):
            sm.validate_xhttp_inbound(s,dict(session),bad)

    def test_xhttp_edge_status_explains_protocol_http_400(self):
        label=sm.xhttp_edge_status({"edge_status":"400","edge_reachable":True})
        self.assertIn("reached",label)
        self.assertIn("HTTP 400",label)
        self.assertNotIn("Not verified",label)

    def test_xhttp_authenticated_probe_requires_uuid_traffic(self):
        s=state();session={"path":"/sermake-xhttp-"+"a"*12+"/","port":10001,
                           "client_id":"11111111-1111-4111-8111-111111111111",
                           "email":"sermake-xhttp-aaaaaaaaaaaa"}
        def compose(*args,**kwargs):
            if args[:3]==("ps","-q","xui"): return "a"*64
            if args[:3]==("exec","-T","xui"): return "/app/bin/xray-linux-amd64"
            raise AssertionError(args)
        def run(*args,**kwargs):
            if args[:3]==("docker","inspect","-f"): return "172.18.0.2"
            if args and args[0]=="curl": return "204"
            raise AssertionError(args)
        with patch.object(sm,"compose",side_effect=compose),patch.object(sm,"run",side_effect=run), \
             patch.object(sm,"xhttp_stats",side_effect=[(0,0),(1,1)]), \
             patch.object(sm.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=b"",stderr=b"")), \
             patch.object(sm.time,"sleep"):
            sm.verify_xhttp_authenticated(s,session)
        self.assertTrue(session["synthetic_verified"])

    def test_dns_audit_proxies_only_stale_sermake_hostname(self):
        s=state();domain={"zone":"example.com"}
        rows=[{"id":"old","type":"A","name":"panel-deadbeef.example.com",
               "content":s["public_ip"],"proxied":False},
              {"id":"mail","type":"A","name":"mail.example.com",
               "content":s["public_ip"],"proxied":False}]
        writes=[]
        def cf(token,path,method="GET",body=None):
            if method=="PATCH":
                writes.append((path,body));return {"proxied":True}
            return rows
        with patch.object(sm,"cf",side_effect=cf):
            sm.audit_origin_dns(s,domain,"token","zone")
        self.assertEqual(len(writes),1)
        self.assertTrue(writes[0][0].endswith("/old"))
        self.assertEqual(writes[0][1],{"proxied":True})

    def test_iphone_probe_config_is_cloudflare_streaming_route(self):
        s=state(); path="/sermake-ios-"+"a"*24+"/"
        config=sm.iphone_probe_config(s,path)
        self.assertIn("location = "+path,config)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;",config)
        self.assertIn("proxy_buffering off;",config)
        self.assertIn("proxy_pass http://unix:/data/.sermake-iphone-probe.sock:/probe;",config)
        self.assertTrue(issubclass(sm.IPhoneProbeServer, sm.socketserver.ThreadingMixIn))
        self.assertTrue(sm.IPhoneProbeServer.daemon_threads)
        self.assertTrue(sm.managed_iphone_probe_config(s,config))
        self.assertFalse(sm.managed_iphone_probe_config(s,config+"\ncustom;"))
        self.assertFalse(sm.managed_iphone_probe_config(s,sm.upstream_tls_config(s,sm.INBOUND_PORT)))
        with self.assertRaises(sm.Failure):
            sm.iphone_probe_config(s,"/unsafe/")

    def test_mobile_proxy_upgrades_without_disabling_tls(self):
        s=state(); row={"id":1,"domain_names":[s["proxy"]],"forward_host":"xui","forward_port":sm.INBOUND_PORT,
                        "forward_scheme":"https","allow_websocket_upgrade":True,"enabled":True,
                        "advanced_config":sm.upstream_tls_config(s,sm.INBOUND_PORT,mobile=False)}
        writes=[]
        def npm(path,token,method="GET",data=None):
            if path=="/nginx/proxy-hosts": return [row]
            if method=="PUT": writes.append(dict(data));row.update(data)
            return row
        with patch.object(sm,"npm_auth",return_value="fake"),patch.object(sm,"npm_call",side_effect=npm), \
             patch.object(sm,"compose"),patch.object(sm,"verify_origin"):
            sm.mobile_proxy_upgrade(s);sm.mobile_proxy_upgrade(s)
        self.assertEqual(len(writes),1)
        self.assertIn("proxy_ssl_verify on;",row["advanced_config"])
        self.assertIn("proxy_read_timeout 86400s;",row["advanced_config"])
        self.assertIn("proxy_connect_timeout 30s;",row["advanced_config"])
        self.assertIn("proxy_cache off;",row["advanced_config"])
        self.assertIn("proxy_buffering off;",row["advanced_config"])

    def test_mobile_proxy_upgrades_legacy_mobile_config(self):
        s=state(); row={"id":1,"domain_names":[s["proxy"]],"forward_host":"xui","forward_port":sm.INBOUND_PORT,
                        "forward_scheme":"https","allow_websocket_upgrade":True,"enabled":True,
                        "advanced_config":sm.legacy_mobile_upstream_tls_config(s)}
        writes=[]
        def npm(path,token,method="GET",data=None):
            if path=="/nginx/proxy-hosts": return [row]
            if method=="PUT": writes.append(dict(data));row.update(data)
            return row
        with patch.object(sm,"npm_auth",return_value="fake"),patch.object(sm,"npm_call",side_effect=npm), \
             patch.object(sm,"compose"),patch.object(sm,"verify_origin"):
            sm.mobile_proxy_upgrade(s)
        self.assertEqual(len(writes),1)
        self.assertIn("proxy_read_timeout 86400s;",row["advanced_config"])

    def test_mobile_proxy_preserves_exact_active_xhttp_route(self):
        s=state();session={"schema":2,"phase":"active","path":"/sermake-xhttp-"+"a"*12+"/",
                           "port":10001,"client_id":"11111111-1111-4111-8111-111111111111"}
        managed=sm.xhttp_proxy_config(s,session)
        row={"id":1,"domain_names":[s["proxy"]],"forward_host":"xui",
             "forward_port":sm.INBOUND_PORT,"forward_scheme":"https",
             "allow_websocket_upgrade":True,"enabled":True,"advanced_config":managed}
        writes=[]
        def npm(path,token,method="GET",data=None):
            if path=="/nginx/proxy-hosts": return [row]
            if method=="PUT": writes.append(dict(data));row.update(data)
            return row
        with patch.object(sm,"read_xhttp_test",return_value=session), \
             patch.object(sm,"npm_auth",return_value="fake"),patch.object(sm,"npm_call",side_effect=npm), \
             patch.object(sm,"compose"),patch.object(sm,"verify_origin"):
            sm.mobile_proxy_upgrade(s)
        self.assertEqual(writes,[])
        self.assertEqual(row["advanced_config"],managed)

    def test_mobile_proxy_recognizes_live_xhttp_route_without_matching_state(self):
        s=state();s["proxy"]="node-542038fe.joojooz.dpdns.org"
        live={"path":"/sermake-xhttp-9dab64088cf9/","port":10002}
        managed=sm.xhttp_proxy_config(s,live)
        self.assertEqual(__import__("hashlib").sha256(managed.encode()).hexdigest(),
                         "c395beac375b82155c81526c97c4ca6354209e856560cd120cd695bb7800f312")
        self.assertTrue(sm.managed_xhttp_proxy_config(s,managed))
        self.assertFalse(sm.managed_xhttp_proxy_config(s,managed+"\ncustom;"))
        stale={"schema":2,"phase":"active","path":"/sermake-xhttp-"+"b"*12+"/",
               "port":10003,"client_id":"11111111-1111-4111-8111-111111111111"}
        row={"id":1,"domain_names":[s["proxy"]],"forward_host":"xui",
             "forward_port":sm.INBOUND_PORT,"forward_scheme":"https",
             "allow_websocket_upgrade":True,"enabled":True,"advanced_config":managed}
        writes=[]
        def npm(path,token,method="GET",data=None):
            if path=="/nginx/proxy-hosts": return [row]
            if method=="PUT": writes.append(dict(data));row.update(data)
            return row
        with patch.object(sm,"read_xhttp_test",return_value=stale), \
             patch.object(sm,"npm_auth",return_value="fake"),patch.object(sm,"npm_call",side_effect=npm), \
             patch.object(sm,"compose"),patch.object(sm,"verify_origin"):
            sm.mobile_proxy_upgrade(s)
        self.assertEqual(writes,[])

    def test_bootstrap_uses_per_run_cache_buster(self):
        launcher=Path(__file__).with_name("install.sh").read_text()
        self.assertIn('cache_key="${release}-$(date +%s%N)-$$"',launcher)
        self.assertIn('servermaker.py?v=$cache_key',launcher)
        self.assertIn('servermaker.sha256?v=$cache_key',launcher)

    def test_mobile_proxy_still_rejects_unrelated_custom_config_with_xhttp_state(self):
        s=state();session={"schema":2,"phase":"active","path":"/sermake-xhttp-"+"a"*12+"/",
                           "port":10001,"client_id":"11111111-1111-4111-8111-111111111111"}
        row={"id":1,"domain_names":[s["proxy"]],"forward_host":"xui",
             "forward_port":sm.INBOUND_PORT,"forward_scheme":"https",
             "allow_websocket_upgrade":True,"enabled":True,"advanced_config":"custom;"}
        with patch.object(sm,"read_xhttp_test",return_value=session), \
             patch.object(sm,"npm_auth",return_value="fake"), \
             patch.object(sm,"npm_call",return_value=[row]):
            with self.assertRaisesRegex(sm.Failure,"Custom client proxy"):
                sm.mobile_proxy_upgrade(s)

    def test_ios_results_reset_after_transport_change(self):
        session={"schema":1,"phase":"active","profiles":[
            {"key":"safe-1280","id":"11111111-1111-1111-1111-111111111111",
             "email":"sermake-ios-safe-1280","result":"unstable","note":"old",
             "server_verified":True}]}
        with patch.object(sm,"read_ios_test",return_value=session), \
             patch.object(sm,"write_ios_test") as write:
            sm.reset_ios_results_after_transport_change()
        profile=session["profiles"][0]
        self.assertEqual(profile["result"],"not-tested")
        self.assertEqual(profile["note"],"")
        self.assertFalse(profile["server_verified"])
        write.assert_called_once_with(session)

    def test_mobile_xray_preserves_client_and_path(self):
        s=state(); row={"id":9,"port":sm.INBOUND_PORT,"remark":"renamed-by-user","protocol":"vless","enable":True,
                        "settings":json.dumps({"decryption":"none","clients":[{"id":s["client_uuid"],"enable":True,"flow":""}]}),
                        "streamSettings":json.dumps({"network":"ws","security":"tls","tlsSettings":{"alpn":["http/1.1"]},
                                                     "wsSettings":{"path":s["ws_path"],"headers":{}}}),"sniffing":"{}"}
        original=row["settings"]; writes=[]
        def call(path,method="GET",data=None,csrf=None):
            if path.endswith("/inbounds/list"): return [row]
            if "/inbounds/update/" in path: writes.append(data);row.update(data)
        with patch.object(sm,"xui_session",return_value=(call,"fake")),patch.object(sm,"verify_origin"),patch.object(sm,"compose"):
            sm.mobile_xray_upgrade(s);sm.mobile_xray_upgrade(s)
        self.assertEqual(len(writes),1)
        self.assertEqual(row["settings"],original)
        stream=json.loads(row["streamSettings"])
        self.assertEqual(stream["wsSettings"]["heartbeatPeriod"],30)
        self.assertEqual(stream["wsSettings"]["path"],s["ws_path"])
        self.assertEqual(stream["security"],"tls")
        self.assertEqual(row["remark"],"renamed-by-user")

    def test_cloudflare_websocket_toggle_only_when_needed(self):
        state={"value":"off","editable":True}; writes=[]
        def cf(token,path,method="GET",body=None):
            if method=="PATCH": writes.append(body);state.update(body)
            return dict(state)
        with patch.object(sm,"cf",side_effect=cf):
            sm.ensure_cloudflare_websockets("fake","zone");sm.ensure_cloudflare_websockets("fake","zone")
        self.assertEqual(writes,[{"value":"on"}])

    def test_cloudflare_xhttp_enables_h2_h3_grpc_and_origin_h2(self):
        values={"http2":"off","http3":"off","grpc":"off","origin_max_http_version":"1"}
        writes=[]
        def cf(token,path,method="GET",body=None):
            name=path.rsplit("/",1)[-1]
            if method=="PATCH":
                writes.append((name,body["value"]));values[name]=body["value"]
            return {"value":values[name],"editable":True}
        with patch.object(sm,"cf",side_effect=cf):
            result=sm.ensure_cloudflare_xhttp("fake","zone")
        self.assertEqual(writes,[("http2","on"),("http3","on"),("grpc","on"),
                                 ("origin_max_http_version",2)])
        self.assertTrue(result["grpc_api"])

    def test_cloudflare_xhttp_tolerates_undefined_grpc_zone_setting(self):
        values={"http2":"on","http3":"on","origin_max_http_version":2}
        def cf(token,path,method="GET",body=None):
            name=path.rsplit("/",1)[-1]
            if name=="grpc":
                raise sm.Failure("GET settings/grpc: HTTP 400",
                                 detail="Undefined zone setting: grpc",http_status=400)
            return {"value":values[name],"editable":True}
        with patch.object(sm,"cf",side_effect=cf),patch.object(sm,"note"):
            result=sm.ensure_cloudflare_xhttp("fake","zone")
        self.assertFalse(result["grpc_api"])

    def test_cloudflare_xhttp_does_not_hide_grpc_permission_error(self):
        def cf(token,path,method="GET",body=None):
            name=path.rsplit("/",1)[-1]
            if name=="grpc":
                raise sm.Failure("GET settings/grpc: HTTP 403",
                                 detail="Permission denied",http_status=403)
            return {"value":"on","editable":True}
        with patch.object(sm,"cf",side_effect=cf):
            with self.assertRaises(sm.Failure):
                sm.ensure_cloudflare_xhttp("fake","zone")


if __name__ == "__main__":
    unittest.main()
