"""Standalone fleet selection, containment and recovery invariants."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
import urllib.parse

import fleet_install as install
import fleet_panels as fp
import fleet_runtime as rt
import panel_quality as q
import pairing as p
import servermaker as sm


def result(*bad, mbps=10, udp=True, verified=True, delay=100):
    sites = {site: [dict(ok=site not in bad, status=200 if site not in bad else 429,
                        ttfb=delay, ms=delay) for _ in range(2)] for site in q.SITES}
    return dict(checked=1, verified=verified, sites=sites, udp=udp, download=dict(ok=True, mbps=mbps))


def example(i):
    return dict(id="panel" + str(i), name="test" + str(i) + ".example.org",
                web=32400 + i*2, vpn=32401 + i*2, mode="direct", owner="owner" + str(i),
                plan=dict(default="direct", exceptions={}))


class QualityTests(unittest.TestCase):
    def test_platforms_take_priority_over_speed(self):
        tests = dict(direct=result("Instagram", mbps=1000), warp=result(mbps=4))
        self.assertEqual(q.choose("auto", tests), dict(default="warp", exceptions={}))
        self.assertEqual(q.choose("direct", tests), dict(default="direct", exceptions={}))

    def test_per_site_exceptions_require_two_valid_pages(self):
        tests = dict(direct=result("Instagram"), warp=result("Google", "X"))
        self.assertEqual(q.choose("auto", tests), dict(default="direct", exceptions={"Instagram": "warp"}))
        tests["warp"]["sites"]["Instagram"].pop()
        self.assertEqual(q.choose("auto", tests)["exceptions"], {})

    def test_fixed_warp_never_falls_back(self):
        for warp in (None, result(verified=False), result(udp=False), result(*q.SITES)):
            tests = dict(direct=result("Instagram"), warp=warp)
            with self.assertRaises(p.PairError):
                q.choose("warp", tests)
            self.assertEqual(q.choose("auto", tests), dict(default="direct", exceptions={}))

    def test_no_candidate_is_an_error(self):
        with self.assertRaises(p.PairError):
            q.choose("auto", {"direct": result(verified=False)})

    def test_complete_download_beats_partial_then_speed_then_latency(self):
        reports = dict(direct=result(mbps=2), warp=result(mbps=1))
        self.assertEqual(q.best(reports), "direct")
        reports["direct"]["download"] = {"ok": False}
        self.assertEqual(q.best(reports), "warp")
        reports["direct"] = result(mbps=1, delay=90)
        self.assertEqual(q.best(reports), "direct")

    def test_cooldown_and_file_integrity(self):
        order = []
        def page(port, site):
            order.append(site)
            return dict(ok=site!="X", status=429 if site=="X" else 200, ttfb=1, ms=2)
        with patch.object(q, "verify_exit", return_value=True), patch("pair_route.udp_probe"), \
                patch.object(q, "test_site", side_effect=page), patch.object(q, "SIZE", 3), \
                patch.object(q, "fetch", return_value=(dict(ok=True, ms=2), urllib.parse.urlsplit(q.FILE), b"bad")):
            r = q.diagnose(1, False, cooldown={"WhatsApp"})
        self.assertEqual(order.count("X"), 1)
        self.assertNotIn("WhatsApp", order)
        self.assertEqual(order.count("Instagram"), 2)
        self.assertFalse(r["download"]["ok"])
        self.assertNotIn("mbps", r["download"])

    def test_trace_both_before_and_after(self):
        with patch.object(q, "verify_exit", side_effect=[True, False]), patch("pair_route.udp_probe"), \
                patch.object(q, "test_site", return_value=dict(ok=True, status=200)):
            self.assertFalse(q.usable(q.diagnose(1, True, download=False)))
        with patch.object(q, "verify_exit", return_value=False), patch.object(q, "test_site") as page:
            self.assertFalse(q.usable(q.diagnose(1, True)))
            page.assert_not_called()

    def test_html_redirect_and_challenge(self):
        for host, title, ok in [("www.instagram.com", "Instagram", True),
                                ("instagram.com.example.org", "Instagram", False),
                                ("instagram.com", "Just a moment", False)]:
            data = ("<html><title>" + title + "</title>instagram" + " " * 2048).encode()
            final = urllib.parse.urlsplit("https://" + host + "/accounts/login/")
            with patch.object(q, "fetch", return_value=(dict(ok=True), final, data)):
                self.assertEqual(q.test_site(1234, "Instagram")["ok"], ok)

    def test_paired_score_exchange(self):
        scores = {str(n): q.summary(result(mbps=n)) for n in (2, 4, 6, 8)}
        self.assertEqual(q.recommend(scores), "8")
        self.assertEqual(q.recommend({k: [] for k in scores}), None)
        for malformed in (["invalid"]*7, [float("nan")]*7, [10], {}):
            with self.assertRaises(p.PairError):
                q.recommend(dict(scores, **{"8": malformed}))


class FleetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.enter = patch.object(rt, "ROOT", self.base)
        self.enter.start()
        self.addCleanup(self.enter.stop)

    def test_collision_preflight(self):
        a, b = example(1), example(2)
        fp.validate([a, b])
        for bad in (dict(web=a["vpn"]), dict(id=a["id"]), dict(name=a["name"]), dict(vpn=b["web"]),
                    dict(web=65536), dict(mode="fallback"), dict(name="127.0.0.1"), dict(id="../bad")):
            with self.assertRaises(p.PairError):
                fp.validate([a, dict(b, **bad)])

    def test_unmanaged_resource_is_never_removed(self):
        obj = dict(Name="/sermake-panel-panel1-socket", Config=dict(Labels={rt.LABEL: "someone-else"}))
        data = Mock(returncode=0, stdout=json.dumps([obj]))
        with patch.object(rt, "docker", return_value=data) as docker:
            with self.assertRaises(p.PairError):
                fp.stop(example(1), network=True)
            docker.assert_called_once_with("container", "inspect", "sermake-panel-panel1-socket", optional=True)

    def test_tls_and_independent_domain(self):
        row = example(1)
        inbound = fp.inbound(row, fp.node.secret())
        self.assertEqual(row["name"], inbound["shareAddr"])
        self.assertEqual(row["vpn"], inbound["port"])
        self.assertEqual("tls", json.loads(inbound["streamSettings"])["security"])
        settings = fp.client(row, "127.0.0.1", "uuid")["streamSettings"]["tlsSettings"]
        self.assertEqual(settings, dict(serverName=row["name"], allowInsecure=False))

    def test_warp_only_and_iran_guards(self):
        plan = dict(default="warp", exceptions={})
        with self.assertRaises(p.PairError):
            fp.template(plan, [], None)
        cfg = fp.template(plan, ["1.2.3.4/32"], "internal")
        self.assertEqual(["blackhole", "vless"], [o["protocol"] for o in cfg["outbounds"]])
        rules = cfg["routing"]["rules"]
        self.assertIn("ext:sermake-domain.dat:ir", rules[1]["domain"])
        self.assertIn("1.2.3.4/32", rules[2]["ip"])
        self.assertEqual(rules[-1]["outboundTag"], "reject")
        self.assertEqual(rules[-2]["outboundTag"], "warp")

    def test_specific_rules_before_default(self):
        plan = dict(default="direct", exceptions={"Instagram": "warp"})
        rules = fp.template(plan, [], "internal")["routing"]["rules"]
        self.assertEqual([r["outboundTag"] for r in rules[-3:]], ["warp", "direct", "reject"])
        self.assertIn("domain:instagram.com", rules[-3]["domain"])
        self.assertEqual(rules[-3]["inboundTag"], ["sm-4"])

    def test_direct_test_and_panel_use_same_ipv4_bridge_policy(self):
        outbound = rt.direct(["1.2.3.4/32"])
        self.assertEqual(outbound["settings"]["targetStrategy"], "ForceIPv4")
        cfg = fp.template(example(1)["plan"], ["1.2.3.4/32"], None)
        self.assertEqual(cfg["outbounds"][1], outbound)

    def test_untrusted_domain_stops_before_acme(self):
        with patch.object(rt.cert, "provider_addresses", side_effect=p.PairError()), patch.object(rt, "docker") as cmd:
            with self.assertRaises(p.PairError):
                rt.public_certificate(self.base, "abc.example.org", "1.1.1.1", "")
            cmd.assert_not_called()

    def test_rollback_new_batch_only(self):
        existing = example(1)
        state = dict(version=1, panels=[existing], email="", ip="1.1.1.1", reports={"direct": result()})
        before = copy.deepcopy(state)
        with patch.object(rt, "public_certificate", side_effect=[True, p.PairError()]), \
                patch.object(rt, "restrictions", return_value=[]), patch.object(fp, "seed"), \
                patch.object(fp, "start"), patch.object(fp, "provision"), patch.object(fp, "verify_user"), \
                patch.object(fp, "stop") as stop:
            with self.assertRaises(p.PairError):
                install.activate(state, [example(2), example(3)])
        self.assertEqual(state, before)
        self.assertEqual([call.args[0]["id"] for call in stop.call_args_list], ["panel3", "panel2"])
        self.assertEqual(len(list(self.base.glob("failed-*"))), 2)
        self.assertEqual((self.base / "state.json").stat().st_mode & 0o077, 0)

    def test_maintenance_independent_of_warp(self):
        a, b = example(1), example(2)
        b["plan"]["default"] = "warp"
        state = dict(panels=[a,b], ip="1.1.1.1", email="")
        for row in (a,b):
            fp.folder(row).mkdir()
            (fp.folder(row)/"owner").write_text(row["owner"])
        with patch.object(rt, "warp_start", side_effect=RuntimeError()), \
                patch.object(fp, "owned", return_value={"State":{"Running":True}}), \
                patch.object(rt, "public_certificate", side_effect=[True,False]), \
                patch.object(install, "reload_panel") as reload, patch.object(fp, "verify_tls"), patch.object(fp, "adapter"):
            with self.assertRaisesRegex(p.PairError, "WARP"):
                install.reconcile(state)
            reload.assert_called_once_with(a, state["ip"])

    def test_timer_does_not_replace_another_service(self):
        path = self.base / "sermake-panels.service"
        path.write_text("external")
        with patch.object(install, "UNITS", self.base), patch.object(p, "cmd") as cmd:
            with self.assertRaises(p.PairError):
                install.timer()
            cmd.assert_not_called()
            self.assertEqual(path.read_text(), "external")

    def test_launch_fresh_role(self):
        with patch.object(sm, "country_role", return_value=("exit", "DE")), patch.object(sm, "choose", return_value="4"):
            self.assertEqual(sm.choose_role("1.1.1.1"), "panels")
        self.assertTrue({"fleet_runtime.py","fleet_install.py","fleet_panels.py","panel_quality.py"} <= set(sm.PAIR_ASSETS))

    def test_cli_commands(self):
        state = self.base / "state.json"
        with patch.object(sm, "FLEET_HOME", self.base), patch.object(sm, "main_lock"), \
                patch.object(sm.os, "geteuid", return_value=0), patch.object(sm, "check_os", return_value={}), \
                patch.object(sm, "panels_action") as action, patch.object(sm, "detect_public_ipv4", return_value="1.1.1.1"):
            for args in (["--panels"], ["--install", "--role", "panels"]):
                with patch.object(sm.sys, "argv", ["sermake"] + args):
                    sm.main()
                    action.assert_called_with({}, "1.1.1.1", status=False, sync=False)
            state.write_text("{}")
            for args in ([], ["--panels-status"], ["--panels-sync"]):
                with patch.object(sm.sys, "argv", ["sermake"] + args):
                    sm.main()
                    action.assert_called_with({}, None, status="--panels-status" in args, sync="--panels-sync" in args)
            with patch.object(sm.sys, "argv", ["sermake","--uninstall"]), self.assertRaises(sm.Failure):
                sm.main()
