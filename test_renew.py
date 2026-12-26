import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import sermake_renew as r
import renew_install as setup
import servermaker as app


class DummyDNS(r.DNS):
    def __init__(self):
        super().__init__({"zone": "f" * 32, "name": "a.example.org"}, "z" * 32)
        self.items = [{"type": "TXT", "id": "c" * 32, "name": self.owner,
                       "content": '"unrelated"', "comment": "other"}]
        self.calls = []

    def request(self, method, ident="", payload=None):
        self.calls.append(method)
        if method == "POST":
            self.items.append(dict(payload, id="a" * 32))
            return self.items[-1]
        if method == "DELETE":
            self.items = [record for record in self.items if record["id"] != ident]
        return self.items

    def wait(self, value):
        pass


class RenewalTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.h = Path(folder.name)
        p = patch.multiple(r, HOME=self.h, PENDING=self.h / "pending.json")
        p.start()
        self.addCleanup(p.stop)
        self.dns = DummyDNS()
        self.value = "z" * 43

    def test_due_before_last_third_capped_at_30_days(self):
        day = 86400
        self.assertTrue(r.need_renewal(30 * day, 90 * day))
        self.assertFalse(r.need_renewal(31 * day, 90 * day))
        self.assertTrue(r.need_renewal(20 * day, 64 * day))
        self.assertFalse(r.need_renewal(22 * day, 64 * day))
        self.assertTrue(r.need_renewal(-1, 90 * day))

    def test_success_and_failure_remove_only_created_record(self):
        for fail in (True, False):
            with self.subTest(fail=fail):
                try:
                    with self.dns.challenge(self.value):
                        self.assertEqual(len(self.dns.items), 2)
                        self.assertTrue(r.PENDING.exists())
                        if fail:
                            raise TimeoutError()
                except TimeoutError:
                    self.assertTrue(fail)
                self.assertEqual(len(self.dns.items), 1)
                self.assertEqual(self.dns.items[0]["comment"], "other")
                self.assertFalse(r.PENDING.exists())

    def test_changed_txt_never_deleted(self):
        with patch.object(r.time, "sleep"):
            with self.assertRaises(r.CheckError):
                with self.dns.challenge(self.value):
                    self.dns.items[-1]["content"] = "changed"
        self.assertNotIn("DELETE", self.dns.calls)
        self.assertTrue(r.PENDING.exists())

    def test_crash_between_create_and_id_commit(self):
        marker = "sermake-acme-" + "7"*24
        r.save(r.PENDING, dict(owner=self.dns.owner, marker=marker, value=self.value))
        self.dns.items.append(dict(type="TXT", id="b"*32, name=self.dns.owner,
                                   content=self.value, comment=marker))
        self.dns.cleanup()
        self.assertFalse(r.PENDING.exists())
        self.assertEqual([x["comment"] for x in self.dns.items], ["other"])

    def test_existing_challenge_and_delegation_abort(self):
        for typ in ("CNAME", "NS", "TXT"):
            dns = DummyDNS()
            dns.items[0].update(type=typ, content=self.value)
            with self.assertRaises(r.CheckError):
                with dns.challenge(self.value):
                    self.fail("unexpected write")
            self.assertEqual(dns.calls, ["GET"])

    def test_no_update_or_non_txt_operations(self):
        d = r.DNS({"name": "test.example.org", "zone": "8"*32}, "m"*32)
        with patch("http.client.HTTPSConnection") as transport:
            for method in ["PUT", "PATCH", "DELETE"]:
                with self.assertRaises(r.CheckError):
                    d.request(method, "../other")
            for typ, name in (("A", d.owner), ("TXT", "other.example.org")):
                with self.assertRaises(r.CheckError):
                    d.request("POST", payload=dict(type=typ, name=name))
            transport.assert_not_called()

    def test_local_resolver_only_accepts_exact_marker(self):
        dns = r.DNS({"name": "a.example.org", "zone": "1"*32}, "m"*32)
        with patch.object(Path, "is_file", return_value=True), patch.object(r.time, "sleep"), \
             patch.object(r, "cmd", side_effect=[b'"wrong"', ('"' + self.value + '"').encode()]) as dig, \
             patch("http.client.HTTPSConnection") as http:
            dns.wait(self.value)
            self.assertEqual(dig.call_count, 2)
            http.assert_not_called()

    def test_rollback_on_serving_old_certificate(self):
        cfg = {"cert": str(self.h)}
        chain = self.h / "fullchain.pem"
        chain.write_bytes(b"old")
        with patch.object(r, "local_cert", return_value="cert1"), \
             patch.object(r, "verify_install", return_value="cert2"), \
             patch.object(r, "refresh") as reload, \
             patch.object(r, "ensure_served", side_effect=[r.CheckError("test"), None]):
            with self.assertRaises(r.CheckError):
                r.activate(cfg, b"new")
        self.assertEqual(chain.read_bytes(), b"old")
        self.assertEqual(reload.call_count, 2)
        self.assertFalse((self.h / "rolling").exists())

    def test_reject_before_write(self):
        cfg = {"cert": str(self.h)}
        chain = self.h / "fullchain.pem"
        chain.write_bytes(b"old")
        with patch.object(r, "local_cert"), patch.object(r, "verify_install", side_effect=r.CheckError()), \
             patch.object(r, "refresh") as reload:
            with self.assertRaises(r.CheckError):
                r.activate(cfg, b"untrusted")
            reload.assert_not_called()
        self.assertEqual(chain.read_bytes(), b"old")

    def test_activation_success(self):
        cfg = {"cert": str(self.h)}
        chain = self.h / "fullchain.pem"
        chain.write_bytes(b"old")
        with patch.object(r, "local_cert"), patch.object(r, "verify_install", return_value="replacement"), \
             patch.object(r, "refresh"), patch.object(r, "ensure_served") as serve:
            r.activate(cfg, b"new")
            serve.assert_called_once_with(cfg, "replacement")
        self.assertEqual(chain.read_bytes(), b"new")
        self.assertEqual((self.h / "previous.pem").read_bytes(), b"old")

    def test_renewal_service_is_only_writer_to_domain_dir(self):
        folder = "/var/lib/sermake-route-lab/cert-20261226"
        services = setup.units(folder)
        self.assertIn(folder, services["sermake-renew.service"])
        self.assertNotIn(folder, services["sermake-renew-staging.service"])
        self.assertIn("LoadCredentialEncrypted=", services["sermake-renew.service"])
        for src in services.values():
            self.assertNotIn("x-ui", src)
            self.assertNotIn("/root/", src)
        with self.assertRaises(RuntimeError):
            setup.units(folder + "\nExecStart=unsafe")

    def test_ip_threshold_marks_late_renewal(self):
        cert = Mock()
        with patch.object(r, "local_cert", return_value=cert), patch.object(r, "ensure_served"), \
                patch.object(r, "live"), patch.object(r, "seconds",
                    side_effect=[86400 * 40, 48 * 3600 + 1, 86400 * 40, 48 * 3600]), \
                contextlib.redirect_stdout(io.StringIO()):
            r.audit({"role": "de"})
            with self.assertRaisesRegex(r.CheckError, "ip-renewal-under-48h"):
                r.audit({"role": "de"})

    def test_interrupted_switch_recovers_old_chain(self):
        cfg = {"cert": str(self.h)}
        (self.h / "rolling").write_bytes(b"1")
        (self.h / "previous.pem").write_bytes(b"old")
        chain = self.h / "fullchain.pem"
        chain.write_bytes(b"bad")
        with patch.object(r, "refresh") as refresh, patch.object(r, "local_cert", return_value="old"), \
                patch.object(r, "ensure_served") as served:
            r.recover(cfg)
        served.assert_called_once_with(cfg, "old")
        refresh.assert_called_once_with()
        self.assertEqual(chain.read_bytes(), b"old")
        self.assertFalse((self.h / "rolling").exists())

    def test_rotate_only_verified_credentials_when_idle(self):
        (self.h / "scope.json").write_text("{}")
        target = self.h / "dns.cred"
        target.write_bytes(b"previous")
        with patch.multiple(setup, PRIVATE=self.h, HOME=self.h), patch.object(setup.os, "geteuid", return_value=0), \
             patch.object(setup, "verify_token", side_effect=[r.CheckError("dns"), r, r]), \
             patch.object(setup, "encrypt", return_value=b"encrypted"):
            with self.assertRaises(r.CheckError):
                setup.rotate("test")
            pending = self.h / "pending-txt.json"
            pending.touch()
            with self.assertRaises(RuntimeError):
                setup.rotate("test")
            self.assertEqual(target.read_bytes(), b"previous")
            pending.unlink()
            setup.rotate("test")
        self.assertEqual(target.read_bytes(), b"encrypted")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_prepare_can_retry_failed_dependencies_without_persisting_token(self):
        state = self.h / "state.json"
        state.write_text(json.dumps(dict(role="ir", run="test", name="a.example.org",
                                         cert="/var/lib/sermake-route-lab/test")))
        system = self.h / "system"
        system.mkdir()
        def fake_packages(dest):
            dest.mkdir()
        source = Path(r.__file__).read_bytes()
        with patch.multiple(setup, PRIVATE=self.h / "etc", HOME=self.h / "var", ROOT=self.h / "opt",
                            SYSTEM=system, PROFILE=state), patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup.os, "umask"), patch.object(setup, "run") as run, \
                patch.object(setup, "encrypt", return_value=b"encrypted"), \
                patch.object(setup, "dependencies", side_effect=RuntimeError()) as deps:
            args = ("a.example.org", "e" * 32, "dummy", source)
            with self.assertRaises(RuntimeError):
                setup.prepare(*args)
            self.assertFalse(setup.ROOT.exists() or setup.PRIVATE.exists() or setup.HOME.exists())
            run.assert_not_called()
            deps.side_effect = fake_packages
            setup.prepare(*args)
            self.assertEqual((setup.PRIVATE / "dns.cred").read_bytes(), b"encrypted")
            self.assertTrue((setup.ROOT / "vendor").is_dir())
            self.assertEqual(run.call_args.args[-1], "status")
            self.assertTrue((system / setup.TIMER).is_file())
            with self.assertRaises(RuntimeError):
                setup.prepare(*args)

    def test_cli_no_activation_and_rejects_bad_checksum(self):
        script = self.h / "test.py"
        script.write_bytes(b"test")
        (self.h / "scope.json").write_text(json.dumps({"digest": hashlib.sha256(b"test").hexdigest()}))
        original = Path.stat
        def fake_stat(path, *args, **kwargs):
            st = original(path, *args, **kwargs)
            return Mock(st_uid=0, st_mode=st.st_mode)
        response = subprocess.CompletedProcess([], 0, stdout="success\n")
        with patch.multiple(app, RENEW_HOME=self.h, RENEW_PROGRAM=script), \
                patch.object(Path, "stat", fake_stat), patch.object(app.subprocess, "run", return_value=response) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            app.certificate_overview()
            self.assertEqual(run.call_args.args[0][-1], "status")
            for call in run.call_args_list:
                self.assertFalse({"enable", "start", "restart"} & set(call.args[0]))
            response.stdout = "failed"
            with self.assertRaises(app.Failure):
                app.certificate_overview()
            run.reset_mock()
            script.write_bytes(b"other")
            with self.assertRaises(app.Failure):
                app.certificate_overview()
            run.assert_not_called()
