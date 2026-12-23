"""Offline checks for the optional, separately provisioned carrier timer."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import relay_link_health as link


def sample(**changes):
    return dict(dict(flow="a", total=1000, sent=90000, lost=6000, active=False, time=100), **changes)


class LinkHealthTests(unittest.TestCase):
    def test_idle_only_after_bad_sample(self):
        old, renew = link.evaluate(sample(), {})
        self.assertTrue(old["bad"])
        self.assertFalse(renew)
        late = sample(time=160)
        self.assertTrue(link.evaluate(late, old)[1])
        for change in ({"active": True}, {"time": 144}, {"time": 270}, {"total": 6000},
                       {"flow": "b"}, {"sent": 500}, {"lost": 50}, {"total": 900}):
            self.assertFalse(link.evaluate(dict(late, **change), old)[1])
        for change in ({"cooldown": 180}, {"active": True}):
            self.assertFalse(link.evaluate(late, dict(old, **change))[1])

    def test_sparse_traffic_and_later_recovery(self):
        start, _ = link.evaluate(sample(sent=0, lost=0), {})
        first, _ = link.evaluate(sample(time=160, sent=35000, lost=2300, active=True), start)
        self.assertFalse(first["bad"])
        second, _ = link.evaluate(sample(time=220, sent=70000, lost=4500, active=True), first)
        self.assertTrue(second["bad"])
        clean, renew = link.evaluate(sample(time=280, sent=140000, lost=4500), second)
        self.assertFalse(clean["bad"])
        self.assertFalse(renew)

    def test_only_confirmed_private_peer(self):
        def probe(destination, dev, slow, count=10):
            data = "time=350 ms\n" * slow + "time=85 ms\n" * (count - slow)
            with patch.object(link, "read", side_effect=["key " + destination, json.dumps([{"dev": dev}])]), \
                 patch.object(link.subprocess, "run", return_value=SimpleNamespace(stdout=data, returncode=0)) as run:
                result = link.confirm()
                if destination != "10.1.1.2/32" or dev != "sm-pair":
                    run.assert_not_called()
                return result
        self.assertTrue(probe("10.1.1.2/32", "sm-pair", 3))
        self.assertFalse(probe("10.1.1.2/32", "sm-pair", 2))
        self.assertFalse(probe("10.1.1.2/32", "sm-pair", 3, 8))
        self.assertFalse(probe("10.1.1.2/32", "eth0", 3))
        self.assertFalse(probe("203.0.113.1/32", "sm-pair", 3))
        self.assertFalse(probe("10.0.0.0/8", "sm-pair", 3))

    def test_late_traffic_and_failure_veto_restart(self):
        for slow, final, busy, allowed in ((True, {}, False, True), (False, {}, False, False),
                (True, {"active": True}, False, False), (True, {"flow": "b"}, False, False),
                (True, {"total": 4200}, False, False), (True, {}, True, False)):
            with tempfile.TemporaryDirectory() as td, patch.object(link, "FILE", Path(td)/"test"), \
                    patch.object(link, "snapshot", side_effect=[sample(time=160), sample(time=165, **final)]), \
                    patch.object(link, "confirm", return_value=slow), \
                    patch.object(link, "busy", side_effect=[False, busy]), \
                    patch.object(link.subprocess, "run") as call:
                link.save(dict(sample(), bad=True))
                link.main()
                self.assertEqual(call.called, allowed)
                if allowed:
                    self.assertEqual(call.call_args[0][0], ["/usr/bin/systemctl", "try-restart", link.UNIT])
                    self.assertEqual(json.loads(link.FILE.read_text())["cooldown"], 165 + link.COOLDOWN)
