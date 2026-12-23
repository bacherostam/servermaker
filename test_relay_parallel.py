"""Offline tests for the optional parallel forwarding service."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import relay_parallel as rp


class ParallelTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "quota.json"

    def test_share_and_short_only(self):
        budget = rp.Budget(self.path)
        self.assertFalse(budget.eligible(128, 1))
        budget.observe(2560)
        self.assertFalse(budget.eligible(257, 1))
        self.assertTrue(budget.eligible(128, 1))
        self.assertEqual(budget.credit, 0)
        self.assertEqual(budget.used, 256)
        self.assertFalse(budget.eligible(128, 1.1))

    def test_rolling_limit(self):
        budget = rp.Budget(self.path)
        for k in range(64):
            budget.observe(3000)
            self.assertTrue(budget.eligible(128, 1 + k/100))
        self.assertEqual(budget.used, rp.MAX_RATE)
        self.assertFalse(budget.eligible(128, 1.999))
        self.assertTrue(budget.eligible(128, 2.001))
        self.assertFalse(budget.eligible(128, 2.002))

    def test_no_refund_on_restart_or_reversed_clock(self):
        with patch.object(rp, "DAILY", 512), patch.object(rp.time, "time", return_value=200000) as clock:
            budget = rp.Budget(self.path)
            budget.observe(6000)
            self.assertTrue(budget.eligible(128, 2))
            again = rp.Budget(self.path)
            again.observe(6000)
            self.assertFalse(again.eligible(128, 3))
            clock.return_value -= 86400
            self.assertFalse(again.eligible(128, 4))
            clock.return_value += 2 * 86400
            self.assertTrue(again.eligible(128, 5))
            self.assertTrue(again.eligible(128, 6))
            self.assertFalse(again.eligible(128, 7))

    def test_malformed_ledger_does_not_reset_budget(self):
        self.path.write_text('{"reserved":-1, "day":123}')
        with self.assertRaises(ValueError):
            rp.Budget(self.path)

    def test_grouping_and_spacing(self):
        budget = rp.Budget(self.path)
        policy = rp.Policy()
        budget.observe(100000)
        choices = [policy.choose(112, 3 + k * 0.001, budget) for k in range(8)]
        self.assertEqual([x[0] for x in choices], [0]*4 + [1]*4)
        self.assertEqual([x[1] for x in choices], [True] + [False]*7)
        self.assertEqual(policy.choose(144, 3.03, budget), (0, True))
        self.assertEqual(policy.choose(1200, 3.1, budget), (0, False))

    def test_unexpected_peer_cannot_be_changed(self):
        for endpoint in ("203.0.113.1:1234", rp.ORIGINAL + "\nother " + rp.ORIGINAL):
            with patch.object(rp.os, "geteuid", return_value=0), \
                    patch.object(rp, "run_command", return_value="key " + endpoint) as call:
                with self.assertRaises((RuntimeError, ValueError)):
                    rp.endpoint(False)
                self.assertEqual(call.call_count, 1)

    def test_restore_only_the_original_loopback_endpoint(self):
        with patch.object(rp.os, "geteuid", return_value=0), \
                patch.object(rp, "run_command", return_value="key " + rp.PARALLEL) as call:
            rp.endpoint(False)
            self.assertEqual(call.call_args[0], ("/usr/bin/wg", "set", "sm-pair", "peer", "key",
                                                "endpoint", rp.ORIGINAL))

    def test_permit_only_one_private_peer_and_bound_local_ports(self):
        def fake(*args):
            if args[-1] == "endpoints":
                return "key " + rp.ORIGINAL
            if args[-1] == "allowed-ips":
                return "key 10.1.1.1/32"
            if args[-1] == "listen-port":
                return "30273"
            if args[0].endswith("ss"):
                return "UNCONN 0 0 127.0.0.1:" + args[-1] + " 0.0.0.0:*"
            self.assertEqual(args[-1], rp.PARALLEL)
        with patch.object(rp.os, "geteuid", return_value=0), \
                patch.object(rp, "run_command", side_effect=fake) as call:
            rp.endpoint(True)
            self.assertEqual(call.call_count, 8)
        with patch.object(rp.os, "geteuid", return_value=0), patch.object(
                rp, "run_command", side_effect=["key " + rp.ORIGINAL, "key 0.0.0.0/0"]) as call:
            with self.assertRaises(RuntimeError):
                rp.endpoint(True)
            self.assertEqual(call.call_count, 2)
