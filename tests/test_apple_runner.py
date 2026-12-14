# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the runner and independent report together, without Apple hardware."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apple_evidence import BOOTS, UDID, functional, guest, summary, write_functional
import report_apple
import run_apple_tests


class SimulatorContract(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.output = self.work / "output"
        self.output.mkdir()
        self.container = self.work / "container"
        self.guest_dir = self.container / "Library/TestGuests/kernelsu-ci"
        self.guest_dir.mkdir(parents=True)
        (self.work / "ksu-fixtures").mkdir()
        (self.work / "ksu-fixtures/fixture-receipt.json").write_text("{}")
        (self.output / "simulator-entitlements-audit.json").write_text(json.dumps({
            "profile": "standard", "status": "passed", "memory_entitlements_absent": False}))
        self.launches = []
        self.environment = {"KERNEL_RUN": "123", "APPLE_PLATFORM": "ios-simulator", "SIMULATOR_PROFILE": "standard",
                            "EXECUTION_OUTCOME": "success", "KERNELSU_FUNCTIONAL": "1"}

    def command(self, *args, **kwargs):
        if args[0] == "xcodebuild":
            env = kwargs["env"]
            boot = env["TEST_RUNNER_ANDARIUM_CI_BOOT"]
            marker = env["TEST_RUNNER_ANDARIUM_CI_MARKER"]
            self.assertEqual(env["TEST_RUNNER_ANDARIUM_GUEST_INSTANCE"], "kernelsu-ci")
            self.assertEqual(env["TEST_RUNNER_ANDARIUM_KSU_FUNCTIONAL"], self.environment["KERNELSU_FUNCTIONAL"])
            self.assertEqual(args[args.index("-destination") + 1], "platform=iOS Simulator,id=" + UDID)
            bundle = Path(args[args.index("-resultBundlePath") + 1]).name
            self.launches.append((boot, marker, bundle))
            prefix = "" if boot == "initial" else boot + "-"
            (self.guest_dir / f"ci-{prefix}guest-evidence.json").write_text(json.dumps(guest(boot, marker)))
            if env["TEST_RUNNER_ANDARIUM_KSU_FUNCTIONAL"] == "1":
                write_functional(self.container / "Documents/KSUResults" / boot, functional(boot, marker))
        return subprocess.CompletedProcess(args, 0)

    def query(self, args, **kwargs):
        if args[1] == "xcresulttool":
            self.assertEqual(Path(args[-1]).name, self.launches[-1][2])
            return json.dumps(summary(len(self.launches) - 1)).encode()
        if args[2] == "list":
            device = {"name": "iPad", "isAvailable": True, "deviceTypeIdentifier": "fixture-type"}
            return json.dumps({"devices": {"runtime.iOS-27-2": [device]}}).encode()
        if args[2] == "create":
            return UDID.encode()
        self.assertEqual(args[2:5], ["get_app_container", UDID, "com.imxieyi.andarium"])
        return str(self.container).encode()

    def simulate(self):
        with patch.dict(os.environ, self.environment, clear=True), patch.object(run_apple_tests, "run", self.command), \
                patch.object(run_apple_tests.subprocess, "check_output", self.query):
            run_apple_tests.test(self.work, self.output)
        self.assertEqual(len({marker for _, marker, _ in self.launches}), 1)

    def report(self):
        with patch.dict(os.environ, self.environment, clear=True), contextlib.redirect_stdout(io.StringIO()):
            report_apple.collect(self.output)
        return json.loads((self.output / "apple-report.json").read_bytes())

    def test_regular_run_stops_after_stock_and_makes_no_grant_claim(self):
        self.environment["KERNELSU_FUNCTIONAL"] = "0"
        self.simulate()
        self.assertEqual([entry[0] for entry in self.launches], list(BOOTS[:2]))
        report = self.report()
        self.assertEqual(report["stock_boot_after_switch_off"], "passed")
        for key in ("stock_denies_previously_granted_app", "grant_survives_switch", "kernelsu_manager_authorization"):
            self.assertEqual(report[key], "not-run")

    def test_functional_run_checks_three_distinct_launches_and_all_five_observations(self):
        self.simulate()
        self.assertEqual([entry[0] for entry in self.launches], list(BOOTS))
        self.assertEqual([entry[2] for entry in self.launches],
                         ["AndroidBoot.xcresult", "StockBoot.xcresult", "RestoredBoot.xcresult"])
        report = self.report()
        for key in ("stock_denies_previously_granted_app", "grant_survives_switch", "kernelsu_manager_authorization"):
            self.assertEqual(report[key], "passed")
        self.assertEqual(report["device_ipa_execution"], "not-run")
        self.assertFalse(report["release_eligible"])
        for relative in ("stock-xctest-summary.json", "restored-guest-evidence.json", "ksu-functional/stock/result.json",
                         "ksu-functional/restored/probe-restored.json", "ksu-functional/initial/probe-allowed.json"):
            with self.subTest(missing=relative):
                path = self.output / relative
                data = path.read_bytes()
                path.unlink()
                with self.assertRaises(SystemExit):
                    self.report()
                path.write_bytes(data)

    def test_report_rejects_mixed_replayed_or_unexecuted_receipts(self):
        self.simulate()
        for name, change in (
                ("stock-xctest-summary.json", summary(0)),
                ("stock-xctest-summary.json", summary(1, "different-ipad")),
                ("restored-xctest-summary.json", {"passedTests": True}),
                ("restored-xctest-summary.json", {"skippedTests": 1}),
                ("restored-xctest-summary.json", {"startTime": 105}),
                ("restored-guest-evidence.json", {"boot": "initial"}),
                ("restored-guest-evidence.json", {"process_id": 101}),
                ("restored-guest-evidence.json", {"guest_marker": "0" * 32}),
                ("runtime-test.json", {"grant_survives_switch": "not-run"}),
                ("runtime-test.json", {"stock_boot_after_switch_off": "failed"}),
                ("ksu-functional/stock/result.json", {"process_id": 101})):
            with self.subTest(name=name, change=change):
                path = self.output / name
                original = path.read_bytes()
                path.write_text(json.dumps({**json.loads(original), **change}))
                with self.assertRaises(SystemExit):
                    self.report()
                path.write_bytes(original)
        self.assertEqual(self.report()["grant_survives_switch"], "passed")
