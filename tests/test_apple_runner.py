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
        self.failed_startup = None
        self.fail_stock = False
        self.summary_error = False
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
            if self.fail_stock and boot == "stock":
                return subprocess.CompletedProcess(args, 65)
            receipt = guest(boot, marker)
            if self.failed_startup is not None:
                receipt.update(status="failed", manager_startup=self.failed_startup)
            (self.guest_dir / f"ci-{prefix}guest-evidence.json").write_text(json.dumps(receipt))
            if self.failed_startup is not None:
                return subprocess.CompletedProcess(args, 65)
            if env["TEST_RUNNER_ANDARIUM_KSU_FUNCTIONAL"] == "1":
                write_functional(self.container / "Documents/KSUResults" / boot, functional(boot, marker))
        return subprocess.CompletedProcess(args, 0)

    def query(self, args, **kwargs):
        if args[1] == "xcresulttool":
            self.assertEqual(Path(args[-1]).name, self.launches[-1][2])
            if self.summary_error:
                raise subprocess.CalledProcessError(1, args)
            result = summary(len(self.launches) - 1)
            if self.failed_startup is not None or (self.fail_stock and self.launches[-1][0] == "stock"):
                result.update(result="Failed", failedTests=1, passedTests=0)
                result["devicesAndConfigurations"][0].update(failedTests=1, passedTests=0)
            return json.dumps(result).encode()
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
        self.assertEqual(report["manager_first_install"], "success")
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
        self.assertEqual(report["manager_first_install"], "success")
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

    def check_failed_startup(self, startup, *, summary_error=False):
        self.environment["EXECUTION_OUTCOME"] = "failure"
        self.failed_startup = startup
        self.summary_error = summary_error
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.simulate()
        self.assertEqual(raised.exception.returncode, 1 if summary_error else 65)
        self.assertEqual([boot for boot, _, _ in self.launches], ["initial"])
        saved = self.output / "guest-evidence.json"
        self.assertEqual(saved.read_bytes(), (self.guest_dir / "ci-guest-evidence.json").read_bytes())
        self.assertEqual(json.loads(saved.read_bytes())["manager_startup"], startup)
        self.assertFalse((self.output / "runtime-test.json").exists())
        self.assertFalse((self.output / "ksu-functional").exists())
        report = self.report()
        self.assertEqual(report["manager_first_install"], startup["first_result"])
        self.assertEqual(report["simulator_android_boot"], "not-verified")
        authorization = "not-verified" if self.environment["KERNELSU_FUNCTIONAL"] == "1" else "not-run"
        self.assertEqual(report["kernelsu_manager_authorization"], authorization)
        self.assertIn("guest-evidence.json", report["inventory"])

    def test_xctest_failure_preserves_first_failure_before_any_functional_action(self):
        self.check_failed_startup(dict(guest("initial")["manager_startup"], first_result="failure",
                                       saw_failure=True, saw_success=False, bundled_error=True, fallback_error=True))

    def test_unreadable_startup_survives_summary_tool_failure(self):
        self.environment["KERNELSU_FUNCTIONAL"] = "0"
        self.check_failed_startup(dict(guest("initial")["manager_startup"], first_result="unknown",
                                       saw_success=False, log_access="unavailable"), summary_error=True)

    def test_first_install_survives_a_failed_stock_launch_only_with_matching_evidence(self):
        self.fail_stock = True
        self.environment["EXECUTION_OUTCOME"] = "failure"
        with self.assertRaises(subprocess.CalledProcessError):
            self.simulate()
        self.assertEqual([entry[0] for entry in self.launches], ["initial", "stock"])
        self.assertFalse((self.output / "runtime-test.json").exists())
        report = self.report()
        self.assertEqual(report["manager_first_install"], "success")
        self.assertEqual(report["stock_boot_after_switch_off"], "not-verified")
        self.assertEqual(report["kernelsu_manager_authorization"], "not-verified")
        for name, change in (("guest-evidence.json", {"guest_marker": "0" * 32}),
                             ("xctest-summary.json", summary(0, "other-ipad")),
                             ("xctest-summary.json", {"result": "Failed"}),
                             ("xctest-summary.json", None), ("simulator-run.json", None)):
            with self.subTest(name=name, change=change):
                path = self.output / name
                original = path.read_bytes()
                if change is None:
                    path.unlink()
                else:
                    path.write_text(json.dumps({**json.loads(original), **change}))
                self.assertEqual(self.report()["manager_first_install"], "unknown")
                path.write_bytes(original)

    def test_report_rereads_initial_observation_even_if_later_checks_passed(self):
        self.simulate()
        path = self.output / "guest-evidence.json"
        saved = json.loads(path.read_bytes())
        startup = saved.pop("manager_startup")
        for invalid in (saved, dict(saved, manager_startup=dict(startup, first_result="failure", saw_failure=True)),
                        dict(saved, manager_startup=dict(startup, first_result="unknown", saw_success=False))):
            with self.subTest(evidence=invalid.get("manager_startup")):
                path.write_text(json.dumps(invalid))
                with self.assertRaises(SystemExit):
                    self.report()
                report = json.loads((self.output / "apple-report.json").read_bytes())
                self.assertNotEqual(report["manager_first_install"], "success")
                self.assertEqual(report["kernelsu_manager_authorization"], "not-verified")

    def test_report_rejects_mixed_replayed_or_unexecuted_receipts(self):
        self.simulate()
        for name, change in (
                ("simulator-run.json", {"guest_marker": "0" * 32}),
                ("simulator-run.json", {"simulator_udid": "different-ipad"}),
                ("stock-xctest-summary.json", summary(0)),
                ("stock-xctest-summary.json", summary(1, "different-ipad")),
                ("restored-xctest-summary.json", {"passedTests": True}),
                ("restored-xctest-summary.json", {"skippedTests": 1}),
                ("restored-xctest-summary.json", {"startTime": 105}),
                ("restored-guest-evidence.json", {"boot": "initial"}),
                ("restored-guest-evidence.json", {"process_id": 101}),
                ("restored-guest-evidence.json", {"guest_marker": "0" * 32}),
                ("runtime-test.json", {"manager_first_install": "unknown"}),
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
