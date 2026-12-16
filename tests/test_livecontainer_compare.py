# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the Simulator comparison protocol with isolated synthetic records."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import livecontainer_compare as lc
from apple_evidence import guest


class Comparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, {"GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "2",
                                     "LC_REVISION": "test", "GITHUB_WORKSPACE": tmp.name,
                                     "APPLE_PLATFORM": "ios-simulator", "SIMULATOR_PROFILE": "roomy",
                                     "KERNELSU_FUNCTIONAL": "0", "GITHUB_STEP_SUMMARY": str(self.root / "summary")})
        env.start()
        self.addCleanup(env.stop)

    def group(self, name, result="success", **changes):
        folder = self.root / name
        folder.mkdir(exist_ok=True)
        host = lc.HOST if name == "livecontainer" else lc.GUEST
        row = {"run": "42-2", "simulator": name, "host": host, "source_executable_sha256": "a" * 64,
               "first_result": result, "stage": "completed", **changes}
        lc.write(folder / "launch.json", row)
        if row["stage"] == "completed":
            data = guest("initial", profile="roomy")
            data.update(run="42-2", pid=101, stage="observed", android_boot=True, kernel="kernelsu",
                        manager_opened=True, kernel_release="6.18.67-test", boot_completed="1")
            data["manager_startup"].update(directory_error=False, driver_unavailable=False)
            if result != "unknown":
                data["manager_startup"]["first_cost_ms"] = 84
            data["manager_startup"].update(first_result=result, saw_failure=result == "failure",
                                           saw_success=result != "unknown")
            lc.write(folder / "guest.json", data)

    def compare(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return lc.compare(self.root)

    def test_two_matched_boot_receipts(self):
        self.group("standalone")
        self.group("livecontainer")
        self.assertTrue(self.compare())

    def test_first_failure_survives_later_success(self):
        self.group("standalone")
        self.group("livecontainer", "failure")
        self.assertFalse(self.compare())
        pair = json.loads((self.root / "livecontainer-comparison.json").read_bytes())
        self.assertEqual(pair["status"], "failed")
        self.assertEqual(pair["livecontainer"]["first_result"], "failure")

    def test_missing_install_evidence_does_not_pass(self):
        self.group("standalone")
        self.group("livecontainer", "unknown")
        self.assertFalse(self.compare())

    def test_path_readback_is_supplementary_and_sanitized(self):
        self.group("standalone")
        self.group("livecontainer")
        path = self.root / "livecontainer" / "guest.json"
        data = json.loads(path.read_bytes())
        startup = data["manager_startup"]
        startup["kernelsu_data_path"] = "permission-denied"
        lc.write(path, data)
        self.assertTrue(self.compare())

        startup["kernelsu_data_path"] = "directory(mode=755,uid=0,gid=0)"
        startup["data_path"] = "directory(mode=771,uid=1000,gid=1000)"
        lc.write(path, data)
        self.assertTrue(self.compare())

    def test_path_diagnostic_rejects_raw_command_output(self):
        self.group("standalone")
        self.group("livecontainer")
        path = self.root / "livecontainer" / "guest.json"
        data = json.loads(path.read_bytes())
        data["manager_startup"]["kernelsu_data_path"] = "stat: /data/adb: Permission denied"
        lc.write(path, data)
        with self.assertRaisesRegex(ValueError, "malformed Android path observation"):
            self.compare()

    def test_partial_run_keeps_only_verified_result(self):
        self.group("standalone")
        self.group("livecontainer", "not-run", stage="importing")
        self.assertFalse(self.compare())
        pair = json.loads((self.root / "livecontainer-comparison.json").read_bytes())
        self.assertEqual(pair["status"], "incomplete")
        self.assertEqual(pair["standalone"]["first_result"], "success")
        self.assertEqual(pair["livecontainer"]["first_result"], "not-run")
        self.assertEqual(pair["device_execution"], "not-run")
        self.group("standalone", run="42-1")
        with self.assertRaises(ValueError):
            self.compare()

    def test_rejects_reused_simulator_or_different_source(self):
        self.group("standalone")
        for change in ({"simulator": "standalone"}, {"source_executable_sha256": "b" * 64}):
            self.group("livecontainer", **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.compare()

    def test_rejects_stale_guest_even_when_other_group_is_absent(self):
        self.group("livecontainer")
        lc.write(self.root / "livecontainer/guest.json", {"run": "42-1"})
        with self.assertRaises(ValueError):
            self.compare()

    def test_only_accepts_current_run_host_ack_once(self):
        (self.root / "lc-ci-42-1-import.received").touch()

        def acknowledge(ready, seconds, label):
            self.assertTrue((self.root / "lc-ci-42-2-import.request").exists())
            self.assertFalse(ready())
            (self.root / "lc-ci-42-2-import.received").touch()
            self.assertTrue(ready())

        with patch.object(lc, "wait_for", side_effect=acknowledge):
            lc.host_request(self.root, "import")
            with self.assertRaises(ValueError):
                lc.host_request(self.root, "import")
            with self.assertRaises(ValueError):
                lc.host_request(self.root, "unexpected")

    def test_host_driver_rejects_wrong_checkout_or_changed_source(self):
        src = self.root / ".work/livecontainer"
        tab = src / "LiveContainerSwiftUI/Views/LCTabView.swift"
        info = src / "LiveContainerSwiftUI/Models/LCAppInfo.m"
        tab.parent.mkdir(parents=True)
        tab.write_text("unexpected source")
        info.parent.mkdir(parents=True)
        info.write_text("unexpected signing source")
        with self.assertRaises(ValueError):
            lc.prepare_host(self.root)
        with self.assertRaises(ValueError):
            lc.prepare_host(src)
        self.assertEqual(tab.read_text(), "unexpected source")
        self.assertEqual(info.read_text(), "unexpected signing source")

    def test_host_preparation_adds_simulator_only_adhoc_signature(self):
        tab = "        .onOpenURL { url in\n            dispatchURL(url: url)\n        }\n"
        info = ('#import "../../LiveContainer/LCSharedUtils.h"\n'
                '    if (!LCSharedUtils.certificatePassword || self.is32bit || self.dontSign) {\n'
                '        return;\n    }\n')
        patched_tab, result = lc.patch_host_sources(tab, info, "// __COMPARISON_RUN__",
                                                    "42-2")
        self.assertEqual(result.count("Simulator ad hoc signing failed"), 1)
        self.assertIn("#if TARGET_OS_SIMULATOR", result)
        self.assertIn("SecuritySigner adhocSignMachOAtPath", result)
        self.assertIn("if (!LCSharedUtils.certificatePassword || self.is32bit || self.dontSign)", result)
        self.assertEqual(result.count('#import "../codesign/CodeSigner.h"'), 1)
        self.assertIn(".task { await compareSimulatorLaunch() }", patched_tab)
        self.assertTrue(patched_tab.endswith("// 42-2"))
        with self.assertRaises(ValueError):
            lc.patch_host_sources(tab + tab, info, "", "42-2")
        with self.assertRaises(ValueError):
            lc.patch_host_sources(tab, info.replace(" || self.is32bit", ""), "", "42-2")
