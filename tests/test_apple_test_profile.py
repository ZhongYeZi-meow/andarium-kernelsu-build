# SPDX-License-Identifier: GPL-2.0-or-later
"""Reject mislabeled constraints and evidence without needing an Apple host."""
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apple_evidence import guest
from apple_test_profile import (MEMORY_KEYS, audit, manager_install_result, prepare, simulated_entitlements,
                                validate_guest, validate_switch)


def image(entitlements):
    payload = plistlib.dumps(entitlements)
    offset = 32 + 152
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2, 1, 152, 0, 0)
    segment = struct.pack("<II16sQQQQIIII", 0x19, 152, b"__TEXT", 0, 4096, 0,
                          offset + len(payload), 5, 5, 1, 0)
    section = struct.pack("<16s16sQQIIIIIIII", b"__entitlements", b"__TEXT", 0, len(payload),
                          offset, 0, 0, 0, 0, 0, 0, 0)
    return header + segment + section + payload


class Profiles(unittest.TestCase):
    def test_constrained_preparation_preserves_unrelated_entitlements_and_actions(self):
        for profile in ("constrained", "roomy"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                self.check_preparation(Path(directory), profile)

    def check_preparation(self, work, profile):
        entitlement_path = work / "kernarium/Andarium/Config/Andarium.entitlements"
        scheme = work / "kernarium/Andarium/Andarium.xcodeproj/xcshareddata/xcschemes/Andarium.xcscheme"
        entitlement_path.parent.mkdir(parents=True)
        scheme.parent.mkdir(parents=True)
        entitlement_path.write_bytes(plistlib.dumps({**dict.fromkeys(MEMORY_KEYS, True), "unrelated": True}))
        scheme.write_text('<Scheme><TestAction selectedDebuggerIdentifier="LLDB"><Testables/></TestAction><LaunchAction marker="keep"/></Scheme>')
        prepare(work, work, profile)
        self.assertEqual(plistlib.loads(entitlement_path.read_bytes()), {"unrelated": True})
        actions = ET.parse(scheme).getroot()
        self.assertEqual(actions.find("TestAction").get("selectedDebuggerIdentifier"), "")
        self.assertEqual(actions.find("LaunchAction").get("marker"), "keep")
        self.assertIsNotNone(actions.find("TestAction/Testables"))

    def test_audit_reads_actual_linked_sections_and_refuses_memory_privileges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "Andarium.app"
            app.mkdir()
            (app / "Andarium").write_bytes(image({"application-identifier": "test.app"}))
            self.assertTrue(audit(app, root, "constrained")["memory_entitlements_absent"])
            (app / "Andarium.debug.dylib").write_bytes(image({MEMORY_KEYS[0]: True}))
            with self.assertRaises(ValueError):
                audit(app, root, "constrained")
            with self.assertRaises(ValueError):
                audit(app, root, "roomy")
            self.assertFalse(audit(app, root, "standard")["memory_entitlements_absent"])
        for data in (b"", image({})[:50], image({})[:-10]):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                simulated_entitlements(data)

    def test_resource_and_engine_evidence_cannot_be_assumed_from_launch_settings(self):
        evidence = guest("initial", profile="constrained")
        validate_guest(evidence, "constrained")
        for key, wrong in (("guest_memory_mib", 2048), ("vcpus", 4), ("cpu_engine", "jit"),
                           ("debugger_attached", True), ("profile", "standard"), ("android_boot", "0"),
                           ("selinux", "Permissive"), ("linux_modules", "enabled")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_guest({**evidence, key: wrong}, "constrained")

    def test_roomy_requires_actual_three_gib_without_relaxing_engine_checks(self):
        evidence = guest("initial", profile="roomy")
        validate_guest(evidence, "roomy")
        for key, wrong in (("guest_memory_mib", 1536), ("guest_memory_mib", 4096), ("vcpus", 4),
                           ("cpu_engine", "jit"), ("debugger_attached", True), ("selinux", "Permissive")):
            with self.subTest(key=key, value=wrong), self.assertRaises(ValueError):
                validate_guest({**evidence, key: wrong}, "roomy")

    def test_switch_requires_observed_kernel_manager_and_a_reopened_guest(self):
        first, second = guest("initial"), guest("stock")
        validate_switch(first, second, "standard")
        for field in ("android_kernel", "ramdisk", "root_on", "manager_receipt", "manager_opened_on_install",
                      "manager_version_code", "process_id", "guest_marker", "ksu_config", "manager_startup"):
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_switch({k: v for k, v in first.items() if k != field}, second, "standard")
        for field, value in (("android_kernel", "kernelsu"), ("ksu_config", "builtin"), ("ramdisk", "root"),
                             ("ramdisk", "recovery"), ("root_on", True), ("root_on", 0), ("process_id", 101),
                             ("process_id", True), ("guest_marker", "b" * 32), ("manager_receipt", False),
                             ("manager_version_code", 31000), ("manager_version_code", "32767"),
                             ("manager_opened_on_install", False), ("selinux", "Permissive")):
            with self.subTest(wrong=field, value=value), self.assertRaises(ValueError):
                validate_switch(first, {**second, field: value}, "standard")

    def test_first_result_is_distinct_from_helper_errors_or_later_results(self):
        initial = guest("initial")
        startup = initial["manager_startup"]
        startup.update(bundled_error=True, fallback_error=True, saw_failure=True, log_access="partial")
        validate_guest(initial, "standard")
        startup["first_result"] = "failure"
        for retried in (False, True):
            startup["saw_success"] = retried
            with self.subTest(retried=retried), self.assertRaisesRegex(ValueError, "install: failure"):
                validate_guest(initial, "standard")

    def test_unknown_and_malformed_startup_cannot_pass(self):
        initial = guest("initial")
        startup = initial["manager_startup"]
        for access in ("readable", "partial", "unavailable", "not-sampled"):
            unknown = dict(startup, first_result="unknown", saw_success=False, log_access=access)
            self.assertEqual(manager_install_result(unknown), "unknown")
            with self.subTest(access=access), self.assertRaisesRegex(ValueError, "install: unknown"):
                validate_guest(dict(initial, manager_startup=unknown), "standard")
        for invalid in (None, [], {}, dict(startup, first_result="passed"), dict(startup, saw_success=1),
                        dict(startup, saw_success=False), dict(startup, first_result="failure"),
                        dict(startup, first_result="unknown"), dict(startup, log_access="unavailable"),
                        dict(startup, log_access="not-sampled"), dict(startup, log_access="other"),
                        dict(startup, bundled_error="false"), dict(startup, fallback_error=0)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                manager_install_result(invalid)

    def test_only_initial_launch_can_claim_first_install(self):
        for boot in ("stock", "restored"):
            saved = guest(boot)
            validate_guest(saved, "standard", boot)
            saved["manager_startup"] = guest("initial")["manager_startup"]
            with self.subTest(boot=boot), self.assertRaisesRegex(ValueError, "only the initial"):
                validate_guest(saved, "standard", boot)
