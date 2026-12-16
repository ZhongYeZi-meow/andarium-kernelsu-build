# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise binary identity and result gates without claiming Apple execution."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_apple_carrier import NAME, kernel_sections, verify
from dual_kernel import MANAGER_PATH, SYSTEM, audit_system, stage_system
from report_apple import collect
from apple_evidence import MARKER, UDID, guest, summary


def macho(platform=2, payload=b"kernel", stock=b"stock", second=32768, align=14):
    segment_bytes = 72 + 2 * 80
    command_bytes = segment_bytes + 24
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 6, 2, command_bytes, 0, 0)
    length = max(16384 + len(payload), second + len(stock))
    segment = struct.pack("<II16sQQQQIIII", 0x19, segment_bytes, b"__TEXT", 0, 49152, 0,
                          length, 5, 5, 2, 0)
    def section(name, offset, size):
        return struct.pack("<16s16sQQIIIIIIII", name, b"__TEXT", offset, size,
                           offset, align, 0, 0, 0, 0, 0, 0)
    sections = section(b"__uml_elf", 16384, len(payload)) + section(b"__uml_stock", second, len(stock))
    version = struct.pack("<6I", 0x32, 24, platform, 0, 0, 0)
    data = bytearray((header + segment + sections + version).ljust(length, b"\0"))
    data[16384:16384 + len(payload)] = payload
    data[second:second + len(stock)] = stock
    return bytes(data)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class AppleOverlay(unittest.TestCase):
    def test_kernel_su_manager_opener_is_materialized_and_legacy_opener_removed(self):
        patch = (Path(__file__).resolve().parents[1] / "patches/kernarium-apple-dual-kernel.patch").read_text()
        manager_path = "Andarium/AndariumCore/Sources/AndariumCore/KernelSUManagerOpening.swift"
        legacy_path = "Andarium/AndariumCore/Sources/AndariumCore/MagiskAppOpening.swift"

        self.assertIn(f"diff --git a/{manager_path} b/{manager_path}\nnew file mode 100644", patch)
        self.assertIn("+public enum KernelSUManagerOpening {", patch)
        self.assertIn("+        return KernelSUManager.hasFocus(focus)", patch)
        self.assertIn(f"diff --git a/{legacy_path} b/{legacy_path}\ndeleted file mode 100644", patch)
        self.assertNotIn("+public enum MagiskAppOpening {", patch)
        self.assertIn("scope: current guest run, Manager logs and read-only Android boot and path metadata", patch)
        self.assertNotIn("boot/path metadata", patch)
        self.assertIn("stat: '/data/adb': No such file or directory", patch)

class Carrier(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / NAME
        self.binary.write_bytes(macho())
        self.pair = {"kernelsu": digest(b"kernel"), "stock": digest(b"stock")}
        self.ksu = self.root / "ksu"
        self.stock = self.root / "stock"
        for base, payload in ((self.ksu, b"kernel"), (self.stock, b"stock")):
            (base / "kernel").mkdir(parents=True)
            (base / "kernel/vmlinux").write_bytes(payload)
        self.app = self.root / "Andarium.app"
        self.files = {"guest/system.img": b"Android", "release-manifest.json": b'{"root":{}}',
                      MANAGER_PATH: b"manager"}
        self.expected = {k: digest(v) for k, v in self.files.items()}
        expected = patch("dual_kernel.expected_files", return_value=self.expected)
        expected.start()
        self.addCleanup(expected.stop)
        for name, data in self.files.items():
            path = self.app / SYSTEM / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def check(self, ipa=None):
        return verify(self.binary, self.ksu, 2, self.stock, self.pair, self.app, ipa)

    def test_correct_platform_and_both_images(self):
        for platform in (2, 7):
            self.assertEqual(kernel_sections(macho(platform), platform),
                             {"kernelsu": b"kernel", "stock": b"stock"})
        self.assertEqual(self.check()["kernel_pair"], self.pair)

    def test_malformed_and_single_kernel_images_are_refused(self):
        data = macho()
        cases = (b"", data[:100], data[:-1], macho(7), macho(second=16384), macho(second=32769),
                 macho(align=13), macho(stock=b""), data.replace(b"__uml_stock", b"__unused___"),
                 data.replace(b"__uml_stock", b"__uml_elf\0\0"))
        for i, image in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ValueError):
                kernel_sections(image, 2)

    def test_wrong_or_identical_kernels_are_refused(self):
        for data in (macho(payload=b"wrong"), macho(stock=b"wrong"), macho(stock=b"kernel")):
            self.binary.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "kernel pair"):
                self.check()
        self.binary.write_bytes(macho())
        (self.stock / "kernel/vmlinux").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "stock"):
            self.check()

    def test_system_staging_preserves_manifest_and_excludes_legacy_files(self):
        source = self.app / SYSTEM
        (source / "root").mkdir()
        (source / "root/init_boot-magisk.img").write_bytes(b"old")
        output = self.root / "stage"
        self.assertEqual(stage_system(source, source / MANAGER_PATH, output), self.expected)
        self.assertFalse((output / "root").exists())
        self.assertEqual((output / "release-manifest.json").read_bytes(), self.files["release-manifest.json"])
        with self.assertRaises(ValueError):
            stage_system(source, source / MANAGER_PATH, output)
        (output / MANAGER_PATH).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "hash differs"):
            audit_system(output)
        with self.assertRaisesRegex(ValueError, "unexpected Android files"):
            audit_system(source)

    def test_ipa_requires_same_runtime_and_clean_payload(self):
        ipa = self.root / "app.ipa"
        prefix = "Payload/Andarium.app/"
        def package(runtime, files):
            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr(prefix + "Andarium", b"app")
                archive.writestr(f"{prefix}Frameworks/{NAME}.framework/{NAME}", runtime)
                for name, data in files.items():
                    archive.writestr(prefix + SYSTEM + name, data)
        package(macho(), self.files)
        self.assertEqual(self.check(ipa)["ipa"], "built-unsigned")
        package(macho(payload=b"other"), self.files)
        with self.assertRaisesRegex(ValueError, "runtime differs"):
            self.check(ipa)
        for invalid in ({}, {**self.files, "root/Magisk.apk": b"legacy"},
                        {**self.files, MANAGER_PATH: b"other"}, {**self.files, "../extra": b"x"}):
            package(macho(), invalid)
            with self.assertRaises(ValueError):
                self.check(ipa)


class AppleReport(unittest.TestCase):
    def report(self, output, **env):
        with patch.dict(os.environ, {"APPLE_PLATFORM": "ios", "KERNEL_RUN": "123", **env}), contextlib.redirect_stdout(io.StringIO()):
            collect(output)
        return json.loads((output / "apple-report.json").read_text())

    def test_failure_is_not_a_built_ipa(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d)
            (output / "Andarium-KernelSU-experimental-unsigned.ipa").write_bytes(b"stale")
            result = self.report(output, APP_OUTCOME="failure")
            self.assertEqual(result["ipa"], "not-built")
            self.assertEqual(result["manager_first_install"], "not-run")
            self.assertEqual(result["device_ipa_execution"], "not-run")
            self.assertFalse(result["release_eligible"])

    def test_exit_zero_without_evidence_fails(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            self.report(Path(d), RUNTIME_OUTCOME="success")

    def test_device_success_requires_the_ipa_itself(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d)
            (output / "app-audit.json").write_text('{"status": "passed"}')
            with self.assertRaises(SystemExit):
                self.report(output, APP_OUTCOME="success")

    def test_constrained_success_requires_guest_and_policy_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d)
            (output / "runtime-test.json").write_text('{"status": "passed"}')
            env = {"APPLE_PLATFORM": "ios-simulator", "SIMULATOR_PROFILE": "constrained",
                   "EXECUTION_OUTCOME": "success", "MEMORY_POLICY_OUTCOME": "success", "KERNELSU_FUNCTIONAL": "0"}
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            first = guest("initial", profile="constrained")
            (output / "simulator-run.json").write_text(json.dumps({
                "profile": "constrained", "simulator_udid": UDID, "guest_marker": MARKER}))
            (output / "runtime-test.json").write_text(json.dumps({
                "status": "passed", "profile": "constrained", "platform": "ios-simulator",
                "android_boot": "passed", "stock_boot_after_switch_off": "passed", "simulator_udid": UDID,
                "manager_first_install": "success",
                "guest_marker": MARKER, "result_bundle": "AndroidBoot.xcresult", "stock_result_bundle": "StockBoot.xcresult"}))
            (output / "xctest-summary.json").write_text(json.dumps(summary(0)))
            (output / "stock-xctest-summary.json").write_text(json.dumps(summary(1)))
            (output / "guest-evidence.json").write_text(json.dumps(first))
            (output / "simulator-entitlements-audit.json").write_text(json.dumps({
                "status": "passed", "profile": "constrained", "memory_entitlements_absent": True}))
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            (output / "memory-policy-tests.xml").write_text(
                '<testsuite><testcase name="platform-address-space" status="run"/>'
                '<testcase name="platform-process-entitlements" status="run"/></testsuite>')
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            stock = guest("stock", profile="constrained")
            (output / "stock-guest-evidence.json").write_text(json.dumps(first))
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            (output / "stock-guest-evidence.json").write_text(json.dumps(stock))
            policy = output / "memory-policy-tests.xml"
            valid_policy = policy.read_text()
            policy.write_text("<testsuite/>")
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            policy.write_text(valid_policy)
            result = self.report(output, **env)
            self.assertEqual(result["stock_denies_previously_granted_app"], "not-run")
            self.assertEqual(result["stock_boot_after_switch_off"], "passed")
            self.assertEqual(result["simulator_android_boot"], "passed")
            self.assertEqual(result["memory_policy_tests"], "passed")
            self.assertEqual(result["apple_id_signing"], "not-tested")
            self.assertEqual(result["ios_device_enforcement"], "not-tested")
