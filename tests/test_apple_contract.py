# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise binary identity and result gates without claiming Apple execution."""
import contextlib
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
from check_apple_carrier import NAME, embedded_kernel, verify
from report_apple import collect


def macho(platform=2, payload=b"kernel"):
    command_bytes = 152 + 24
    offset = 32 + command_bytes
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 6, 2, command_bytes, 0, 0)
    segment = struct.pack("<II16sQQQQIIII", 0x19, 152, b"__TEXT", 0, 4096, 0,
                          offset + len(payload), 5, 5, 1, 0)
    section = struct.pack("<16s16sQQIIIIIIII", b"__uml_elf", b"__TEXT", 0, len(payload),
                          offset, 14, 0, 0, 0, 0, 0, 0)
    version = struct.pack("<6I", 0x32, 24, platform, 0, 0, 0)
    return header + segment + section + version + payload


class Carrier(unittest.TestCase):
    def test_correct_platform_and_kernel_bytes(self):
        self.assertEqual(embedded_kernel(macho(), 2), b"kernel")
        self.assertEqual(embedded_kernel(macho(7), 7), b"kernel")
        with self.assertRaises(ValueError):
            embedded_kernel(macho(7), 2)
        for data in (b"", macho()[:100], macho().replace(b"__uml_elf", b"__unused")):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                embedded_kernel(data, 2)

    def test_wrong_kernel_and_ipa_runtime_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "kernel").mkdir()
            (root / "kernel/vmlinux").write_bytes(b"kernel")
            binary = root / NAME
            binary.write_bytes(macho())
            self.assertEqual(verify(binary, root, 2)["status"], "passed")
            (root / "kernel/vmlinux").write_bytes(b"another kernel")
            with self.assertRaises(ValueError):
                verify(binary, root, 2)
            (root / "kernel/vmlinux").write_bytes(b"kernel")
            ipa = root / "app.ipa"
            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr("Payload/Andarium.app/Andarium", b"app")
                archive.writestr(f"Payload/Andarium.app/Frameworks/{NAME}.framework/{NAME}", macho(payload=b"old"))
            with self.assertRaises(ValueError):
                verify(binary, root, 2, ipa)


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
                   "EXECUTION_OUTCOME": "success", "MEMORY_POLICY_OUTCOME": "success"}
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            (output / "guest-evidence.json").write_text(json.dumps({
                "status": "passed", "profile": "constrained", "guest_memory_mib": 1536, "vcpus": 2,
                "cpu_engine": "gadgets", "debugger_attached": False, "android_boot": "1",
                "selinux": "Enforcing", "ksu_config": "builtin", "linux_modules": "disabled"}))
            (output / "simulator-entitlements-audit.json").write_text(json.dumps({
                "status": "passed", "profile": "constrained", "memory_entitlements_absent": True}))
            with self.assertRaises(SystemExit):
                self.report(output, **env)
            (output / "memory-policy-tests.xml").write_text(
                '<testsuite><testcase name="platform-address-space" status="run"/>'
                '<testcase name="platform-process-entitlements" status="run"/></testsuite>')
            result = self.report(output, **env)
            self.assertEqual(result["simulator_android_boot"], "passed")
            self.assertEqual(result["memory_policy_tests"], "passed")
            self.assertEqual(result["apple_id_signing"], "not-tested")
            self.assertEqual(result["ios_device_enforcement"], "not-tested")
