# SPDX-License-Identifier: GPL-2.0-or-later
import json
import contextlib
import hashlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from prepare_sources import ROOT, load_pins
from report import collect, elf_identity, status


class SourcePins(unittest.TestCase):
    def test_build_overlay_excludes_generated_linux_series(self):
        patch = (ROOT / "patches/kernarium-module-probe.patch").read_text()
        paths = [line.split(" b/", 1)[1] for line in patch.splitlines()
                 if line.startswith("diff --git ")]
        self.assertTrue(paths)
        self.assertFalse(any("/patches/" in path for path in paths),
                         "Linux series must be produced by apply_module_topic.py on the runner")

    def test_official_pinned_sources(self):
        self.assertEqual(load_pins(ROOT / "sources.lock.json")["kernelsu"]["repository"],
                         "https://github.com/tiann/KernelSU.git")

    def changed(self, key, value):
        pins = load_pins(ROOT / "sources.lock.json")
        pins["kernelsu"][key] = value
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps(pins), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_pins(path)

    def test_branch_not_allowed(self):
        self.changed("commit", "main")

    def test_non_official_repository_not_allowed(self):
        self.changed("repository", "https://example.invalid/other.git")


class BuildStatus(unittest.TestCase):
    def test_exit_zero_requires_module(self):
        self.assertEqual(status("module-probe", "success", True, False)["compilation"], "failed")

    def test_stale_outputs_cannot_mask_failure(self):
        self.assertEqual(status("module-probe", "failure", True, True)["compilation"], "failed")

    def test_baseline_needs_no_module(self):
        self.assertEqual(status("baseline", "success", True, False)["compilation"], "passed")

    def test_builtin_kernelsu_needs_no_module_probe_elf(self):
        self.assertEqual(status("kernelsu-builtin-probe", "success", True, False)["compilation"], "passed")

    def test_compiled_is_not_rooted(self):
        result = status("module-probe", "success", True, True)
        self.assertEqual(result["compilation"], "passed")
        self.assertEqual(result["module_execution"], "not-run")
        self.assertEqual(result["kernelsu_compilation"], "not-run")
        self.assertFalse(result["release_eligible"])

    def test_wrong_machine_and_truncated_elf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.ko"
            data = bytearray(64)
            data[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<HH", data, 16, 1, 183)
            path.write_bytes(data)
            self.assertTrue(elf_identity(path, 1))
            self.assertFalse(elf_identity(path, 3))
            struct.pack_into("<H", data, 18, 62)
            path.write_bytes(data)
            self.assertFalse(elf_identity(path, 1))
            path.write_bytes(data[:20])
            self.assertFalse(elf_identity(path, 1))

    def test_report_requires_algorithm_and_link_evidence(self):
        for tests, audit_status, digest in (("skipped", "passed", "match"),
                                           ("success", "failed", "match"),
                                           ("success", "passed", "different")):
            with self.subTest(tests=tests, audit=audit_status, digest=digest), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                build = root / "volume/build-android"
                (build / "module-probe").mkdir(parents=True)
                data = bytearray(64)
                data[:7] = b"\x7fELF\x02\x01\x01"
                struct.pack_into("<HH", data, 16, 3, 183)
                (build / "vmlinux").write_bytes(data)
                kernel_hash = hashlib.sha256(data).hexdigest()
                struct.pack_into("<H", data, 16, 1)
                (build / "module-probe/kernarium_module_probe.ko").write_bytes(data)
                output = root / "output"
                output.mkdir()
                (output / "module-link-audit.json").write_text(json.dumps({
                    "status": audit_status, "kernel_sha256": kernel_hash if digest == "match" else digest}))
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                    collect(root / "work", root / "volume", output, "module-probe", "success", tests)
                result = json.loads((output / "build-report.json").read_text())
                self.assertEqual(result["compilation"], "failed")
                self.assertEqual(result["module_execution"], "not-run")
                self.assertIn("diagnostic-vmlinux", result["inventory"])
                self.assertIn("diagnostic-module-probe.ko", result["inventory"])
                self.assertFalse((output / "experimental-vmlinux").exists())
                self.assertFalse((output / "kernarium_module_probe.ko").exists())

    def test_failed_build_keeps_diagnostic_elf_without_claiming_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "volume/build-android"
            build.mkdir(parents=True)
            data = bytearray(64)
            data[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<HH", data, 16, 3, 183)
            (build / "vmlinux").write_bytes(data)
            with contextlib.redirect_stdout(io.StringIO()):
                collect(root / "work", root / "volume", root / "output", "module-probe", "failure")
            result = json.loads((root / "output/build-report.json").read_text())
            self.assertEqual(result["compilation"], "failed")
            self.assertFalse(result["release_eligible"])
            self.assertEqual((root / "output/diagnostic-vmlinux").read_bytes(), data)
            self.assertNotIn("experimental-vmlinux", result["inventory"])


if __name__ == "__main__":
    unittest.main()
