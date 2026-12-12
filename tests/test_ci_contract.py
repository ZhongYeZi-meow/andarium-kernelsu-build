# SPDX-License-Identifier: GPL-2.0-or-later
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from prepare_sources import ROOT, load_pins
from report import elf_identity, status


class SourcePins(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
