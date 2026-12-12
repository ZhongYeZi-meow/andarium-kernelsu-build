# SPDX-License-Identifier: GPL-2.0-or-later
"""Test topic edits and actual synthetic ELF link contracts, not source tokens."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apply_module_topic import FILES, PAYLOAD, materialize_topic
from check_module_backend import audit
from prepare_sources import ROOT, topic_inputs


def fixture_elf(*, undefined=False, weak=False, empty=False, new_import=False,
                local=False, executable=True, allocated=True, function=True, outside=False,
                full_symtab=True):
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    if not full_symtab:
        names = names.replace(b".symtab", b".dynsym")
    strings = b"\0apply_relocate_add\0unexpected_internal_function\0"
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", data, 16, 3, 183)
    sections = [(0,) * 10]
    data.extend(b"\xc0\x03\x5f\xd6")
    sections.append((1, 1, (4 if executable else 0) | (2 if allocated else 0), 0x1000, 64, 4, 0, 0, 4, 0))
    binding = 0 if local else (2 if weak else 1)
    kind = 0 if undefined else (2 if function else 1)
    syms = bytes(24) + struct.pack("<IBBHQQ", 1, (binding << 4) | kind,
                                   0, 0 if undefined else 1, 0 if undefined else (0x1004 if outside else 0x1000),
                                   0 if empty or undefined else 4)
    if new_import:
        syms += struct.pack("<IBBHQQ", 20, 16, 0, 0, 0, 0)
    sections.append((7, 2 if full_symtab else 11, 0, 0, len(data), len(syms), 3, 2 if local else 1, 8, 24))
    data.extend(syms)
    sections.append((15, 3, 0, 0, len(data), len(strings), 0, 0, 1, 0))
    data.extend(strings)
    sections.append((23, 3, 0, 0, len(data), len(names), 0, 0, 1, 0))
    data.extend(names)
    struct.pack_into("<Q", data, 40, len(data))
    struct.pack_into("<HHH", data, 58, 64, len(sections), 4)
    for section in sections:
        data.extend(struct.pack("<IIQQQQIIQQ", *section))
    return bytes(data)


class TopicMaterialization(unittest.TestCase):
    def test_edit_only_expected_linux_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch)
            folder = source / "arch/arm64/um"
            folder.mkdir(parents=True)
            make = folder / "Makefile"
            make.write_text("obj-y := existing.o\ninclude $(srctree)/arch/um/scripts/Makefile.rules\n")
            materialize_topic(source)
            for relative in FILES:
                self.assertEqual((source / relative).read_bytes(), (PAYLOAD / relative).read_bytes())
            self.assertEqual(make.read_text(), "obj-y := existing.o\nobj-$(CONFIG_MODULES) += module.o\n\n"
                             "include $(srctree)/arch/um/scripts/Makefile.rules\n")
            before = make.read_bytes()
            with self.assertRaises(ValueError):
                materialize_topic(source)
            self.assertEqual(before, make.read_bytes())

    def test_unexpected_context_does_not_write_payload(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch)
            make = source / "arch/arm64/um/Makefile"
            make.parent.mkdir(parents=True)
            make.write_text("unknown upstream layout\n")
            with self.assertRaises(ValueError):
                materialize_topic(source)
            self.assertFalse((source / FILES[0]).exists())

    def test_receipt_covers_topic_and_edit_logic(self):
        inputs = topic_inputs()
        self.assertIn("scripts/apply_module_topic.py", inputs)
        for name in FILES:
            self.assertIn("topics/arm64-module-relocations/" + name, inputs)
        self.assertTrue(all(len(digest) == 64 for digest in inputs.values()))


class LinkAudit(unittest.TestCase):
    reference = {"schema": 1, "symbols": [], "reference_kernel_sha256": "fixture"}

    def test_defined_function_passes_without_runtime_claim(self):
        result = audit(fixture_elf(), self.reference)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["module_execution"], "not-run")

    def test_uml_linker_localized_function_passes(self):
        result = audit(fixture_elf(local=True), self.reference)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["defined_functions"][0]["binding"], 0)
        self.assertEqual(result["defined_functions"][0]["table"], ".symtab")

    def test_local_binding_does_not_exempt_definition_checks(self):
        for option in ("undefined", "empty", "outside", "new_import"):
            with self.subTest(option=option), self.assertRaises(ValueError):
                audit(fixture_elf(local=True, **{option: True}), self.reference)
        for option in ("executable", "allocated", "function"):
            with self.subTest(option=option), self.assertRaises(ValueError):
                audit(fixture_elf(local=True, **{option: False}), self.reference)

    def test_global_binding_does_not_exempt_code_bounds(self):
        for option in ("executable", "allocated", "function"):
            with self.subTest(option=option), self.assertRaises(ValueError):
                audit(fixture_elf(**{option: False}), self.reference)
        with self.assertRaises(ValueError):
            audit(fixture_elf(outside=True), self.reference)

    def test_dynamic_table_does_not_replace_full_symbols(self):
        for local in (False, True):
            with self.subTest(local=local), self.assertRaises(ValueError):
                audit(fixture_elf(local=local, full_symtab=False), self.reference)

    def test_failed_cli_retains_symbol_and_hash_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "kernel").write_bytes(fixture_elf(weak=True))
            result = subprocess.run([sys.executable, str(ROOT / "scripts/check_module_backend.py"),
                                     "--kernel", str(root / "kernel"), "--output", str(root / "audit.json")],
                                    capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            evidence = json.loads((root / "audit.json").read_text())
            self.assertEqual(evidence["status"], "failed")
            self.assertEqual(evidence["module_execution"], "not-run")
            self.assertEqual(evidence["backend_symbols"][0]["binding"], 2)
            self.assertEqual(len(evidence["kernel_sha256"]), 64)

    def test_missing_weak_empty_and_new_import_fail(self):
        for option in ("undefined", "weak", "empty", "new_import"):
            with self.subTest(option=option), self.assertRaises(ValueError):
                audit(fixture_elf(**{option: True}), self.reference)

    def test_truncated_or_wrong_architecture_fail(self):
        payload = bytearray(fixture_elf())
        struct.pack_into("<H", payload, 18, 62)
        for data in (b"", fixture_elf()[:-1], bytes(payload)):
            with self.assertRaises(ValueError):
                audit(data, self.reference)

    def test_reference_cannot_authorize_missing_backend(self):
        with self.assertRaises(ValueError):
            audit(fixture_elf(undefined=True), dict(self.reference, symbols=["apply_relocate_add"]))


if __name__ == "__main__":
    unittest.main()
