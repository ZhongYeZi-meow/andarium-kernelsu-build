# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic link and report contracts, never a native or Linux execution test."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_kprobe_backend import FUNCTIONS, audit
from check_module_backend import audit as module_audit, check_module_link
from check_kernelsu_builtin import check_loader, check_probe_identity
from report import collect, kprobe_test_results
from prepare_sources import ROOT

CONFIG = "".join("CONFIG_" + name + "=y\n" for name in (
    "UML", "UML_ARM64", "UML_ARM64_KPROBES", "HAVE_KPROBES", "HAVE_KRETPROBES",
    "KPROBES", "KRETPROBES", "KALLSYMS", "KALLSYMS_ALL", "SECURITY_SELINUX"))
CONFIG_NO_MODULES = CONFIG + "# CONFIG_MODULES is not set\n"
TEST_NAMES = ("uml-kprobe-state-and-decoder", "uml-kprobe-darwin-real-brk")


def fixture(*, changes=None, missing=(), imports=(), flags=6, trampoline=0xd42000c0, table_kind=2):
    changes = changes or {}
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", data, 16, 3, 183)
    symbols = []
    for i, name in enumerate((*FUNCTIONS, "apply_relocate_add")):
        data.extend(struct.pack("<I", trampoline if name == "__kretprobe_trampoline" else 0xd65f03c0))
        symbol = {"name": name, "info": 0x10 if name == "__kretprobe_trampoline" else 0x12,
                  "section": 1, "value": 0x1000 + i * 4, "size": 4}
        symbols.append(symbol)
    text_size = len(data) - 64
    for name, value in (("__kprobes_text_start", 0x1010), ("__kprobes_text_end", 0x1000 + text_size)):
        symbols.append({"name": name, "info": 0x10, "section": 1, "value": value, "size": 0})
    for name in imports:
        symbols.append({"name": name, "info": 0x10, "section": 0, "value": 0, "size": 0})
    strings = bytearray(b"\0")
    symtab = bytearray(24)
    for symbol in symbols:
        if symbol["name"] in missing:
            continue
        symbol.update(changes.get(symbol["name"], {}))
        symtab.extend(struct.pack("<IBBHQQ", len(strings), symbol["info"], 0, symbol["section"],
                                   symbol["value"], symbol["size"]))
        strings.extend(symbol["name"].encode() + b"\0")
    sections = [(0,) * 10, (1, 1, flags, 0x1000, 64, text_size, 0, 0, 4, 0)]
    sections.append((7, table_kind, 0, 0, len(data), len(symtab), 3, 1, 8, 24))
    data.extend(symtab)
    sections.append((15, 3, 0, 0, len(data), len(strings), 0, 0, 1, 0))
    data.extend(strings)
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    sections.append((23, 3, 0, 0, len(data), len(names), 0, 0, 1, 0))
    data.extend(names)
    struct.pack_into("<Q", data, 40, len(data))
    struct.pack_into("<HHH", data, 58, 64, len(sections), 4)
    for section in sections:
        data.extend(struct.pack("<IIQQQQIIQQ", *section))
    return bytes(data)


class ProbeLink(unittest.TestCase):
    def setUp(self):
        self.sections = [
            {"kind": 0},
            {"kind": 1, "flags": 6, "size": 16},
            {"kind": 2, "entry_size": 24, "size": 96},
            {"kind": 4, "entry_size": 24, "size": 24, "link": 2, "info": 1},
        ]
        self.entries = [dict(table=".symtab", binding=1, section_index=1, type=2, value=i * 4,
                             size=4, name=name)
                        for i, name in enumerate(("init_module", "cleanup_module"))]
        self.entries.append(dict(table=".symtab", section_index=0, name="print_line"))
        self.kernel = [dict(section_index=1, name="print_line")]
        self.exports = "0x00000000 print_line vmlinux EXPORT_SYMBOL"
        self.relocation = (8, 257)

    def symbols(self):
        return self.entries

    def contents(self, index):
        self.assertEqual(index, 3)
        offset, kind = self.relocation
        return struct.pack("<QQq", offset, (3 << 32) | kind, 0)

    def check(self):
        return check_module_link(self, self.exports, self.kernel)

    def test_entry_and_export_checks(self):
        self.assertEqual(self.check()["imports"], ["print_line"])
        self.assertEqual(self.check()["allocated_relocation_count"], 1)
        with self.assertRaisesRegex(ValueError, "not exported"):
            check_module_link(self, "", self.kernel)
        with self.assertRaisesRegex(ValueError, "no definition"):
            check_module_link(self, self.exports, [])
        del self.entries[1]
        with self.assertRaisesRegex(ValueError, "cleanup_module"):
            self.check()

    def test_unsupported_or_partial_relocations_fail(self):
        for kind, offset in ((257, 9), (261, 13), (259, 15), (283, 13), (999, 4)):
            with self.subTest(kind=kind):
                self.relocation = (offset, kind)
                with self.assertRaises(ValueError):
                    self.check()


class ProbeIdentity(unittest.TestCase):
    class Module:
        def __init__(self, fields, count=1):
            self.sections = [{"name": ".modinfo"}] * count
            self.fields = fields

        def contents(self, index):
            return self.fields

    fields = b"name=kernarium_module_probe\0vermagic=6.18.67-test SMP mod_unload \0"

    def test_matching_release(self):
        self.assertEqual(check_probe_identity(self.Module(self.fields), "6.18.67-test"),
                         "6.18.67-test SMP mod_unload ")

    def test_reject_wrong_or_ambiguous_identity(self):
        for module in (self.Module(self.fields, 0), self.Module(self.fields, 2),
                       self.Module(self.fields.replace(b"kernarium_module_probe", b"other")),
                       self.Module(self.fields.replace(b"6.18.67-test", b"6.18.67-test2")),
                       self.Module(self.fields + b"vermagic=6.18.67-test SMP\0"),
                       self.Module(self.fields + b"name=other\0")):
            with self.assertRaises(ValueError):
                check_probe_identity(module, "6.18.67-test")


class KprobeLink(unittest.TestCase):
    def test_real_bounded_symbols_not_runtime_claims(self):
        result = audit(fixture(), CONFIG)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["linux_probe_execution"], "not-run")
        self.assertEqual(result["ios_signed_text"], "not-tested")

    def test_kprobe_backend_does_not_require_linux_module_loader(self):
        self.assertEqual(audit(fixture(), CONFIG)["status"], "passed")

    def test_every_backend_and_generic_entry_is_required(self):
        for name in FUNCTIONS:
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit(fixture(missing=(name,)), CONFIG)

    def test_undefined_weak_noncode_empty_and_out_of_bounds_rejected(self):
        for change in ({"section": 0}, {"info": 0x22}, {"info": 0x11}, {"size": 0},
                       {"value": 0x100000}, {"value": 0x1000}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit(fixture(changes={"uml_kprobe_handle": change}), CONFIG)
        for flags in (0, 2, 4):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                audit(fixture(flags=flags), CONFIG)

    def test_trampoline_must_contain_expected_breakpoint(self):
        with self.assertRaises(ValueError):
            audit(fixture(trampoline=0xd65f03c0), CONFIG)

    def test_dynamic_table_cannot_masquerade_as_full_symtab(self):
        with self.assertRaises(ValueError):
            audit(fixture(table_kind=11), CONFIG)

    def test_required_and_forbidden_configs(self):
        for line in CONFIG.splitlines():
            with self.subTest(line=line), self.assertRaises(ValueError):
                audit(fixture(), CONFIG.replace(line + "\n", ""))
        for name in ("OPTPROBES", "KPROBES_ON_FTRACE", "KRETPROBE_ON_RETHOOK",
                     "UML_X86_64_USERSPACE_ONLY", "KSU_DISABLE_MANAGER", "KSU_DISABLE_POLICY"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit(fixture(), CONFIG + "CONFIG_" + name + "=y\n")

    def test_host_import_extensions_are_explicit_and_profile_scoped(self):
        names = json.loads((ROOT / "topics/arm64-uml-kprobes/host-imports.json").read_text())["symbols"]
        reference = {"schema": 1, "symbols": [], "reference_kernel_sha256": "fixture"}
        result = module_audit(fixture(imports=names), reference, kprobes=True)
        self.assertEqual(result["new_undefined_symbols"], sorted(names))
        with self.assertRaises(ValueError):
            module_audit(fixture(imports=names), reference)
        with self.assertRaises(ValueError):
            module_audit(fixture(imports=(*names, "unknown_internal_helper")), reference, kprobes=True)


class KprobeReport(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.output = self.root / "output"
        self.output.mkdir()
        self.build = self.root / "volume/build-android"
        (self.build / "module-probe").mkdir(parents=True)
        kernel = fixture()
        (self.build / "vmlinux").write_bytes(kernel)
        (self.build / ".config").write_text(CONFIG_NO_MODULES, newline="\n")
        module = bytearray(kernel)
        struct.pack_into("<H", module, 16, 1)
        (self.build / "module-probe/kernarium_module_probe.ko").write_bytes(module)
        self.write_json("module-link-audit.json", {"status": "passed", "kernel_sha256": hashlib.sha256(kernel).hexdigest()})
        self.write_json("kprobe-link-audit.json", audit(kernel, CONFIG_NO_MODULES))
        self.junit()

    def write_json(self, name, value):
        (self.output / name).write_text(json.dumps(value))

    def junit(self, names=TEST_NAMES, child="", status="run"):
        (self.output / "kprobe-tests.xml").write_text("<testsuite>" + "".join(
            f'<testcase name="{name}" status="{status}">{child}</testcase>' for name in names) + "</testsuite>")

    def report(self, **args):
        with contextlib.redirect_stdout(io.StringIO()):
            collect(self.root / "work", self.root / "volume", self.output,
                    args.pop("profile", "kprobe-probe"), "success", "success",
                    kprobe_tests=args.pop("kprobe_tests", "success"), **args)

    def result(self):
        return json.loads((self.output / "build-report.json").read_text())

    def test_complete_evidence_keeps_runtime_boundaries(self):
        self.report()
        result = self.result()
        self.assertEqual(result["compilation"], "passed")
        self.assertEqual(set(result["kprobe_backend_tests"].values()), {"passed"})
        self.assertEqual(result["linux_kprobe_execution"], "not-run")
        self.assertFalse(result["release_eligible"])

    def test_missing_native_test_fails_and_keeps_diagnostic_elf(self):
        self.junit(names=TEST_NAMES[:1])
        with self.assertRaises(SystemExit):
            self.report()
        self.assertEqual(self.result()["compilation"], "failed")
        self.assertTrue((self.output / "diagnostic-vmlinux").is_file())
        self.assertFalse((self.output / "experimental-vmlinux").exists())

    def test_skipped_failed_duplicate_and_unexecuted_tests_never_pass(self):
        for child in ("<skipped/>", "<failure/>", "<error/>"):
            with self.subTest(child=child):
                self.junit(child=child)
                self.assertNotIn("passed", kprobe_test_results(self.output, "success").values())
        self.junit(status="notrun")
        self.assertNotIn("passed", kprobe_test_results(self.output, "success").values())
        self.junit(names=(*TEST_NAMES, TEST_NAMES[0]))
        self.assertEqual(set(kprobe_test_results(self.output, "success").values()), {"invalid-evidence"})
        self.junit()
        self.assertNotIn("passed", kprobe_test_results(self.output, "failure").values())

    def test_config_changed_after_audit_is_rejected(self):
        (self.build / ".config").write_text(CONFIG + "# changed\n")
        with self.assertRaises(SystemExit):
            self.report()
        self.assertEqual(self.result()["kprobe_link_audit"], "input-hash-mismatch")

    def test_kernelsu_failure_does_not_claim_official_module_success(self):
        self.write_json("kernelsu-build.json", {"compilation": "failed", "link_audit": {"status": "not-run"}})
        self.report(profile="kernelsu-compile-probe", kernelsu_outcome="failure")
        self.assertEqual(self.result()["compilation"], "passed")
        self.assertEqual(self.result()["kernelsu_compilation"], "failed")
        self.assertNotIn("experimental-kernelsu.ko", self.result()["inventory"])

    def lkm_evidence(self):
        config = CONFIG + "CONFIG_MODULES=y\nCONFIG_MODULE_UNLOAD=y\nCONFIG_KSU=y\n"
        (self.build / ".config").write_text(config, newline="\n")
        kernel = (self.build / "vmlinux").read_bytes()
        self.write_json("kprobe-link-audit.json", audit(kernel, config))
        probe = self.build / "module-probe/kernarium_module_probe.ko"
        self.write_json("kernelsu-builtin-audit.json", {
            "status": "passed", "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
            "linux_module_loader": "enabled",
            "probe_link": {"status": "passed"},
            "probe_sha256": hashlib.sha256(probe.read_bytes()).hexdigest(),
            "config_sha256": hashlib.sha256(config.encode()).hexdigest()})
        return probe

    def test_lkm_requires_exact_self_test_and_does_not_claim_execution(self):
        self.lkm_evidence()
        self.report(profile="kernelsu-lkm-probe")
        self.assertEqual(self.result()["compilation"], "passed")
        self.assertEqual(self.result()["kernelsu_compilation"], "passed")
        self.assertEqual(self.result()["module_execution"], "not-run")
        self.assertFalse(self.result()["release_eligible"])
        self.assertIn("kernarium_module_probe.ko", self.result()["inventory"])

    def test_lkm_rejects_missing_link_receipt(self):
        self.lkm_evidence()
        receipt = json.loads((self.output / "kernelsu-builtin-audit.json").read_text())
        del receipt["probe_link"]
        self.write_json("kernelsu-builtin-audit.json", receipt)
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-lkm-probe")
        self.assertEqual(self.result()["probe_link_audit"], "not-run")

    def test_lkm_rejects_changed_self_test(self):
        probe = self.lkm_evidence()
        probe.write_bytes(probe.read_bytes() + b"changed")
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-lkm-probe")
        self.assertEqual(self.result()["compilation"], "failed")

    def test_lkm_rejects_missing_self_test(self):
        self.lkm_evidence().unlink()
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-lkm-probe")

    def test_builtin_rejects_lkm_evidence(self):
        self.lkm_evidence()
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-builtin-probe")

    def test_loader_settings_are_profile_specific(self):
        enabled = dict(CONFIG_MODULES="y", CONFIG_MODULE_UNLOAD="y")
        check_loader("", enabled, True)
        check_loader(CONFIG_NO_MODULES, {}, False)
        for settings in ({}, dict(CONFIG_MODULES="y"), dict(enabled, CONFIG_FOO="m"),
                         dict(enabled, CONFIG_MODULE_FORCE_LOAD="y"),
                         dict(enabled, CONFIG_MODULE_FORCE_UNLOAD="y")):
            with self.assertRaises(ValueError):
                check_loader("", settings, True)
        with self.assertRaises(ValueError):
            check_loader(CONFIG_NO_MODULES, enabled, False)

    def test_builtin_kernelsu_needs_audit_bound_to_kernel_and_config(self):
        (self.build / "module-probe/kernarium_module_probe.ko").unlink()
        (self.output / "module-link-audit.json").unlink()
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-builtin-probe")
        self.assertEqual(self.result()["kernelsu_compilation"], "failed")
        self.assertNotIn("experimental-vmlinux", self.result()["inventory"])
        self.write_json("kernelsu-builtin-audit.json", {
            "status": "passed", "kernel_sha256": hashlib.sha256((self.build / "vmlinux").read_bytes()).hexdigest(),
            "linux_module_loader": "disabled",
            "config_sha256": hashlib.sha256((self.build / ".config").read_bytes()).hexdigest()})
        self.report(profile="kernelsu-builtin-probe")
        self.assertEqual(self.result()["kernelsu_compilation"], "passed")
        self.assertEqual(self.result()["kernelsu_manager_and_authorization"], "not-run")
        self.assertEqual(self.result()["linux_module_loader"], "disabled")
        self.assertEqual(self.result()["module_relocation_link_audit"], "not-applicable")
        self.assertFalse(self.result()["probe_elf_present"])
        self.assertNotIn("kernarium_module_probe.ko", self.result()["inventory"])
        self.assertFalse(self.result()["release_eligible"])

    def test_builtin_kernelsu_rejects_enabled_module_loader(self):
        config = CONFIG + "CONFIG_MODULES=y\n"
        (self.build / ".config").write_text(config, newline="\n")
        kernel = (self.build / "vmlinux").read_bytes()
        self.write_json("kprobe-link-audit.json", audit(kernel, config))
        self.write_json("kernelsu-builtin-audit.json", {
            "status": "passed", "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
            "linux_module_loader": "disabled",
            "config_sha256": hashlib.sha256(config.encode()).hexdigest()})
        (self.build / "module-probe/kernarium_module_probe.ko").unlink()
        (self.output / "module-link-audit.json").unlink()
        with self.assertRaises(SystemExit):
            self.report(profile="kernelsu-builtin-probe")
        self.assertEqual(self.result()["linux_module_loader"], "enabled")
        self.assertEqual(self.result()["kernelsu_config_policy"], "failed")
        self.assertEqual(self.result()["compilation"], "failed")


if __name__ == "__main__":
    unittest.main()
