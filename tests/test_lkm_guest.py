# SPDX-License-Identifier: GPL-2.0-or-later
import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_lkm_guest as guest


CONSOLE = """[  0.7] LKMTEST release=demo
[  0.8] LKMTEST loading
[  0.9] kernarium-module-probe: execution self-test passed
[  1.0] LKMTEST loaded
[  1.1] LKMTEST result=42
[  1.2] kernarium-module-probe: unloaded
[  1.3] LKMTEST absent
[  1.4] LKMTEST complete
LKMHOST rc=0 status=0 end=1
"""


class LifecycleTests(unittest.TestCase):
    def test_ordered_console(self):
        self.assertEqual(guest.evaluate(CONSOLE, "demo", 0)["module_execution"], "passed")

    def test_every_event_required_in_order_once(self):
        lines = CONSOLE.splitlines(keepends=True)
        for index, line in enumerate(lines):
            for text in (CONSOLE.replace(line, ""), CONSOLE + line,
                         "".join(lines[index+1:] + lines[:index+1])):
                if text != CONSOLE:
                    with self.subTest(text=text):
                        self.assertEqual(guest.evaluate(text, "demo", 0)["module_execution"], "failed")

    def test_failed_or_partial_evidence(self):
        for text in ("", CONSOLE.replace("42", "420"), CONSOLE.replace("demo", "other"),
                     CONSOLE.replace("end=1", "end=2"), CONSOLE + "Kernel panic",
                     CONSOLE + "LKMTEST FAIL delete_module", CONSOLE + "Oops: test"):
            self.assertEqual(guest.evaluate(text, "demo", 0)["module_execution"], "failed")
        for code in (None, -9, 1):
            self.assertEqual(guest.evaluate(CONSOLE, "demo", code)["module_execution"], "failed")

    def test_rejected_branch_even_on_clean_shutdown(self):
        log = """[    0.40][    T1] LKMTEST release=demo
[    0.40][    T1] LKMTEST loading
[    0.40][    T1] arm64 UML modules: kernarium_module_probe: unsupported, out-of-bounds, unaligned or overflowing RELA type 283 at 8
[    0.42][    T1] LKMTEST FAIL finit_module
[    0.42][    T1] LKMTEST errno=8
LKMHOST rc=0 status=0 end=1
"""
        result = guest.evaluate(log, "demo", 0)
        self.assertEqual(result["module_execution"], "failed")
        self.assertEqual(result["failure_stage"], "finit_module")
        self.assertEqual(result["guest_errno"], 8)
        self.assertEqual(result["rejected_relocation"], {"type": 283, "index": 8})
        self.assertEqual(guest.evaluate(log.splitlines()[2] + "\n" + CONSOLE, "demo", 0)
                         ["module_execution"], "failed")

    def test_receipt_requires_matching_artifacts_and_abs64(self):
        link = {"status": "passed", "imports": ["_printk", "param_ops_int"]}
        data = {"probe_link_audit": "passed", "inventory": {
            name: {"sha256": name} for name in (guest.KERNEL, guest.MODULE, "resolved.config")}}
        audit = {"probe_link": link, "probe_vermagic": "demo", "probe_sha256": guest.MODULE,
                 "kernel_sha256": guest.KERNEL, "config_sha256": "resolved.config"}
        guest.check_receipt(data, audit, link, "demo", [257])
        for key in audit:
            with self.subTest(key=key), self.assertRaises(ValueError):
                guest.check_receipt(data, {**audit, key: None}, link, "demo", [257])
        for kinds in ([], [283, 283], [257, 283]):
            with self.assertRaisesRegex(ValueError, "ABS64"):
                guest.check_receipt(data, audit, link, "demo", kinds)

    def test_wrong_build_rejected_before_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "build-report.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "wrong LKM build report"):
                guest.verify(Path(tmp))
