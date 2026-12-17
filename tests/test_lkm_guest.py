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

    def test_wrong_build_rejected_before_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "build-report.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "wrong LKM build report"):
                guest.verify(Path(tmp))
