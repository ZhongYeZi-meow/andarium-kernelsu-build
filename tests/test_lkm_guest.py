# SPDX-License-Identifier: GPL-2.0-or-later
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_lkm_guest as guest
import check_ksu_gki_abi as abi
import apply_module_topic as topic
from prepare_sources import topic_inputs


CONSOLE = """[  0.7] LKMTEST release=demo
[  0.8] LKMTEST loading
[  0.8] UML probe: verified RX core
[  0.8] UML probe: verified RX init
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

    def test_instruction_abort_49955548029(self):
        log = ("LKMTEST loading\nDarwin POSIX fault signal=10 pc=0x600060b14000 "
               "far=0x600060b14000 esr=0x8200000f\n")
        result = guest.evaluate(log + "Kernel panic - not syncing: Kernel mode signal 10", "demo", -6)
        self.assertEqual(result["module_execution"], "failed")
        self.assertEqual(result["darwin_fault"], {"signal": 10, "pc_equals_far": True,
                         "esr": "0x8200000f", "instruction_permission_fault": True})
        fault_only = log.splitlines()[1]
        for line in (fault_only, "Darwin POSIX fault signal=10", "UML probe: text RX failed type=0 err=-13"):
            self.assertEqual(guest.evaluate(CONSOLE + line, "demo", 0)["module_execution"], "failed")
        self.assertFalse(guest.evaluate(log.replace("0x8200000f", "0x9200000f"), "demo", -6)
                         ["darwin_fault"]["instruction_permission_fault"])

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


class PublicationTests(unittest.TestCase):
    def test_cli_knows_probe_rx(self):
        result = subprocess.run([sys.executable, str(guest.ROOT / "scripts/apply_module_topic.py"),
                                 "--help"], capture_output=True, check=True, text=True)
        self.assertIn("--probe-rx", result.stdout)

    def test_validate_every_context_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = [root / name for name in topic.PROBE_INPUTS]
            for path in files:
                path.parent.mkdir(exist_ok=True, parents=True)
            files[0].write_text("CFLAGS_main.o += -Wno-frame-larger-than\n")
            files[1].write_text("\tmod->mem[type].size = size;\n")
            files[2].write_text("int module_enable_text_rox(const struct module *mod)\n")
            before = [p.read_bytes() for p in files]
            with self.assertRaisesRegex(ValueError, "unreviewed"):
                topic.materialize_probe_rx(root)
            self.assertEqual(before, [p.read_bytes() for p in files])
            self.assertFalse((root / topic.PROBE_HOST).exists())
            files[2].write_text(files[2].read_text() + "\t\tif (mem->is_rox)\n")
            topic.materialize_probe_rx(root)
            self.assertEqual((root / topic.PROBE_HOST).read_bytes(),
                             (topic.PAYLOAD / topic.PROBE_HOST).read_bytes())
            with self.assertRaisesRegex(ValueError, "overwrite"):
                topic.materialize_probe_rx(root)

    def test_require_replay_and_linked_publisher(self):
        inputs = topic_inputs()
        evidence = {"probe_rx_commit": "1" * 40, "fresh_replay_verification": "passed",
                    "inputs": inputs}
        receipt = {"module_relocation_topic": evidence}
        symbols = [{"name": "os_uml_probe_text_rx", "size": 4, "section_index": 1, "type": 2}]
        self.assertEqual(guest.check_rx_source(receipt, symbols), "1" * 40)
        with self.assertRaisesRegex(ValueError, "missing linked"):
            guest.check_rx_source(receipt, [])
        for key in ("inputs", "probe_rx_commit", "fresh_replay_verification"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                guest.check_rx_source({"module_relocation_topic": {
                    k: ({} if k == "inputs" else "") if k == key else v
                    for k, v in evidence.items()}}, symbols)


class GkiRejection(unittest.TestCase):
    transcript = """[ 0.1] LKMTEST release=demo
[ 0.2] LKMTEST loading
[ 0.3] module kernelsu: .gnu.linkonce.this_module section size must match the kernel's built struct module size at run time
[ 0.4] LKMTEST rejected errno=8
[ 0.5] LKMTEST absent
LKMHOST rc=0 status=0 end=1
"""

    def test_rejection_is_not_execution(self):
        result = abi.evaluate(self.transcript, "demo", 0)
        self.assertTrue(result["abi_rejection_verified"])
        self.assertEqual(result["module_execution"], "not-run")
        self.assertEqual(result["load_result"], "rejected-ENOEXEC")
        self.assertEqual(guest.evaluate(self.transcript, "demo", 0)["module_execution"], "failed")

    def test_inconclusive(self):
        log = self.transcript
        for text in [log.replace(line, "") for line in log.splitlines()] + [
                log.replace("errno=8", "errno=1"), log.replace("demo", "other"),
                log + "Kernel panic", log + "LKMTEST loaded", log + log, CONSOLE]:
            with self.subTest(text=text):
                self.assertFalse(abi.evaluate(text, "demo", 0)["abi_rejection_verified"])
        for rc in (None, -6, 1):
            self.assertFalse(abi.evaluate(log, "demo", rc)["abi_rejection_verified"])

    def test_wrong_report_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "build-report.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "exact diagnostic build"):
                abi.verify(path, path / abi.ASSET)
