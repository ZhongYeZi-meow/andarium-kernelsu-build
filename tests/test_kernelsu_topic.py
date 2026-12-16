# SPDX-License-Identifier: GPL-2.0-or-later
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import materialize_kernelsu_topic as topic


class KernelSUAdaptation(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((ROOT / "tests/fixtures/kernelsu-context.json").read_text())
        self.original = {name: value["text"].encode() for name, value in self.fixture["inputs"].items()}
        for name, data in self.original.items():
            self.assertEqual(hashlib.sha256(data).hexdigest(), self.fixture["inputs"][name]["sha256"])

    def test_fixed_official_context_and_preserved_policy(self):
        result = topic.adapt(self.original, 32765)
        for name in self.original:
            if name.startswith(("manager/", "policy/", "selinux/", "include/uapi/", "preinit/")):
                self.assertEqual(result[name], self.original[name], name)
        self.assertIn(b"KSU_VERSION := 32765", result["upstream-version.mk"])
        self.assertNotIn(b"git fetch", result["Kbuild"])

    def test_bad_late_context_is_rejected(self):
        original = {**self.original, "hook/tp_marker.h": b"unreviewed context\n"}
        with self.assertRaises(ValueError):
            topic.adapt(original, 32765)

    def test_supercall_fd_handoff_has_stage_and_address_diagnostics(self):
        result = topic.adapt(self.original, 32765)
        source = result["supercall/supercall.c"].decode()
        for marker in (
            "KernelSU: registering reboot kprobe",
            "KernelSU: reboot kprobe registration failed",
            "KernelSU: reboot kprobe registered symbol=%s site=%pS (%px)",
            "KernelSU: driver-fd magic matched at %pS (%px)",
            "KernelSU: driver-fd task-work allocation failed at %pS (%px)",
            "KernelSU: driver-fd task_work_add failed at %pS (%px)",
            "KernelSU: driver-fd callback pid=%d output=%px fd=%d",
            "KernelSU: driver-fd copy_to_user failed pid=%d output=%px",
            "KernelSU: get_unused_fd_flags failed",
            "KernelSU: anon_inode_getfile failed",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        self.assertEqual(source.count("KernelSU: driver-fd magic matched"), 1)
        self.assertIn("p->addr, p->addr, current->pid", source)

    def test_uml_syscall_adapter_logs_initialization_and_hook_sites(self):
        source = (topic.PAYLOAD / "kernel/hook/uml/syscall_hook.c").read_text()
        for marker in (
            "KernelSU: UML syscall adapter ready",
            "KernelSU: UML routed hook rejected",
            "KernelSU: UML routed hook failed nr=%d slot=%px",
            "KernelSU: UML routed hook installed nr=%d slot=%px",
            "KernelSU: UML direct hook patch failed nr=%d slot=%px",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

    def test_invalid_linux_context_does_not_write_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for name, text in (("drivers/Kconfig", "wrong context\n"),
                               ("drivers/Makefile", "obj-y += base/\n"),
                               ("arch/um/os-Darwin/Makefile", "USER_OBJS += kprobes.o\n")):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            before = {p.relative_to(source): p.read_bytes() for p in source.rglob("*") if p.is_file()}
            with patch.object(topic, "official_files", return_value=self.original), self.assertRaises(ValueError):
                topic.materialize(source, source, self.fixture["upstream"], 32765)
            self.assertEqual(before, {p.relative_to(source): p.read_bytes() for p in source.rglob("*") if p.is_file()})

    def test_materialization_records_both_upstream_and_adapted_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for name, text in (("drivers/Kconfig", 'menu "Drivers"\n\nendmenu\n'),
                               ("drivers/Makefile", "obj-y += base/\n"),
                               ("arch/um/os-Darwin/Makefile", "USER_OBJS += kprobes.o\n")):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            with patch.object(topic, "official_files", return_value=self.original):
                receipt = topic.materialize(source, source, self.fixture["upstream"], 32765)
            for name, digest in receipt["integrated_files_sha256"].items():
                self.assertEqual(hashlib.sha256((source / topic.DEST / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(receipt["runtime_execution"], "not-run")
            self.assertTrue((source / "arch/um/os-Darwin/ksu.c").is_file())


if __name__ == "__main__":
    unittest.main()
