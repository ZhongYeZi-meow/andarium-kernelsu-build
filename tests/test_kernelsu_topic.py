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


REBOOT = ("#include <linux/uaccess.h>\n"
          "\t/* We only trust the superuser with rebooting the system. */\n"
          "\tif (!ns_capable(pid_ns->user_ns, CAP_SYS_BOOT))\n\t\treturn -EPERM;\n")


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

    def test_builtin_driver_fd_is_single_and_keeps_ioctl_checks(self):
        source = topic.adapt(self.original, 32765)["supercall/supercall.c"].decode()
        self.assertNotIn("register_kprobe(", source)
        self.assertNotIn("task_work_add(", source)
        self.assertIn("ksu_install_fd_with_permissions(O_CLOEXEC, 0)", source)
        self.assertIn("return ksu_supercall_handle_ioctl(", source)
        self.assertIn("in_compat_syscall()", source)
        self.assertIn("magic1 != KSU_INSTALL_MAGIC1 || magic2 != KSU_INSTALL_MAGIC2", source)
        self.assertEqual(source.count("fd = ksu_install_fd();"), 1)
        self.assertIn("if (fd >= 0)\n            ksu_close_fd(fd);", source)
        self.assertLess(source.index("copy_to_user(arg,"), source.index("driver-fd UML builtin reply"))
        for marker in ("get_unused_fd_flags failed", "anon_inode_getfile failed",
                       "driver-fd copy_to_user failed", "driver-fd UML builtin request"):
            self.assertIn(marker, source)

        self.assertIn('pr_info("driver-fd UML builtin ready', source)
        for event in ("request", "reply"):
            self.assertIn(f'pr_debug_ratelimited("driver-fd UML builtin {event}', source)
        for event in ("released", "installed"):
            self.assertIn(f'pr_debug("ksu fd {event}', source)

    def test_reboot_integration_is_builtin_only_and_preserves_linux(self):
        source = topic.integrate_reboot(REBOOT)
        self.assertEqual(source.count("\tksu_uml_driver_fd("), 1)
        self.assertEqual(source.count("#if defined(CONFIG_UML_ARM64) && defined(CONFIG_KSU)"), 2)
        self.assertTrue(source.endswith(REBOOT[REBOOT.index("\t/* We only"):]))
        with self.assertRaises(ValueError):
            topic.integrate_reboot(source)
        with self.assertRaises(ValueError):
            topic.integrate_reboot(REBOOT.replace("We only", "We never"))

    def test_reject_unreviewed_driver_changes(self):
        name = "supercall/supercall.c"
        with self.assertRaisesRegex(ValueError, "unreviewed upstream driver"):
            topic.adapt({**self.original, name: self.original[name] + b"\n"}, 32765)

    def test_uml_syscall_adapter_logs_initialization_and_hook_sites(self):
        source = (topic.PAYLOAD / "kernel/hook/uml/syscall_hook.c").read_text()
        for marker in (
            "KernelSU: UML syscall adapter ready",
            "KernelSU: UML routed hook rejected",
            "KernelSU: UML routed hook failed nr=%d",
            "KernelSU: UML routed hook installed nr=%d",
            "KernelSU: UML direct hook patch failed nr=%d",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)

        self.assertNotIn("%px", source)
        self.assertNotIn("%pS", source)
        for kind in ("direct", "routed"):
            self.assertIn(f'pr_debug("KernelSU: UML {kind} hook installed', source)

    def test_invalid_linux_context_does_not_write_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for name, text in (("drivers/Kconfig", "wrong context\n"),
                               ("drivers/Makefile", "obj-y += base/\n"),
                               ("arch/um/os-Darwin/Makefile", "USER_OBJS += kprobes.o\n"),
                               ("kernel/reboot.c", REBOOT)):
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
                               ("arch/um/os-Darwin/Makefile", "USER_OBJS += kprobes.o\n"),
                               ("kernel/reboot.c", REBOOT)):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            with patch.object(topic, "official_files", return_value=self.original):
                receipt = topic.materialize(source, source, self.fixture["upstream"], 32765)
            for name, digest in receipt["integrated_files_sha256"].items():
                self.assertEqual(hashlib.sha256((source / topic.DEST / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(receipt["runtime_execution"], "not-run")
            self.assertTrue((source / "arch/um/os-Darwin/ksu.c").is_file())
            reboot = (source / "kernel/reboot.c").read_bytes()
            self.assertEqual(hashlib.sha256(reboot).hexdigest(), receipt["reboot_sha256"])
            self.assertEqual(reboot.decode(), topic.integrate_reboot(REBOOT))


if __name__ == "__main__":
    unittest.main()
