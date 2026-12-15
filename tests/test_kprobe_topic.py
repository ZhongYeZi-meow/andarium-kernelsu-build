# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate fixed Linux edit contexts and fail-before-write topic integration."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import materialize_kprobe_topic as topic
from prepare_sources import ROOT, kprobe_inputs


class KprobeTopic(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.source = self.root / "subset"
        fixture = json.loads((ROOT / "tests/fixtures/kprobe-context.json").read_text())
        self.original = {}
        for name, meta in fixture["inputs"].items():
            data = meta["text"].encode()
            self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"])
            self.assertEqual(hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(), meta["blob"])
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.original[name] = data

    def snapshot(self):
        return {p.relative_to(self.source).as_posix(): p.read_bytes()
                for p in self.source.rglob("*") if p.is_file() and not p.is_symlink()}

    def test_pinned_contexts_and_payload(self):
        topic.materialize_topic(self.source)
        result = self.snapshot()
        self.assertEqual(set(result), set(topic.EDITED) | set(topic.FILES))
        for name in topic.FILES:
            self.assertEqual(result[name], (topic.PAYLOAD / name).read_bytes())
        for name in topic.EDITED:
            self.assertNotEqual(result[name], self.original[name])
        with self.assertRaises(ValueError):
            topic.materialize_topic(self.source)
        self.assertEqual(result, self.snapshot())

    def test_newer_linux_cleanup_is_preserved(self):
        name = "kernel/kprobes.c"
        upstream = self.original[name].decode()
        old = '''		ret = arm_kprobe(p);
		if (ret) {
			hlist_del_rcu(&p->hlist);
			synchronize_rcu();
		}
'''
        fixed = '''		ret = arm_kprobe(p);
		if (ret) {
			hlist_del_rcu(&p->hlist);
			synchronize_rcu();
			arch_remove_kprobe(p);
			return ret;
		}
'''
        self.assertEqual(upstream.count(old), 1)
        path = self.source / name
        path.write_text(upstream.replace(old, fixed, 1))
        topic.materialize_topic(self.source)
        result = path.read_text()
        self.assertEqual(result.count(fixed), 1)
        self.assertNotIn(old, result)

    def test_bad_last_input_does_not_partially_write(self):
        path = self.source / topic.EDITED[-1]
        path.write_text("unreviewed upstream code\n")
        before = self.snapshot()
        with self.assertRaises(ValueError):
            topic.materialize_topic(self.source)
        self.assertEqual(before, self.snapshot())

    def test_duplicate_context_rejected_without_writes(self):
        for name in ("arch/um/kernel/uml.lds.S", "arch/um/kernel/dyn.lds.S"):
            with self.subTest(linker_script=name):
                path = self.source / name
                path.write_bytes(self.original[name] + b"    IRQENTRY_TEXT\n")
                before = self.snapshot()
                with self.assertRaises(ValueError):
                    topic.materialize_topic(self.source)
                self.assertEqual(before, self.snapshot())
                path.write_bytes(self.original[name])

    def test_bad_header_kbuild_does_not_partially_write(self):
        path = self.source / "arch/um/include/asm/Kbuild"
        path.write_bytes(path.read_bytes().replace(b"generic-y += kprobes.h\n", b""))
        before = self.snapshot()
        with self.assertRaises(ValueError):
            topic.materialize_topic(self.source)
        self.assertEqual(before, self.snapshot())

    def test_header_selection_preserves_other_uml_subarchitectures(self):
        make = shutil.which("gmake") or shutil.which("make")
        if not make:
            self.skipTest("GNU Make is unavailable")
        topic.materialize_topic(self.source)
        # HEADER_ARCH is exported by arch/um/Makefile even when auto.conf is
        # not loaded by Makefile.asm-headers. Its generated include directory
        # precedes arch/arm64/um, so a generic wrapper would hide our header.
        makefile = self.source / "headers.mk"
        makefile.write_text("include arch/um/include/asm/Kbuild\n"
                            "all:\n\t@echo $(generic-y)\n", encoding="utf-8")
        for arch in ("arm64", "x86", ""):
            with self.subTest(header_arch=arch):
                reply = subprocess.run(
                    [make, "--no-print-directory", "-rR", "-f", makefile.name,
                     "HEADER_ARCH=" + arch], cwd=self.source, check=True,
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual("kprobes.h" in reply.stdout.split(), arch != "arm64")

    def test_symlink_input_cannot_write_outside_subset(self):
        path = self.source / topic.EDITED[-1]
        external = self.root / "outside"
        external.write_bytes(path.read_bytes())
        path.unlink()
        try:
            path.symlink_to(external)
        except OSError as error:
            self.skipTest(f"symlink creation not available: {error}")
        before = external.read_bytes()
        with self.assertRaises(ValueError):
            topic.materialize_topic(self.source)
        self.assertEqual(before, external.read_bytes())
        self.assertFalse((self.source / topic.FILES[0]).exists())

    def test_input_inventory_covers_editor_and_all_payload(self):
        inputs = kprobe_inputs()
        self.assertIn("scripts/materialize_kprobe_topic.py", inputs)
        for name in topic.FILES:
            self.assertIn("topics/arm64-uml-kprobes/" + name, inputs)
        self.assertIn("topics/arm64-uml-kprobes/host-imports.json", inputs)


if __name__ == "__main__":
    unittest.main()
