#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Commit the reviewed Linux topic and use Kernarium's canonical regenerators."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from prepare_sources import ROOT, topic_inputs, kprobe_inputs
import materialize_kprobe_topic as kprobe_topic
import materialize_kernelsu_topic as kernelsu_topic

COMMON = "codex/linux-6.18-common"
ARM64 = "codex/linux-6.18-darwin"
X86 = "codex/linux-6.18-darwin-x86_64"
PAYLOAD = ROOT / "topics/arm64-module-relocations"
FILES = ("arch/arm64/um/module.c", "arch/arm64/um/module-reloc.h")
GENERATED = (
    "kernel/common/patches",
    "kernel/mainline-6.18/patches",
    "kernel/mainline-6.18/slices/x86_64/patches",
)


def run(cwd: Path, *args: str, timeout: int = 600, capture: bool = False) -> str:
    result = subprocess.run(args, cwd=cwd, check=True, timeout=timeout,
                            stdin=subprocess.DEVNULL, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return (result.stdout or "").strip()


def git(cwd: Path, *args: str, capture: bool = False) -> str:
    return run(cwd, "git", *args, capture=capture)


def materialize_topic(source: Path) -> None:
    makefile = source / "arch/arm64/um/Makefile"
    text = makefile.read_text(encoding="utf-8")
    anchor = "include $(srctree)/arch/um/scripts/Makefile.rules\n"
    if text.count(anchor) != 1 or "obj-$(CONFIG_MODULES) += module.o" in text:
        raise ValueError("unreviewed arm64 UML Kbuild context")
    for name in FILES:
        if (source / name).exists() or (source / name).is_symlink():
            raise ValueError(f"refusing to replace Linux source: {name}")
    # Validate everything before touching the editable Linux topic source.
    contents = {name: (PAYLOAD / name).read_bytes() for name in FILES}
    for name, content in contents.items():
        (source / name).write_bytes(content)
    makefile.write_text(text.replace(anchor, "obj-$(CONFIG_MODULES) += module.o\n\n" + anchor),
                        encoding="utf-8", newline="\n")


PROBE_HOST = "arch/um/os-Darwin/module-probe-rx.c"
PROBE_INPUTS = ("arch/um/os-Darwin/Makefile", "kernel/module/main.c", "kernel/module/strict_rwx.c")


def materialize_probe_rx(source: Path) -> None:
    """Only the diagnostic build gets the Darwin self-test text transition."""
    output = source / PROBE_HOST
    if output.exists() or output.is_symlink():
        raise ValueError("refusing to overwrite module host source")
    texts = {}
    for name in PROBE_INPUTS:
        path = source / name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):
            raise ValueError("invalid module input: " + name)
        texts[name] = path.read_text(encoding="utf-8")

    def insert(name, anchor, before):
        if texts[name].count(anchor) != 1:
            raise ValueError("unreviewed module publication context: " + name)
        texts[name] = texts[name].replace(anchor, before + anchor)

    make, main, strict = PROBE_INPUTS
    insert(make, "CFLAGS_main.o += -Wno-frame-larger-than\n",
           "obj-$(CONFIG_MODULES) += module-probe-rx.o\nUSER_OBJS += module-probe-rx.o\n\n")
    insert(main, "\tmod->mem[type].size = size;\n", """#ifdef CONFIG_UML_ARM64
	/* Reserve whole Darwin pages before allocating either text section. */
	if (type == MOD_TEXT || type == MOD_INIT_TEXT) {
		unsigned long rounded = ALIGN((unsigned long)mod->mem[type].size, 16384UL);

		if (!rounded || rounded > UINT_MAX)
			return -EOVERFLOW;
		size = rounded;
	}
#endif
""")
    insert(strict, "int module_enable_text_rox(const struct module *mod)\n", """#ifdef CONFIG_UML_ARM64
extern int os_uml_probe_text_rx(void *base, unsigned long length);
#endif

""")
    insert(strict, "\t\tif (mem->is_rox)\n", """#ifdef CONFIG_UML_ARM64
		/* Restrict this experiment to the fixed initramfs probe. */
		if (strcmp(mod->name, "kernarium_module_probe") ||
		    mod->state != MODULE_STATE_UNFORMED || mem->is_rox)
			return -EPERM;
		if (!mem->base && !mem->size)
			continue;
		ret = os_uml_probe_text_rx(mem->base, mem->size);
		if (ret) {
			pr_err("UML probe: text RX failed type=%d err=%d\\n", type, ret);
			return ret;
		}
		pr_info("UML probe: verified RX %s\\n",
			type == MOD_INIT_TEXT ? "init" : "core");
		continue;
#endif
""")
    output.write_bytes((PAYLOAD / PROBE_HOST).read_bytes())
    for name, text in texts.items():
        (source / name).write_text(text, encoding="utf-8", newline="\n")


def apply(work: Path, source: Path, output: Path, kprobes: bool = False, kernelsu: bool = False,
          probe_rx: bool = False) -> None:
    if sys.platform != "darwin":
        raise ValueError("Linux topics are replayed only on the case-sensitive macOS runner")
    kernarium = work / "kernarium"
    receipt_path = work / "source-receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    topic = receipt["module_relocation_topic"]
    if topic["applied"] or topic["inputs"] != topic_inputs():
        raise ValueError("topic already applied or its reviewed inputs changed")
    probes = receipt["kprobe_topic"]
    ksu = receipt["kernelsu_topic"]
    if kernelsu and (not kprobes or ksu["applied"] or ksu["inputs"] != kernelsu_topic.inputs()):
        raise ValueError("invalid KernelSU topic prerequisites or changed inputs")
    if kprobes and (probes["applied"] or probes["inputs"] != kprobe_inputs()):
        raise ValueError("kprobe topic already applied or its reviewed inputs changed")
    prepare = "kernel/mainline-6.18/scripts/prepare-source.sh"
    regenerate = "kernel/mainline-6.18/scripts/rebase-patches.sh"
    # Canonical preparation checks the source's provenance and filesystem.
    run(kernarium, "bash", prepare, "--verify", "--no-fetch")
    run(kernarium, "bash", prepare, "--slice", "x86_64", "--no-fetch", timeout=900)
    run(kernarium, "bash", prepare, "--slice", "x86_64", "--verify", "--no-fetch")
    if git(source, "status", "--porcelain", "--untracked-files=all", capture=True):
        raise ValueError("refusing to edit a dirty Linux replay")
    old_common = git(source, "rev-parse", COMMON, capture=True)
    git(source, "checkout", "--quiet", COMMON)
    materialize_topic(source)
    git(source, "add", "--", *FILES, "arch/arm64/um/Makefile")
    git(source, "diff", "--cached", "--check")
    # Inherit the runner's already-configured Git identity; never override it.
    git(source, "commit", "-m", "arm64/um: apply bounded RELA relocations to unpublished modules",
        "-m", "Implement probe-relevant data and instruction relocations with bounds and range checks. "
        "Reject unsupported operations, far branches requiring PLTs, and published text. "
        "Keep the relocation ABI independent of the userspace slice.")
    topic_commit = git(source, "rev-parse", "HEAD", capture=True)
    head = topic_commit
    if kprobes:
        kprobe_topic.materialize_topic(source)
        git(source, "add", "--", *kprobe_topic.FILES, *kprobe_topic.EDITED)
        git(source, "diff", "--cached", "--check")
        git(source, "commit", "-m", "arm64/um: implement opt-in Darwin BRK and return probes",
            "-m", "Preserve logical IRQ and per-CPU probe state through native A64 XOL traps. "
            "Publish RX slots and propagate text replacement errors. "
            "Reject unsupported instructions and keep signed iOS text unqualified.")
        head = git(source, "rev-parse", "HEAD", capture=True)
        probes.update({"applied": True, "topic_commit": head})
    if kernelsu:
        history = receipt["kernelsu_history"]
        if not history["complete"]:
            raise ValueError("official KernelSU version needs complete pinned history")
        details = kernelsu_topic.materialize(source, work / "kernelsu",
                    receipt["sources"]["kernelsu"]["commit"], history["upstream_version"])
        git(source, "add", "--", "drivers/kernelsu", "drivers/Kconfig", "drivers/Makefile",
            "arch/um/os-Darwin/Makefile", "arch/um/os-Darwin/ksu.c", "kernel/reboot.c")
        git(source, "diff", "--cached", "--check")
        git(source, "commit", "-m", "arm64/um: integrate pinned official KernelSU with UML syscall adapters",
            "-m", "Keep the six-argument syscall ABI and dispatch after ptrace and seccomp. "
            "Retain official Manager, policy and SELinux code. Use Darwin memory protection "
            "for bounded read-only page replacement without native fixmaps.")
        head = git(source, "rev-parse", "HEAD", capture=True)
        ksu.update({"applied": True, "topic_commit": head, **details})
    if probe_rx:
        if not kernelsu or not kprobes:
            raise ValueError("probe RX requires the dedicated LKM profile")
        materialize_probe_rx(source)
        git(source, "add", "--", PROBE_HOST, *PROBE_INPUTS)
        git(source, "diff", "--cached", "--check")
        git(source, "commit", "-m", "um: publish isolated self-test module text as verified RX")
        head = git(source, "rev-parse", "HEAD", capture=True)
        topic["probe_rx_commit"] = head
    git(source, "rebase", "--onto", head, old_common, ARM64)
    # These are the only writers of generated patches, series and final trees.
    run(kernarium, "bash", regenerate)
    run(kernarium, "bash", regenerate, "--slice", "x86_64", timeout=900)
    run(kernarium, "bash", prepare, "--slice", "x86_64", "--verify", "--no-fetch")
    run(kernarium, "bash", prepare, "--slice", "arm64", "--no-fetch")
    run(kernarium, "bash", prepare, "--verify", "--no-fetch")

    output.mkdir(parents=True, exist_ok=True)
    # Include newly generated topics in a portable delivery diff, without
    # staging or committing the first-party repository's existing changes.
    new_files = git(kernarium, "ls-files", "--others", "--exclude-standard", "--",
                    *GENERATED, capture=True).splitlines()
    if new_files:
        git(kernarium, "add", "--intent-to-add", "--", *new_files)
    git(kernarium, "diff", "--check")
    diff = subprocess.run(["git", "diff", "--binary", "--", *GENERATED], cwd=kernarium,
                           check=True, timeout=120, stdout=subprocess.PIPE,
                           stdin=subprocess.DEVNULL).stdout
    if not diff:
        raise ValueError("canonical regeneration produced no deliverable")
    (output / "generated-kernel-series.patch").write_bytes(diff)
    generated = {}
    changed = git(kernarium, "diff", "--name-only", "--", *GENERATED, capture=True).splitlines()
    for relative in changed:
        path = kernarium / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"unexpected generated deletion or symlink: {relative}")
        generated[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    topic.update({
        "applied": True,
        "topic_commit": topic_commit,
        "arm64_tree": git(source, "rev-parse", ARM64 + "^{tree}", capture=True),
        "x86_64_tree": git(source, "rev-parse", X86 + "^{tree}", capture=True),
        "generated_files_sha256": generated,
        "generated_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "managed_branch_verification": "passed",
        "fresh_replay_verification": "pending",
    })
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    # Also prove the generated series can be replayed from the pinned base,
    # not merely that the edited managed checkout has the expected tree.
    run(kernarium, "bash", "kernel/mainline-6.18/scripts/verify-replay.sh",
        "--work-root", str(source.parent / "verify-module-topic"), "--skip-build", timeout=1500)
    topic["fresh_replay_verification"] = "passed"
    if kprobes:
        for key in ("arm64_tree", "x86_64_tree", "generated_files_sha256",
                    "generated_diff_sha256", "managed_branch_verification", "fresh_replay_verification"):
            probes[key] = topic[key]
    if kernelsu:
        for key in ("arm64_tree", "x86_64_tree", "generated_files_sha256", "generated_diff_sha256",
                    "managed_branch_verification", "fresh_replay_verification"):
            ksu[key] = topic[key]
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(topic, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kprobes", action="store_true")
    parser.add_argument("--kernelsu", action="store_true")
    parser.add_argument("--probe-rx", action="store_true")
    args = parser.parse_args()
    apply(args.work.resolve(), args.source.resolve(), args.output.resolve(), args.kprobes, args.kernelsu, args.probe_rx)
