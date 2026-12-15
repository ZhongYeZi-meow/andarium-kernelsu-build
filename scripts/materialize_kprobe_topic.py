#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Edit the managed Linux topic; generated patch files are never inputs here."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = ROOT / "topics/arm64-uml-kprobes"
FILES = tuple(path.relative_to(PAYLOAD).as_posix()
              for path in sorted((PAYLOAD / "arch").rglob("*")) if path.is_file())


def replace_once(text: str, before: str, after: str, name: str) -> str:
    if text.count(before) != 1:
        raise ValueError(f"unreviewed kprobe integration context: {name}")
    return text.replace(before, after)


def edits(original: dict[str, str]) -> dict[str, str]:
    result = dict(original)

    def edit(name: str, before: str, after: str) -> None:
        result[name] = replace_once(result[name], before, after, name)

    name = "arch/arm64/um/Makefile"
    edit(name, "obj-$(CONFIG_MODULES) += module.o\n",
         "obj-$(CONFIG_MODULES) += module.o\n"
         "obj-$(CONFIG_KPROBES) += kprobes.o kprobes-decode.o kprobes-trampoline.o\n")
    name = "arch/um/Kconfig"
    edit(name, "config MMU\n", '''config UML_ARM64_KPROBES
	bool "Experimental Darwin arm64 kernel probes"
	depends on UML_ARM64 && !UML_X86_64_USERSPACE_ONLY
	select HAVE_KPROBES
	select HAVE_KRETPROBES
	help
	  Provide native A64 BRK/XOL probes on a Darwin host which permits
	  unsigned RX memory and text replacement. Unsupported instructions
	  and immutable code mappings are rejected, not silently bypassed.
	  This does not enable probes for the x86-64 userspace slice.

config MMU
''')
    name = "arch/um/os-Darwin/Makefile"
    edit(name, "obj-$(CONFIG_SMP) += smp.o\n",
         "obj-$(CONFIG_SMP) += smp.o\nobj-$(CONFIG_KPROBES) += kprobes.o\n")
    edit(name, "CFLAGS_main.o += -Wno-frame-larger-than\n",
         "USER_OBJS += kprobes.o\n\nCFLAGS_main.o += -Wno-frame-larger-than\n")
    name = "arch/um/include/asm/Kbuild"
    edit(name, "generic-y += kprobes.h\n", '''# The generated asm directory precedes the subarchitecture's UML headers.
# HEADER_ARCH is exported to Makefile.asm-headers without requiring auto.conf.
ifneq ($(HEADER_ARCH),arm64)
generic-y += kprobes.h
endif
''')
    name = "arch/um/include/asm/ptrace-generic.h"
    edit(name, "#define instruction_pointer(regs) PT_REGS_IP(regs)\n",
         "#define instruction_pointer(regs) PT_REGS_IP(regs)\n"
         "#define instruction_pointer_set(regs, value) (PT_REGS_IP(regs) = (value))\n")
    # Darwin uses dyn.lds.S; static UML links select uml.lds.S instead.
    for name in ("arch/um/kernel/uml.lds.S", "arch/um/kernel/dyn.lds.S"):
        edit(name, "    IRQENTRY_TEXT\n", "    KPROBES_TEXT\n    IRQENTRY_TEXT\n")
    name = "arch/um/os-Darwin/signal.c"
    edit(name, '#include "irq.h"\n', '''#include "irq.h"
#ifdef CONFIG_KPROBES
#include <uml-kprobes.h>
/* The signal/IRQ entry itself must never recursively hit a probe. */
#pragma clang section text=".kprobes.text"
#endif
''')
    edit(name, "\t\tcommon_signal_handler(signal, info, context);\n", '''#ifdef CONFIG_KPROBES
		if (!os_kprobe_signal(signal, context, &previous))
#endif
			common_signal_handler(signal, info, context);
''')
    edit(name, "\tif (signal == SIGSEGV)\n", '''	if (signal == SIGSEGV
#ifdef CONFIG_KPROBES
	    || signal == SIGTRAP
#endif
	   )
''')
    name = "include/linux/kprobes.h"
    edit(name, "extern void arch_arm_kprobe(struct kprobe *p);\n"
               "extern void arch_disarm_kprobe(struct kprobe *p);\n", '''#ifdef __ARCH_WANT_KPROBES_PATCH_ERROR
extern int arch_arm_kprobe(struct kprobe *p);
extern int arch_disarm_kprobe(struct kprobe *p);
#else
extern void arch_arm_kprobe(struct kprobe *p);
extern void arch_disarm_kprobe(struct kprobe *p);
#endif
''')
    name = "kernel/kprobes.c"
    edit(name, "\t__arm_kprobe(kp);\n\treturn 0;\n", '''#ifdef __ARCH_WANT_KPROBES_PATCH_ERROR
	return __arm_kprobe(kp);
#else
	__arm_kprobe(kp);
	return 0;
#endif
''')
    edit(name, "\t__disarm_kprobe(kp, reopt);\n\treturn 0;\n", '''#ifdef __ARCH_WANT_KPROBES_PATCH_ERROR
	return __disarm_kprobe(kp, reopt);
#else
	__disarm_kprobe(kp, reopt);
	return 0;
#endif
''')
    # Linux 6.18.60 needs cleanup after a failed arm; newer stable sources
    # already include it. Preserve exactly one of these reviewed contexts.
    kprobe_arm = '''		ret = arm_kprobe(p);
		if (ret) {
			hlist_del_rcu(&p->hlist);
			synchronize_rcu();
		}
'''
    kprobe_arm_fixed = '''		ret = arm_kprobe(p);
		if (ret) {
			hlist_del_rcu(&p->hlist);
			synchronize_rcu();
			arch_remove_kprobe(p);
			return ret;
		}
'''
    if result[name].count(kprobe_arm) == 1:
        result[name] = result[name].replace(kprobe_arm, kprobe_arm_fixed)
    elif result[name].count(kprobe_arm_fixed) != 1:
        raise ValueError(f"unreviewed kprobe arm cleanup context: {name}")
    return result


EDITED = (
    "arch/arm64/um/Makefile", "arch/um/Kconfig", "arch/um/os-Darwin/Makefile",
    "arch/um/include/asm/Kbuild",
    "arch/um/include/asm/ptrace-generic.h", "arch/um/kernel/uml.lds.S", "arch/um/kernel/dyn.lds.S",
    "arch/um/os-Darwin/signal.c", "include/linux/kprobes.h", "kernel/kprobes.c",
)


def materialize_topic(source: Path) -> None:
    # Validate all inputs before writing any file, including repeat invocation.
    original = {}
    source = source.resolve(strict=True)
    for name in (*EDITED, *FILES):
        path = source / name
        if any(parent.is_symlink() for parent in (path, *path.parents) if parent != source):
            raise ValueError(f"symlinked Linux input or parent: {name}")
        if not path.resolve().is_relative_to(source):
            raise ValueError(f"Linux input escapes source: {name}")
    for name in EDITED:
        path = source / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing or symlinked Linux input: {name}")
        original[name] = path.read_text(encoding="utf-8")
    for name in FILES:
        if (source / name).exists() or (source / name).is_symlink():
            raise ValueError(f"refusing to replace Linux source: {name}")
    modified = edits(original)
    contents = {name: (PAYLOAD / name).read_bytes() for name in FILES}
    for name, content in contents.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    for name, content in modified.items():
        (source / name).write_text(content, encoding="utf-8", newline="\n")
