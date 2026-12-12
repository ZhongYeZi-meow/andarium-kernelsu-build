/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/linkage.h>

#ifdef __ELF__
	.section .kprobes.text, "ax"
#else
	.text
#endif
	.align 2
SYM_CODE_START(__kretprobe_trampoline)
	brk #6
SYM_CODE_END(__kretprobe_trampoline)

SYM_FUNC_START(uml_kprobe_sync_core)
	isb
	ret
SYM_FUNC_END(uml_kprobe_sync_core)
