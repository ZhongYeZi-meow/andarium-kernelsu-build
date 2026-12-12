/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_UM_ARM64_KPROBES_H
#define _ASM_UM_ARM64_KPROBES_H

#include <asm-generic/kprobes.h>

#ifdef CONFIG_KPROBES
#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/percpu.h>

/* Darwin can refuse text replacement. Generic registration must see that. */
#define __ARCH_WANT_KPROBES_PATCH_ERROR
#define kretprobe_blacklist_size 0
/* Aggregation copies a pointer to an already published, immutable RX slot. */
#define flush_insn_slot(p) uml_kprobe_sync_core()
typedef u32 kprobe_opcode_t;

struct arch_specific_insn {
	void *slot;
	unsigned int kind;
};

struct prev_kprobe {
	struct kprobe *kp;
	unsigned int status;
	int saved_irqflag;
};

struct kprobe_ctlblk {
	unsigned int kprobe_status;
	int saved_irqflag;
	struct prev_kprobe prev_kprobe;
};

void arch_remove_kprobe(struct kprobe *p);
int kprobe_fault_handler(struct pt_regs *regs, int trapnr);
void __kretprobe_trampoline(void);
void uml_kprobe_sync_core(void);
#endif
#endif
