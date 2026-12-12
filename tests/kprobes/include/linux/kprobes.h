/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_LINUX_KPROBES_H
#define TEST_LINUX_KPROBES_H
#include <test-kernel.h>
#include <asm/kprobes.h>

#define KPROBE_HIT_ACTIVE 1
#define KPROBE_HIT_SS 2
#define KPROBE_REENTER 4
#define KPROBE_HIT_SSDONE 8
struct kprobe {
	kprobe_opcode_t *addr;
	kprobe_opcode_t opcode;
	struct arch_specific_insn ainsn;
	unsigned long nmissed;
	int (*pre_handler)(struct kprobe *, struct pt_regs *);
	void (*post_handler)(struct kprobe *, struct pt_regs *, unsigned long);
};
struct kretprobe_instance {
	kprobe_opcode_t *ret_addr;
	void *fp;
};

#ifdef __cplusplus
extern "C" {
#endif
extern struct kprobe *current_kprobe[2];
extern struct kprobe_ctlblk kprobe_ctlblk[2];
int arch_prepare_kprobe(struct kprobe *p);
int arch_arm_kprobe(struct kprobe *p);
int arch_disarm_kprobe(struct kprobe *p);
int arch_init_kprobes(void);
bool arch_within_kprobe_blacklist(unsigned long address);
int arch_trampoline_kprobe(struct kprobe *p);
void arch_prepare_kretprobe(struct kretprobe_instance *ri, struct pt_regs *regs);
struct kprobe *get_kprobe(kprobe_opcode_t *addr);
void kprobes_inc_nmissed_count(struct kprobe *p);
unsigned long kretprobe_trampoline_handler(struct pt_regs *regs, void *fp);
#ifdef __cplusplus
}
#endif
#define kprobe_running() (current_kprobe[test_cpu])
#define get_kprobe_ctlblk() (&kprobe_ctlblk[test_cpu])
#define reset_current_kprobe() (current_kprobe[test_cpu] = NULL)
#endif
