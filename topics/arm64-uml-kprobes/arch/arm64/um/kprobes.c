// SPDX-License-Identifier: GPL-2.0-only
/* Darwin UML kprobes: Linux handlers, native A64 XOL, logical IRQ state.
 * State transitions follow arm64/kernel/probes/kprobes.c (Linaro, GPL-2.0).
 */
#include <linux/atomic.h>
#include <linux/cpu.h>
#include <linux/extable.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/printk.h>
#include <linux/preempt.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <asm/sections.h>
#include <asm/irqflags.h>
#include <uml-kprobes.h>
#include "kprobes-decode.h"

DEFINE_PER_CPU(struct kprobe *, current_kprobe);
DEFINE_PER_CPU(struct kprobe_ctlblk, kprobe_ctlblk);

bool __kprobes arch_within_kprobe_blacklist(unsigned long address)
{
	char name[KSYM_NAME_LEN];

	if (address >= (unsigned long)__kprobes_text_start &&
	    address < (unsigned long)__kprobes_text_end)
		return true;
	if (lookup_symbol_name(address, name))
		return true;
	/* Carrier/IRQ/current-task helpers run before per-CPU reentry state is
	 * established, and while that state is restored. Do not instrument the
	 * architecture/host boundary itself. Generic kernel sites remain usable.
	 */
	return !strncmp(name, "uml_", 4) || !strncmp(name, "darwin_", 7) ||
	       !strncmp(name, "os_", 3);
}

struct uml_text_patch {
	void *address;
	u32 expected;
	u32 opcode;
	atomic_t owner;
	int done;
	int error;
};

static int __kprobes patch_stopped(void *arg)
{
	struct uml_text_patch *patch = arg;

	if (atomic_inc_return(&patch->owner) == 1) {
		patch->error = os_kprobe_patch(patch->address, patch->expected,
					     patch->opcode);
		smp_store_release(&patch->done, 1);
	} else {
		while (!smp_load_acquire(&patch->done))
			cpu_relax();
	}
	/* Every carrier executes a context synchronization event after the
	 * RX mapping and instruction-cache publication, not just the writer.
	 */
	uml_kprobe_sync_core();
	return patch->error;
}

static int __kprobes patch_text(struct kprobe *p, u32 expected, u32 opcode)
{
	struct uml_text_patch patch = {
		.address = p->addr, .expected = expected, .opcode = opcode,
		.owner = ATOMIC_INIT(0),
	};

	/* Generic kprobes already holds cpus_read_lock and text_mutex. */
	return stop_machine_cpuslocked(patch_stopped, &patch, cpu_online_mask);
}

int __kprobes arch_prepare_kprobe(struct kprobe *p)
{
	unsigned long size, offset, addr = (unsigned long)p->addr;
	unsigned int index, kind;
	u32 *scan;

	memset(&p->ainsn, 0, sizeof(p->ainsn));
	if ((addr & 3) || search_exception_tables(addr)) {
		pr_warn_ratelimited("UML kprobe: reject unaligned/exception site %pS (%px)\n",
				    p->addr, p->addr);
		return -EINVAL;
	}
	if (!kallsyms_lookup_size_offset(addr, &size, &offset) || (offset & 3) ||
	    !size || offset >= size) {
		pr_warn_ratelimited("UML kprobe: reject site with invalid symbol range %pS (%px)\n",
				    p->addr, p->addr);
		return -EINVAL;
	}

	/* A BRK destroys the exclusive monitor. Linear prefix matching cannot
	 * prove a site safe across branches (including backward loop edges).
	 * Keep entry probes, but reject interior sites in any symbol containing
	 * an exclusive/ordered access. Bound the entire scan, never a prefix.
	 */
	if (offset) {
		if ((size & 3) || size / 4 > 4096) {
			pr_warn_ratelimited("UML kprobe: reject malformed symbol %pS (%px), size=%lu offset=%lu\n",
					    p->addr, p->addr, size, offset);
			return -EINVAL;
		}
		scan = p->addr - offset / 4;
		for (index = 0; index < size / 4; index++) {
			if (uml_probe_exclusive(READ_ONCE(scan[index]))) {
				pr_warn_ratelimited("UML kprobe: reject %pS (%px); exclusive op at %pS (%px)\n",
						    p->addr, p->addr, &scan[index],
						    &scan[index]);
				return -EINVAL;
			}
		}
	}
	p->opcode = READ_ONCE(*p->addr);
	kind = uml_probe_decode(p->opcode);
	if (kind == UML_INSN_REJECT) {
		pr_warn_ratelimited("UML kprobe: reject instruction at %pS (%px), opcode=%08x\n",
				    p->addr, p->addr, p->opcode);
		return -EINVAL;
	}
	p->ainsn.kind = kind;
	if (kind == UML_INSN_XOL) {
		int error = os_kprobe_slot_alloc(p->opcode, &p->ainsn.slot);

		if (error)
			pr_err_ratelimited("UML kprobe: XOL alloc failed at %pS (%px), opcode=%08x: %d\n",
					   p->addr, p->addr, p->opcode, error);
		return error;
	}
	return 0;
}

int __kprobes arch_arm_kprobe(struct kprobe *p)
{
	int error = patch_text(p, p->opcode, UML_BRK_KPROBE);

	if (error)
		pr_err_ratelimited("UML kprobe: BRK arm failed at %pS (%px), expected=%08x: %d\n",
				   p->addr, p->addr, p->opcode, error);
	return error;
}

int __kprobes arch_disarm_kprobe(struct kprobe *p)
{
	int error = patch_text(p, UML_BRK_KPROBE, p->opcode);

	/* unregister_kprobe is void: its caller may immediately free p. Never
	 * leave an installed BRK pointing at a freed descriptor on host failure.
	 */
	if (error) {
		pr_err_ratelimited("UML kprobe: BRK disarm failed at %pS (%px), replacement=%08x: %d\n",
				   p->addr, p->addr, p->opcode, error);
		panic("UML kprobe: cannot disarm %px: %d", p->addr, error);
	}
	return 0;
}

void __kprobes arch_remove_kprobe(struct kprobe *p)
{
	if (p->ainsn.slot)
		os_kprobe_slot_free(p->ainsn.slot);
	p->ainsn.slot = NULL;
}

static void __kprobes restore_outer(struct kprobe_ctlblk *kcb)
{
	__this_cpu_write(current_kprobe, kcb->prev_kprobe.kp);
	kcb->kprobe_status = kcb->prev_kprobe.status;
	kcb->saved_irqflag = kcb->prev_kprobe.saved_irqflag;
}

static void __kprobes finish_probe(struct pt_regs *regs, int *resume_irq)
{
	struct kprobe *p = kprobe_running();
	struct kprobe_ctlblk *kcb = get_kprobe_ctlblk();

	*resume_irq = kcb->saved_irqflag;
	if (kcb->kprobe_status == KPROBE_REENTER) {
		restore_outer(kcb);
		return;
	}
	kcb->kprobe_status = KPROBE_HIT_SSDONE;
	if (p->post_handler)
		p->post_handler(p, regs, 0);
	reset_current_kprobe();
	preempt_enable_no_resched();
}

static void __kprobes start_instruction(struct kprobe *p, struct pt_regs *regs,
				       int *resume_irq)
{
	if (p->ainsn.slot) {
		PT_REGS_IP(regs) = (unsigned long)p->ainsn.slot;
		*resume_irq = 0;
	} else {
		uml_probe_simulate(p->opcode, p->ainsn.kind,
				   (unsigned long)p->addr, regs);
		finish_probe(regs, resume_irq);
	}
}

static int __kprobes handle_trap(struct pt_regs *regs, int *resume_irq)
{
	struct kprobe_ctlblk *kcb = get_kprobe_ctlblk();
	struct kprobe *cur = kprobe_running();
	unsigned long pc = PT_REGS_IP(regs);
	struct kprobe *p;

#ifdef CONFIG_KRETPROBES
	if (pc == (unsigned long)__kretprobe_trampoline) {
		preempt_disable();
		PT_REGS_IP(regs) = kretprobe_trampoline_handler(regs,
						       (void *)PT_REGS_FP(regs));
		preempt_enable_no_resched();
		return UML_KPROBE_HANDLED;
	}
#endif
	if (cur && cur->ainsn.slot &&
	    (kcb->kprobe_status == KPROBE_HIT_SS ||
	     kcb->kprobe_status == KPROBE_REENTER) &&
	    pc == (unsigned long)cur->ainsn.slot + 4) {
		PT_REGS_IP(regs) = (unsigned long)cur->addr + 4;
		finish_probe(regs, resume_irq);
		return UML_KPROBE_HANDLED;
	}

	/* Paired at completion, including across the two POSIX signal frames.
	 * The logical IRQ mask also remains disabled while an XOL slot runs.
	 */
	preempt_disable();
	p = get_kprobe((kprobe_opcode_t *)pc);
	if (!p) {
		preempt_enable_no_resched();
		return UML_KPROBE_UNHANDLED;
	}
	if (cur) {
		preempt_enable_no_resched(); /* The outer probe owns the pin. */
		if (kcb->kprobe_status == KPROBE_REENTER)
			panic("UML kprobe: recursive XOL reentry at %px", p->addr);
		kprobes_inc_nmissed_count(p);
		kcb->prev_kprobe.kp = cur;
		kcb->prev_kprobe.status = kcb->kprobe_status;
		kcb->prev_kprobe.saved_irqflag = kcb->saved_irqflag;
		kcb->saved_irqflag = *resume_irq;
		kcb->kprobe_status = KPROBE_REENTER;
		__this_cpu_write(current_kprobe, p);
		start_instruction(p, regs, resume_irq);
		return UML_KPROBE_HANDLED;
	}
	__this_cpu_write(current_kprobe, p);
	kcb->saved_irqflag = *resume_irq;
	kcb->kprobe_status = KPROBE_HIT_ACTIVE;
	if (p->pre_handler && p->pre_handler(p, regs)) {
		reset_current_kprobe();
		preempt_enable_no_resched();
		return UML_KPROBE_HANDLED;
	}
	kcb->kprobe_status = KPROBE_HIT_SS;
	start_instruction(p, regs, resume_irq);
	return UML_KPROBE_HANDLED;
}

int __kprobes uml_kprobe_handle(struct uml_pt_regs *raw, int reason,
				 int *resume_irq)
{
	struct pt_regs regs;
	struct kprobe *cur;
	struct kprobe_ctlblk *kcb;
	int result = UML_KPROBE_UNHANDLED;

	if (raw->is_user)
		return result;
	/* Only the fixed GP image is used, never the task's flexible FP tail. */
	regs.regs = *raw;
	if (reason == UML_KPROBE_TRAP) {
		result = handle_trap(&regs, resume_irq);
	} else if (reason == UML_KPROBE_FAULT) {
		cur = kprobe_running();
		kcb = get_kprobe_ctlblk();
		if (cur && cur->ainsn.slot &&
		    PT_REGS_IP(&regs) == (unsigned long)cur->ainsn.slot &&
		    (kcb->kprobe_status == KPROBE_HIT_SS ||
		     kcb->kprobe_status == KPROBE_REENTER)) {
			PT_REGS_IP(&regs) = (unsigned long)cur->addr;
			*resume_irq = kcb->saved_irqflag;
			if (kcb->kprobe_status == KPROBE_REENTER)
				restore_outer(kcb);
			else {
				reset_current_kprobe();
				preempt_enable_no_resched();
			}
			result = UML_KPROBE_FAULT_REWOUND;
		}
	}
	if (result != UML_KPROBE_UNHANDLED)
		*raw = regs.regs;
	return result;
}

int __kprobes kprobe_fault_handler(struct pt_regs *regs, int trapnr)
{
	int resume_irq = um_get_signals();

	(void)trapnr;
	if (uml_kprobe_handle(&regs->regs, UML_KPROBE_FAULT, &resume_irq) ==
	    UML_KPROBE_FAULT_REWOUND)
		um_set_signals(resume_irq);
	/* Rewinding is not fault recovery: the normal fault path must run. */
	return 0;
}

#ifdef CONFIG_KRETPROBES
void __kprobes arch_prepare_kretprobe(struct kretprobe_instance *ri,
				      struct pt_regs *regs)
{
	ri->ret_addr = (kprobe_opcode_t *)PT_REGS_LR(regs);
	ri->fp = (void *)PT_REGS_FP(regs);
	PT_REGS_LR(regs) = (unsigned long)__kretprobe_trampoline;
}

int __kprobes arch_trampoline_kprobe(struct kprobe *p)
{
	return p->addr == (kprobe_opcode_t *)__kretprobe_trampoline;
}
#endif

int __init arch_init_kprobes(void)
{
	pr_info("UML kprobe: Darwin arm64 backend initialized\n");
	return 0;
}
