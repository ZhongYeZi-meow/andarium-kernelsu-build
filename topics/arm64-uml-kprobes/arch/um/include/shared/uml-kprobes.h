/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef UML_KPROBES_SHARED_H
#define UML_KPROBES_SHARED_H

/* Internal to Linux's kernel/USER_OBJS boundary, not a host bridge ABI. */
#define UML_BRK_KPROBE 0xd4200080U
#define UML_BRK_XOL    0xd42000a0U
#define UML_BRK_RETURN 0xd42000c0U

#define UML_KPROBE_TRAP 1
#define UML_KPROBE_FAULT 2
#define UML_KPROBE_UNHANDLED 0
#define UML_KPROBE_HANDLED 1
#define UML_KPROBE_FAULT_REWOUND 2

struct uml_pt_regs;
int uml_kprobe_handle(struct uml_pt_regs *regs, int reason, int *resume_irq);
int os_kprobe_signal(int signal, void *context, int *resume_irq);
int os_kprobe_slot_alloc(unsigned int opcode, void **slot);
void os_kprobe_slot_free(void *slot);
int os_kprobe_patch(void *address, unsigned int expected, unsigned int opcode);
#endif
