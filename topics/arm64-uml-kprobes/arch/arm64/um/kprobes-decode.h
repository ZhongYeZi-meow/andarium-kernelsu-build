/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef UML_KPROBES_DECODE_H
#define UML_KPROBES_DECODE_H

#include <linux/types.h>
#include <asm/ptrace.h>

enum uml_probe_insn {
	UML_INSN_REJECT,
	UML_INSN_XOL,
	UML_INSN_NOP,
	UML_INSN_ADR,
	UML_INSN_B,
	UML_INSN_BCOND,
	UML_INSN_CB,
	UML_INSN_TB,
	UML_INSN_BR,
};

unsigned int uml_probe_decode(u32 insn);
bool uml_probe_exclusive(u32 insn);
bool uml_probe_store_exclusive(u32 insn);
void uml_probe_simulate(u32 insn, unsigned int kind, unsigned long pc,
			struct pt_regs *regs);
#endif
