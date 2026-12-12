// SPDX-License-Identifier: GPL-2.0-only
/* Bounded A64 kernel decoder: reject unimplemented/privileged instruction
 * classes rather than guessing that they are safe in an out-of-line slot.
 */
#include <linux/kprobes.h>
#include "kprobes-decode.h"

bool __kprobes uml_probe_exclusive(u32 insn)
{
	/* Includes ordered accesses; rejecting those too is conservative. */
	return (insn & 0x3f000000U) == 0x08000000U;
}

bool __kprobes uml_probe_store_exclusive(u32 insn)
{
	return uml_probe_exclusive(insn) && !(insn & (1U << 22));
}

unsigned int __kprobes uml_probe_decode(u32 insn)
{
	if (insn == 0xd503201fU || (insn & 0xffffff3fU) == 0xd503241fU)
		return UML_INSN_NOP; /* NOP and BTI hints, not PAC/AUT hints. */
	if ((insn & 0x1f000000U) == 0x10000000U)
		return UML_INSN_ADR;
	if ((insn & 0x7c000000U) == 0x14000000U)
		return UML_INSN_B;
	if ((insn & 0xff000010U) == 0x54000000U)
		return UML_INSN_BCOND;
	if ((insn & 0x7e000000U) == 0x34000000U)
		return UML_INSN_CB;
	if ((insn & 0x7e000000U) == 0x36000000U)
		return UML_INSN_TB;
	if ((insn & 0xfffffc1fU) == 0xd61f0000U ||
	    (insn & 0xfffffc1fU) == 0xd63f0000U ||
	    (insn & 0xfffffc1fU) == 0xd65f0000U)
		return ((insn >> 5) & 31) == 31 ? UML_INSN_REJECT : UML_INSN_BR;

	/* Integer data processing, and ordinary single/pair loads/stores.
	 * Literals, exclusives, MOPS, SVE/SME, authenticated branches, system
	 * registers and exceptions never fall through to this allowlist.
	 */
	if ((insn & 0x1f000000U) == 0x11000000U ||
	    (insn & 0x1f800000U) == 0x12000000U ||
	    (insn & 0x1f800000U) == 0x12800000U ||
	    (insn & 0x1f800000U) == 0x13000000U ||
	    (insn & 0x1fa00000U) == 0x13800000U ||
	    (insn & 0x1e000000U) == 0x0a000000U ||
	    (insn & 0x3a000000U) == 0x28000000U ||
	    (insn & 0x3b000000U) == 0x39000000U ||
	    (insn & 0x3b200000U) == 0x38000000U ||
	    (insn & 0x3b200c00U) == 0x38200800U)
		return UML_INSN_XOL;
	return UML_INSN_REJECT;
}

static u64 __kprobes extend(u64 value, unsigned int bits)
{
	u64 sign = 1ULL << (bits - 1);

	return (value ^ sign) - sign;
}

static u64 __kprobes read_x(struct pt_regs *regs, unsigned int reg)
{
	return reg == 31 ? 0 : PT_REGS_X(regs, reg);
}

static bool __kprobes condition(unsigned int cond, unsigned long pstate)
{
	bool n = !!(pstate & (1UL << 31));
	bool z = !!(pstate & (1UL << 30));
	bool c = !!(pstate & (1UL << 29));
	bool v = !!(pstate & (1UL << 28));
	bool result;

	switch (cond >> 1) {
	case 0: result = z; break;
	case 1: result = c; break;
	case 2: result = n; break;
	case 3: result = v; break;
	case 4: result = c && !z; break;
	case 5: result = n == v; break;
	case 6: result = n == v && !z; break;
	default: return true; /* AL and NV are unconditional in A64. */
	}
	return (cond & 1) ? !result : result;
}

void __kprobes uml_probe_simulate(u32 insn, unsigned int kind,
				 unsigned long pc, struct pt_regs *regs)
{
	u64 target = pc + 4;
	u64 value, offset;
	unsigned int reg = insn & 31;
	bool nonzero = !!(insn & (1U << 24));

	switch (kind) {
	case UML_INSN_NOP:
		break;
	case UML_INSN_ADR:
		offset = extend(((u64)((insn >> 5) & 0x7ffff) << 2) |
				((insn >> 29) & 3), 21);
		value = (insn & (1U << 31)) ?
			((u64)pc & ~0xfffULL) + (offset << 12) : pc + offset;
		if (reg != 31)
			PT_REGS_X(regs, reg) = value;
		break;
	case UML_INSN_B:
		target = pc + (extend(insn & 0x3ffffffU, 26) << 2);
		if (insn & (1U << 31))
			PT_REGS_LR(regs) = pc + 4;
		break;
	case UML_INSN_BCOND:
		if (condition(insn & 15, PT_REGS_PSTATE(regs)))
			target = pc + (extend((insn >> 5) & 0x7ffff, 19) << 2);
		break;
	case UML_INSN_CB:
		value = read_x(regs, reg);
		if (!(insn & (1U << 31)))
			value = (u32)value;
		if ((value != 0) == nonzero)
			target = pc + (extend((insn >> 5) & 0x7ffff, 19) << 2);
		break;
	case UML_INSN_TB:
		value = read_x(regs, reg);
		reg = ((insn >> 26) & 32) | ((insn >> 19) & 31);
		if (!!(value & (1ULL << reg)) == nonzero)
			target = pc + (extend((insn >> 5) & 0x3fff, 14) << 2);
		break;
	case UML_INSN_BR:
		/* Read before writing LR: BLR x30 is a valid instruction. */
		target = read_x(regs, (insn >> 5) & 31);
		if ((insn & 0xfffffc1fU) == 0xd63f0000U)
			PT_REGS_LR(regs) = pc + 4;
		break;
	default:
		BUG();
	}
	PT_REGS_IP(regs) = target;
}
