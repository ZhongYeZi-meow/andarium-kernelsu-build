// SPDX-License-Identifier: GPL-2.0-only
/*
 * AArch64 UML module relocations for unpublished modules.
 *
 * Relocation semantics derived from arch/arm64/kernel/module.c:
 * Copyright (C) 2012 ARM Limited
 * Author: Will Deacon <will.deacon@arm.com>
 *
 * This backend deliberately has no PLT allocator or live text patcher.
 * Out-of-range branches, unsupported relocations, and relocation of already
 * published modules fail instead of truncating an address or changing RX text.
 */
#define pr_fmt(fmt) "arm64 UML modules: " fmt

#include <linux/elf.h>
#include <linux/kernel.h>
#include <linux/moduleloader.h>
#include <linux/unaligned.h>

#include "module-reloc.h"

static bool fits_signed(u64 value, unsigned int bits)
{
	/* Unsigned arithmetic avoids signed overflow for negative displacements. */
	return value + (1ULL << (bits - 1)) < (1ULL << bits);
}

static int relocation_width(u32 type)
{
	switch (type) {
	case UML_R_NONE:
	case UML_R_AARCH64_NONE:
		return 0;
	case UML_R_AARCH64_ABS64:
	case UML_R_AARCH64_PREL64:
		return 8;
	case UML_R_AARCH64_ABS16:
	case UML_R_AARCH64_PREL16:
		return 2;
	case UML_R_AARCH64_ABS32:
	case UML_R_AARCH64_PREL32:
	case UML_R_AARCH64_LD_PREL_LO19:
	case UML_R_AARCH64_ADR_PREL_LO21:
	case UML_R_AARCH64_ADR_PREL_PG_HI21:
	case UML_R_AARCH64_ADR_PREL_PG_HI21_NC:
	case UML_R_AARCH64_ADD_ABS_LO12_NC:
	case UML_R_AARCH64_LDST8_ABS_LO12_NC:
	case UML_R_AARCH64_LDST16_ABS_LO12_NC:
	case UML_R_AARCH64_LDST32_ABS_LO12_NC:
	case UML_R_AARCH64_LDST64_ABS_LO12_NC:
	case UML_R_AARCH64_LDST128_ABS_LO12_NC:
	case UML_R_AARCH64_TSTBR14:
	case UML_R_AARCH64_CONDBR19:
	case UML_R_AARCH64_JUMP26:
	case UML_R_AARCH64_CALL26:
		return 4;
	default:
		return -ENOEXEC;
	}
}

static int relocate_data(void *place, u64 val, u32 type)
{
	u64 delta = val - (u64)place;

	switch (type) {
	case UML_R_AARCH64_ABS64:
		put_unaligned_le64(val, place);
		return 0;
	case UML_R_AARCH64_PREL64:
		put_unaligned_le64(delta, place);
		return 0;
	case UML_R_AARCH64_ABS32:
		if (val > 0xffffffffULL)
			return -ERANGE;
		put_unaligned_le32((u32)val, place);
		return 0;
	case UML_R_AARCH64_ABS16:
		if (val > 0xffffULL)
			return -ERANGE;
		put_unaligned_le16((u16)val, place);
		return 0;
	case UML_R_AARCH64_PREL32:
		if (!fits_signed(delta, 32))
			return -ERANGE;
		put_unaligned_le32((u32)delta, place);
		return 0;
	case UML_R_AARCH64_PREL16:
		if (!fits_signed(delta, 16))
			return -ERANGE;
		put_unaligned_le16((u16)delta, place);
		return 0;
	default:
		return -ENOEXEC;
	}
}

static int relocate_insn(void *place, u64 val, u32 type)
{
	u64 delta = val - (u64)place;
	u64 immediate;
	u32 insn, mask;
	unsigned int bits = 0, shift = 0, scale = 0;

	if ((u64)place & 3)
		return -ENOEXEC;

	insn = get_unaligned_le32(place);
	switch (type) {
	case UML_R_AARCH64_ADR_PREL_LO21:
		if (!fits_signed(delta, 21))
			return -ERANGE;
		immediate = delta;
		goto adr;
	case UML_R_AARCH64_ADR_PREL_PG_HI21:
	case UML_R_AARCH64_ADR_PREL_PG_HI21_NC:
		/* The ELF ABI uses 4 KiB pages, independently of the host page. */
		delta = (val & ~0xfffULL) - ((u64)place & ~0xfffULL);
		if (type == UML_R_AARCH64_ADR_PREL_PG_HI21 &&
		    !fits_signed(delta, 33))
			return -ERANGE;
		immediate = delta >> 12;
	adr:
		mask = 0x60ffffe0U;
		insn = (insn & ~mask) | (u32)((immediate & 3) << 29) |
		       (u32)(((immediate >> 2) & 0x7ffff) << 5);
		goto write;
	case UML_R_AARCH64_LDST128_ABS_LO12_NC:
		scale = 4;
		break;
	case UML_R_AARCH64_LDST64_ABS_LO12_NC:
		scale = 3;
		break;
	case UML_R_AARCH64_LDST32_ABS_LO12_NC:
		scale = 2;
		break;
	case UML_R_AARCH64_LDST16_ABS_LO12_NC:
		scale = 1;
		break;
	case UML_R_AARCH64_ADD_ABS_LO12_NC:
	case UML_R_AARCH64_LDST8_ABS_LO12_NC:
		break;
	case UML_R_AARCH64_TSTBR14:
		bits = 14;
		shift = 5;
		break;
	case UML_R_AARCH64_LD_PREL_LO19:
	case UML_R_AARCH64_CONDBR19:
		bits = 19;
		shift = 5;
		break;
	case UML_R_AARCH64_JUMP26:
	case UML_R_AARCH64_CALL26:
		bits = 26;
		break;
	default:
		return -ENOEXEC;
	}

	if (bits) {
		if ((delta & 3) || !fits_signed(delta, bits + 2))
			return -ERANGE;
		mask = ((1U << bits) - 1) << shift;
		immediate = ((delta >> 2) << shift) & mask;
	} else {
		if (val & ((1ULL << scale) - 1))
			return -ERANGE;
		mask = 0x003ffc00U;
		immediate = ((val & 0xfff) >> scale) << 10;
	}
	insn = (insn & ~mask) | (u32)immediate;
write:
	/* No write occurs until all checks for this relocation have succeeded. */
	put_unaligned_le32(insn, place);
	return 0;
}

int apply_relocate_add(Elf64_Shdr *sechdrs, const char *strtab,
		       unsigned int symindex, unsigned int relsec,
		       struct module *me)
{
	Elf64_Shdr *relhdr = &sechdrs[relsec];
	Elf64_Shdr *symhdr = &sechdrs[symindex];
	Elf64_Shdr *target = &sechdrs[relhdr->sh_info];
	Elf64_Rela *rels = (void *)relhdr->sh_addr;
	Elf64_Sym *syms = (void *)symhdr->sh_addr;
	u64 i, count, offset, symbol, val, address;
	u32 type;
	int width, error;

	(void)strtab;
	/*
	 * Generic loading validates section indices before this call and reuses
	 * sh_entsize for layout offsets, so it is no longer an ELF entry size.
	 */
	if (me->state != MODULE_STATE_UNFORMED ||
	    relhdr->sh_type != SHT_RELA || relhdr->sh_link != symindex ||
	    relhdr->sh_size % sizeof(*rels) ||
	    symhdr->sh_type != SHT_SYMTAB ||
	    symhdr->sh_size % sizeof(*syms) ||
	    (relhdr->sh_size && !relhdr->sh_addr) ||
	    (symhdr->sh_size && !symhdr->sh_addr)) {
		pr_err("%s: invalid RELA tables or module state\n", me->name);
		return -ENOEXEC;
	}

	count = relhdr->sh_size / sizeof(*rels);
	for (i = 0; i < count; i++) {
		type = (u32)ELF64_R_TYPE(rels[i].r_info);
		width = relocation_width(type);
		if (!width)
			continue;
		if (width < 0)
			goto invalid;

		offset = rels[i].r_offset;
		symbol = ELF64_R_SYM(rels[i].r_info);
		if (symbol >= symhdr->sh_size / sizeof(*syms) ||
		    offset > target->sh_size ||
		    (u64)width > target->sh_size - offset ||
		    !target->sh_addr || offset > ~0ULL - target->sh_addr)
			goto invalid;

		address = target->sh_addr + offset;
		if ((u64)width - 1 > ~0ULL - address)
			goto invalid;
		val = syms[symbol].st_value + (u64)rels[i].r_addend;
		if (type >= UML_R_AARCH64_ABS64 && type <= UML_R_AARCH64_PREL16)
			error = relocate_data((void *)address, val, type);
		else
			error = relocate_insn((void *)address, val, type);
		if (error)
			goto invalid;
	}
	return 0;

invalid:
	pr_err("%s: unsupported, out-of-bounds, unaligned or overflowing RELA type %u at %llu\n",
	       me->name, type, i);
	return -ENOEXEC;
}
