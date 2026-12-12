/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RELOCATION_TEST_ELF_H
#define RELOCATION_TEST_ELF_H
/* ELF64 ABI structures, not a replacement relocation implementation. */
#include <linux/kernel.h>
typedef struct {
	u32 sh_name, sh_type;
	u64 sh_flags, sh_addr, sh_offset, sh_size;
	u32 sh_link, sh_info;
	u64 sh_addralign, sh_entsize;
} Elf64_Shdr;
typedef struct {
	u32 st_name;
	unsigned char st_info, st_other;
	u16 st_shndx;
	u64 st_value, st_size;
} Elf64_Sym;
typedef struct {
	u64 r_offset, r_info;
	s64 r_addend;
} Elf64_Rela;
#define ELF64_R_SYM(info) ((info) >> 32)
#define ELF64_R_TYPE(info) ((info) & 0xffffffffU)
#define ELF64_R_INFO(symbol, type) (((u64)(symbol) << 32) | (type))
#define SHT_SYMTAB 2
#define SHT_RELA 4
#define SHT_NOBITS 8
#define SHF_ALLOC 2
#define SHF_EXECINSTR 4
#define SHN_UNDEF 0
#define SHN_ABS 0xfff1
#endif
