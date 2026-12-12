/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RELOCATION_TEST_MODULELOADER_H
#define RELOCATION_TEST_MODULELOADER_H
#include <linux/elf.h>
enum module_state {
	MODULE_STATE_LIVE,
	MODULE_STATE_COMING,
	MODULE_STATE_GOING,
	MODULE_STATE_UNFORMED,
};
struct module {
	enum module_state state;
	const char *name;
};
#ifdef __cplusplus
extern "C" {
#endif
int apply_relocate_add(Elf64_Shdr *, const char *, unsigned int,
		       unsigned int, struct module *);
#ifdef __cplusplus
}
#endif
#endif
