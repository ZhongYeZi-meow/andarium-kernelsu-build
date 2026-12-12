/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_UML_REGS_H
#define TEST_UML_REGS_H
#include <stdint.h>
/* The test double models the fixed A64 GP portion, not Linux task FP state. */
struct uml_pt_regs {
	unsigned long gp[34];
	int is_user;
};
#define UPT_X(r, n) ((r)->gp[n])
#define UPT_FP(r) UPT_X(r, 29)
#define UPT_LR(r) UPT_X(r, 30)
#define UPT_SP(r) UPT_X(r, 31)
#define UPT_IP(r) UPT_X(r, 32)
#define UPT_PSTATE(r) UPT_X(r, 33)
#endif
