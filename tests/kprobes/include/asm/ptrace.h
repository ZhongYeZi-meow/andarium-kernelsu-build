/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_PT_REGS_H
#define TEST_PT_REGS_H
#include <sysdep/ptrace.h>
struct pt_regs { struct uml_pt_regs regs; };
#define PT_REGS_X(r, n) UPT_X(&(r)->regs, n)
#define PT_REGS_FP(r) UPT_FP(&(r)->regs)
#define PT_REGS_LR(r) UPT_LR(&(r)->regs)
#define PT_REGS_SP(r) UPT_SP(&(r)->regs)
#define PT_REGS_IP(r) UPT_IP(&(r)->regs)
#define PT_REGS_PSTATE(r) UPT_PSTATE(&(r)->regs)
#endif
