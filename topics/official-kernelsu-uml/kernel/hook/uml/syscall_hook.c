// SPDX-License-Identifier: GPL-2.0-only
/* KernelSU's register-call interface over UML's six-argument syscall table. */
#include <linux/compat.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <asm/ptrace.h>
#include <asm/syscall.h>
#include <asm/unistd.h>
#include "hook/syscall_hook.h"
#include "hook/patch_memory.h"

static sys_call_ptr_t originals[__NR_syscalls];
static syscall_fn_t direct_hooks[__NR_syscalls];
static ksu_syscall_hook_fn routed_hooks[__NR_syscalls];
static DEFINE_MUTEX(hook_lock);
static bool ready;
/* The UML path dispatches after seccomp; no syscall number is redirected. */
int ksu_dispatcher_nr = -1;

long ksu_uml_syscall(unsigned int nr, unsigned long a, unsigned long b,
                    unsigned long c, unsigned long d, unsigned long e, unsigned long f)
{
    if (nr >= __NR_syscalls) {
        pr_err_ratelimited("KernelSU: UML syscall number %u outside table (count=%d)\n",
                           nr, __NR_syscalls);
        return -ENOSYS;
    }
    return (ready ? originals[nr] : sys_call_table[nr])(a, b, c, d, e, f);
}

static long call_original(unsigned int nr, const struct pt_regs *regs)
{
    return ksu_uml_syscall(nr, PT_REGS_X(regs, 0), PT_REGS_X(regs, 1),
                           PT_REGS_X(regs, 2), PT_REGS_X(regs, 3),
                           PT_REGS_X(regs, 4), PT_REGS_X(regs, 5));
}

static long dispatch(unsigned int nr, unsigned long a, unsigned long b,
                     unsigned long c, unsigned long d, unsigned long e, unsigned long f)
{
    struct pt_regs *regs = task_pt_regs(current);
    syscall_fn_t direct = READ_ONCE(direct_hooks[nr]);
    ksu_syscall_hook_fn routed = READ_ONCE(routed_hooks[nr]);

    /* handle_syscall() has already performed ptrace and secure_computing().
     * AArch32 has its own unchanged table. Keep the true syscall number for
     * auditing, restart, seccomp and the syscall-exit tracepoint.
     */
    if (!is_compat_task() && PT_REGS_SYSCALL_NR(regs) == nr) {
        if (direct)
            return direct(regs);
        if (routed && test_thread_flag(TIF_SYSCALL_TRACEPOINT))
            return routed(nr, regs);
    }
    return originals[nr](a, b, c, d, e, f);
}

#define __SYSCALL_WITH_COMPAT(nr, native, compat) __SYSCALL(nr, native)
#define __SYSCALL(nr, symbol) \
    static long original_##nr(const struct pt_regs *regs) { return call_original(nr, regs); } \
    static asmlinkage long entry_##nr(unsigned long a, unsigned long b, unsigned long c, \
                                     unsigned long d, unsigned long e, unsigned long f) \
    { return dispatch(nr, a, b, c, d, e, f); }
#include <asm/syscall_table_64.h>
#undef __SYSCALL

#define __SYSCALL(nr, symbol) [nr] = original_##nr,
static syscall_fn_t adapters[__NR_syscalls] = {
#include <asm/syscall_table_64.h>
};
#undef __SYSCALL
syscall_fn_t *ksu_syscall_table = adapters;

#define __SYSCALL(nr, symbol) [nr] = entry_##nr,
static sys_call_ptr_t entries[__NR_syscalls] = {
#include <asm/syscall_table_64.h>
};
#undef __SYSCALL
#undef __SYSCALL_WITH_COMPAT

static int patch_entry(int nr, bool installed)
{
    sys_call_ptr_t fn = installed ? entries[nr] : originals[nr];

    return ksu_patch_text((void *)&sys_call_table[nr], &fn, sizeof(fn),
                          KSU_PATCH_TEXT_FLUSH_DCACHE);
}

void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    int error;

    if (!ready || nr < 0 || nr >= __NR_syscalls || !entries[nr] || !fn) {
        pr_err_ratelimited("KernelSU: UML direct hook rejected nr=%d ready=%d handler=%pS (%px)\n",
                           nr, ready, (void *)fn, (void *)fn);
        return;
    }
    mutex_lock(&hook_lock);
    if (direct_hooks[nr]) {
        pr_err_ratelimited("KernelSU: UML syscall %d at %px already has a direct hook (%pS / %px)\n",
                           nr, &sys_call_table[nr], (void *)direct_hooks[nr],
                           (void *)direct_hooks[nr]);
        goto out;
    }
    if (old)
        *old = adapters[nr];
    WRITE_ONCE(direct_hooks[nr], fn);
    error = patch_entry(nr, true);
    if (error) {
        WRITE_ONCE(direct_hooks[nr], NULL);
        pr_err_ratelimited("KernelSU: UML direct hook patch failed nr=%d slot=%px handler=%pS (%px): %d\n",
                           nr, &sys_call_table[nr], (void *)fn, (void *)fn, error);
    } else {
        pr_info("KernelSU: UML direct hook installed nr=%d slot=%px handler=%pS (%px)\n",
                nr, &sys_call_table[nr], (void *)fn, (void *)fn);
    }
out:
    mutex_unlock(&hook_lock);
}

void ksu_syscall_table_unhook(int nr)
{
    int error = 0;

    if (!ready || nr < 0 || nr >= __NR_syscalls)
        return;
    mutex_lock(&hook_lock);
    if (!routed_hooks[nr])
        error = patch_entry(nr, false);
    if (error) {
        pr_err("KernelSU: UML direct hook restore failed nr=%d slot=%px: %d\n",
               nr, &sys_call_table[nr], error);
        panic("KernelSU: cannot restore UML syscall %d: %d", nr, error);
    }
    WRITE_ONCE(direct_hooks[nr], NULL);
    mutex_unlock(&hook_lock);
}

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    int error;

    if (!ready || nr < 0 || nr >= __NR_syscalls || !entries[nr] || !fn) {
        pr_err_ratelimited("KernelSU: UML routed hook rejected nr=%d ready=%d handler=%pS (%px)\n",
                           nr, ready, (void *)fn, (void *)fn);
        return -EINVAL;
    }
    mutex_lock(&hook_lock);
    if (routed_hooks[nr]) {
        error = -EEXIST;
    } else {
        WRITE_ONCE(routed_hooks[nr], fn);
        error = patch_entry(nr, true);
        if (error)
            WRITE_ONCE(routed_hooks[nr], NULL);
    }
    mutex_unlock(&hook_lock);
    if (error) {
        pr_err_ratelimited("KernelSU: UML routed hook failed nr=%d slot=%px handler=%pS (%px): %d\n",
                           nr, &sys_call_table[nr], (void *)fn, (void *)fn, error);
    } else {
        pr_info("KernelSU: UML routed hook installed nr=%d slot=%px handler=%pS (%px)\n",
                nr, &sys_call_table[nr], (void *)fn, (void *)fn);
    }
    return error;
}

void ksu_unregister_syscall_hook(int nr)
{
    int error = 0;

    if (!ready || nr < 0 || nr >= __NR_syscalls)
        return;
    mutex_lock(&hook_lock);
    if (!direct_hooks[nr])
        error = patch_entry(nr, false);
    if (error) {
        pr_err("KernelSU: UML routed hook restore failed nr=%d slot=%px: %d\n",
               nr, &sys_call_table[nr], error);
        panic("KernelSU: cannot restore UML syscall %d: %d", nr, error);
    }
    WRITE_ONCE(routed_hooks[nr], NULL);
    mutex_unlock(&hook_lock);
}

bool ksu_has_syscall_hook(int nr)
{
    return nr >= 0 && nr < __NR_syscalls && READ_ONCE(routed_hooks[nr]) != NULL;
}

void __init ksu_syscall_hook_init(void)
{
    memcpy(originals, sys_call_table, sizeof(originals));
    ready = true;
    pr_info("KernelSU: UML syscall adapter ready; syscall_count=%d, table=%px\n",
            __NR_syscalls, sys_call_table);
}

void __exit ksu_syscall_hook_exit(void)
{
    unsigned int nr;

    for (nr = 0; nr < __NR_syscalls; nr++) {
        if (direct_hooks[nr])
            ksu_syscall_table_unhook(nr);
        if (routed_hooks[nr])
            ksu_unregister_syscall_hook(nr);
    }
    ready = false;
}
