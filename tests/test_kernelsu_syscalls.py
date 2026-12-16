# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute the actual UML adapter with narrow syscall/registry test doubles."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HEADER = r'''
#ifndef KSU_TEST_KERNEL
#define KSU_TEST_KERNEL
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define __init
#define __exit
#define asmlinkage
#define __NR_syscalls 3
#define TIF_SYSCALL_TRACEPOINT 1
#define DEFINE_MUTEX(n) int n
#define mutex_lock(p) ((void)(p))
#define mutex_unlock(p) ((void)(p))
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v)=(x))
#define pr_info(...) ((void)0)
#define pr_debug(...) ((void)0)
#define pr_err_ratelimited(...) ((void)0)
#define pr_err(...) fprintf(stderr, __VA_ARGS__)
#define panic(...) abort()
struct pt_regs { unsigned long gp[32]; long nr; };
extern struct pt_regs test_regs;
extern bool compat, marked;
#define current NULL
#define task_pt_regs(t) (&test_regs)
#define is_compat_task() compat
#define test_thread_flag(f) marked
#define PT_REGS_X(r,n) ((r)->gp[n])
#define PT_REGS_SYSCALL_NR(r) ((r)->nr)
typedef long (*sys_call_ptr_t)(unsigned long,unsigned long,unsigned long,unsigned long,unsigned long,unsigned long);
typedef long (*syscall_fn_t)(const struct pt_regs *);
typedef long (*ksu_syscall_hook_fn)(int, const struct pt_regs *);
extern sys_call_ptr_t sys_call_table[3];
extern syscall_fn_t *ksu_syscall_table;
#define KSU_PATCH_TEXT_FLUSH_DCACHE 1
int ksu_patch_text(void *, void *, size_t, int);
void ksu_syscall_hook_init(void);
void ksu_syscall_hook_exit(void);
void ksu_syscall_table_hook(int, syscall_fn_t, syscall_fn_t *);
void ksu_syscall_table_unhook(int);
int ksu_register_syscall_hook(int, ksu_syscall_hook_fn);
void ksu_unregister_syscall_hook(int);
bool ksu_has_syscall_hook(int);
long ksu_uml_syscall(unsigned int,unsigned long,unsigned long,unsigned long,unsigned long,unsigned long,unsigned long);
#endif
'''
HARNESS = r'''
#include "kernel.h"
#include <assert.h>
struct pt_regs test_regs;
bool compat, marked;
static int deny_patch;
static long base(unsigned long a,unsigned long b,unsigned long c,unsigned long d,unsigned long e,unsigned long f)
{ return a+2*b+3*c+4*d+5*e+6*f; }
sys_call_ptr_t sys_call_table[3]={base,base,base};
int ksu_patch_text(void *dst,void *src,size_t length,int flags)
{ if(deny_patch)return -EPERM; memcpy(dst,src,length); return 0; }
static long routed(int nr,const struct pt_regs *regs)
{ return ksu_syscall_table[nr](regs)+100; }
static long direct(const struct pt_regs *regs)
{ return ksu_syscall_table[1](regs)+200; }
static long invoke(int nr)
{ return sys_call_table[nr](1,2,3,4,5,6); }
int main(void)
{
 syscall_fn_t previous=NULL;
 for(int i=0;i<6;i++)test_regs.gp[i]=i+1;
 test_regs.nr=1;
 assert(ksu_uml_syscall(3,1,2,3,4,5,6)==-ENOSYS);
 assert(ksu_uml_syscall(1,1,2,3,4,5,6)==91);
 ksu_syscall_hook_init();
 assert(ksu_register_syscall_hook(-1,routed)==-EINVAL);
 deny_patch=1;
 assert(ksu_register_syscall_hook(1,routed)==-EPERM);
 assert(!ksu_has_syscall_hook(1)&&invoke(1)==91);
 deny_patch=0;
 assert(ksu_register_syscall_hook(1,routed)==0);
 assert(ksu_register_syscall_hook(1,routed)==-EEXIST);
 assert(invoke(1)==91);
 marked=true;
 assert(invoke(1)==191&&test_regs.nr==1);
 compat=true; assert(invoke(1)==91); compat=false;
 test_regs.nr=2; assert(invoke(1)==91); test_regs.nr=1;
 ksu_syscall_table_hook(1,direct,&previous);
 assert(previous&&previous(&test_regs)==91);
 assert(invoke(1)==291);
 ksu_syscall_table_unhook(1);
 assert(invoke(1)==191);
 ksu_unregister_syscall_hook(1);
 assert(invoke(1)==91&&sys_call_table[1]==base);
 ksu_syscall_table_hook(1,direct,&previous);
 assert(invoke(1)==291);
 ksu_syscall_hook_exit();
 assert(invoke(1)==91&&sys_call_table[1]==base);
 puts("PASS: actual UML KernelSU adapter, six arguments, direct/routed hooks, compat, rollback, restoration");
}
'''


class Syscalls(unittest.TestCase):
    def test_actual_adapter(self):
        clang = shutil.which("clang")
        if not clang:
            self.skipTest("Clang is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "kernel.h").write_text(HEADER)
            for name in ("linux/compat.h", "linux/printk.h", "linux/mutex.h", "linux/sched.h",
                         "linux/string.h", "asm/ptrace.h", "asm/syscall.h", "asm/unistd.h",
                         "hook/syscall_hook.h", "hook/patch_memory.h"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('#include "kernel.h"\n')
            # glibc's errno.h itself includes linux/errno.h. A test wrapper
            # must forward that include instead of recursing into kernel.h.
            (root / "linux/errno.h").write_text(
                "#ifdef __linux__\n#include_next <linux/errno.h>\n"
                "#else\n#include <errno.h>\n#endif\n")
            (root / "asm/syscall_table_64.h").write_text("__SYSCALL(0, sys0)\n__SYSCALL(1, sys1)\n__SYSCALL(2, sys2)\n")
            (root / "test.c").write_text(HARNESS)
            source = ROOT / "topics/official-kernelsu-uml/kernel/hook/uml/syscall_hook.c"
            executable = root / "test"
            command = [clang, "-std=gnu11", "-fsanitize=address,undefined", "-I" + str(root),
                       str(source), str(root / "test.c"), "-o", str(executable)]
            reply = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
            self.assertEqual(reply.returncode, 0, reply.stdout + reply.stderr)
            reply = subprocess.run([str(executable)], capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL, timeout=30)
            self.assertEqual(reply.returncode, 0, reply.stdout + reply.stderr)
            self.assertIn("PASS: actual UML KernelSU adapter", reply.stdout)


if __name__ == "__main__":
    unittest.main()
