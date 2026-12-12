/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_KPROBE_KERNEL_H
#define TEST_KPROBE_KERNEL_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>

#define __kprobes
#define __init
#define CONFIG_KPROBES 1
#define CONFIG_KRETPROBES 1
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { int value; } atomic_t;
#define ATOMIC_INIT(v) { (v) }
static inline int atomic_inc_return(atomic_t *v) { return ++v->value; }
#define smp_store_release(p, v) (*(p) = (v))
#define smp_load_acquire(p) (*(p))
#define cpu_relax() ((void)0)
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define READ_ONCE(x) (x)
#define BUG() abort()
#define cpu_online_mask NULL
#define KSYM_NAME_LEN 512

#ifdef __cplusplus
extern "C" {
#endif
extern int test_cpu;
extern int test_preempt[2];
extern int test_sync_count;
void panic(const char *format, ...);
void os_dump_core(void);
int stop_machine_cpuslocked(int (*fn)(void *), void *arg, const void *cpus);
const void *search_exception_tables(unsigned long addr);
int kallsyms_lookup_size_offset(unsigned long addr, unsigned long *size,
                               unsigned long *offset);
int lookup_symbol_name(unsigned long addr, char *name);
static inline void preempt_disable(void) { ++test_preempt[test_cpu]; }
static inline void preempt_enable_no_resched(void)
{
	if (--test_preempt[test_cpu] < 0) abort();
}
#ifdef __cplusplus
}
#endif

#define DEFINE_PER_CPU(type, name) type name[2]
#define __this_cpu_write(name, val) (name[test_cpu] = (val))
#endif
