// SPDX-License-Identifier: GPL-2.0-only
#include <linux/atomic.h>
#include <linux/cpu.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/memory.h>
#include <linux/stop_machine.h>
#include <asm/sections.h>
#include <asm/kprobes.h>
#include "hook/patch_memory.h"

extern int os_ksu_patch(void *dst, const void *src, unsigned long length, int executable);

struct patch_info {
    void *dst;
    const void *src;
    size_t length;
    int flags;
    atomic_t owner;
    int done;
    int error;
};

static int patch_stopped(void *arg)
{
    struct patch_info *patch = arg;

    if (atomic_inc_return(&patch->owner) == 1) {
        patch->error = os_ksu_patch(patch->dst, patch->src, patch->length,
                                   !!(patch->flags & KSU_PATCH_TEXT_FLUSH_ICACHE));
        smp_store_release(&patch->done, 1);
    } else {
        while (!smp_load_acquire(&patch->done))
            cpu_relax();
    }
    uml_kprobe_sync_core();
    return patch->error;
}

int ksu_patch_text(void *dst, void *src, size_t length, int flags)
{
    struct patch_info patch = {
        .dst = dst, .src = src, .length = length, .flags = flags,
        .owner = ATOMIC_INIT(0),
    };
    int error;

    if (!dst || !src || !length || flags & ~(KSU_PATCH_TEXT_FLUSH_DCACHE | KSU_PATCH_TEXT_FLUSH_ICACHE))
        return -EINVAL;
    cpus_read_lock();
    mutex_lock(&text_mutex);
    error = stop_machine_cpuslocked(patch_stopped, &patch, cpu_online_mask);
    mutex_unlock(&text_mutex);
    cpus_read_unlock();
    return error;
}

void *scan_call_to(void *start, size_t size, void *target)
{
    const u32 *insn = start;
    size_t i;

    for (i = 0; i < size / sizeof(*insn); i++) {
        s32 displacement;

        if ((insn[i] & 0xfc000000U) != 0x94000000U)
            continue;
        displacement = (s32)(insn[i] << 6) >> 6;
        if ((unsigned long)&insn[i] + (s64)displacement * 4 == (unsigned long)target)
            return (void *)&insn[i];
    }
    return NULL;
}
