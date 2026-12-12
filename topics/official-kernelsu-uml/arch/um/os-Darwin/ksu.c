// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <os.h>

int os_ksu_patch(void *dst, const void *src, unsigned long length, int executable)
{
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t at = (uintptr_t)dst;
    vm_address_t page, region, target;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    vm_prot_t current, maximum;
    kern_return_t result;
    void *copy;
    int protection, error;

    if (!dst || !src || page_size < 4096 || (page_size & (page_size - 1)) ||
        !length || length > (unsigned long)page_size ||
        (at & (page_size - 1)) > (unsigned long)page_size - length)
        return -EINVAL;
    page = at & ~(page_size - 1);
    region = page;
    result = vm_region_64(mach_task_self(), &region, &region_size,
                          VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
    if (object != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), object);
    if (result != KERN_SUCCESS || region > page || region_size < page - region ||
        region_size - (page - region) < (unsigned long)page_size)
        return -EFAULT;
    protection = info.protection;
    if (protection != VM_PROT_READ && protection != (VM_PROT_READ | VM_PROT_WRITE) &&
        protection != (VM_PROT_READ | VM_PROT_EXECUTE))
        return -EPERM;
    if (!!(protection & VM_PROT_EXECUTE) != !!executable)
        return -EPERM;
    /* Writable data needs no mapping replacement: preserve shared aliases. */
    if (protection & VM_PROT_WRITE) {
        memcpy(dst, src, length);
        return 0;
    }
    copy = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (copy == MAP_FAILED)
        return -errno;
    memcpy(copy, (const void *)page, page_size);
    memcpy((char *)copy + at - page, src, length);
    if (mprotect(copy, page_size, PROT_READ | (executable ? PROT_EXEC : 0)) < 0) {
        error = -errno;
        goto out;
    }
    if (executable)
        sys_icache_invalidate(copy, page_size);
    target = page;
    result = vm_remap(mach_task_self(), &target, page_size, 0,
                      VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(),
                      (vm_address_t)copy, FALSE, &current, &maximum, VM_INHERIT_NONE);
    if (result != KERN_SUCCESS) {
        error = result == KERN_PROTECTION_FAILURE ? -EPERM : -EIO;
        goto out;
    }
    if (target != page || current != protection)
        os_dump_core();
    if (executable)
        sys_icache_invalidate((void *)page, page_size);
    error = 0;
out:
    munmap(copy, page_size);
    return error;
}
