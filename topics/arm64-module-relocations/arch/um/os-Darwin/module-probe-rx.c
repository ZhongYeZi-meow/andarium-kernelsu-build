// SPDX-License-Identifier: GPL-2.0-only
/* Darwin UML self-test only. Never grant execute to a partial host page. */
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <unistd.h>
#include <os.h>

int os_uml_probe_text_rx(void *base, unsigned long length);

static int check_pages(uintptr_t at, unsigned long length, vm_prot_t expected)
{
	while (length) {
		vm_address_t region = at;
		vm_size_t bytes = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t object = MACH_PORT_NULL;
		kern_return_t kr;

		kr = vm_region_64(mach_task_self(), &region, &bytes,
				  VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
				  &count, &object);
		if (object != MACH_PORT_NULL)
			mach_port_deallocate(mach_task_self(), object);
		if (kr != KERN_SUCCESS || region > at || bytes <= at - region)
			return -EFAULT;
		if (info.protection != expected)
			return -EACCES;
		bytes -= at - region;
		if (bytes >= length)
			return 0;
		length -= bytes;
		at += bytes;
	}
	return 0;
}

int os_uml_probe_text_rx(void *base, unsigned long length)
{
	uintptr_t at = (uintptr_t)base;
	int err;

	if (!at || !length || length > UINTPTR_MAX - at ||
	    sysconf(_SC_PAGESIZE) != 16384 || ((at | length) & 16383))
		return -EINVAL;
	err = check_pages(at, length, VM_PROT_READ | VM_PROT_WRITE);
	if (err)
		return err;
	err = os_protect_memory(base, length, 1, 0, 1);
	if (err)
		return err;
	/* Shadow mappings are data-only, even on a successful protect call. */
	err = check_pages(at, length, VM_PROT_READ | VM_PROT_EXECUTE);
	if (err)
		return err;
	sys_icache_invalidate(base, length);
	return 0;
}
