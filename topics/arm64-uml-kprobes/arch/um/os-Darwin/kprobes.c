// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/arm/thread_status.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <os.h>
#include <sysdep/ptrace.h>
#include <uml-kprobes.h>

#ifdef __ELF__
#define KP_TEXT __attribute__((__section__(".kprobes.text"), __noinline__))
#else
#define KP_TEXT __attribute__((__noinline__))
#endif

static size_t KP_TEXT code_page_size(void)
{
	long size = sysconf(_SC_PAGESIZE);

	if (size < 4096 || ((unsigned long)size & ((unsigned long)size - 1)))
		return 0;
	return (size_t)size;
}

static int KP_TEXT publish(void *memory, size_t length)
{
	/* Never create an RWX mapping or silently fall back to MAP_JIT. An
	 * iOS/hardened host that refuses unsigned RX code is unsupported here.
	 */
	if (mprotect(memory, length, PROT_READ | PROT_EXEC) < 0)
		return -errno;
	sys_icache_invalidate(memory, length);
	return 0;
}

int KP_TEXT os_kprobe_slot_alloc(unsigned int opcode, void **slot)
{
	size_t length = code_page_size();
	unsigned int *words;
	int error;

	*slot = NULL;
	if (!length)
		return -EINVAL;
	words = mmap(NULL, length, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANON, -1, 0);
	if (words == MAP_FAILED)
		return -errno;
	words[0] = opcode;
	words[1] = UML_BRK_XOL;
	error = publish(words, length);
	if (error) {
		munmap(words, length);
		return error;
	}
	*slot = words;
	return 0;
}

void KP_TEXT os_kprobe_slot_free(void *slot)
{
	if (slot)
		munmap(slot, code_page_size());
}

int KP_TEXT os_kprobe_patch(void *address, unsigned int expected,
			    unsigned int opcode)
{
	size_t length = code_page_size();
	uintptr_t at = (uintptr_t)address;
	vm_address_t page, region, target;
	vm_size_t region_size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	vm_prot_t current, maximum;
	kern_return_t result;
	void *copy;
	int error;

	if (!length || (at & 3))
		return -EINVAL;
	page = at & ~(length - 1);
	region = page;
	result = vm_region_64(mach_task_self(), &region, &region_size,
			      VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
			      &count, &object);
	if (object != MACH_PORT_NULL)
		mach_port_deallocate(mach_task_self(), object);
	if (result != KERN_SUCCESS || region > page ||
	    region_size < page - region || region_size - (page - region) < length)
		return -EFAULT;
	if (info.protection != (VM_PROT_READ | VM_PROT_EXECUTE))
		return -EPERM;
	if (*(const unsigned int *)address != expected)
		return -EAGAIN;

	copy = mmap(NULL, length, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (copy == MAP_FAILED)
		return -errno;
	memcpy(copy, (const void *)page, length);
	*(unsigned int *)((char *)copy + (at - page)) = opcode;
	error = publish(copy, length);
	if (error)
		goto out;
	/* Replace the whole host page atomically, preserving neighbouring
	 * instructions and probes. No vCPU observes an NX window. The caller
	 * holds text_mutex and has stopped every carrier; all execute ISB on
	 * return. Signed iOS mappings may refuse OVERWRITE: return that error.
	 */
	target = page;
	result = vm_remap(mach_task_self(), &target, length, 0,
			  VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(),
			  (vm_address_t)copy, FALSE, &current, &maximum,
			  VM_INHERIT_NONE);
	if (result != KERN_SUCCESS) {
		error = result == KERN_PROTECTION_FAILURE ? -EPERM : -EIO;
		goto out;
	}
	if (target != page || current != (VM_PROT_READ | VM_PROT_EXECUTE))
		os_dump_core();
	sys_icache_invalidate((void *)page, length);
	error = 0;
out:
	munmap(copy, length);
	return error;
}

int KP_TEXT os_kprobe_signal(int signal, void *pointer, int *resume_irq)
{
	ucontext_t *context = pointer;
	arm_thread_state64_t *state = &context->uc_mcontext->__ss;
	struct uml_pt_regs regs;
	int reason, result;
	unsigned int index;

	if (signal == SIGTRAP)
		reason = UML_KPROBE_TRAP;
	else if (signal == SIGSEGV || signal == SIGBUS || signal == SIGILL)
		reason = UML_KPROBE_FAULT;
	else
		return 0;
	memset(&regs, 0, sizeof(regs));
	for (index = 0; index < 29; index++)
		UPT_X(&regs, index) = state->__x[index];
	UPT_FP(&regs) = __darwin_arm_thread_state64_get_fp(*state);
	UPT_LR(&regs) = __darwin_arm_thread_state64_get_lr(*state);
	UPT_SP(&regs) = __darwin_arm_thread_state64_get_sp(*state);
	UPT_IP(&regs) = __darwin_arm_thread_state64_get_pc(*state);
	UPT_PSTATE(&regs) = state->__cpsr;
	result = uml_kprobe_handle(&regs, reason, resume_irq);
	if (result == UML_KPROBE_UNHANDLED)
		return 0;
	for (index = 0; index < 29; index++)
		state->__x[index] = UPT_X(&regs, index);
	__darwin_arm_thread_state64_set_fp(*state, UPT_FP(&regs));
	__darwin_arm_thread_state64_set_lr_fptr(*state,
		(void (*)(void))UPT_LR(&regs));
	__darwin_arm_thread_state64_set_sp(*state, UPT_SP(&regs));
	__darwin_arm_thread_state64_set_pc_fptr(*state,
		(void (*)(void))UPT_IP(&regs));
	/* Only NZCV is mutable; user callbacks cannot raise privilege or set
	 * DAIF. Interrupt masking lives in Darwin's logical per-vCPU state.
	 */
	state->__cpsr = (state->__cpsr & ~0xf0000000U) |
		       (UPT_PSTATE(&regs) & 0xf0000000U);
	return result == UML_KPROBE_HANDLED;
}
