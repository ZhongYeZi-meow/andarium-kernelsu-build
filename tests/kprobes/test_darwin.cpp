// SPDX-License-Identifier: GPL-2.0-or-later
#include "support.hpp"
#include <csignal>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" int os_ksu_patch(void *, const void *, unsigned long, int);

namespace {
volatile sig_atomic_t irqs = 1, traps = 0;
unsigned pre_count, post_count;
using Function = unsigned long (*)(unsigned long);
Function nested_function;

void signal_handler(int signal, siginfo_t *, void *context)
{
	int resume = irqs;
	irqs = 0;
	traps = traps + 1;
	if (!os_kprobe_signal(signal, context, &resume)) _Exit(70);
	irqs = resume;
}
int pre(kprobe *, pt_regs *regs)
{
	++pre_count;
	PT_REGS_X(regs, 0) += 5;
	return 0;
}
void post(kprobe *, pt_regs *regs, unsigned long)
{
	++post_count;
	PT_REGS_X(regs, 0) += 7;
}
int ret_pre(kprobe *, pt_regs *regs)
{
	arch_prepare_kretprobe(&return_instance, regs);
	return 0;
}
int nested_pre(kprobe *, pt_regs *regs)
{
	CHECK(nested_function(20) == 22);
	CHECK(irqs == 0 && test_preempt[0] == 1);
	PT_REGS_X(regs, 0) += 4;
	return 0;
}
void check_rx(void *memory)
{
	vm_address_t at = reinterpret_cast<vm_address_t>(memory);
	vm_size_t size;
	vm_region_basic_info_data_64_t info{};
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object;
	CHECK(vm_region_64(mach_task_self(), &at, &size, VM_REGION_BASIC_INFO_64,
		(vm_region_info_t)&info, &count, &object) == KERN_SUCCESS);
	if (object) mach_port_deallocate(mach_task_self(), object);
	CHECK(info.protection == (VM_PROT_READ | VM_PROT_EXECUTE));
}
}

int main()
{
	alarm(35);
	for (const auto *name : {"vm_region_64", "vm_remap", "mach_task_self_",
	                         "mach_port_deallocate", "sys_icache_invalidate"})
		CHECK(dlsym(RTLD_DEFAULT, name) != nullptr);
	struct sigaction action{};
	action.sa_sigaction = signal_handler;
	action.sa_flags = SA_SIGINFO | SA_NODEFER;
	sigemptyset(&action.sa_mask);
	CHECK(sigaction(SIGTRAP, &action, nullptr) == 0);
	const auto length = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
	auto *code = static_cast<std::uint32_t *>(mmap(nullptr, length, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANON, -1, 0));
	CHECK(code != MAP_FAILED);
	code[0] = 0x91000400; code[1] = 0xd65f03c0; // add x0,x0,#1; ret
	code[2] = 0x91000800; code[3] = 0xd65f03c0; // add x0,x0,#2; ret
	CHECK(os_kprobe_patch(code, code[0], UML_BRK_KPROBE) == -EPERM);
	CHECK(code[0] == 0x91000400);
	CHECK(mprotect(code, length, PROT_READ | PROT_EXEC) == 0);
	sys_icache_invalidate(code, length);
	auto function = reinterpret_cast<Function>(code);
	nested_function = reinterpret_cast<Function>(code + 2);
	CHECK(function(10) == 11);
	CHECK(os_kprobe_patch(code, 0xdeadbeef, UML_BRK_KPROBE) == -EAGAIN);
	symbol_begin = code; symbol_words = 4;
	kprobe p{}; p.addr = code; p.pre_handler = pre; p.post_handler = post;
	CHECK(arch_prepare_kprobe(&p) == 0);
	check_rx(p.ainsn.slot);
	probes[0] = &p;
	CHECK(arch_arm_kprobe(&p) == 0);
	check_rx(code);
	CHECK(code[0] == UML_BRK_KPROBE && code[2] == 0x91000800);
	for (unsigned i = 0; i != 1000; ++i) CHECK(function(i) == i + 13);
	CHECK(pre_count == 1000 && post_count == 1000 && traps == 2000);
	CHECK(irqs == 1 && test_preempt[0] == 0 && current_kprobe[0] == nullptr);
	CHECK(arch_disarm_kprobe(&p) == 0);
	CHECK(function(10) == 11 && traps == 2000);
	check_rx(code);
	arch_remove_kprobe(&p);

	// Two armed sites share one 16 KiB host page. Neither patch erases the other.
	kprobe inner{}; inner.addr = code + 2;
	CHECK(arch_prepare_kprobe(&inner) == 0);
	probes[1] = &inner;
	CHECK(arch_arm_kprobe(&inner) == 0);
	p.pre_handler = nested_pre; p.post_handler = nullptr;
	CHECK(arch_prepare_kprobe(&p) == 0 && arch_arm_kprobe(&p) == 0);
	CHECK(function(1) == 6);
	CHECK(inner.nmissed == 1 && irqs == 1 && !test_preempt[0]);
	CHECK(arch_disarm_kprobe(&p) == 0);
	CHECK(code[2] == UML_BRK_KPROBE && code[0] == 0x91000400);
	CHECK(nested_function(20) == 22);
	CHECK(arch_disarm_kprobe(&inner) == 0);
	arch_remove_kprobe(&inner); arch_remove_kprobe(&p);
	probes[1] = nullptr;

	p.pre_handler = ret_pre;
	CHECK(arch_prepare_kprobe(&p) == 0 && arch_arm_kprobe(&p) == 0);
	return_increment = 17;
	CHECK(function(9) == 27);
	CHECK(return_count == 1 && irqs == 1 && !test_preempt[0]);
	CHECK(arch_disarm_kprobe(&p) == 0);
	arch_remove_kprobe(&p); probes[0] = nullptr;

	// A signal not owned by a registered site must not be swallowed.
	const pid_t child = fork();
	CHECK(child >= 0);
	if (!child) { alarm(3); raise(SIGTRAP); _Exit(71); }
	int status = 0;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 70);
	CHECK(munmap(code, length) == 0);

	// KernelSU patches pointer-sized read-only data and rejects cross-page writes.
	auto *data = static_cast<unsigned long *>(mmap(nullptr, length, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANON, -1, 0));
	CHECK(data != MAP_FAILED);
	data[0] = 11; data[1] = 22;
	const unsigned long replacement = 33;
	CHECK(os_ksu_patch(data, &replacement, sizeof(replacement), 0) == 0);
	CHECK(data[0] == 33 && data[1] == 22);
	CHECK(mprotect(data, length, PROT_READ) == 0);
	CHECK(os_ksu_patch(data + 1, &replacement, sizeof(replacement), 0) == 0);
	CHECK(data[0] == 33 && data[1] == 33);
	CHECK(os_ksu_patch(reinterpret_cast<char *>(data) + length - 4, &replacement, 8, 0) == -EINVAL);
	CHECK(os_ksu_patch(data, &replacement, 8, 1) == -EPERM);
	vm_address_t region = reinterpret_cast<vm_address_t>(data);
	vm_size_t region_size = 0;
	vm_region_basic_info_data_64_t info{};
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	CHECK(vm_region_64(mach_task_self(), &region, &region_size, VM_REGION_BASIC_INFO_64,
		(vm_region_info_t)&info, &count, &object) == KERN_SUCCESS);
	if (object) mach_port_deallocate(mach_task_self(), object);
	CHECK(info.protection == VM_PROT_READ);
	CHECK(munmap(data, length) == 0);
	std::printf("PASS: %u assertions; %d real Darwin A64 traps; GP writeback, RX text, XOL, nested probes, kretprobe trampoline\n",
		checks, traps);
	std::puts("Linux registry/scheduler services are test doubles; full UML boot and signed iOS text are not tested.");
}
