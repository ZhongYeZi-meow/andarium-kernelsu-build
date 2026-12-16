// SPDX-License-Identifier: GPL-2.0-or-later
#include "support.hpp"
#include <cstdio>
#include <cstring>

static_assert(sizeof(unsigned long) == 8, "This harness exercises the LP64 A64 ABI");
unsigned checks;
int test_cpu;
int test_preempt[2];
int test_sync_count;
kprobe *probes[8];
std::uint32_t *symbol_begin;
std::size_t symbol_words;
bool deny_lookup, deny_extable;
const char *test_symbol_name = "test_function";
int deny_slot, deny_patch;
unsigned live_slots;
kretprobe_instance return_instance;
unsigned return_count;
unsigned long return_increment;
unsigned test_log_count;
char test_log_level[8];
char test_log_format[256];
static int logical_irqs = 1;
extern "C" int um_get_signals(void) { return logical_irqs; }
extern "C" int um_set_signals(int enabled)
{
	const int before = logical_irqs;
	logical_irqs = enabled;
	return before;
}

extern "C" void panic(const char *format, ...)
{
	std::fputs(format, stderr);
	std::abort();
}
extern "C" void test_log_emit(const char *level, const char *format, ...)
{
	++test_log_count;
	std::snprintf(test_log_level, sizeof(test_log_level), "%s", level);
	std::snprintf(test_log_format, sizeof(test_log_format), "%s", format);
}
void clear_test_logs()
{
	test_log_count = 0;
	test_log_level[0] = '\0';
	test_log_format[0] = '\0';
}
extern "C" void os_dump_core(void) { std::abort(); }
extern "C" int stop_machine_cpuslocked(int (*fn)(void *), void *arg, const void *)
{
	const int saved = test_cpu;
	int result = 0;
	for (test_cpu = 0; test_cpu < 2; ++test_cpu) {
		const int current = fn(arg);
		if (current) result = current;
	}
	test_cpu = saved;
	return result;
}
extern "C" const void *search_exception_tables(unsigned long)
{
	return deny_extable ? &deny_extable : nullptr;
}
extern "C" int kallsyms_lookup_size_offset(unsigned long addr, unsigned long *size,
                                            unsigned long *offset)
{
	const auto begin = reinterpret_cast<unsigned long>(symbol_begin);
	if (deny_lookup || addr < begin || addr - begin >= symbol_words * 4) return 0;
	*size = symbol_words * 4;
	*offset = addr - begin;
	return 1;
}
extern "C" kprobe *get_kprobe(kprobe_opcode_t *addr)
{
	for (auto *p : probes) if (p && p->addr == addr) return p;
	return nullptr;
}
extern "C" int lookup_symbol_name(unsigned long, char *name)
{
	if (deny_lookup) return -ERANGE;
	std::strcpy(name, test_symbol_name);
	return 0;
}
extern "C" void kprobes_inc_nmissed_count(kprobe *p) { ++p->nmissed; }
extern "C" unsigned long kretprobe_trampoline_handler(pt_regs *regs, void *fp)
{
	CHECK(fp == return_instance.fp);
	++return_count;
	PT_REGS_X(regs, 0) += return_increment;
	return reinterpret_cast<unsigned long>(return_instance.ret_addr);
}

#ifndef DARWIN_KPROBE_RUNTIME
extern "C" void __kretprobe_trampoline(void) { std::abort(); }
extern "C" void uml_kprobe_sync_core(void) { ++test_sync_count; }
extern "C" int os_kprobe_slot_alloc(unsigned int opcode, void **slot)
{
	*slot = nullptr;
	if (deny_slot) return deny_slot;
	auto *words = new std::uint32_t[2]{opcode, UML_BRK_XOL};
	*slot = words;
	++live_slots;
	return 0;
}
extern "C" void os_kprobe_slot_free(void *slot)
{
	if (slot) { delete[] static_cast<std::uint32_t *>(slot); --live_slots; }
}
extern "C" int os_kprobe_patch(void *addr, unsigned int expected, unsigned int opcode)
{
	if (deny_patch) return deny_patch;
	auto *word = static_cast<std::uint32_t *>(addr);
	if (*word != expected) return -EAGAIN;
	*word = opcode;
	return 0;
}
#endif

void reset_test_state()
{
	CHECK(test_preempt[0] == 0 && test_preempt[1] == 0);
	CHECK(!current_kprobe[0] && !current_kprobe[1] && live_slots == 0);
	std::memset(probes, 0, sizeof(probes));
	std::memset(kprobe_ctlblk, 0, sizeof(kprobe_ctlblk));
	test_cpu = 0;
	deny_lookup = deny_extable = false;
	deny_patch = deny_slot = 0;
	clear_test_logs();
	return_increment = return_count = 0;
	return_instance = {};
}
