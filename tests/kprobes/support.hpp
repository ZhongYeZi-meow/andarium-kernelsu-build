// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
extern "C" {
#include <linux/kprobes.h>
#include <uml-kprobes.h>
#include "kprobes-decode.h"
}
#include <cstdint>
#include <cstdio>
#include <cstdlib>

extern unsigned checks;
inline void require(bool value, int line)
{
	++checks;
	if (!value) {
		std::fprintf(stderr, "kprobe assertion at line %d\n", line);
		std::abort();
	}
}
#define CHECK(v) require(!!(v), __LINE__)
extern kprobe *probes[8];
extern std::uint32_t *symbol_begin;
extern std::size_t symbol_words;
extern bool deny_lookup, deny_extable;
extern const char *test_symbol_name;
extern int deny_slot, deny_patch;
extern unsigned live_slots;
extern kretprobe_instance return_instance;
extern unsigned return_count;
extern unsigned long return_increment;
extern unsigned test_log_count;
extern char test_log_level[8];
extern char test_log_format[256];
void clear_test_logs();
void reset_test_state();
