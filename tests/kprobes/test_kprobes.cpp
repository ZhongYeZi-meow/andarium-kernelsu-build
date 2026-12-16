// SPDX-License-Identifier: GPL-2.0-or-later
#include "support.hpp"
#include <array>
#include <cstring>
#include <initializer_list>

namespace {
constexpr unsigned long pc = 0x100002000UL;
unsigned pre_count, post_count;
kprobe *nested;
bool nested_xol, nested_fault;

void simulate(std::uint32_t word, pt_regs &regs)
{
	const auto kind = uml_probe_decode(word);
	CHECK(kind > UML_INSN_XOL);
	uml_probe_simulate(word, kind, pc, &regs);
}

void decoder()
{
	for (const auto word : {0xd503201fU, 0xd503241fU, 0xd503245fU,
	                       0xd503249fU, 0xd50324dfU})
		CHECK(uml_probe_decode(word) == UML_INSN_NOP);
	for (const auto word : {0xa9bf7bfdU, 0x910003fdU, 0xd10043ffU,
	                       0xf9400400U, 0x8b020020U, 0x52800020U})
		CHECK(uml_probe_decode(word) == UML_INSN_XOL);
	for (const auto word : {UML_BRK_KPROBE, UML_BRK_XOL, 0xd4000001U,
	                       0xd503233fU, 0xd50323bfU, 0xd65f0bffU,
	                       0xc85f7c00U, 0xc8007c01U, 0x58000000U,
	                       0xd53b4200U, 0xd51b4200U, 0x00000000U,
	                       0xd61f03e0U, 0xd63f03e0U, 0xd69f03e0U})
		CHECK(uml_probe_decode(word) == UML_INSN_REJECT);

	for (unsigned flags = 0; flags < 16; ++flags) {
		const bool n = flags & 8, z = flags & 4, c = flags & 2, v = flags & 1;
		const std::array<bool, 16> expected = {z, !z, c, !c, n, !n, v, !v,
			c && !z, !c || z, n == v, n != v, !z && n == v,
			z || n != v, true, true};
		for (unsigned cond = 0; cond < 16; ++cond) {
			pt_regs regs{};
			PT_REGS_PSTATE(&regs) = static_cast<unsigned long>(flags) << 28;
			const auto before = PT_REGS_PSTATE(&regs);
			simulate(0x54ffffc0U | cond, regs); // b.cond pc-8
			CHECK(PT_REGS_IP(&regs) == (expected[cond] ? pc - 8 : pc + 4));
			CHECK(PT_REGS_PSTATE(&regs) == before);
		}
	}
	for (const int displacement : {-1048576, -1, 0, 1, 1048575}) {
		const auto imm = static_cast<std::uint32_t>(displacement) & 0x1fffff;
		for (unsigned page = 0; page != 2; ++page) {
			pt_regs regs{};
			const auto word = 0x10000003U | (page << 31) | ((imm & 3) << 29) |
				((imm >> 2) << 5);
			simulate(word, regs);
			CHECK(PT_REGS_X(&regs, 3) == (page ? (pc & ~4095UL) +
				static_cast<unsigned long>(displacement) * 4096 :
				pc + static_cast<unsigned long>(displacement)));
			CHECK(PT_REGS_IP(&regs) == pc + 4);
		}
	}
	for (unsigned bit = 0; bit < 64; ++bit) {
		for (unsigned nz = 0; nz != 2; ++nz) {
			for (unsigned set = 0; set != 2; ++set) {
				pt_regs regs{};
				PT_REGS_X(&regs, 7) = set ? (1UL << bit) : 0;
				const auto word = 0x36000007U | ((bit >> 5) << 31) |
					((bit & 31) << 19) | (nz << 24) | (3 << 5);
				simulate(word, regs);
				CHECK(PT_REGS_IP(&regs) == (set == nz ? pc + 12 : pc + 4));
			}
		}
	}
	for (unsigned wide = 0; wide != 2; ++wide) {
		for (unsigned nz = 0; nz != 2; ++nz) {
			pt_regs regs{};
			PT_REGS_X(&regs, 1) = 1UL << 40;
			simulate(0x34000041U | (wide << 31) | (nz << 24), regs);
			CHECK(PT_REGS_IP(&regs) == (wide == nz ? pc + 8 : pc + 4));
		}
	}
	pt_regs regs{};
	PT_REGS_LR(&regs) = pc - 64;
	simulate(0xd63f03c0, regs); // blr x30, source must be read before LR write
	CHECK(PT_REGS_IP(&regs) == pc - 64 && PT_REGS_LR(&regs) == pc + 4);
	simulate(0x97ffffff, regs); // bl pc-4
	CHECK(PT_REGS_IP(&regs) == pc - 4 && PT_REGS_LR(&regs) == pc + 4);
	simulate(0x16000000, regs); // b with the most negative imm26
	CHECK(PT_REGS_IP(&regs) == pc - 0x8000000);
	PT_REGS_X(&regs, 0) = 99;
	simulate(0x1000001f, regs); // adr xzr leaves all GP registers unchanged
	CHECK(PT_REGS_X(&regs, 0) == 99);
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
int redirect(kprobe *, pt_regs *regs)
{
	PT_REGS_IP(regs) = 0x1100;
	return 1;
}
int nesting(kprobe *, pt_regs *)
{
	const auto before = kprobe_ctlblk[0];
	uml_pt_regs inner{};
	UPT_IP(&inner) = reinterpret_cast<unsigned long>(nested->addr);
	int irq = 0;
	CHECK(uml_kprobe_handle(&inner, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
	if (nested_xol) {
		CHECK(current_kprobe[0] == nested && irq == 0 && test_preempt[0] == 1);
		if (nested_fault) {
			CHECK(uml_kprobe_handle(&inner, UML_KPROBE_FAULT, &irq) == UML_KPROBE_FAULT_REWOUND);
			CHECK(UPT_IP(&inner) == reinterpret_cast<unsigned long>(nested->addr));
		} else {
			UPT_IP(&inner) += 4;
			CHECK(uml_kprobe_handle(&inner, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
		}
	}
	CHECK(current_kprobe[0] == probes[0]);
	CHECK(kprobe_ctlblk[0].saved_irqflag == before.saved_irqflag);
	CHECK(kprobe_ctlblk[0].kprobe_status == before.kprobe_status);
	CHECK(test_preempt[0] == 1 && irq == 0);
	return 0;
}

void preparation()
{
	reset_test_state();
	CHECK(arch_within_kprobe_blacklist(0x1800));
	for (const auto *name : {"uml_curr_cpu", "darwin_carrier_cpu", "os_local_ipi_enable"}) {
		test_symbol_name = name;
		CHECK(arch_within_kprobe_blacklist(0x3000));
	}
	test_symbol_name = "ordinary_kernel_function";
	CHECK(!arch_within_kprobe_blacklist(0x3000));
	deny_lookup = true;
	CHECK(arch_within_kprobe_blacklist(0x3000));
	deny_lookup = false;
	std::uint32_t text[4] = {0xc85f7c00, 0x91000400, 0xc8007c01, 0xd503201f};
	symbol_begin = text; symbol_words = 4;
	kprobe p{}; p.addr = text + 1;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL); // middle of exclusive sequence
	p.addr = text;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL); // load-exclusive itself
	p.addr = text + 3;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL); // branches may skip the store
	text[0] = 0xd503201f; text[1] = 0xd503201f;
	text[2] = 0xc85f7c00; text[3] = 0xc8007c01;
	p.addr = text + 1;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL); // a backward edge may carry a reservation
	p.addr = text;
	CHECK(arch_prepare_kprobe(&p) == 0); // entry executes before the exclusive load
	arch_remove_kprobe(&p);
	deny_extable = true;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL);
	deny_extable = false; deny_lookup = true;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL);
	deny_lookup = false;
	p.addr = reinterpret_cast<std::uint32_t *>(reinterpret_cast<char *>(text) + 1);
	CHECK(arch_prepare_kprobe(&p) == -EINVAL);
	text[0] = 0x91000400; p.addr = text;
	deny_slot = -ENOMEM;
	CHECK(arch_prepare_kprobe(&p) == -ENOMEM && p.ainsn.slot == nullptr && live_slots == 0);
	deny_slot = 0;
	CHECK(arch_prepare_kprobe(&p) == 0 && live_slots == 1);
	deny_patch = -EPERM;
	CHECK(arch_arm_kprobe(&p) == -EPERM && text[0] == 0x91000400);
	deny_patch = 0;
	CHECK(arch_arm_kprobe(&p) == 0 && text[0] == UML_BRK_KPROBE);
	CHECK(arch_arm_kprobe(&p) == -EAGAIN);
	CHECK(arch_disarm_kprobe(&p) == 0 && text[0] == 0x91000400);
	arch_remove_kprobe(&p);
	CHECK(!p.ainsn.slot && live_slots == 0 && test_sync_count >= 8);
}

void states()
{
	for (unsigned initial_irq = 0; initial_irq != 2; ++initial_irq) {
		for (unsigned slot = 0; slot != 2; ++slot) {
			reset_test_state();
			std::uint32_t text[2] = {slot ? 0x91000400U : 0xd503201fU, 0xd65f03c0U};
			symbol_begin = text; symbol_words = 2;
			kprobe p{}; p.addr = text; p.pre_handler = pre; p.post_handler = post;
			CHECK(arch_prepare_kprobe(&p) == 0);
			probes[0] = &p;
			pre_count = post_count = 0;
			uml_pt_regs regs{};
			UPT_IP(&regs) = reinterpret_cast<unsigned long>(text);
			UPT_SP(&regs) = 0xabc00;
			UPT_PSTATE(&regs) = 0xa0000000;
			int irq = initial_irq;
			CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
			if (slot) {
				CHECK(current_kprobe[0] == &p && test_preempt[0] == 1 && irq == 0);
				CHECK(UPT_IP(&regs) == reinterpret_cast<unsigned long>(p.ainsn.slot));
				CHECK(pre_count == 1 && post_count == 0);
				UPT_IP(&regs) += 8;
				CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_UNHANDLED);
				CHECK(current_kprobe[0] == &p && test_preempt[0] == 1);
				UPT_IP(&regs) -= 4;
				CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
			}
			CHECK(UPT_IP(&regs) == reinterpret_cast<unsigned long>(text) + 4);
			CHECK(UPT_X(&regs, 0) == 12 && UPT_SP(&regs) == 0xabc00);
			CHECK(UPT_PSTATE(&regs) == 0xa0000000);
			CHECK(pre_count == 1 && post_count == 1);
			CHECK(test_preempt[0] == 0 && !current_kprobe[0] && irq == static_cast<int>(initial_irq));
			p.pre_handler = redirect;
			UPT_IP(&regs) = reinterpret_cast<unsigned long>(text);
			CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
			CHECK(UPT_IP(&regs) == 0x1100 && post_count == 1 && !test_preempt[0]);
			regs.is_user = 1;
			CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_UNHANDLED);
			arch_remove_kprobe(&p);
		}
	}
}

void reentry_and_faults()
{
	for (unsigned slot = 0; slot != 2; ++slot) {
		for (unsigned fault = 0; fault != 2; ++fault) {
			reset_test_state();
			std::uint32_t text[2] = {0x91000400, slot ? 0x91000421U : 0xd503201fU};
			symbol_begin = text; symbol_words = 2;
			kprobe outer{}, inner{};
			outer.addr = text; outer.pre_handler = nesting;
			inner.addr = text + 1; inner.pre_handler = pre;
			CHECK(arch_prepare_kprobe(&outer) == 0 && arch_prepare_kprobe(&inner) == 0);
			probes[0] = &outer; probes[1] = nested = &inner;
			nested_xol = slot; nested_fault = fault;
			pre_count = 0;
			uml_pt_regs regs{}; UPT_IP(&regs) = reinterpret_cast<unsigned long>(text);
			int irq = 1;
			CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
			CHECK(pre_count == 0 && inner.nmissed == 1 && irq == 0);
			CHECK(kprobe_ctlblk[0].saved_irqflag == 1);
			if (fault) {
				CHECK(uml_kprobe_handle(&regs, UML_KPROBE_FAULT, &irq) == UML_KPROBE_FAULT_REWOUND);
				CHECK(UPT_IP(&regs) == reinterpret_cast<unsigned long>(text));
			} else {
				UPT_IP(&regs) += 4;
				CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
			}
			CHECK(irq == 1 && !test_preempt[0] && !current_kprobe[0]);
			arch_remove_kprobe(&inner); arch_remove_kprobe(&outer);
		}
	}
}

void per_cpu_and_return()
{
	reset_test_state();
	std::uint32_t text[1] = {0x91000400};
	symbol_begin = text; symbol_words = 1;
	kprobe p{}; p.addr = text;
	CHECK(arch_prepare_kprobe(&p) == 0); probes[0] = &p;
	uml_pt_regs regs[2]{}; int irq[2]{1, 0};
	for (test_cpu = 0; test_cpu < 2; ++test_cpu) {
		UPT_IP(&regs[test_cpu]) = reinterpret_cast<unsigned long>(text);
		CHECK(uml_kprobe_handle(&regs[test_cpu], UML_KPROBE_TRAP, &irq[test_cpu]) == 1);
	}
	CHECK(test_preempt[0] == 1 && test_preempt[1] == 1);
	for (test_cpu = 0; test_cpu < 2; ++test_cpu) {
		UPT_IP(&regs[test_cpu]) += 4;
		CHECK(uml_kprobe_handle(&regs[test_cpu], UML_KPROBE_TRAP, &irq[test_cpu]) == 1);
	}
	CHECK(irq[0] == 1 && irq[1] == 0);
	test_cpu = 0;
	arch_remove_kprobe(&p);
	pt_regs ret{};
	PT_REGS_FP(&ret) = 0x333000;
	PT_REGS_LR(&ret) = 0x555000;
	arch_prepare_kretprobe(&return_instance, &ret);
	CHECK(return_instance.fp == reinterpret_cast<void *>(0x333000));
	CHECK(return_instance.ret_addr == reinterpret_cast<kprobe_opcode_t *>(0x555000));
	CHECK(PT_REGS_LR(&ret) == reinterpret_cast<unsigned long>(__kretprobe_trampoline));
	PT_REGS_IP(&ret) = PT_REGS_LR(&ret);
	PT_REGS_X(&ret, 0) = 13; return_increment = 10;
	CHECK(uml_kprobe_handle(&ret.regs, UML_KPROBE_TRAP, &irq[0]) == 1);
	CHECK(PT_REGS_IP(&ret) == 0x555000 && PT_REGS_X(&ret, 0) == 23);
	CHECK(return_count == 1 && test_preempt[0] == 0);
	reset_test_state();
}

void diagnostics()
{
	reset_test_state();
	CHECK(arch_init_kprobes() == 0);
	CHECK(test_log_count == 1 && std::strcmp(test_log_level, "info") == 0);
	CHECK(std::strstr(test_log_format, "Darwin arm64 backend initialized") != nullptr);

	clear_test_logs();
	std::uint32_t text[1] = {0x00000000};
	symbol_begin = text; symbol_words = 1;
	kprobe p{}; p.addr = text;
	CHECK(arch_prepare_kprobe(&p) == -EINVAL);
	CHECK(test_log_count == 1 && std::strcmp(test_log_level, "warn") == 0);
	CHECK(std::strstr(test_log_format, "instruction at %pS (%px)") != nullptr);
	CHECK(std::strstr(test_log_format, "opcode=%08x") != nullptr);

	text[0] = 0x91000400;
	deny_slot = -ENOMEM;
	CHECK(arch_prepare_kprobe(&p) == -ENOMEM);
	CHECK(test_log_count == 2 && std::strcmp(test_log_level, "err") == 0);
	CHECK(std::strstr(test_log_format, "XOL alloc failed at %pS (%px)") != nullptr);
	deny_slot = 0;
	clear_test_logs();
	CHECK(arch_prepare_kprobe(&p) == 0);
	clear_test_logs();
	deny_patch = -EPERM;
	CHECK(arch_arm_kprobe(&p) == -EPERM);
	CHECK(test_log_count == 1 && std::strcmp(test_log_level, "err") == 0);
	CHECK(std::strstr(test_log_format, "BRK arm failed at %pS (%px)") != nullptr);
	CHECK(std::strstr(test_log_format, ": %d") != nullptr);
	deny_patch = 0;
	clear_test_logs();
	CHECK(arch_arm_kprobe(&p) == 0);
	probes[0] = &p;
	uml_pt_regs regs{};
	UPT_IP(&regs) = reinterpret_cast<unsigned long>(text);
	int irq = 1;
	CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
	CHECK(test_log_count == 0); // never print from the probe-hit hot path
	UPT_IP(&regs) += 4;
	CHECK(uml_kprobe_handle(&regs, UML_KPROBE_TRAP, &irq) == UML_KPROBE_HANDLED);
	CHECK(test_log_count == 0);
	CHECK(arch_disarm_kprobe(&p) == 0);
	arch_remove_kprobe(&p);
	reset_test_state();
}
}

int main()
{
	decoder();
	preparation();
	states();
	reentry_and_faults();
	per_cpu_and_return();
	diagnostics();
	std::printf("PASS: %u assertions; actual decoder and kernel state backend; host/kernel services doubled\n", checks);
}
