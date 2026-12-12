// SPDX-License-Identifier: GPL-2.0-or-later
// Calls the separately compiled Linux module.c, never a copy of its algorithm.
#include <linux/moduleloader.h>
#include <linux/unaligned.h>
#include "module-reloc.h"

#include <array>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <utility>

static unsigned checks;
static unsigned diagnostics;

extern "C" void relocation_test_error(const char *, ...)
{
    ++diagnostics;
}

static void require(bool condition, const char *message)
{
    ++checks;
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s (check %u)\n", message, checks);
        std::exit(1);
    }
}

static u64 address(const void *value)
{
    return reinterpret_cast<std::uintptr_t>(value);
}

static u64 read_le(const unsigned char *p, unsigned width)
{
    u64 result = 0;
    for (unsigned i = 0; i < width; ++i)
        result |= u64(p[i]) << (8 * i);
    return result;
}

struct Fixture {
    alignas(4096) std::array<unsigned char, 8192> memory;
    std::array<Elf64_Shdr, 4> sections{};
    std::array<Elf64_Sym, 2> symbols{};
    std::array<Elf64_Rela, 2> relas{};
    struct module mod{MODULE_STATE_UNFORMED, "relocation-fixture"};

    Fixture()
    {
        memory.fill(0xa5);
        sections[1].sh_addr = address(memory.data());
        sections[1].sh_size = memory.size();
        sections[2].sh_type = SHT_SYMTAB;
        sections[2].sh_addr = address(symbols.data());
        sections[2].sh_size = sizeof(symbols);
        sections[2].sh_entsize = ~0ULL; // generic loader's post-layout value
        sections[3].sh_type = SHT_RELA;
        sections[3].sh_addr = address(relas.data());
        sections[3].sh_size = sizeof(Elf64_Rela);
        sections[3].sh_entsize = ~0ULL;
        sections[3].sh_info = 1;
        sections[3].sh_link = 2;
    }

    void setup(u32 type, u64 value, u64 offset = 16, s64 addend = 0)
    {
        relas[0] = {offset, ELF64_R_INFO(1, type), addend};
        symbols[1].st_value = value;
    }

    int apply() { return apply_relocate_add(sections.data(), "", 2, 3, &mod); }

    void rejected(const char *why)
    {
        auto before = memory;
        unsigned logged = diagnostics;
        require(apply() == -ENOEXEC, why);
        require(memory == before, "rejected relocation did not change destination");
        require(diagnostics == logged + 1, "failure emitted a diagnostic");
    }
};

static void data_relocations()
{
    for (auto [type, width] : {std::pair{UML_R_AARCH64_ABS16, 2U},
                               std::pair{UML_R_AARCH64_ABS32, 4U},
                               std::pair{UML_R_AARCH64_ABS64, 8U}}) {
        const u64 max = width == 8 ? ~0ULL : (1ULL << (width * 8)) - 1;
        for (u64 value : {0ULL, 42ULL, max}) {
            Fixture f;
            f.setup(type, value, 17); // data relocations may be unaligned
            require(f.apply() == 0, "ABS value in range");
            require(read_le(f.memory.data() + 17, width) == value, "ABS exact bytes");
            require(f.memory[16] == 0xa5 && f.memory[17 + width] == 0xa5, "ABS guards");
        }
        if (width != 8) {
            for (u64 value : {max + 1, ~0ULL}) {
                Fixture f;
                f.setup(type, value);
                f.rejected("ABS overflow");
            }
        }
    }
    for (auto [type, width] : {std::pair{UML_R_AARCH64_PREL16, 2U},
                               std::pair{UML_R_AARCH64_PREL32, 4U},
                               std::pair{UML_R_AARCH64_PREL64, 8U}}) {
        const u64 max = width == 8 ? 0x7fffffffffffffffULL : (1ULL << (width * 8 - 1)) - 1;
        const u64 min = ~max;
        for (u64 delta : {0ULL, 42ULL, ~0ULL, min, max}) {
            Fixture f;
            f.setup(type, address(f.memory.data() + 17) + delta, 17);
            require(f.apply() == 0, "PREL boundary accepted");
            const u64 mask = width == 8 ? ~0ULL : (1ULL << (width * 8)) - 1;
            require(read_le(f.memory.data() + 17, width) == (delta & mask), "PREL exact bytes");
        }
        if (width != 8) {
            for (u64 delta : {max + 1, min - 1}) {
                Fixture f;
                f.setup(type, address(f.memory.data() + 16) + delta);
                f.rejected("PREL overflow");
            }
        }
    }
    Fixture f;
    f.setup(UML_R_AARCH64_ABS64, 100, 16, -58);
    require(f.apply() == 0 && read_le(f.memory.data() + 16, 8) == 42, "negative addend");
    f.setup(UML_R_AARCH64_ABS64, ~0ULL, 16, 43);
    require(f.apply() == 0 && read_le(f.memory.data() + 16, 8) == 42, "64-bit modulo addend");
}

static void branch_relocations()
{
    struct Branch { u32 type, opcode, bits, shift; };
    const Branch branches[] = {
        {UML_R_AARCH64_CALL26, 0x94000000, 26, 0},
        {UML_R_AARCH64_JUMP26, 0x14000000, 26, 0},
        {UML_R_AARCH64_CONDBR19, 0x54000001, 19, 5},
        {UML_R_AARCH64_LD_PREL_LO19, 0x58000003, 19, 5},
        {UML_R_AARCH64_TSTBR14, 0x36000007, 14, 5},
    };
    for (auto b : branches) {
        const s64 range = 1LL << (b.bits + 1);
        for (s64 delta : {0LL, 4LL, -4LL, range - 4, -range}) {
            Fixture f;
            put_unaligned_le32(b.opcode | (((1U << b.bits) - 1) << b.shift), f.memory.data() + 16);
            f.setup(b.type, address(f.memory.data() + 16) + delta);
            require(f.apply() == 0, "branch boundary accepted");
            const u32 got = get_unaligned_le32(f.memory.data() + 16);
            const u32 field = (got >> b.shift) & ((1U << b.bits) - 1);
            const s64 decoded = field & (1U << (b.bits - 1)) ? s64(field) - (1LL << b.bits) : field;
            require(decoded * 4 == delta, "branch decodes to target");
            require((got & ~(((1U << b.bits) - 1) << b.shift)) == b.opcode, "branch preserves opcode");
        }
        for (s64 delta : {range, -range - 4, 1LL, -1LL}) {
            Fixture f;
            f.setup(b.type, address(f.memory.data() + 16) + delta);
            f.rejected("branch overflow or misalignment");
        }
    }
    Fixture f;
    f.setup(UML_R_AARCH64_CALL26, address(f.memory.data() + 17), 17);
    f.rejected("unaligned instruction location");
}

static s64 decode_adr(u32 word)
{
    u32 field = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2);
    return field & 0x100000 ? s64(field) - 0x200000 : field;
}

static void address_relocations()
{
    for (s64 delta : {0LL, 1LL, -1LL, 0xfffffLL, -0x100000LL}) {
        Fixture f;
        put_unaligned_le32(0x1000000a, f.memory.data() + 16);
        f.setup(UML_R_AARCH64_ADR_PREL_LO21, address(f.memory.data() + 16) + delta);
        require(f.apply() == 0, "ADR in range");
        u32 got = get_unaligned_le32(f.memory.data() + 16);
        require(decode_adr(got) == delta && (got & ~0x60ffffe0U) == 0x1000000a, "ADR encoding");
    }
    for (s64 delta : {0x100000LL, -0x100001LL}) {
        Fixture f;
        f.setup(UML_R_AARCH64_ADR_PREL_LO21, address(f.memory.data() + 16) + delta);
        f.rejected("ADR overflow");
    }
    for (s64 pages : {0LL, 1LL, -1LL, 0xfffffLL, -0x100000LL}) {
        Fixture f;
        const u64 place = address(f.memory.data() + 4092);
        put_unaligned_le32(0x90000009, f.memory.data() + 4092);
        f.setup(UML_R_AARCH64_ADR_PREL_PG_HI21, (place & ~0xfffULL) + pages * 4096 + 123, 4092);
        require(f.apply() == 0, "ADRP in range");
        u32 got = get_unaligned_le32(f.memory.data() + 4092);
        require(decode_adr(got) == pages && (got & ~0x60ffffe0U) == 0x90000009, "ADRP 4KiB page encoding");
    }
    for (s64 pages : {0x100000LL, -0x100001LL}) {
        Fixture f;
        f.setup(UML_R_AARCH64_ADR_PREL_PG_HI21, address(f.memory.data()) + pages * 4096);
        f.rejected("ADRP overflow");
    }
    Fixture f;
    put_unaligned_le32(0x90000001, f.memory.data() + 16);
    f.setup(UML_R_AARCH64_ADR_PREL_PG_HI21_NC, address(f.memory.data()) + 0x100001000ULL);
    require(f.apply() == 0, "ADRP NC follows explicit ELF no-check semantics");
    require(decode_adr(get_unaligned_le32(f.memory.data() + 16)) == -0xfffff, "ADRP NC low 21 bits");
}

static void lo12_relocations()
{
    struct Low { u32 type, opcode, scale; };
    const Low cases[] = {
        {UML_R_AARCH64_ADD_ABS_LO12_NC, 0x91000021, 0},
        {UML_R_AARCH64_LDST8_ABS_LO12_NC, 0x39400021, 0},
        {UML_R_AARCH64_LDST16_ABS_LO12_NC, 0x79400021, 1},
        {UML_R_AARCH64_LDST32_ABS_LO12_NC, 0xb9400021, 2},
        {UML_R_AARCH64_LDST64_ABS_LO12_NC, 0xf9400021, 3},
        {UML_R_AARCH64_LDST128_ABS_LO12_NC, 0x3dc00021, 4},
    };
    for (auto c : cases) {
        for (u64 low : {0ULL, 0x120ULL, 0x1000ULL - (1ULL << c.scale)}) {
            Fixture f;
            put_unaligned_le32(c.opcode | 0x003ffc00U, f.memory.data() + 16);
            f.setup(c.type, 0xabcdef000ULL + low);
            require(f.apply() == 0, "LO12 accepted");
            u32 got = get_unaligned_le32(f.memory.data() + 16);
            require(((got >> 10) & 0xfff) == (low >> c.scale), "LO12 scaled field");
            require((got & ~0x003ffc00U) == c.opcode, "LO12 preserves registers and opcode");
        }
        if (c.scale) {
            Fixture f;
            f.setup(c.type, 0x1231);
            f.rejected("scaled load/store rejects unaligned address");
        }
    }
}

static void malformed_and_unsupported()
{
    for (u32 type : {0U, 256U}) {
        Fixture f;
        f.setup(type, 0, ~0ULL);
        auto before = f.memory;
        require(f.apply() == 0 && f.memory == before, "ELF NONE is a no-op");
    }
    for (u32 type : {263U, 1027U, 0xffffffffU}) {
        Fixture f;
        f.setup(type, 0);
        f.rejected("unsupported MOVW, dynamic, or unknown relocation");
    }
    for (u64 offset : {8192ULL, 8188ULL, ~0ULL}) {
        Fixture f;
        f.setup(UML_R_AARCH64_ABS64, 42, offset);
        f.rejected("destination bounds");
    }
    for (unsigned variant = 0; variant < 12; ++variant) {
        Fixture f;
        f.setup(UML_R_AARCH64_ABS64, 42);
        switch (variant) {
        case 0: f.relas[0].r_info = ELF64_R_INFO(2, UML_R_AARCH64_ABS64); break;
        case 1: f.sections[3].sh_size--; break;
        case 2: f.sections[3].sh_type = 0; break;
        case 3: f.sections[3].sh_link = 0; break;
        case 4: f.sections[2].sh_size--; break;
        case 5: f.sections[2].sh_type = 0; break;
        case 6: f.sections[3].sh_addr = 0; break;
        case 7: f.sections[2].sh_addr = 0; break;
        case 8: f.sections[1].sh_addr = 0; break;
        case 9: f.sections[1].sh_addr = ~0ULL - 8; break;
        case 10: f.sections[1].sh_addr = ~0ULL - 20; break;
        case 11: f.mod.state = MODULE_STATE_LIVE; break;
        }
        f.rejected("malformed table or live module");
    }
    Fixture f;
    f.setup(UML_R_AARCH64_ABS64, 42);
    f.relas[1] = {32, ELF64_R_INFO(1, UML_R_AARCH64_ABS64), 1};
    f.sections[3].sh_size = sizeof(f.relas);
    require(f.apply() == 0 && read_le(f.memory.data() + 16, 8) == 42 &&
            read_le(f.memory.data() + 32, 8) == 43, "multiple relocations");
}

int main()
{
    static_assert(sizeof(Elf64_Shdr) == 64 && sizeof(Elf64_Sym) == 24 && sizeof(Elf64_Rela) == 24);
    data_relocations();
    branch_relocations();
    address_relocations();
    lo12_relocations();
    malformed_and_unsupported();
    std::printf("PASS: %u checks against the actual module.c; %u expected rejections. No module execution.\n",
                checks, diagnostics);
}
