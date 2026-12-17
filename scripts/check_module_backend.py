#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Require a real guest RELA function and reject newly introduced host imports."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


class Elf:
    def __init__(self, data: bytes, expected_type: int = 3):
        self.data = data
        if (len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01"
                or struct.unpack_from("<HH", data, 16) != (expected_type, 183)):
            raise ValueError(f"expected an ELF64 little-endian AArch64 file of type {expected_type}")
        offset = struct.unpack_from("<Q", data, 40)[0]
        size, count, strings = struct.unpack_from("<HHH", data, 58)
        if size != 64 or not count or strings >= count:
            raise ValueError("malformed ELF section table")
        self.bounded(offset, size * count)
        keys = ("name_offset", "kind", "flags", "address", "offset", "size",
                "link", "info", "alignment", "entry_size")
        self.sections = [dict(zip(keys, struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size)))
                         for i in range(count)]
        for section in self.sections:
            if section["kind"] != 8:
                self.bounded(section["offset"], section["size"])
        names = self.contents(strings)
        for section in self.sections:
            section["name"] = self.string(names, section["name_offset"])

    def bounded(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError("ELF content outside file")
        return self.data[offset:offset + size]

    def contents(self, index: int) -> bytes:
        if not 0 <= index < len(self.sections):
            raise ValueError("invalid ELF section index")
        section = self.sections[index]
        if section["kind"] == 8:
            raise ValueError("NOBITS section has no file content")
        return self.bounded(section["offset"], section["size"])

    @staticmethod
    def string(data: bytes, offset: int) -> str:
        end = data.find(b"\0", offset)
        if not 0 <= offset < len(data) or end < 0:
            raise ValueError("malformed ELF string")
        return data[offset:end].decode("ascii")

    def symbols(self) -> list[dict]:
        symbols = []
        found = False
        for section in self.sections:
            if section["kind"] not in (2, 11):
                continue
            found = True
            if section["entry_size"] != 24 or section["size"] % 24:
                raise ValueError("malformed ELF symbol table")
            strings = self.contents(section["link"])
            data = self.bounded(section["offset"], section["size"])
            for name, info, other, index, value, size in struct.iter_unpack("<IBBHQQ", data):
                symbols.append({"name": self.string(strings, name), "binding": info >> 4,
                                "type": info & 15, "visibility": other & 3,
                                "section_index": index, "value": value,
                                "size": size, "table": section["name"], "table_kind": section["kind"]})
        if not found:
            raise ValueError("kernel has no symbol table")
        return symbols


SUPPORTED_RELA = {0, 256, 257, 258, 259, 260, 261, 262, 273, 274, 275, 276, 277,
                  278, 279, 280, 282, 283, 284, 285, 286, 299}


def check_module_link(module: Elf, symvers: str, kernel_symbols: list[dict]) -> dict:
    """Check a module against the same build's export list and linked kernel."""
    def require(ok, message):
        if not ok:
            raise ValueError(message)

    symbols = module.symbols()
    require(any(s["table"] == ".symtab" for s in symbols), "module lacks full symtab")
    for name in ("init_module", "cleanup_module"):
        definitions = [s for s in symbols if s["name"] == name and s["binding"] == 1
                       and s["type"] == 2 and s["size"] > 0
                       and 0 < s["section_index"] < len(module.sections)]
        require(len(definitions) == 1, f"module entry point missing or ambiguous: {name}")
        symbol, = definitions
        section = module.sections[symbol["section_index"]]
        require(section["flags"] & 6 == 6 and section["kind"] != 8
                and symbol["value"] + symbol["size"] <= section["size"],
                f"module entry is outside code: {name}")
    imports = sorted({s["name"] for s in symbols if s["name"] and s["section_index"] == 0})
    exports = {}
    for line in symvers.splitlines():
        fields = line.split()
        require(len(fields) >= 4, "malformed Module.symvers")
        exports[fields[1]] = fields[2]
    require(all(exports.get(name) == "vmlinux" for name in imports),
            "module has imports not exported by vmlinux: "
            + repr([name for name in imports if exports.get(name) != "vmlinux"]))
    defined = {s["name"] for s in kernel_symbols if s["section_index"] != 0}
    require(set(imports) <= defined, "a module import has no definition in the linked kernel")
    # ABS/PREL data relocations have 16-, 32- or 64-bit destinations.
    # Instructions occupy four bytes. NONE entries do not write anything.
    widths = {257: 8, 260: 8, 259: 2, 262: 2, 0: 0, 256: 0}
    relocations = []
    for index, section in enumerate(module.sections):
        require(not (section["kind"] == 9), "REL relocations are not supported")
        if section["kind"] != 4:
            continue
        require(section["info"] < len(module.sections), "invalid RELA target")
        target = module.sections[section["info"]]
        if not target["flags"] & 2:
            continue
        require(section["entry_size"] == 24 and section["size"] % 24 == 0, "invalid RELA table")
        require(section["link"] < len(module.sections), "invalid RELA symbol table")
        table = module.sections[section["link"]]
        require(table["kind"] == 2 and table["entry_size"] == 24, "invalid RELA symtab")
        for offset, info, addend in struct.iter_unpack("<QQq", module.contents(index)):
            require(info >> 32 < table["size"] // 24, "invalid RELA symbol")
            kind = info & 0xffffffff
            width = widths.get(kind, 4)
            require(offset + width <= target["size"], "RELA write outside target")
            relocations.append(kind)
    unsupported = sorted(set(relocations) - SUPPORTED_RELA)
    require(not unsupported, f"unsupported module relocations: {unsupported}")
    return {"status": "passed", "imports": imports,
            "allocated_relocation_count": len(relocations), "relocation_types": sorted(set(relocations)),
            "scope": "Static ELF checks only; load addresses, permissions and execution are untested"}


def audit(data: bytes, reference: dict, *, kprobes: bool = False) -> dict:
    elf = Elf(data)
    symbols = elf.symbols()
    imports = {s["name"] for s in symbols if s["section_index"] == 0 and s["name"]}
    if reference.get("schema") != 1 or "apply_relocate_add" in reference["symbols"]:
        raise ValueError("invalid reference import inventory")
    additions = {}
    if kprobes:
        additions = json.loads((ROOT / "topics/arm64-uml-kprobes/host-imports.json").read_text())["symbols"]
    unexpected = imports - set(reference["symbols"]) - set(additions)
    if unexpected:
        raise ValueError(f"new or forbidden unresolved symbols: {sorted(unexpected)}")
    definitions = []
    for symbol in symbols:
        if symbol["name"] != "apply_relocate_add":
            continue
        index = symbol["section_index"]
        # UML's arch/um/kernel/dyn.lds.S uses VERSION { { local: *; }; }.
        # Internal functions therefore become STB_LOCAL in the final .symtab;
        # requiring a dynamic/global export rejects a legitimate backend.
        # Undefined, weak, non-function and empty symbols are still forbidden.
        if (symbol["binding"] not in (0, 1) or symbol["type"] != 2 or symbol["size"] == 0
                or (symbol["binding"] == 0 and (symbol["table"] != ".symtab" or symbol["table_kind"] != 2))
                or index == 0 or index >= len(elf.sections)):
            raise ValueError(f"apply_relocate_add is not a nonempty non-weak function definition: {symbol}")
        section = elf.sections[index]
        if (section["flags"] & 6 != 6 or section["kind"] == 8
                or symbol["value"] < section["address"]
                or symbol["value"] + symbol["size"] > section["address"] + section["size"]):
            raise ValueError("apply_relocate_add is outside allocated executable code")
        definitions.append(symbol)
    if not definitions or not any(s["table"] == ".symtab" and s["table_kind"] == 2 for s in definitions):
        raise ValueError("full kernel symtab lacks apply_relocate_add")
    return {
        "schema": 1,
        "status": "passed",
        "kernel_sha256": hashlib.sha256(data).hexdigest(),
        "backend": "apply_relocate_add",
        "defined_functions": definitions,
        "undefined_symbol_count": len(imports),
        "undefined_symbols": sorted(imports),
        "new_undefined_symbols": sorted(imports - set(reference["symbols"])),
        "reviewed_kprobe_host_imports": {name: reason for name, reason in additions.items() if name in imports},
        "reference_kernel_sha256": reference["reference_kernel_sha256"],
        "scope": "Static link regression check, not proof of host symbol resolution or module execution",
        "module_execution": "not-run",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kprobes", action="store_true")
    args = parser.parse_args()
    reference = json.loads((ROOT / "topics/arm64-module-relocations/reference-imports.json").read_text())
    data = None
    try:
        data = args.kernel.read_bytes()
        result = audit(data, reference, kprobes=args.kprobes)
    except (ValueError, OSError) as error:
        result = {"status": "failed", "error": str(error), "module_execution": "not-run"}
        if data is not None:
            result["kernel_sha256"] = hashlib.sha256(data).hexdigest()
            try:
                symbols = Elf(data).symbols()
                result["backend_symbols"] = [s for s in symbols if s["name"] == "apply_relocate_add"]
                result["undefined_symbols"] = sorted({s["name"] for s in symbols
                                                       if s["name"] and s["section_index"] == 0})
            except ValueError:
                pass  # Preserve the original malformed-ELF failure.
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        raise SystemExit(str(error))
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
