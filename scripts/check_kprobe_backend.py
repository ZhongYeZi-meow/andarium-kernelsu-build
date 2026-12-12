#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Audit real linked kprobe functions, blacklist ranges and resolved config."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from check_module_backend import Elf

FUNCTIONS = (
    "register_kprobe", "unregister_kprobe", "register_kretprobe", "unregister_kretprobe",
    "arch_prepare_kprobe", "arch_arm_kprobe", "arch_disarm_kprobe", "arch_remove_kprobe",
    "arch_prepare_kretprobe", "uml_kprobe_handle", "uml_probe_decode", "uml_probe_simulate",
    "os_kprobe_signal", "os_kprobe_slot_alloc", "os_kprobe_slot_free", "os_kprobe_patch",
    "__kretprobe_trampoline", "uml_kprobe_sync_core", "kprobe_fault_handler",
    "arch_within_kprobe_blacklist", "hard_handler", "block_signals", "um_set_signals",
)
OUTSIDE_PROTECTED_TEXT = frozenset(FUNCTIONS[:4])


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def audit(data: bytes, config_text: str) -> dict:
    config = dict(re.findall(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", config_text, re.M))
    for key in ("UML", "UML_ARM64", "UML_ARM64_KPROBES", "HAVE_KPROBES", "HAVE_KRETPROBES",
                "KPROBES", "KRETPROBES", "KALLSYMS", "KALLSYMS_ALL", "MODULES", "SECURITY_SELINUX"):
        require(config.get("CONFIG_" + key) == "y", f"missing CONFIG_{key}=y")
    for key in ("UML_X86_64_USERSPACE_ONLY", "OPTPROBES", "KPROBES_ON_FTRACE", "KRETPROBE_ON_RETHOOK",
                "KSU_DISABLE_POLICY", "KSU_DISABLE_MANAGER"):
        require(config.get("CONFIG_" + key) not in ("m", "y"), f"unsupported CONFIG_{key}")
    elf = Elf(data)
    symbols = [s for s in elf.symbols() if s["table"] == ".symtab" and s["table_kind"] == 2]

    def defined(name: str) -> dict:
        values = [s for s in symbols if s["name"] == name and s["binding"] in (0, 1)
                  and 0 < s["section_index"] < len(elf.sections)]
        require(len(values) == 1, f"expected one defined non-weak symbol: {name}")
        return values[0]

    start = defined("__kprobes_text_start")["value"]
    end = defined("__kprobes_text_end")["value"]
    require(end > start, "empty kprobes blacklist text range")
    definitions = {}
    for name in FUNCTIONS:
        sym = defined(name)
        section = elf.sections[sym["section_index"]]
        # Linux SYM_CODE marks exception entry code as STT_NOTYPE, not a C
        # function. The trampoline still needs real bounded code and its BRK.
        types = (0, 2) if name == "__kretprobe_trampoline" else (2,)
        require(sym["type"] in types and sym["size"] > 0 and section["flags"] & 6 == 6
                and section["kind"] != 8 and section["address"] <= sym["value"]
                and sym["value"] + sym["size"] <= section["address"] + section["size"],
                f"{name} is not nonempty allocated executable code")
        if name not in OUTSIDE_PROTECTED_TEXT:
            require(start <= sym["value"] and sym["value"] + sym["size"] <= end,
                    f"probe/IRQ machinery not blacklisted: {name}")
        if name == "__kretprobe_trampoline":
            offset = section["offset"] + sym["value"] - section["address"]
            require(struct.unpack_from("<I", data, offset)[0] == 0xd42000c0,
                    "return trampoline does not execute the expected BRK")
        definitions[name] = sym
    return {"schema": 1, "status": "passed", "kernel_sha256": hashlib.sha256(data).hexdigest(),
            "config_sha256": hashlib.sha256(config_text.encode()).hexdigest(),
            "protected_text": {"start": start, "end": end}, "definitions": definitions,
            "linux_probe_execution": "not-run", "ios_signed_text": "not-tested",
            "scope": "Static linkage/config evidence, not a boot or probe execution test"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = audit(args.kernel.read_bytes(), args.config.read_text())
    except (OSError, ValueError) as error:
        args.output.write_text(json.dumps({"status": "failed", "error": str(error)}, indent=2) + "\n")
        raise SystemExit(str(error))
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
