#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bind builtin official KernelSU evidence to actual objects and linked code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from check_module_backend import Elf, check_module_link

REQUIRED = ("kernelsu_init", "ksu_supercalls_init", "ksu_uml_driver_fd", "ksu_handle_execveat_sucompat",
            "ksu_register_syscall_hook", "ksu_uml_syscall", "ksu_patch_text", "os_ksu_patch",
            "ksu_preinit_init", "ksu_throne_tracker_init", "ksu_allowlist_init",
            "escape_with_root_profile", "apply_kernelsu_rules")
OBJECTS = ("core/init.o", "manager/apk_sign.o", "manager/throne_tracker.o",
           "policy/allowlist.o", "policy/app_profile.o", "selinux/selinux.o",
           "supercall/perm.o", "supercall/supercall.o", "runtime/ksud_integration.o",
           "preinit/preinit.o", "preinit/blob.o", "hook/uml/syscall_hook.o", "hook/uml/patch_memory.o")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def initcall_targets(elf, begin: int, end: int):
    require(end > begin and (end - begin) % 8 == 0, "unexpected initcall geometry")
    sections = [s for s in elf.sections if s["kind"] != 8
                and s["address"] <= begin < end <= s["address"] + s["size"]]
    require(len(sections) == 1 and sections[0]["flags"] & 2, "initcall array is outside allocated data")
    section = sections[0]
    offset = section["offset"] + begin - section["address"]
    targets = [word[0] for word in struct.iter_unpack("<Q", elf.bounded(offset, end - begin))]
    relocated = set()
    # The ET_DYN kernel stores zero pointer slots and R_AARCH64_RELATIVE
    # addends. Check the image the loader will form, without inventing symbols.
    for index, section in enumerate(elf.sections):
        if section["kind"] != 4:
            continue
        require(section["entry_size"] == 24 and section["size"] % 24 == 0, "invalid kernel RELA")
        for address, info, addend in struct.iter_unpack("<QQq", elf.contents(index)):
            if not begin <= address < end:
                continue
            require((address - begin) % 8 == 0 and address not in relocated,
                    "duplicate or unaligned initcall relocation")
            require(info == 1027, "unexpected initcall relocation; expected R_AARCH64_RELATIVE")
            targets[(address - begin) // 8] = addend
            relocated.add(address)
    return targets


def check_probe_identity(module, release: str) -> str:
    sections = [i for i, section in enumerate(module.sections) if section["name"] == ".modinfo"]
    require(len(sections) == 1, "expected one self-test .modinfo section")
    fields = module.contents(sections[0]).decode("ascii").split("\0")
    names = [value for value in fields if value.startswith("name=")]
    versions = [value.removeprefix("vermagic=") for value in fields if value.startswith("vermagic=")]
    require(names == ["name=kernarium_module_probe"], "unexpected self-test module name")
    require(release and len(versions) == 1 and versions[0].startswith(release + " "),
            "self-test module vermagic does not match kernel.release")
    return versions[0]


def check_loader(config_text, config, lkm_probe):
    if lkm_probe:
        for key in ("MODULES", "MODULE_UNLOAD"):
            require(config.get("CONFIG_" + key) == "y", "missing " + key)
        for key in ("MODULE_FORCE_LOAD", "MODULE_FORCE_UNLOAD"):
            require(config.get("CONFIG_" + key) not in ("y", "m"), "unexpected " + key)
        require("m" not in config.values(), "unexpected in-tree module")
    else:
        require("# CONFIG_MODULES is not set" in config_text.splitlines()
                and config.get("CONFIG_MODULES") not in ("y", "m"),
                "builtin KernelSU profile requires CONFIG_MODULES=n")


def audit(work: Path, volume: Path, *, lkm_probe=False):
    source = volume / "linux"
    build = volume / "build-android"
    receipt = json.loads((work / "source-receipt.json").read_text())
    topic = receipt["kernelsu_topic"]
    require(topic["applied"] and topic["fresh_replay_verification"] == "passed", "unverified KernelSU topic")
    require(topic["commit"] == receipt["sources"]["kernelsu"]["commit"], "KernelSU pin mismatch")
    require(hashlib.sha256((source / "kernel/reboot.c").read_bytes()).hexdigest() == topic["reboot_sha256"],
            "UML driver fd call site changed after replay")
    for name, digest in topic["integrated_files_sha256"].items():
        require(hashlib.sha256((source / "drivers/kernelsu" / name).read_bytes()).hexdigest() == digest,
                "integrated KernelSU source changed: " + name)
    config_text = (build / ".config").read_text()
    config = dict(re.findall(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", config_text, re.M))
    for name in ("KSU", "KPROBES", "KRETPROBES", "EXT4_FS", "SECURITY_SELINUX", "FTRACE_SYSCALLS"):
        require(config.get("CONFIG_" + name) == "y", "missing builtin config: " + name)
    check_loader(config_text, config, lkm_probe)
    probe_hash = probe_vermagic = probe_link = None
    if lkm_probe:
        probe = (build / "module-probe/kernarium_module_probe.ko").read_bytes()
        release = (build / "include/config/kernel.release").read_text().strip()
        module = Elf(probe, expected_type=1)
        probe_vermagic = check_probe_identity(module, release)
        probe_hash = hashlib.sha256(probe).hexdigest()
    for name in ("KSU_DEBUG", "KSU_DISABLE_MANAGER", "KSU_DISABLE_POLICY"):
        require(config.get("CONFIG_" + name) not in ("y", "m"), "unsafe test config: " + name)
    kernel = build / "vmlinux"
    elf = Elf(kernel.read_bytes())
    symbols = [s for s in elf.symbols() if s["table"] == ".symtab"]
    if lkm_probe:
        probe_link = check_module_link(module, (build / "Module.symvers").read_text(), symbols)
    definitions = {}
    for name in REQUIRED:
        values = [s for s in symbols if s["name"] == name]
        require(len(values) == 1, "missing or ambiguous KernelSU function: " + name)
        s = values[0]
        require(s["binding"] in (0, 1) and s["type"] == 2 and s["size"] > 0
                and 0 < s["section_index"] < len(elf.sections), "invalid KernelSU function: " + name)
        sec = elf.sections[s["section_index"]]
        require(sec["flags"] & 6 == 6 and sec["kind"] != 8 and sec["address"] <= s["value"]
                and s["value"] + s["size"] <= sec["address"] + sec["size"], "function outside code: " + name)
        definitions[name] = s
    init_begin = [s for s in symbols if s["name"] == "__initcall_start"]
    init_end = [s for s in symbols if s["name"] == "__initcall_end"]
    require(len(init_begin) == len(init_end) == 1, "missing initcall bounds")
    begin, end = init_begin[0]["value"], init_end[0]["value"]
    initcalls = initcall_targets(elf, begin, end)
    require(definitions["kernelsu_init"]["value"] in initcalls, "KernelSU is linked but not registered as an initcall")
    objects = {}
    for name in OBJECTS:
        data = (build / "drivers/kernelsu" / name).read_bytes()
        Elf(data, expected_type=1)
        objects[name] = hashlib.sha256(data).hexdigest()
    runner = (build / "drivers/kernelsu/preinit/runner.elf").read_bytes()
    Elf(runner, expected_type=2)
    return {"schema": 1, "status": "passed", "mode": "official-pinned-with-UML-adaptation-builtin",
            "linux_module_loader": "enabled" if lkm_probe else "disabled",
            "probe_sha256": probe_hash, "probe_vermagic": probe_vermagic,
            "probe_link": probe_link,
            "source_commit": topic["commit"], "upstream_version": topic["upstream_version"],
            "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
            "config_sha256": hashlib.sha256((build / ".config").read_bytes()).hexdigest(),
            "definitions": definitions, "objects_sha256": objects,
            "initcall_registered": True,
            "preinit_runner_sha256": hashlib.sha256(runner).hexdigest(),
            "runtime_execution": "not-run", "manager_authorization": "not-run", "release_eligible": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "volume", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--lkm-probe", action="store_true")
    args = parser.parse_args()
    try:
        result = audit(args.work, args.volume, lkm_probe=args.lkm_probe)
    except (OSError, ValueError, KeyError) as error:
        (args.output / "kernelsu-builtin-audit.json").write_text(json.dumps({"status": "failed", "error": str(error)}, indent=2) + "\n")
        raise SystemExit(str(error))
    (args.output / "kernelsu-builtin-audit.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
