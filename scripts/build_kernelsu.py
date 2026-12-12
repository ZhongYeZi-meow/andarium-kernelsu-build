#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile unmodified official KernelSU to diagnose the Darwin UML port.

This external-object probe is not the final integration mode. The kernel must
already satisfy upstream's KPROBES dependency; CONFIG_KSU=m cannot supply it.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import tarfile

from check_module_backend import Elf, audit as audit_backend
from check_kprobe_backend import audit as audit_kprobes
from prepare_sources import ROOT, git, load_pins

CONFIG_KEYS = (
    "UML", "UML_ARM64", "ARM64", "MODULES", "MODULE_UNLOAD", "EXT4_FS",
    "SECURITY_SELINUX", "KPROBES", "HAVE_KPROBES", "KRETPROBES",
    "HAVE_SYSCALL_TRACEPOINTS", "TRACEPOINTS", "FTRACE_SYSCALLS",
    "KSU_DISABLE_MANAGER", "KSU_DISABLE_POLICY",
)
REQUIRED_OBJECTS = (
    "core/init.o", "manager/apk_sign.o", "manager/throne_tracker.o",
    "policy/allowlist.o", "policy/app_profile.o", "selinux/selinux.o",
    "supercall/perm.o", "supercall/supercall.o", "runtime/ksud_integration.o",
    "preinit/preinit.o", "preinit/blob.o",
)
SUPPORTED_RELA = {0, 256, 257, 258, 259, 260, 261, 262, 273, 274, 275, 276, 277,
                  278, 279, 280, 282, 283, 284, 285, 286, 299}
INTERFACES = (
    "arch/um/kernel/syscall.c", "arch/um/kernel/ptrace.c", "arch/um/Kconfig",
    "arch/arm64/um/asm/ptrace.h", "arch/arm64/um/asm/syscall.h",
    "arch/arm64/um/asm/set_memory.h", "arch/arm64/um/shared/sysdep/ptrace.h",
    "arch/arm64/um/sys_call_table.c", "arch/arm64/um/syscall_table.c",
    "arch/arm64/um/Makefile", "arch/um/Makefile",
    "kernel/reboot.c", "drivers/input/input.c", "security/security.c",
    "include/linux/lsm_hooks.h", "include/linux/kprobes.h",
)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def prerequisites(text: str) -> dict:
    config = dict(re.findall(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", text, re.M))
    for name in ("UML", "UML_ARM64", "ARM64", "MODULES", "EXT4_FS", "SECURITY_SELINUX"):
        require(config.get("CONFIG_" + name) == "y", f"wrong probe kernel: CONFIG_{name}")
    for name in ("KSU_DISABLE_MANAGER", "KSU_DISABLE_POLICY"):
        require(config.get("CONFIG_" + name) not in ("y", "m"), f"refusing CONFIG_{name}")
    missing = ["CONFIG_" + name for name in ("KPROBES", "EXT4_FS")
               if config.get("CONFIG_" + name) != "y"]
    return {
        "status": "blocked" if missing else "passed",
        "required_by": "official kernel/Kconfig:KSU",
        "missing": missing,
        "config": {"CONFIG_" + name: config.get("CONFIG_" + name) for name in CONFIG_KEYS},
        "null_means": "Absent from resolved config; no capability is fabricated",
        "scope": "Kconfig prerequisites only; no hook or runtime qualification",
    }


def module_audit(build: Path, external: Path) -> dict:
    """Check actual imports, relocation types and entry points, not just magic."""
    path = external / "kernelsu.ko"
    module = Elf(path.read_bytes(), expected_type=1)
    symbols = module.symbols()
    require(any(s["table"] == ".symtab" for s in symbols), "KernelSU lacks full symtab")
    for name in ("init_module", "cleanup_module"):
        definitions = [s for s in symbols if s["name"] == name and s["binding"] == 1
                       and s["type"] == 2 and s["size"] > 0
                       and 0 < s["section_index"] < len(module.sections)]
        require(bool(definitions), f"KernelSU entry point missing: {name}")
        for symbol in definitions:
            section = module.sections[symbol["section_index"]]
            require(section["flags"] & 6 == 6 and section["kind"] != 8
                    and symbol["value"] + symbol["size"] <= section["size"],
                    f"KernelSU entry is outside code: {name}")
    imports = sorted({s["name"] for s in symbols if s["name"] and s["section_index"] == 0})
    exports = {}
    for line in (build / "Module.symvers").read_text().splitlines():
        fields = line.split()
        require(len(fields) >= 4, "malformed Module.symvers")
        exports[fields[1]] = fields[2]
    require(all(exports.get(name) == "vmlinux" for name in imports),
            "KernelSU has imports not exported by vmlinux: "
            + repr([name for name in imports if exports.get(name) != "vmlinux"]))
    kernel_symbols = Elf((build / "vmlinux").read_bytes()).symbols()
    defined = {s["name"] for s in kernel_symbols if s["section_index"] != 0}
    require(set(imports) <= defined, "a KernelSU import has no definition in the linked kernel")
    info = next((i for i, s in enumerate(module.sections) if s["name"] == ".modinfo"), None)
    require(info is not None, "KernelSU .modinfo missing")
    modinfo = module.contents(info).decode().split("\0")
    release = (build / "include/config/kernel.release").read_text().strip()
    require("name=kernelsu" in modinfo, "wrong module name")
    require(any(value.startswith("vermagic=" + release + " ") for value in modinfo),
            "KernelSU vermagic does not match the kernel")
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
            require(offset < target["size"], "RELA offset outside target")
            relocations.append(info & 0xffffffff)
    unsupported = sorted(set(relocations) - SUPPORTED_RELA)
    require(not unsupported, f"KernelSU needs unsupported module relocations: {unsupported}")
    return {"status": "passed", "module_sha256": sha256(path), "imports": imports,
            "allocated_relocation_count": len(relocations), "relocation_types": sorted(set(relocations)),
            "scope": "Static ELF checks only; load addresses, permissions and execution are untested"}


def run_bounded(command: list[str], cwd: Path, seconds: int = 900) -> int:
    # Kill the whole make/compiler process group on timeout, not only Bash.
    process = subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        return process.wait(timeout=seconds)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        raise


def capture_interfaces(source: Path, output: Path) -> dict:
    files = {}
    with tarfile.open(output / "kernelsu-uml-interfaces.tar.gz", "w:gz") as archive:
        for name in INTERFACES:
            path = source / name
            if path.is_file() and not path.is_symlink():
                archive.add(path, arcname=name, recursive=False)
                files[name] = sha256(path)
    return {"linux_tree": git(source, "rev-parse", "HEAD^{tree}", capture=True), "files_sha256": files}


def compile_probe(work: Path, volume: Path, output: Path) -> int:
    output.mkdir(parents=True, exist_ok=True)
    target = output / "kernelsu-build.json"
    require(not target.exists(), "refusing to reuse a KernelSU build receipt")
    build, external = volume / "build-android", volume / "build-android/external-module"
    source = work / "kernelsu"
    state = {"schema": 1, "mode": "unmodified-official-external-compile-diagnostic",
             "started_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "compilation": "not-run", "link_audit": {"status": "not-run"},
             "process_returncode": None, "module_kbuild_attempted": False,
             "stage": "preflight", "runtime_execution": "not-run", "release_eligible": False}
    result = 1
    try:
        for name in ("MAKEFLAGS", "KBUILD_MODPOST_WARN", "KBUILD_MODPOST_NOFINAL",
                     "CONFIG_KSU_DISABLE_MANAGER", "CONFIG_KSU_DISABLE_POLICY", "KSU_GIT_VERSION",
                     "KSU_GIT_VERSION_VALID", "KSU_VERSION", "KSU_PACKAGE_NAME", "KSU_EXPECTED_HASH",
                     "KSU_EXPECTED_SIZE", "KSU_IS_PR_BUILD"):
            require(not os.environ.get(name), f"refusing a build-policy override: {name}")
        require(not external.exists() and not (build / "external-module-stage.txt").exists(),
                "external probe output must be fresh, not left over from an earlier attempt")
        pins = load_pins(ROOT / "sources.lock.json")
        state["source_commit"] = git(source, "rev-parse", "HEAD", capture=True)
        require(state["source_commit"] == pins["kernelsu"]["commit"], "KernelSU pin mismatch")
        require(not git(source, "status", "--porcelain", capture=True), "official KernelSU source is dirty")
        require(git(source, "rev-parse", "--is-shallow-repository", capture=True) == "false",
                "prepare complete KernelSU history before building; no implicit Kbuild fetch is allowed")
        count = int(git(source, "rev-list", "--count", "HEAD", capture=True))
        state["history_commit_count"] = count
        state["expected_upstream_version"] = 30000 + count
        state["kbuild_sha256"] = sha256(source / "kernel/Kbuild")
        state["prerequisites"] = prerequisites((build / ".config").read_text())
        state["interfaces"] = capture_interfaces(volume / "linux", output)
        print("KernelSU prerequisites (reported, not forced): "
              + json.dumps(state["prerequisites"]), flush=True)
        command = ["bash", "kernel/mainline-6.18/build/build-kernel.sh", "--product", "android",
                   "--slice", "arm64", "--build", str(build), "--jobs", "3", "--module-probe", "--kprobe-probe",
                   "--external-module", str(source / "kernel"), "--external-symbol", "KSU"]
        state["command"] = command
        state["stage"] = "first-party-builder"
        target.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        state["builder_invoked"] = True
        state["process_returncode"] = run_bounded(command, work / "kernarium")
        marker = build / "external-module-stage.txt"
        state["stage"] = marker.read_text().strip() if marker.exists() else "before-external-build"
        state["module_kbuild_attempted"] = state["stage"] in ("module-kbuild", "complete")
        state["compilation"] = "failed" if state["module_kbuild_attempted"] else "not-run"
        state["uapi_headers_installed"] = (build / "usr/include/linux/unistd.h").is_file()
        state["required_objects"] = {name: (external / name).is_file() for name in REQUIRED_OBJECTS}
        require(state["process_returncode"] == 0, f"first-party builder exited {state['process_returncode']}")
        require(state["stage"] == "complete" and state["uapi_headers_installed"], "external build incomplete")
        for name in REQUIRED_OBJECTS:
            Elf((external / name).read_bytes(), expected_type=1)
        runner = external / "preinit/runner.elf"
        Elf(runner.read_bytes(), expected_type=2)
        state["preinit_runner"] = {"format": "ELF64 LE AArch64 ET_EXEC", "sha256": sha256(runner)}
        Elf((external / "kernelsu.ko").read_bytes(), expected_type=1)
        state["compilation"] = "passed"
        state["link_audit"] = module_audit(build, external)
        require(not git(source, "status", "--porcelain", capture=True), "KernelSU build changed its source")
        require(state["prerequisites"]["status"] == "passed",
                "KernelSU compiled but its real Kconfig prerequisites are still missing")
        result = 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        state["error"] = str(error)
        if state["compilation"] == "passed" and state["link_audit"]["status"] == "not-run":
            state["link_audit"] = {"status": "failed", "error": str(error)}
        print(f"KernelSU probe: {error}", flush=True)
    finally:
        marker = build / "external-module-stage.txt"
        if state.get("builder_invoked") and marker.is_file():
            state["stage"] = marker.read_text().strip()
            state["module_kbuild_attempted"] = state["stage"] in ("module-kbuild", "complete")
            if state["module_kbuild_attempted"] and state["compilation"] == "not-run":
                state["compilation"] = "failed"
            state["uapi_headers_installed"] = (build / "usr/include/linux/unistd.h").is_file()
            state["required_objects"] = {name: (external / name).is_file() for name in REQUIRED_OBJECTS}
            runner = external / "preinit/runner.elf"
            if runner.is_file() and "preinit_runner" not in state:
                try:
                    Elf(runner.read_bytes(), expected_type=2)
                    state["preinit_runner"] = {"format": "ELF64 LE AArch64 ET_EXEC", "sha256": sha256(runner)}
                except ValueError as error:
                    state["preinit_runner"] = {"error": str(error), "sha256": sha256(runner)}
        # The first-party entry revalidates and incrementally rebuilds the
        # kernel. Bind the backend audit to its final bytes even on KSU failure.
        try:
            reference = json.loads((ROOT / "topics/arm64-module-relocations/reference-imports.json").read_text())
            backend = audit_backend((build / "vmlinux").read_bytes(), reference, kprobes=True)
            state["kernel_sha256"] = backend["kernel_sha256"]
        except (OSError, ValueError) as error:
            backend = {"status": "failed", "error": str(error), "module_execution": "not-run"}
            result = 1
        (output / "module-link-audit.json").write_text(json.dumps(backend, indent=2) + "\n", encoding="utf-8")
        try:
            probes = audit_kprobes((build / "vmlinux").read_bytes(), (build / ".config").read_text())
        except (OSError, ValueError) as error:
            probes = {"status": "failed", "error": str(error), "linux_probe_execution": "not-run"}
            result = 1
        (output / "kprobe-link-audit.json").write_text(json.dumps(probes, indent=2) + "\n", encoding="utf-8")
        if (build / ".config").is_file():
            state["config_sha256"] = sha256(build / ".config")
        state["finished_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        target.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(state, indent=2), flush=True)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "volume", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(compile_probe(args.work, args.volume, args.output))
