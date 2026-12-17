#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Collect bounded diagnostic inputs; compilation is never a root assertion."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import xml.etree.ElementTree as ET

from prepare_sources import ROOT, load_pins

MODULE_PROBE_PROFILES = frozenset(("module-probe", "kprobe-probe", "kernelsu-compile-probe", "kernelsu-lkm-probe"))
KPROBE_PROFILES = frozenset(("kprobe-probe", "kernelsu-compile-probe", "kernelsu-builtin-probe", "kernelsu-lkm-probe"))


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def elf_identity(path: Path, expected_type: int) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as stream:
        header = stream.read(64)
    return (len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HH", header, 16) == (expected_type, 183))


def config_symbol(config_text: str, name: str) -> str | None:
    match = re.search(rf"^CONFIG_{name}=(.+)$", config_text, re.M)
    if match:
        return match.group(1)
    if f"# CONFIG_{name} is not set" in config_text.splitlines():
        return "n"
    return None


def status(profile: str, outcome: str, kernel: bool, probe: bool) -> dict:
    needs_probe = profile in MODULE_PROBE_PROFILES
    compiled = outcome == "success" and kernel and (not needs_probe or probe)
    return {
        "profile": profile,
        "compilation": "passed" if compiled else "failed",
        "kernel_elf_present": kernel,
        "probe_elf_present": probe,
        "module_execution": "not-run",
        "linux_kprobe_execution": "not-run",
        "ios_signed_text": "not-tested",
        "kernelsu_compilation": "not-run",
        "kernelsu_manager_and_authorization": "not-run",
        "runtime_framework": "not-built",
        "ipa": "not-built",
        "release_eligible": False,
    }


def kprobe_test_results(output: Path, outcome: str) -> dict:
    expected = ("uml-kprobe-state-and-decoder", "uml-kprobe-darwin-real-brk")
    result = {name: "not-run" for name in expected}
    path = output / "kprobe-tests.xml"
    if not path.is_file():
        return result
    try:
        tree = ET.parse(path)
        seen = set()
        for case in tree.iter("testcase"):
            name = case.get("name")
            if name in expected:
                if name in seen:
                    return {key: "invalid-evidence" for key in expected}
                seen.add(name)
                passed = (outcome == "success" and case.get("status") == "run"
                          and not any(case.find(tag) is not None for tag in ("failure", "error", "skipped")))
                result[name] = "passed" if passed else "failed"
    except ET.ParseError:
        return {name: "invalid-evidence" for name in expected}
    return result


def collect(work: Path, volume: Path, output: Path, profile: str, outcome: str,
            relocation_tests: str = "skipped", kernelsu_outcome: str = "skipped",
            kprobe_tests: str = "skipped") -> None:
    output.mkdir(parents=True, exist_ok=True)
    build = volume / "build-android"
    kernel = build / "vmlinux"
    module = build / "module-probe" / "kernarium_module_probe.ko"
    result = status(profile, outcome, elf_identity(kernel, 3), elf_identity(module, 1))
    config_path = build / ".config"
    config_text = config_path.read_text(encoding="utf-8") if config_path.is_file() else ""
    module_config = config_symbol(config_text, "MODULES")
    result["linux_module_loader"] = "disabled" if module_config == "n" else (
        "enabled" if module_config in ("y", "m") else "unknown")
    result["module_relocation_algorithm_tests"] = relocation_tests
    audit_path = output / "module-link-audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8")) if audit_path.exists() else {}
    result["module_relocation_link_audit"] = (
        audit.get("status", "not-run") if profile in MODULE_PROBE_PROFILES else "not-applicable")
    if profile != "baseline" and outcome == "success":
        if relocation_tests != "success":
            result["compilation"] = "failed"
        elif profile in MODULE_PROBE_PROFILES and audit.get("status") != "passed":
            result["compilation"] = "failed"
        elif (profile in MODULE_PROBE_PROFILES and
              (not kernel.is_file() or file_sha256(kernel) != audit.get("kernel_sha256"))):
            result["compilation"] = "failed"
            result["module_relocation_link_audit"] = "kernel-hash-mismatch"
    if profile in KPROBE_PROFILES:
        kprobe_audit_path = output / "kprobe-link-audit.json"
        kprobe_audit = json.loads(kprobe_audit_path.read_text()) if kprobe_audit_path.exists() else {}
        result["kprobe_link_audit"] = kprobe_audit.get("status", "not-run")
        result["kprobe_backend_tests"] = kprobe_test_results(output, kprobe_tests)
        if (kprobe_audit.get("status") != "passed"
                or not all(value == "passed" for value in result["kprobe_backend_tests"].values())):
            result["compilation"] = "failed"
        elif (not kernel.is_file() or not (build / ".config").is_file()
              or file_sha256(kernel) != kprobe_audit.get("kernel_sha256")
              or file_sha256(build / ".config") != kprobe_audit.get("config_sha256")):
            result["compilation"] = "failed"
            result["kprobe_link_audit"] = "input-hash-mismatch"
    ksu = {}
    if profile == "kernelsu-compile-probe":
        ksu_path = output / "kernelsu-build.json"
        ksu = json.loads(ksu_path.read_text()) if ksu_path.exists() else {}
        result["kernelsu_compilation"] = ksu.get("compilation", "not-run")
        result["kernelsu_link_audit"] = ksu.get("link_audit", {}).get("status", "not-run")
        result["kernelsu_kconfig_prerequisites"] = ksu.get("prerequisites", {}).get("status", "not-run")
        result["kernelsu_build_outcome"] = kernelsu_outcome
    if profile in ("kernelsu-builtin-probe", "kernelsu-lkm-probe"):
        lkm = profile == "kernelsu-lkm-probe"
        builtin_path = output / "kernelsu-builtin-audit.json"
        builtin = json.loads(builtin_path.read_text()) if builtin_path.exists() else {}
        if lkm:
            link = builtin.get("probe_link")
            result["probe_link_audit"] = link.get("status", "not-run") if isinstance(link, dict) else "not-run"
        valid = (outcome == "success" and builtin.get("status") == "passed"
                 and (not lkm or result["probe_link_audit"] == "passed")
                 and builtin.get("linux_module_loader") == ("enabled" if lkm else "disabled")
                 and module_config == ("y" if lkm else "n") and result["probe_elf_present"] == lkm
                 and (not lkm or file_sha256(module) == builtin.get("probe_sha256"))
                 and kernel.is_file() and file_sha256(kernel) == builtin.get("kernel_sha256")
                 and (build / ".config").is_file()
                 and file_sha256(build / ".config") == builtin.get("config_sha256"))
        result["kernelsu_compilation"] = "passed" if valid else "failed"
        result["kernelsu_link_audit"] = "passed" if valid else "failed"
        result["kernelsu_integration"] = "official-pinned-with-UML-adaptation-builtin"
        result["kernelsu_config_policy"] = "passed" if module_config == ("y" if lkm else "n") else "failed"
        if not valid:
            result["compilation"] = "failed"
    result["recorded_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result["sources"] = load_pins(ROOT / "sources.lock.json")
    stage = output / "stage.txt"
    result["last_stage"] = stage.read_text(encoding="utf-8").strip() if stage.exists() else "not-started"
    files = {
        "resolved.config": build / ".config",
        "kernel.release": build / "include/config/kernel.release",
        "System.map": build / "System.map",
        "Module.symvers": build / "Module.symvers",
        "source-receipt.json": work / "source-receipt.json",
        "module-link-audit.json": audit_path,
        "generated-kernel-series.patch": output / "generated-kernel-series.patch",
        "relocation-tests.log": output / "relocation-tests.log",
        "kprobe-link-audit.json": output / "kprobe-link-audit.json",
        "kprobe-tests.log": output / "kprobe-tests.log",
        "kprobe-tests.xml": output / "kprobe-tests.xml",
        "kernelsu-build.json": output / "kernelsu-build.json",
        "kernelsu-build.log": output / "kernelsu-build.log",
        "kernelsu-uml-interfaces.tar.gz": output / "kernelsu-uml-interfaces.tar.gz",
        "kernelsu-builtin-audit.json": output / "kernelsu-builtin-audit.json",
    }
    if result["compilation"] == "passed":
        files["experimental-vmlinux"] = kernel
        if profile in MODULE_PROBE_PROFILES:
            files["kernarium_module_probe.ko"] = module
    else:
        # Failed gates must retain the actual evidence without publishing it
        # under the successful experimental-output names.
        if result["kernel_elf_present"]:
            files["diagnostic-vmlinux"] = kernel
        if profile in MODULE_PROBE_PROFILES and result["probe_elf_present"]:
            files["diagnostic-module-probe.ko"] = module
    if profile == "kernelsu-compile-probe":
        ksu_module = build / "external-module/kernelsu.ko"
        if ksu_module.is_file():
            valid = (kernelsu_outcome == "success" and ksu.get("compilation") == "passed"
                     and ksu.get("prerequisites", {}).get("status") == "passed"
                     and ksu.get("link_audit", {}).get("status") == "passed"
                     and file_sha256(ksu_module) == ksu["link_audit"].get("module_sha256"))
            files["experimental-kernelsu.ko" if valid else "diagnostic-kernelsu.ko"] = ksu_module
    inventory = {}
    for name, source in files.items():
        if not source.is_file() or source.is_symlink():
            continue
        destination = output / name
        if source.resolve() != destination.resolve():
            shutil.copyfile(source, destination)
        inventory[name] = {"size": destination.stat().st_size, "sha256": file_sha256(destination)}
    result["inventory"] = inventory
    if profile in MODULE_PROBE_PROFILES and result["compilation"] == "passed":
        if inventory["experimental-vmlinux"]["sha256"] != audit.get("kernel_sha256"):
            result["compilation"] = "failed"
            result["module_relocation_link_audit"] = "kernel-hash-mismatch"
            for name, diagnostic in (("experimental-vmlinux", "diagnostic-vmlinux"),
                                     ("kernarium_module_probe.ko", "diagnostic-module-probe.ko")):
                destination = output / diagnostic
                if destination.exists():
                    raise ValueError(f"refusing to overwrite diagnostic evidence: {diagnostic}")
                (output / name).rename(destination)
                inventory[diagnostic] = inventory.pop(name)
    (output / "build-report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    if outcome == "success" and result["compilation"] != "passed":
        raise SystemExit("producer exited successfully without the required AArch64 ELF outputs")
    if kernelsu_outcome == "success" and "experimental-kernelsu.ko" not in inventory:
        raise SystemExit("KernelSU step exited successfully without verified module evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--volume", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=("baseline", "module-probe", "kprobe-probe", "kernelsu-compile-probe", "kernelsu-builtin-probe", "kernelsu-lkm-probe"), required=True)
    parser.add_argument("--outcome", choices=("success", "failure", "cancelled", "skipped"), required=True)
    parser.add_argument("--relocation-tests", choices=("success", "failure", "cancelled", "skipped"), default="skipped")
    parser.add_argument("--kernelsu-outcome", choices=("success", "failure", "cancelled", "skipped"), default="skipped")
    parser.add_argument("--kprobe-tests", choices=("success", "failure", "cancelled", "skipped"), default="skipped")
    args = parser.parse_args()
    collect(args.work, args.volume, args.output, args.profile, args.outcome, args.relocation_tests,
            args.kernelsu_outcome, args.kprobe_tests)
