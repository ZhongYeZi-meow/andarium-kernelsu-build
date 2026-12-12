#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Collect bounded diagnostic inputs; compilation is never a root assertion."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import struct

from prepare_sources import ROOT, load_pins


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


def status(profile: str, outcome: str, kernel: bool, probe: bool) -> dict:
    compiled = outcome == "success" and kernel and (profile == "baseline" or probe)
    return {
        "profile": profile,
        "compilation": "passed" if compiled else "failed",
        "kernel_elf_present": kernel,
        "probe_elf_present": probe,
        "module_execution": "not-run",
        "kernelsu_compilation": "not-run",
        "kernelsu_manager_and_authorization": "not-run",
        "runtime_framework": "not-built",
        "ipa": "not-built",
        "release_eligible": False,
    }


def collect(work: Path, volume: Path, output: Path, profile: str, outcome: str,
            relocation_tests: str = "skipped") -> None:
    output.mkdir(parents=True, exist_ok=True)
    build = volume / "build-android"
    kernel = build / "vmlinux"
    module = build / "module-probe" / "kernarium_module_probe.ko"
    result = status(profile, outcome, elf_identity(kernel, 3), elf_identity(module, 1))
    result["module_relocation_algorithm_tests"] = relocation_tests
    audit_path = output / "module-link-audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8")) if audit_path.exists() else {}
    result["module_relocation_link_audit"] = audit.get("status", "not-run")
    if profile == "module-probe" and outcome == "success":
        if audit.get("status") != "passed" or relocation_tests != "success":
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
    }
    if result["compilation"] == "passed":
        files["experimental-vmlinux"] = kernel
        if profile == "module-probe":
            files["kernarium_module_probe.ko"] = module
    else:
        # Failed gates must retain the actual evidence without publishing it
        # under the successful experimental-output names.
        if result["kernel_elf_present"]:
            files["diagnostic-vmlinux"] = kernel
        if result["probe_elf_present"]:
            files["diagnostic-module-probe.ko"] = module
    inventory = {}
    for name, source in files.items():
        if not source.is_file() or source.is_symlink():
            continue
        destination = output / name
        if source.resolve() != destination.resolve():
            shutil.copyfile(source, destination)
        inventory[name] = {"size": destination.stat().st_size, "sha256": file_sha256(destination)}
    result["inventory"] = inventory
    if profile == "module-probe" and result["compilation"] == "passed":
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--volume", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=("baseline", "module-probe"), required=True)
    parser.add_argument("--outcome", choices=("success", "failure", "cancelled", "skipped"), required=True)
    parser.add_argument("--relocation-tests", choices=("success", "failure", "cancelled", "skipped"), default="skipped")
    args = parser.parse_args()
    collect(args.work, args.volume, args.output, args.profile, args.outcome, args.relocation_tests)
