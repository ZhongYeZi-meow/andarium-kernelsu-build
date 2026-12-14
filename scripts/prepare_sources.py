#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Fetch pinned sources and record the selected build and product overlays."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REPOSITORIES = {
    "kernarium": "https://github.com/imxieyi/Kernarium.git",
    "kernelsu": "https://github.com/tiann/KernelSU.git",
}


def load_pins(path: Path) -> dict:
    pins = json.loads(path.read_text(encoding="utf-8"))
    if pins.get("schema") != 1 or set(pins) != {"schema", *REPOSITORIES}:
        raise ValueError("unsupported source lock schema")
    for name, repository in REPOSITORIES.items():
        entry = pins[name]
        if set(entry) != {"repository", "commit"}:
            raise ValueError(f"unexpected source fields: {name}")
        if entry["repository"] != repository:
            raise ValueError(f"unreviewed repository: {name}")
        if not re.fullmatch(r"[0-9a-f]{40}", entry["commit"]):
            raise ValueError(f"source must be a full immutable commit: {name}")
    return pins


def git(path: Path, *args: str, capture: bool = False) -> str:
    result = subprocess.run(
        ["git", "-C", str(path), *args], check=True, timeout=900,
        text=True, stdout=subprocess.PIPE if capture else None,
    )
    return (result.stdout or "").strip()


def topic_inputs() -> dict[str, str]:
    paths = [ROOT / "scripts/apply_module_topic.py"]
    paths.extend(sorted((ROOT / "topics/arm64-module-relocations").rglob("*")))
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in paths if path.is_file() and not path.is_symlink()}


def kprobe_inputs() -> dict[str, str]:
    paths = [ROOT / "scripts/materialize_kprobe_topic.py", ROOT / "scripts/apply_module_topic.py"]
    paths.extend(sorted((ROOT / "topics/arm64-uml-kprobes").rglob("*")))
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in paths if path.is_file() and not path.is_symlink()}


def prepare(work: Path, kernelsu_build: bool = False, apple_build: bool = False,
            rom_zh_cn: bool = False) -> None:
    pins = load_pins(ROOT / "sources.lock.json")
    work.mkdir(parents=True, exist_ok=True)
    for name in REPOSITORIES:
        destination = work / name
        if destination.exists():
            raise ValueError(f"refusing to replace existing source: {destination}")
        destination.mkdir()
        git(destination, "init", "-q")
        git(destination, "remote", "add", "origin", pins[name]["repository"])
        git(destination, "fetch", "--depth=1", "--no-tags", "origin", pins[name]["commit"])
        git(destination, "checkout", "--detach", "-q", "FETCH_HEAD")
        if git(destination, "rev-parse", "HEAD", capture=True) != pins[name]["commit"]:
            raise ValueError(f"source commit mismatch: {name}")
    history = None
    if kernelsu_build:
        # Upstream Kbuild counts the complete pinned history and otherwise
        # silently fetches --unshallow. Keep that network operation here, in
        # source preparation, without overriding or inventing its version.
        destination = work / "kernelsu"
        git(destination, "config", "remote.origin.promisor", "true")
        git(destination, "config", "remote.origin.partialclonefilter", "blob:none")
        git(destination, "fetch", "--unshallow", "--filter=blob:none", "--no-tags",
            "origin", pins["kernelsu"]["commit"])
        if git(destination, "rev-parse", "--is-shallow-repository", capture=True) != "false":
            raise ValueError("KernelSU history is still shallow")
        count = int(git(destination, "rev-list", "--count", "HEAD", capture=True))
        history = {"complete": True, "commit_count": count, "upstream_version": 30000 + count}
    patch = ROOT / "patches" / "kernarium-module-probe.patch"
    git(work / "kernarium", "apply", "--check", str(patch))
    git(work / "kernarium", "apply", str(patch))
    if apple_build:
        apple_patch = ROOT / "patches/kernarium-apple-build.patch"
        git(work / "kernarium", "apply", "--check", str(apple_patch))
        git(work / "kernarium", "apply", str(apple_patch))
        runtime_patch = ROOT / "patches/kernarium-apple-runtime.patch"
        git(work / "kernarium", "apply", "--check", str(runtime_patch))
        git(work / "kernarium", "apply", str(runtime_patch))
        dual_patch = ROOT / "patches/kernarium-apple-dual-kernel.patch"
        git(work / "kernarium", "apply", "--check", str(dual_patch))
        git(work / "kernarium", "apply", str(dual_patch))
    if rom_zh_cn:
        locale_patch = ROOT / "patches/kernarium-rom-zh-CN.patch"
        git(work / "kernarium", "apply", "--check", str(locale_patch))
        git(work / "kernarium", "apply", str(locale_patch))
    git(work / "kernarium", "diff", "--check")
    receipt = {"sources": pins, "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
               "module_relocation_topic": {"applied": False, "inputs": topic_inputs()},
               "kprobe_topic": {"applied": False, "inputs": kprobe_inputs()}}
    from materialize_kernelsu_topic import inputs as kernelsu_inputs
    receipt["kernelsu_topic"] = {"applied": False, "inputs": kernelsu_inputs()}
    if history is not None:
        receipt["kernelsu_history"] = history
    if rom_zh_cn:
        receipt["rom_locale_patch_sha256"] = hashlib.sha256(locale_patch.read_bytes()).hexdigest()
    if apple_build:
        receipt["apple_build_patch_sha256"] = hashlib.sha256(apple_patch.read_bytes()).hexdigest()
        receipt["apple_dual_kernel_patch_sha256"] = hashlib.sha256(dual_patch.read_bytes()).hexdigest()
        receipt["apple_runtime_patch_sha256"] = hashlib.sha256(runtime_patch.read_bytes()).hexdigest()
    (work / "source-receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--kernelsu-build", action="store_true",
                        help="prepare complete pinned history for upstream Kbuild versioning")
    parser.add_argument("--apple-build", action="store_true",
                        help="apply Apple dependency build fixes independently of the kernel overlay")
    parser.add_argument("--rom-zh-cn", action="store_true",
                        help="default a new LineageOS build to zh-CN, leaving the prebuilt r33 image unchanged")
    args = parser.parse_args()
    prepare(args.work.resolve(), args.kernelsu_build, args.apple_build, args.rom_zh_cn)
