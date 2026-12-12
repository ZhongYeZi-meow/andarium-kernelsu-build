#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Fetch exact reviewed sources and apply only the local build-tool patch."""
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


def prepare(work: Path) -> None:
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
    patch = ROOT / "patches" / "kernarium-module-probe.patch"
    git(work / "kernarium", "apply", "--check", str(patch))
    git(work / "kernarium", "apply", str(patch))
    git(work / "kernarium", "diff", "--check")
    receipt = {"sources": pins, "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest()}
    (work / "source-receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    prepare(parser.parse_args().work.resolve())
