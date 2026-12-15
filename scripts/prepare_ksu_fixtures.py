#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pin official userspace inputs and verify source/API compatibility for guest tests."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def prepare(output, source):
    lock = json.loads((ROOT / "kernelsu-userspace.lock.json").read_text())
    pin = json.loads((ROOT / "sources.lock.json").read_text())["kernelsu"]["commit"]
    if pin != lock["compatible_kernel_commit"]:
        raise ValueError("KernelSU userspace compatibility must be reviewed for the kernel pin")
    output.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(source)], check=True, timeout=60)
    subprocess.run(["git", "-C", str(source), "fetch", "--depth=1", "https://github.com/tiann/KernelSU.git",
                    pin, lock["commit"]], check=True, timeout=300)
    subprocess.run(["git", "-C", str(source), "checkout", "--detach", pin], check=True, timeout=60)
    # The published APK carries release userspace. Track both exact trees,
    # and require the same UAPI even across reviewed build-script changes.
    for revision, trees in ((pin, lock["kernel_pin_trees"]), (lock["commit"], lock["source_trees"])):
        if set(trees) != {"kernel", "uapi", "userspace/ksud"} or trees["uapi"] != lock["source_trees"]["uapi"]:
            raise ValueError("incompatible source tree inventory or UAPI")
        for path, expected in trees.items():
            actual = subprocess.check_output(["git", "-C", str(source), "rev-parse", revision + ":" + path], timeout=60).decode().strip()
            if actual != expected:
                raise ValueError(f"userspace compatibility tree differs: {path}")
    for asset in lock["assets"]:
        url = f'https://github.com/{lock["repository"]}/releases/download/{lock["tag"]}/{asset["name"]}'
        target = output / asset["name"]
        subprocess.run(["curl", "--fail", "--location", "--retry", "3", "--max-time", "180",
                        "--output", str(target), url], check=True, timeout=600)
        if hashlib.sha256(target.read_bytes()).hexdigest() != asset["sha256"]:
            raise ValueError("official asset digest mismatch: " + asset["name"])


def verify(output):
    lock = json.loads((ROOT / "kernelsu-userspace.lock.json").read_text())
    for asset in lock["assets"]:
        if hashlib.sha256((output / asset["name"]).read_bytes()).hexdigest() != asset["sha256"]:
            raise ValueError("official asset digest mismatch")
    signature = (output / "manager-signature.txt").read_text()
    if lock["manager_certificate_sha256"] not in signature or "Verified using v2 scheme (APK Signature Scheme v2): true" not in signature:
        raise ValueError("official Manager signature does not match the kernel trust anchor")
    inventory = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in output.iterdir() if path.is_file() and path.name != "fixture-receipt.json"}
    (output / "fixture-receipt.json").write_text(json.dumps({"status": "passed", "userspace": lock,
        "inventory": inventory, "manager_unmodified": True}, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.output.resolve(), args.source.resolve())
    else:
        verify(args.output.resolve())
