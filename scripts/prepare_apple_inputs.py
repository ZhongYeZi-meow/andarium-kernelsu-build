#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bind the Apple consumer to a successful kernel run and pinned Android assets."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time

from prepare_sources import ROOT, load_pins
from report import file_sha256
from dual_kernel import check_kernel_pair, manager_asset, stage_system


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, timeout=1800, **kwargs)


def consume(work: Path, incoming: Path, kernel_run: str, output: Path):
    receipt = json.loads((incoming / "experimental-bundle.json").read_text())
    build = json.loads((incoming / "build-report.json").read_text())
    source = json.loads((incoming / "source-receipt.json").read_text())
    if receipt["run_id"] != kernel_run or receipt["accepted"] is not False:
        raise ValueError("unexpected kernel run or accepted bundle")
    if receipt["sources"] != load_pins(ROOT / "sources.lock.json"):
        raise ValueError("Apple and kernel source pins differ")
    if (build["compilation"] != "passed" or build["kernelsu_compilation"] != "passed"
            or build["linux_module_loader"] != "disabled"):
        raise ValueError("kernel evidence did not pass")
    expected_overlay = file_sha256(ROOT / "patches/kernarium-module-probe.patch")
    if source["patch_sha256"] != expected_overlay:
        raise ValueError("Apple and kernel build overlays differ")
    for name, key in (("experimental-kernel-bundle.tar.gz", "archive_sha256"),
                      ("generated-kernel-series.patch", "generated_series_sha256"),
                      ("build-report.json", "build_report_sha256")):
        if file_sha256(incoming / name) != receipt[key]:
            raise ValueError("kernel run artifact hash differs: " + name)
    directory = receipt["bundle_directory"]
    if Path(directory).name != directory or not directory.startswith("android-6.18-arm64-4k-ksu-ci-"):
        raise ValueError("invalid scratch bundle directory")
    bundle_root = work / "kernel-bundles"
    bundle_root.mkdir()
    with tarfile.open(incoming / "experimental-kernel-bundle.tar.gz") as archive:
        archive.extractall(bundle_root, filter="data")
    bundle = bundle_root / directory
    for name, key in (("kernel/vmlinux", "kernel_sha256"), ("kernel/config", "config_sha256")):
        if file_sha256(bundle / name) != receipt[key]:
            raise ValueError("extracted bundle hash differs: " + name)
    kernarium = work / "kernarium"
    run("git", "-C", str(kernarium), "apply", "--check", str(incoming / "generated-kernel-series.patch"))
    run("git", "-C", str(kernarium), "apply", str(incoming / "generated-kernel-series.patch"))
    run(sys.executable, str(kernarium / "kernel/common/artifacts/verify-kernel-artifact.py"),
        "--artifact", str(bundle), "--common-root", str(kernarium / "kernel/common"),
        "--abi-metadata", str(kernarium / "kernel/common/abi/identity.env"),
        "--compatible", "--expected-family", "android-6.18", "--expected-slice", "arm64",
        "--expected-release-series", "6.18")
    output.mkdir(parents=True, exist_ok=True)
    stock = Path((work / "stock-bundle-path.txt").read_text().strip())
    pair = check_kernel_pair(stock, bundle, receipt)
    (output / "kernel-pair.json").write_text(json.dumps(pair, indent=2) + "\n")
    (output / "consumer-inputs.json").write_text(json.dumps(receipt, indent=2) + "\n")
    (work / "kernel-bundle-path.txt").write_text(str(bundle) + "\n")


def assets(work: Path, output: Path):
    pins = json.loads((ROOT / "apple-assets.lock.json").read_text())
    destination = work / "android-inputs"
    destination.mkdir()
    for asset in [*pins["assets"], pins["stock_kernel"]]:
        path = destination / asset["name"]
        url = f'https://github.com/{pins["repository"]}/releases/download/{pins["tag"]}/{asset["name"]}'
        run("curl", "--fail", "--location", "--retry", "3", "--max-time", "1200",
            "--output", str(path), url)
        if file_sha256(path) != asset["sha256"]:
            raise ValueError("Android asset hash differs: " + asset["name"])
        with tarfile.open(path) as archive:
            archive.extractall(destination, filter="data")
    kernarium = work / "kernarium"
    release_name, = [item["name"].removesuffix(".tar.gz") for item in pins["assets"]
                     if not item["name"].endswith("-aot.tar.gz")]
    if {a["name"] for a in pins["assets"]} != {release_name + ext for ext in (".tar.gz", "-aot.tar.gz")}:
        raise ValueError("ROM and AOT release names differ")
    release = destination / release_name
    aot = destination / (release.name + "-aot")
    run(sys.executable, str(kernarium / "android/lineage-24/tools/install-release.py"),
        "--source", str(release), "--aot-artifact", str(aot))
    upstream = work / "verified-upstream-system"
    run(sys.executable, str(kernarium / "Andarium/scripts/stage-system-image.py"), "--output", str(upstream))
    stock = destination / pins["stock_kernel"]["name"].removesuffix(".tar.gz")
    run(sys.executable, str(kernarium / "kernel/common/artifacts/verify-kernel-artifact.py"),
        "--artifact", str(stock), "--common-root", str(kernarium / "kernel/common"),
        "--abi-metadata", str(kernarium / "kernel/common/abi/identity.env"),
        "--compatible", "--expected-family", "android-6.18", "--expected-slice", "arm64",
        "--expected-release-series", "6.18", "--descriptor",
        str(kernarium / "kernel/mainline-6.18/artifacts/accepted-android-4k.env"))
    (work / "stock-bundle-path.txt").write_text(str(stock) + "\n")
    lock, asset = manager_asset()
    manager = destination / asset["name"]
    url = f'https://github.com/{lock["repository"]}/releases/download/{lock["tag"]}/{asset["name"]}'
    run("curl", "--fail", "--location", "--retry", "3", "--max-time", "300", "--output", str(manager), url)
    staged = stage_system(upstream, manager, kernarium / ".build/andarium-system")
    output.mkdir(parents=True, exist_ok=True)
    (output / "staged-android.json").write_text(json.dumps(staged, indent=2) + "\n")


def fetch_kernel(kernel_run: str, incoming: Path, repository: str):
    if not kernel_run.isdecimal():
        raise ValueError("kernel run must be numeric")
    deadline = time.monotonic() + 7200
    while time.monotonic() < deadline:
        state = json.loads(subprocess.check_output(
            ["gh", "run", "view", kernel_run, "--repo", repository,
             "--json", "status,conclusion,workflowName"], timeout=60))
        if state["status"] == "completed":
            if state["conclusion"] != "success" or state["workflowName"] != "Darwin UML / official KernelSU development":
                raise ValueError("producer run failed or is not the kernel workflow")
            run("gh", "run", "download", kernel_run, "--repo", repository,
                "--name", "darwin-kernelsu-builtin-probe-" + kernel_run, "--dir", str(incoming))
            return
        print("Waiting for kernel producer " + kernel_run, flush=True)
        time.sleep(30)
    raise TimeoutError("kernel producer did not finish within two hours")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("assets", "kernel"))
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kernel-run")
    parser.add_argument("--repository")
    args = parser.parse_args()
    if args.phase == "assets":
        assets(args.work.resolve(), args.output.resolve())
    else:
        incoming = args.work.resolve() / "kernel-run"
        fetch_kernel(args.kernel_run, incoming, args.repository)
        consume(args.work.resolve(), incoming, args.kernel_run, args.output.resolve())
