#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Package a policy-checked scratch kernel bundle for the Apple CI consumer."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from report import file_sha256


def publish(work: Path, volume: Path, output: Path, objcopy: Path):
    report = json.loads((output / "build-report.json").read_text())
    if (report["profile"] != "kernelsu-builtin-probe"
            or report["compilation"] != "passed"
            or report["kernelsu_compilation"] != "passed"
            or report["linux_module_loader"] != "disabled"):
        raise ValueError("Apple consumer needs the verified builtin kernel without Linux modules")
    kernarium = work / "kernarium"
    scratch = output / "scratch-bundles"
    release_id = "ksu-ci-" + os.environ["GITHUB_RUN_ID"] + "-" + os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    subprocess.run([sys.executable, str(kernarium / "kernel/mainline-6.18/build/publish-artifact.py"),
                    "--source", str(volume / "linux"), "--build", str(volume / "build-android"),
                    "--product", "android", "--slice", "arm64", "--output-root", str(scratch),
                    "--release-id", release_id, "--objcopy", str(objcopy)], check=True, timeout=600)
    bundle = scratch / ("android-6.18-arm64-4k-" + release_id)
    subprocess.run([sys.executable, str(kernarium / "Kernarium/scripts/verify-signed-kernel-carrier.py"),
                    "--image", str(bundle / "kernel/vmlinux")], check=True, timeout=120)
    archive = output / "experimental-kernel-bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as stream:
        stream.add(bundle, arcname=bundle.name)
    receipt = {
        "schema": 1, "accepted": False, "android_config_policy": "passed",
        "signed_carrier_static_check": "passed", "runtime_execution": "not-run",
        "run_id": os.environ["GITHUB_RUN_ID"], "tooling_commit": os.environ["GITHUB_SHA"],
        "sources": report["sources"], "bundle_directory": bundle.name,
        "archive_sha256": file_sha256(archive),
        "kernel_sha256": file_sha256(bundle / "kernel/vmlinux"),
        "config_sha256": file_sha256(bundle / "kernel/config"),
        "generated_series_sha256": file_sha256(output / "generated-kernel-series.patch"),
        "build_report_sha256": file_sha256(output / "build-report.json"),
    }
    (output / "experimental-bundle.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "volume", "output", "objcopy"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    publish(args.work.resolve(), args.volume.resolve(), args.output.resolve(), args.objcopy.resolve())
