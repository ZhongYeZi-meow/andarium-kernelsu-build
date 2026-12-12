#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Record per-stage outcomes without confusing IPA production with execution."""
import argparse
import json
import os
from pathlib import Path

from report import file_sha256


def collect(output: Path):
    output.mkdir(parents=True, exist_ok=True)
    stages = {name: os.environ.get(name.upper() + "_OUTCOME") or "skipped"
              for name in ("dependencies", "assets", "kernel", "runtime", "app", "execution")}
    platform = os.environ["APPLE_PLATFORM"]
    runtime = output / "runtime-audit.json"
    app = output / "app-audit.json"
    execution = output / "runtime-test.json"
    ipa = output / "Andarium-KernelSU-experimental-unsigned.ipa"
    runtime_ok = stages["runtime"] == "success" and runtime.is_file()
    app_ok = stages["app"] == "success" and app.is_file()
    if runtime_ok:
        runtime_ok = json.loads(runtime.read_text()).get("status") == "passed"
    if app_ok:
        app_ok = json.loads(app.read_text()).get("status") == "passed"
        if platform == "ios":
            app_ok = app_ok and ipa.is_file() and ipa.stat().st_size > 0
    boot_ok = (platform == "ios-simulator" and stages["execution"] == "success" and execution.is_file()
               and json.loads(execution.read_text()).get("status") == "passed")
    result = {"schema": 1, "platform": platform, "kernel_run": os.environ["KERNEL_RUN"],
              "stages": stages, "runtime_framework": "passed" if runtime_ok else "not-verified",
              "application_build": "passed" if app_ok else "not-verified",
              "ipa": "built-unsigned" if app_ok and platform == "ios" and ipa.is_file() else "not-built",
              "simulator_android_boot": "passed" if boot_ok else "not-verified",
              "device_ipa_execution": "not-run", "kernelsu_manager_authorization": "not-run",
              "release_eligible": False,
              "inventory": {p.name: {"size": p.stat().st_size, "sha256": file_sha256(p)}
                            for p in output.iterdir() if p.is_file() and p.name != "apple-report.json"}}
    (output / "apple-report.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    if (stages["runtime"] == "success" and not runtime_ok
            or stages["app"] == "success" and not app_ok
            or stages["execution"] == "success" and not boot_ok):
        raise SystemExit("producer success has no supporting Apple evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    collect(parser.parse_args().output)
