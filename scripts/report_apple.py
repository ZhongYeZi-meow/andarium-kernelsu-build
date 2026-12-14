#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Record per-stage outcomes without confusing IPA production with execution."""
import argparse
import json
import os
from pathlib import Path
import xml.etree.ElementTree as ET

from report import file_sha256
from apple_test_profile import BOOT_BUNDLES, read_boot_evidence, settings
from validate_ksu_functional import validate as validate_functional


def collect(output: Path):
    output.mkdir(parents=True, exist_ok=True)
    stages = {name: os.environ.get(name.upper() + "_OUTCOME") or "skipped"
              for name in ("dependencies", "assets", "kernel", "runtime", "app", "execution", "memory_policy")}
    platform = os.environ["APPLE_PLATFORM"]
    profile = os.environ.get("SIMULATOR_PROFILE", "standard")
    configuration = settings(profile)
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
    functional_requested = platform == "ios-simulator" and os.environ.get("KERNELSU_FUNCTIONAL") == "1"
    boot_ok = False
    if platform == "ios-simulator" and stages["execution"] == "success":
        try:
            run = json.loads(execution.read_bytes())
            if (not isinstance(run, dict) or run.get("status") != "passed" or run.get("profile") != profile
                    or run.get("platform") != platform or run.get("android_boot") != "passed"
                    or run.get("stock_boot_after_switch_off") != "passed"
                    or run.get("result_bundle") != BOOT_BUNDLES["initial"]
                    or run.get("stock_result_bundle") != BOOT_BUNDLES["stock"]):
                raise ValueError("missing or conflicting runtime summary")
            launches = read_boot_evidence(output, profile, functional_requested, run.get("simulator_udid"),
                                          run.get("guest_marker"))
            entitlements = json.loads((output / "simulator-entitlements-audit.json").read_bytes())
            boot_ok = (isinstance(entitlements, dict) and entitlements.get("status") == "passed"
                       and entitlements.get("profile") == profile)
            if configuration["remove_memory_entitlements"]:
                boot_ok = boot_ok and entitlements.get("memory_entitlements_absent") is True
        except (OSError, ValueError) as error:
            print(f"Simulator evidence rejected: {error}")
    memory_policy_ok = False
    if stages["memory_policy"] == "success":
        try:
            cases = ET.parse(output / "memory-policy-tests.xml").getroot().findall(".//testcase")
            memory_policy_ok = (len(cases) == 2 and {c.get("name") for c in cases}
                                == {"platform-address-space", "platform-process-entitlements"}
                                and all(c.get("status") == "run" and not any(c.find(tag) is not None
                                    for tag in ("skipped", "failure", "error")) for c in cases))
        except (OSError, ET.ParseError):
            memory_policy_ok = False
    functional_ok = False
    if functional_requested and boot_ok:
        try:
            if (run.get("restored_result_bundle") != BOOT_BUNDLES["restored"]
                    or any(run.get(key) != "passed" for key in ("kernelsu_manager_authorization",
                            "stock_denies_previously_granted_app", "grant_survives_switch"))):
                raise ValueError("missing switch authorization summary")
            validate_functional(output / "ksu-functional", launches)
            functional_ok = True
        except (OSError, ValueError) as error:
            print(f"Authorization evidence rejected: {error}")
    authorization = "passed" if functional_ok else "not-verified" if functional_requested else "not-run"
    result = {"schema": 1, "platform": platform, "kernel_run": os.environ["KERNEL_RUN"],
              "simulator_profile": profile if platform == "ios-simulator" else "not-applicable",
              "memory_policy_tests": "passed" if memory_policy_ok else "not-verified",
              "stages": stages, "runtime_framework": "passed" if runtime_ok else "not-verified",
              "application_build": "passed" if app_ok else "not-verified",
              "ipa": "built-unsigned" if app_ok and platform == "ios" and ipa.is_file() else "not-built",
              "simulator_android_boot": "passed" if boot_ok else "not-verified",
              "stock_boot_after_switch_off": "passed" if boot_ok else "not-verified",
              "device_ipa_execution": "not-run",
              "kernelsu_manager_authorization": authorization,
              "stock_denies_previously_granted_app": authorization,
              "grant_survives_switch": authorization,
              "apple_id_signing": "not-tested", "ios_device_enforcement": "not-tested",
              "release_eligible": False,
              "inventory": {p.relative_to(output).as_posix(): {"size": p.stat().st_size, "sha256": file_sha256(p)}
                            for p in output.rglob("*") if p.is_file() and p.name != "apple-report.json"}}
    (output / "apple-report.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    if (stages["runtime"] == "success" and not runtime_ok
            or stages["app"] == "success" and not app_ok
            or stages["execution"] == "success" and not boot_ok
            or stages["memory_policy"] == "success" and not memory_policy_ok
            or platform == "ios-simulator" and configuration["remove_memory_entitlements"] and boot_ok and not memory_policy_ok
            or functional_requested and boot_ok and not functional_ok):
        raise SystemExit("producer success has no supporting Apple evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    collect(parser.parse_args().output)
