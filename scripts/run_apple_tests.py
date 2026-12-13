#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the built Andarium app on a fresh Simulator and require real boot evidence."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from apple_test_profile import settings, validate_guest


def run(*args, timeout=180, check=True, **kw):
    return subprocess.run(args, check=check, timeout=timeout, stdin=subprocess.DEVNULL, **kw)


def test(work, output):
    profile = os.environ.get("SIMULATOR_PROFILE", "standard")
    configuration = settings(profile)
    entitlement_audit = json.loads((output / "simulator-entitlements-audit.json").read_text())
    if entitlement_audit.get("status") != "passed" or entitlement_audit.get("profile") != profile:
        raise ValueError("missing Simulator entitlement audit for the requested profile")
    if configuration["remove_memory_entitlements"] and not entitlement_audit.get("memory_entitlements_absent"):
        raise ValueError("memory entitlements still present")
    devices = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "--json"], timeout=60))
    candidates = [(runtime, d) for runtime, values in devices["devices"].items()
                  if ".iOS-" in runtime for d in values if d.get("isAvailable") and "iPad" in d["name"]]
    if not candidates:
        raise ValueError("runner has no available iPad Simulator")
    runtime, device = sorted(candidates, key=lambda p: p[0])[-1]
    udid = subprocess.check_output(["xcrun", "simctl", "create", "KernelSU CI", device["deviceTypeIdentifier"], runtime], timeout=60).decode().strip()
    try:
        run("xcrun", "simctl", "boot", udid)
        run("xcrun", "simctl", "bootstatus", udid, "-b", timeout=300)
        result = output / "AndroidBoot.xcresult"
        env = dict(os.environ, TEST_RUNNER_ANDARIUM_GUEST_INSTANCE="kernelsu-ci",
                   TEST_RUNNER_KERNARIUM_AUDIO_OUTPUT="null", TEST_RUNNER_ANDARIUM_HAPTICS="0",
                   TEST_RUNNER_ANDARIUM_CI_PROFILE=profile,
                   TEST_RUNNER_KERNARIUM_GUEST_MEMORY_MIB=str(configuration["guest_memory_mib"]),
                   TEST_RUNNER_KERNARIUM_VCPU_COUNT="2")
        functional = os.environ.get("KERNELSU_FUNCTIONAL") == "1"
        if functional:
            app = work / "derived-simulator/Build/Products/Debug-iphonesimulator/Andarium.app"
            run("xcrun", "simctl", "install", udid, str(app), timeout=180)
            container = Path(subprocess.check_output(
                ["xcrun", "simctl", "get_app_container", udid, "com.imxieyi.andarium", "data"], timeout=60).decode().strip())
            shutil.copytree(work / "ksu-fixtures", container / "Documents/KSUFixtures")
            shutil.copy2(work / "ksu-fixtures/fixture-receipt.json", output / "ksu-fixture-receipt.json")
            env["TEST_RUNNER_ANDARIUM_KSU_FUNCTIONAL"] = "1"
        if configuration["force_gadgets"]:
            env.update(TEST_RUNNER_ANDARIUM_JIT="0", TEST_RUNNER_KERNARIUM_EXECUTION_ENGINE="gadgets",
                       TEST_RUNNER_ANDARIUM_JIT_DEBUGGER="0")
        execution = run("xcodebuild", "test-without-building", "-project", "Andarium/Andarium.xcodeproj",
            "-scheme", "Andarium", "-configuration", "Debug", "-derivedDataPath", str(work / "derived-simulator"),
            "-destination", "platform=iOS Simulator,id=" + udid, "-resultBundlePath", str(result),
            "-only-testing:AndariumTests/KernelSUGuestTests", "-parallel-testing-enabled", "NO",
            "-maximum-test-execution-time-allowance", "3000" if functional else "1500",
            "CODE_SIGNING_ALLOWED=YES", "CODE_SIGN_IDENTITY=-",
            timeout=3300 if functional else 1800, check=False, cwd=work / "kernarium", env=env)
        summary = json.loads(subprocess.check_output(
            ["xcrun", "xcresulttool", "get", "test-results", "summary", "--path", str(result)], timeout=120))
        (output / "xctest-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        container = Path(subprocess.check_output(
            ["xcrun", "simctl", "get_app_container", udid, "com.imxieyi.andarium", "data"], timeout=60).decode().strip())
        if (container / "Documents/KSUResults").is_dir():
            shutil.copytree(container / "Documents/KSUResults", output / "ksu-functional")
        execution.check_returncode()
        if summary.get("passedTests", 0) < 1 or summary.get("failedTests", 0) != 0 or summary.get("skippedTests", 0) != 0:
            raise ValueError("no completed Android boot test in xcresult")
        guest_evidence = json.loads((container / "Library/TestGuests/kernelsu-ci/ci-guest-evidence.json").read_text())
        (output / "guest-evidence.json").write_text(json.dumps(guest_evidence, indent=2) + "\n")
        validate_guest(guest_evidence, profile)
        if functional:
            from validate_ksu_functional import validate
            validate(output / "ksu-functional/result.json")
        (output / "runtime-test.json").write_text(json.dumps({
            "status": "passed", "platform": "ios-simulator", "android_boot": "passed",
            "guest_config_and_selinux": "passed",
            "kernelsu_manager_authorization": "passed" if functional else "not-run",
            "profile": profile, "guest_memory_mib": configuration["guest_memory_mib"],
            "cpu_engine": guest_evidence["cpu_engine"], "debugger_attached": guest_evidence["debugger_attached"],
            "memory_entitlements_absent": entitlement_audit["memory_entitlements_absent"],
            "ios_device_enforcement": "not-tested", "apple_id_signing": "not-tested",
            "device_ipa_execution": "not-run", "result_bundle": result.name}, indent=2) + "\n")
    finally:
        # Preserve the failed launch as well as a passing run before deleting it.
        for arguments in (("io", udid, "screenshot", str(output / "simulator.png")),
                          ("shutdown", udid), ("delete", udid)):
            try:
                run("xcrun", "simctl", *arguments, timeout=60, check=False)
            except subprocess.TimeoutExpired as error:
                print(f"Simulator cleanup timed out: {error}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    test(args.work.resolve(), args.output.resolve())
