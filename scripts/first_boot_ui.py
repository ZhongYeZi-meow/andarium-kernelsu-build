#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check a fresh first installation through the production Simulator UI."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

from apple_test_profile import validate_xctest
from livecontainer_compare import GUEST, RUNTIME, observed_result, run_id, sim, write


def confirm(row, expected):
    outcome = observed_result(row, expected)
    if row.get("input") != "xcui":
        raise ValueError("the launch did not wait for UI input")
    if outcome != "success":
        raise ValueError("first observed Manager install: " + outcome)
    ms = row["manager_startup"].get("first_cost_ms")
    if type(ms) is not int or not 0 <= ms <= 0xFFFFFFFF:
        raise ValueError("missing or invalid first installation duration")
    return outcome


def exercise(work, root):
    out = root / "first-boot-ui"
    out.mkdir()
    devices = json.loads(sim("list", "devices", "available", "-j"))["devices"][RUNTIME]
    pad = next(d for d in devices if d["isAvailable"] and d["name"].startswith("iPad"))
    device = sim("create", "Andarium UI", pad["deviceTypeIdentifier"], RUNTIME)
    bundle = out / "Home.xcresult"
    launch = {"run": run_id(), "status": "incomplete", "device_execution": "not-run"}
    write(out / "launch.json", launch)
    try:
        sim("bootstatus", device, "-b", timeout=720)
        try:
            run = subprocess.run([
                "xcodebuild", "test-without-building", "-project", "Andarium/Andarium.xcodeproj",
                "-scheme", "Andarium", "-configuration", "Debug", "-derivedDataPath", str(work / "derived-simulator"),
                "-destination", "platform=iOS Simulator,id=" + device, "-resultBundlePath", str(bundle),
                "-only-testing:AndariumUITests/ManagerFirstInstallUITests/testFirstBootFromHome",
                "-parallel-testing-enabled", "NO", "-test-timeouts-enabled", "YES",
                "-maximum-test-execution-time-allowance", "2700", "-default-test-execution-time-allowance", "2400",
                "CODE_SIGNING_ALLOWED=YES", "CODE_SIGN_IDENTITY=-"], cwd=work / "kernarium", timeout=3000)
        finally:
            if bundle.is_dir():
                subprocess.run(["xcrun", "xcresulttool", "export", "attachments", "--path", str(bundle),
                                "--output-path", str(out / "attachments")], timeout=90)
            home = Path(sim("get_app_container", device, GUEST, "data"))
            record = home / "Library/TestGuests/manager-ui/comparison.json"
            if record.is_file():
                shutil.copyfile(record, out / "guest.json")
        summary = json.loads(subprocess.check_output(
            ["xcrun", "xcresulttool", "get", "test-results", "summary", "--path", str(bundle)], timeout=90))
        write(out / "xctest-summary.json", summary)
        run.check_returncode()
        validate_xctest(summary, device)
        row = json.loads((out / "guest.json").read_bytes())
        launch["first_result"] = confirm(row, run_id())
        launch["status"] = "passed"
        write(out / "launch.json", launch)
    finally:
        for args in (("shutdown", device), ("delete", device)):
            try:
                sim(*args)
            except subprocess.SubprocessError as exc:
                print("UI Simulator cleanup:", exc)


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
