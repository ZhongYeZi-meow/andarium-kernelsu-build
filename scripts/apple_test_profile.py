#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Configure an isolated Simulator test without claiming iOS device enforcement."""
import argparse
import json
import math
from pathlib import Path
import plistlib
import re
import struct
import xml.etree.ElementTree as ET

MEMORY_KEYS = (
    "com.apple.developer.kernel.increased-memory-limit",
    "com.apple.developer.kernel.extended-virtual-addressing",
)
PROFILE_MEMORY_MIB = {"standard": 2048, "constrained": 1536, "roomy": 3072}


def settings(profile):
    if profile not in PROFILE_MEMORY_MIB:
        raise ValueError(f"unknown Simulator profile: {profile}")
    return {"profile": profile, "guest_memory_mib": PROFILE_MEMORY_MIB[profile],
            "vcpus": 2, "force_gadgets": profile != "standard",
            "remove_memory_entitlements": profile != "standard",
            "ios_device_enforcement": "not-tested", "apple_id_signing": "not-tested"}


def prepare(work, output, profile):
    configuration = settings(profile)
    if configuration["remove_memory_entitlements"]:
        entitlements = work / "kernarium/Andarium/Config/Andarium.entitlements"
        values = plistlib.loads(entitlements.read_bytes())
        for key in MEMORY_KEYS:
            values.pop(key, None)
        entitlements.write_bytes(plistlib.dumps(values))
        scheme = work / "kernarium/Andarium/Andarium.xcodeproj/xcshareddata/xcschemes/Andarium.xcscheme"
        tree = ET.parse(scheme)
        action = tree.getroot().find("TestAction")
        if action is None:
            raise ValueError("missing Andarium test action")
        action.set("selectedDebuggerIdentifier", "")
        action.set("selectedLauncherIdentifier", "Xcode.IDEFoundation.Launcher.PosixSpawn")
        tree.write(scheme, encoding="utf-8", xml_declaration=True)
    (output / "simulator-profile.json").write_text(json.dumps(configuration, indent=2) + "\n")


def simulated_entitlements(data):
    """Simulator entitlements live in Mach-O sections, separately from codesign's dictionary."""
    if len(data) < 32:
        raise ValueError("truncated Mach-O")
    magic, cpu, _, _, count, size, _, _ = struct.unpack_from("<8I", data)
    if (magic, cpu) != (0xfeedfacf, 0x100000c) or 32 + size > len(data):
        raise ValueError("expected an arm64 Mach-O")
    offset, found = 32, []
    for _ in range(count):
        if offset + 8 > 32 + size:
            raise ValueError("truncated load command")
        command, length = struct.unpack_from("<II", data, offset)
        if length < 8 or offset + length > 32 + size:
            raise ValueError("invalid load command")
        if command == 0x19:
            if length < 72:
                raise ValueError("truncated segment")
            sections = struct.unpack_from("<I", data, offset + 64)[0]
            if 72 + 80 * sections > length:
                raise ValueError("truncated section table")
            for index in range(sections):
                name, _, _, nbytes, start = struct.unpack_from("<16s16sQQI", data, offset + 72 + index * 80)
                if name.rstrip(b"\0") == b"__entitlements":
                    if not nbytes or start + nbytes > len(data):
                        raise ValueError("invalid entitlement section")
                    value = plistlib.loads(data[start:start + nbytes].rstrip(b"\0"))
                    if not isinstance(value, dict):
                        raise ValueError("entitlements must be a dictionary")
                    found.append(value)
        offset += length
    if offset != 32 + size:
        raise ValueError("load command size mismatch")
    return found


def audit(app, output, profile):
    configuration = settings(profile)
    dictionaries = {}
    for path in sorted(app.iterdir()):
        if path.is_file() and (path.name == "Andarium" or path.suffix == ".dylib"):
            values = simulated_entitlements(path.read_bytes())
            if values:
                dictionaries[path.name] = values
    if not dictionaries:
        raise ValueError("no linked Simulator entitlements found")
    if configuration["remove_memory_entitlements"]:
        if any(key in values for entries in dictionaries.values() for values in entries for key in MEMORY_KEYS):
            raise ValueError(f"{profile} Simulator still carries memory entitlements")
    result = {"status": "passed", "profile": profile, "linked_entitlements": dictionaries,
              "memory_entitlements_absent": not any(values.get(key) for entries in dictionaries.values()
                                                    for values in entries for key in MEMORY_KEYS),
              "ios_device_enforcement": "not-tested", "apple_id_signing": "not-tested"}
    (output / "simulator-entitlements-audit.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


BOOT_BUNDLES = {"initial": "AndroidBoot.xcresult", "stock": "StockBoot.xcresult",
                "restored": "RestoredBoot.xcresult"}


def boot_sequence(functional):
    return ("initial", "stock", "restored") if functional else ("initial", "stock")


def boot_prefix(boot):
    return "" if boot == "initial" else boot + "-"


def validate_xctest(summary, udid, previous_finish=0):
    """Each selected test must complete once on this Simulator, in launch order."""
    if not isinstance(summary, dict) or summary.get("result") != "Passed":
        raise ValueError("missing passing XCTest result")
    targets = summary.get("devicesAndConfigurations")
    if not isinstance(targets, list) or len(targets) != 1 or not isinstance(targets[0], dict):
        raise ValueError("expected one XCTest destination")
    device = targets[0].get("device")
    if (not isinstance(device, dict) or not isinstance(udid, str) or not udid
            or device.get("deviceId") != udid or device.get("platform") != "iOS Simulator"):
        raise ValueError("XCTest ran on a different Simulator")
    for item in (summary, targets[0]):
        for key, count in (("passedTests", 1), ("skippedTests", 0), ("failedTests", 0), ("expectedFailures", 0)):
            if type(item.get(key)) is not int or item[key] != count:
                raise ValueError("missing or inconsistent XCTest counts")
    start, finish = summary.get("startTime"), summary.get("finishTime")
    if (type(summary.get("totalTestCount")) is not int or summary["totalTestCount"] != 1
            or not all(type(t) in (int, float) and 0 < t < 1e12 and math.isfinite(t) for t in (start, finish))
            or start < previous_finish or finish <= start):
        raise ValueError("invalid or out-of-order XCTest summary")
    return finish


def manager_install_result(startup):
    """Read the first observed outcome, never infer it from a later success."""
    flags = ("saw_success", "saw_failure", "bundled_error", "fallback_error")
    if not isinstance(startup, dict) or any(type(startup.get(key)) is not bool for key in flags):
        raise ValueError("missing or malformed Manager startup evidence")
    result = startup.get("first_result")
    access = startup.get("log_access")
    if (result not in ("success", "failure", "unknown")
            or access not in ("readable", "partial", "unavailable", "not-sampled")
            or (access in ("unavailable", "not-sampled") and any(startup[key] for key in flags))
            or (result == "success" and not startup["saw_success"])
            or (result == "failure" and not startup["saw_failure"])
            or (result == "unknown" and (startup["saw_success"] or startup["saw_failure"]))):
        raise ValueError("inconsistent Manager startup evidence")
    return result


def require_first_install(guest):
    result = manager_install_result(guest.get("manager_startup"))
    if result != "success":
        raise ValueError(f"first observed Manager userspace install: {result}")


def validate_guest(evidence, profile, boot="initial"):
    configuration = settings(profile)
    if not isinstance(evidence, dict) or boot not in BOOT_BUNDLES or evidence.get("boot") != boot:
        raise ValueError("invalid guest evidence or kernel")
    enabled = boot != "stock"
    kernel = "kernelsu" if enabled else "stock"
    if (evidence.get("android_kernel") != kernel or evidence.get("ramdisk") != "stock"
            or evidence.get("root_on") is not enabled
            or evidence.get("ksu_config") != ("builtin" if enabled else "absent")):
        raise ValueError("kernel, ramdisk, switch and running configuration do not agree")
    if (type(evidence.get("manager_version_code")) is not int or evidence["manager_version_code"] != 32767
            or evidence.get("manager_receipt") is not True or evidence.get("manager_opened_on_install") is not True):
        raise ValueError("missing bundled Manager installation, opening or package evidence")
    if boot == "initial":
        require_first_install(evidence)
    elif "manager_startup" in evidence:
        raise ValueError("only the initial launch can supply Manager startup evidence")
    marker = evidence.get("guest_marker")
    if (not isinstance(marker, str) or not re.fullmatch(r"[0-9a-f]{32}", marker)
            or type(evidence.get("process_id")) is not int or evidence["process_id"] <= 0):
        raise ValueError("missing guest continuity or launch identity")
    if evidence.get("status") != "passed" or evidence.get("profile") != profile:
        raise ValueError("missing guest test evidence for the requested profile")
    if evidence.get("guest_memory_mib") != configuration["guest_memory_mib"] or evidence.get("vcpus") != 2:
        raise ValueError("guest ran with different resource settings")
    if configuration["force_gadgets"] and (evidence.get("cpu_engine") != "gadgets"
                                          or evidence.get("debugger_attached") is not False):
        raise ValueError(f"{profile} test needs the gadget engine with no debugger")
    if (evidence.get("android_boot") != "1" or evidence.get("selinux") != "Enforcing"
            or evidence.get("linux_modules") != "disabled"):
        raise ValueError("guest boot, KernelSU config or SELinux evidence is incomplete")


def validate_switch(enabled, stock, profile, restored=None):
    """A single Android data disk, a different process for each cold launch."""
    launches = {"initial": enabled, "stock": stock}
    if restored is not None:
        launches["restored"] = restored
    for boot, evidence in launches.items():
        validate_guest(evidence, profile, boot)
    if (len({e["process_id"] for e in launches.values()}) != len(launches)
            or len({e["guest_marker"] for e in launches.values()}) != 1):
        raise ValueError("boots must use separate processes and the same Android data")
    return launches


def read_boot_evidence(output, profile, functional, udid, marker):
    """Recheck the saved files in both the runner and the independent report step."""
    launches = {}
    finish = 0
    for boot in boot_sequence(functional):
        prefix = boot_prefix(boot)
        summary = json.loads((output / (prefix + "xctest-summary.json")).read_text())
        finish = validate_xctest(summary, udid, finish)
        guest = json.loads((output / (prefix + "guest-evidence.json")).read_text())
        validate_guest(guest, profile, boot)
        if guest["guest_marker"] != marker:
            raise ValueError("guest data marker does not match this Simulator run")
        launches[boot] = guest
    return validate_switch(launches["initial"], launches["stock"], profile, launches.get("restored"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "audit"))
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=tuple(PROFILE_MEMORY_MIB), required=True)
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.work, args.output, args.profile)
    else:
        audit(args.work / "derived-simulator/Build/Products/Debug-iphonesimulator/Andarium.app",
              args.output, args.profile)
