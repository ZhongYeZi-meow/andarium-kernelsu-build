#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Configure an isolated Simulator test without claiming iOS device enforcement."""
import argparse
import json
from pathlib import Path
import plistlib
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


def validate_guest(evidence, profile):
    configuration = settings(profile)
    if evidence.get("status") != "passed" or evidence.get("profile") != profile:
        raise ValueError("missing guest test evidence for the requested profile")
    if evidence.get("guest_memory_mib") != configuration["guest_memory_mib"] or evidence.get("vcpus") != 2:
        raise ValueError("guest ran with different resource settings")
    if configuration["force_gadgets"] and (evidence.get("cpu_engine") != "gadgets"
                                          or evidence.get("debugger_attached") is not False):
        raise ValueError(f"{profile} test needs the gadget engine with no debugger")
    if (evidence.get("android_boot") != "1" or evidence.get("selinux") != "Enforcing"
            or evidence.get("ksu_config") != "builtin" or evidence.get("linux_modules") != "disabled"):
        raise ValueError("guest boot, KernelSU config or SELinux evidence is incomplete")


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
