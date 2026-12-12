#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify the runtime's real Mach-O kernel section and its platform."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

NAME = "KRuntime_Android_6_18_4K"


def embedded_kernel(data: bytes, platform: int) -> bytes:
    if len(data) < 32:
        raise ValueError("truncated Mach-O")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", data)
    if (magic, cpu, kind) != (0xfeedfacf, 0x100000c, 6) or 32 + size > len(data):
        raise ValueError("runtime must be an arm64 Mach-O dylib")
    offset, found, platforms = 32, [], []
    for _ in range(count):
        if offset + 8 > 32 + size:
            raise ValueError("truncated load command")
        command, length = struct.unpack_from("<II", data, offset)
        if length < 8 or offset + length > 32 + size:
            raise ValueError("invalid load command size")
        if command == 0x32:
            if length < 24:
                raise ValueError("truncated build version")
            platforms.append(struct.unpack_from("<I", data, offset + 8)[0])
        if command == 0x19:
            if length < 72:
                raise ValueError("truncated segment")
            sections = struct.unpack_from("<I", data, offset + 64)[0]
            if 72 + 80 * sections > length:
                raise ValueError("truncated section table")
            for i in range(sections):
                section = offset + 72 + i * 80
                name, segment, _, length_bytes, file_offset = struct.unpack_from("<16s16sQQI", data, section)
                if (name.rstrip(b"\0"), segment.rstrip(b"\0")) == (b"__uml_elf", b"__TEXT"):
                    if length_bytes == 0 or file_offset + length_bytes > len(data):
                        raise ValueError("kernel section outside the file")
                    found.append(data[file_offset:file_offset + length_bytes])
        offset += length
    if platforms != [platform] or len(found) != 1 or offset != 32 + size:
        raise ValueError("wrong platform or missing/ambiguous kernel section")
    return found[0]


def verify(binary: Path, bundle: Path, platform: int, ipa: Path | None = None):
    data = binary.read_bytes()
    expected = (bundle / "kernel/vmlinux").read_bytes()
    if embedded_kernel(data, platform) != expected:
        raise ValueError("runtime embeds a different kernel")
    if ipa is not None:
        with zipfile.ZipFile(ipa) as archive:
            paths = archive.namelist()
            target = f"Payload/Andarium.app/Frameworks/{NAME}.framework/{NAME}"
            if paths.count(target) != 1 or paths.count("Payload/Andarium.app/Andarium") != 1:
                raise ValueError("IPA is missing the app or runtime")
            if archive.read(target) != data:
                raise ValueError("IPA runtime differs from the audited app")
    return {"status": "passed", "platform": platform,
            "kernel_sha256": hashlib.sha256(expected).hexdigest(),
            "runtime_sha256": hashlib.sha256(data).hexdigest(),
            "ipa": "built-unsigned" if ipa else "not-applicable",
            "device_execution": "not-run", "accepted": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "bundle", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--platform", type=int, choices=(2, 7), required=True)
    parser.add_argument("--ipa", type=Path)
    args = parser.parse_args()
    evidence = verify(args.binary, args.bundle, args.platform, args.ipa)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))
