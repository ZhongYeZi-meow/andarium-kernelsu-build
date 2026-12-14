#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check both signed-text carriers and the Android resources actually shipped."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

from dual_kernel import SYSTEM, audit_ipa_resources, audit_system
from report import file_sha256

NAME = "KRuntime_Android_6_18_4K"
SECTIONS = {b"__uml_elf": "kernelsu", b"__uml_stock": "stock"}


def kernel_sections(data: bytes, platform: int):
    if len(data) < 32:
        raise ValueError("truncated Mach-O")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", data)
    if (magic, cpu, kind) != (0xfeedfacf, 0x100000c, 6) or 32 + size > len(data):
        raise ValueError("runtime must be an arm64 Mach-O dylib")
    offset, found, platforms = 32, {}, []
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
            segment, vm, vmsize, file, filesize, _, prot, sections = struct.unpack_from(
                "<16sQQQQIII", data, offset + 8)
            if 72 + 80 * sections > length:
                raise ValueError("truncated section table")
            for i in range(sections):
                record = offset + 72 + i * 80
                raw, parent, address, n, begin, align = struct.unpack_from("<16s16sQQII", data, record)
                name = SECTIONS.get(raw.rstrip(b"\0"))
                if name is None:
                    continue
                if (name in found or segment.rstrip(b"\0") != b"__TEXT" or parent != segment
                        or prot != 5 or n == 0 or begin < max(file, 32 + size)
                        or begin + n > file + filesize or file + filesize > len(data)
                        or address != vm + begin - file or address + n > vm + vmsize
                        or align < 14 or begin % 16384 or address % 16384):
                    raise ValueError("invalid, unaligned or duplicate kernel section: " + name)
                if any(begin < end and start < begin + n for start, end in found.values()):
                    raise ValueError("overlapping kernel sections")
                found[name] = (begin, begin + n)
        offset += length
    if platforms != [platform] or set(found) != set(SECTIONS.values()) or offset != 32 + size:
        raise ValueError("wrong platform or missing kernel section")
    return {key: memoryview(data)[start:end] for key, (start, end) in found.items()}


def verify(binary: Path, bundle: Path, platform: int, stock: Path, pair: dict,
           app: Path | None = None, ipa: Path | None = None):
    data = binary.read_bytes()
    sections = kernel_sections(data, platform)
    hashes = {key: hashlib.sha256(view).hexdigest() for key, view in sections.items()}
    if hashes != pair or len(set(hashes.values())) != 2:
        raise ValueError("runtime kernel pair differs from verified inputs")
    for name, source in (("stock", stock), ("kernelsu", bundle)):
        if hashes[name] != file_sha256(source / "kernel/vmlinux"):
            raise ValueError("kernel bundle changed: " + name)
    resources = audit_system(app / SYSTEM) if app else None
    if ipa is not None:
        if app is None or platform != 2:
            raise ValueError("IPA audit requires a device app")
        with zipfile.ZipFile(ipa) as archive:
            paths = archive.namelist()
            prefix = "Payload/Andarium.app/"
            target = f"{prefix}Frameworks/{NAME}.framework/{NAME}"
            if paths.count(target) != 1 or paths.count(prefix + "Andarium") != 1:
                raise ValueError("IPA is missing the app or runtime")
            if archive.read(target) != data:
                raise ValueError("IPA runtime differs from the audited app")
            audit_ipa_resources(archive, prefix + SYSTEM)
    return {"status": "passed", "platform": platform, "kernel_pair": hashes,
            "kernel_sha256": hashes["kernelsu"], "stock_kernel_sha256": hashes["stock"],
            "android_resources": resources, "runtime_sha256": hashlib.sha256(data).hexdigest(),
            "ipa": "built-unsigned" if ipa else "not-applicable",
            "device_execution": "not-run", "accepted": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "bundle", "stock", "pair", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--platform", type=int, choices=(2, 7), required=True)
    parser.add_argument("--app", type=Path)
    parser.add_argument("--ipa", type=Path)
    args = parser.parse_args()
    evidence = verify(args.binary, args.bundle, args.platform, args.stock,
                      json.loads(args.pair.read_text()), args.app, args.ipa)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))
