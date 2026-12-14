#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the default locale in LineageOS 24 Andarium target-files before packaging."""
import argparse
import json
from pathlib import Path
import zipfile

from report import file_sha256


SYSTEM = "SYSTEM/build.prop"
PRODUCT = "PRODUCT/etc/build.prop"
LOCALE = "ro.product.locale"
EXPECTED = "zh-CN"


def check(target_files: Path) -> dict:
    # The pinned Soong generator emits build info for both partitions. Reject
    # duplicate declarations rather than silently choosing a precedence rule.
    with zipfile.ZipFile(target_files) as archive:
        members = archive.infolist()
        for path in (SYSTEM, PRODUCT):
            entries = [entry for entry in members if entry.filename == path]
            if len(entries) != 1 or entries[0].file_size > 1 << 20:
                raise ValueError(f"expected one bounded {path}")
            lines = archive.read(entries[0]).decode("utf-8").splitlines()
            expected = {LOCALE: EXPECTED}
            if path == PRODUCT:
                expected["ro.product.product.name"] = "lineage_andarium"
            properties = {key: [] for key in expected}
            for line in lines:
                key, sep, value = line.partition("=")
                if sep and key.strip() in properties:
                    properties[key.strip()].append(value.strip())
            for key, value in expected.items():
                found = properties[key]
                if found != [value]:
                    raise ValueError(f"{path} must declare {key}={value} once, found {found!r}")
    return {"status": "passed", "product": "lineage_andarium", "default_locale": EXPECTED,
            "checked_properties": [SYSTEM, PRODUCT], "target_files_sha256": file_sha256(target_files),
            "guest_execution": "not-run"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-files", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = check(args.target_files)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
