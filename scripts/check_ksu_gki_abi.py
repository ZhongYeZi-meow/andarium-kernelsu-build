#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Negative ABI test for the pinned official Android 17 GKI binary on Darwin UML."""
import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from run_lkm_guest import Elf, digest, KERNEL, MODULE

BUILD = 49971807869
REPORT = "bdb208205397ac781d420b460340368245eccede7806923c272922e6d2bc5537"
ASSET = "lkm-aarch64-android17-6.18_kernelsu.ko"
SHA = "0da628fe6f8b240bf2c17421d7d1af24293e9220497bc485baf2126f5f755d12"


def inspect(path):
    elf = Elf(path.read_bytes(), 1)
    sections = {s["name"]: i for i, s in enumerate(elf.sections)}
    info = elf.contents(sections[".modinfo"]).decode().split("\0")
    attrs = dict(field.split("=", 1) for field in info if "=" in field)
    imports = {s["name"] for s in elf.symbols()
               if s["section_index"] == 0 and s["binding"] == 1 and s["name"]}
    return {"name": attrs["name"], "vermagic": attrs["vermagic"],
            "module_bytes": elf.sections[sections[".gnu.linkonce.this_module"]]["size"],
            "sha256": digest(path)}, imports


def verify(build, asset):
    report = build / "build-report.json"
    if digest(report) != REPORT or asset.name != ASSET or digest(asset) != SHA:
        raise ValueError("expected exact diagnostic build and KernelSU v3.3.2 GKI asset")
    data = json.loads(report.read_bytes())
    for name, rec in data["inventory"].items():
        path = build / name
        if path.is_symlink() or path.stat().st_size != rec["size"] or digest(path) != rec["sha256"]:
            raise ValueError("build inventory mismatch: " + name)
    config = (build / "resolved.config").read_text()
    if (data["profile"] != "kernelsu-compile-probe" or data["compilation"] != "passed"
            or re.search(r"^CONFIG_KSU=[ym]$", config, re.M)
            or "# CONFIG_MODULE_FORCE_LOAD is not set" not in config.splitlines()):
        raise ValueError("wrong kernel profile")
    reference, _ = inspect(build / MODULE)
    release = (build / "kernel.release").read_text().strip()
    official, imports = inspect(asset)
    if (official["name"] != "kernelsu" or reference["name"] != "kernarium_module_probe"
            or not reference["vermagic"].startswith(release + " ")
            or reference["module_bytes"] == official["module_bytes"]):
        raise ValueError("requires a known incompatible module layout")
    exports = {fields[1] for line in (build / "Module.symvers").read_text().splitlines()
               if len(fields := line.split()) >= 4 and fields[2] == "vmlinux"}
    return {"source_run": BUILD, "source_report_sha256": REPORT, "release": release,
            "kernel_sha256": digest(build / KERNEL), "reference": reference,
            "official_v3.3.2": official, "global_imports": len(imports),
            "missing_exports": len(imports - exports), "module_execution": "not-run",
            "release_eligible": False, "source_compilation": data["kernelsu_compilation"]}


def evaluate(text, release, rc):
    events = [m[1] for line in text.splitlines()
              if (m := re.search(r"(?:^|\s)((?:LKMTEST |LKMHOST |module kernelsu: ).*)$", line))]
    expected = ["LKMTEST release=" + release, "LKMTEST loading",
                "module kernelsu: .gnu.linkonce.this_module section size must match the kernel's built struct module size at run time",
                "LKMTEST rejected errno=8", "LKMTEST absent", "LKMHOST rc=0 status=0 end=1"]
    confirmed = (events == expected and rc == 0
                 and not re.search(r"Kernel panic|Oops:|BUG:|Darwin POSIX fault|WARNING: CPU:", text))
    return {"events": events, "host_exit": rc, "abi_rejection_verified": confirmed,
            "module_execution": "not-run" if confirmed else "unknown",
            "load_result": "rejected-ENOEXEC" if confirmed else "inconclusive"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "asset", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--host", type=Path)
    parser.add_argument("--init", type=Path)
    args = parser.parse_args()
    report = verify(args.build, args.asset)
    args.output.mkdir(exist_ok=True, parents=True)
    name = "abi-static.json"
    if args.host or args.init:
        if not (args.host and args.init and platform.system() == "Darwin" and platform.machine() == "arm64"):
            parser.error("macOS arm64 and both host and init are required")
        name = "abi-guest.json"
        log = args.output / "console.log"
        with tempfile.TemporaryDirectory() as tmp, log.open("wb") as out:
            try:
                rc = subprocess.run([args.host.resolve(), args.build.resolve(), args.init.resolve(),
                                     args.asset.resolve()], cwd=tmp, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=subprocess.STDOUT, timeout=120).returncode
            except subprocess.TimeoutExpired:
                rc = None
        text = log.read_text(errors="replace")
        print(text[-3000:])
        report.update(evaluate(text, report["release"], rc), console_sha256=digest(log),
                      macos=platform.mac_ver()[0], host_sha256=digest(args.host), init_sha256=digest(args.init))
    (args.output / name).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if args.host and not report["abi_rejection_verified"]:
        raise SystemExit("expected KernelSU layout rejection was not verified")


if __name__ == "__main__":
    main()
