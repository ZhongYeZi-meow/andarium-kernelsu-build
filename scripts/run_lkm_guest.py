#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify a pinned experimental build and record an independent macOS UML run."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from check_kernelsu_builtin import check_loader, check_probe_identity
from check_module_backend import Elf, check_module_link
from prepare_sources import load_pins

ROOT = Path(__file__).resolve().parents[1]
RUN = 49810859637
REPORT = "b6d8aa6caaa37b0eb24ae469656f8abaea37cc81f4025ea7b2ddff92421adf61"
KERNEL = "experimental-vmlinux"
MODULE = "kernarium_module_probe.ko"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(build):
    report = build / "build-report.json"
    if digest(report) != REPORT:
        raise ValueError("wrong LKM build report")
    data = json.loads(report.read_bytes())
    if (data["profile"] != "kernelsu-lkm-probe" or data["compilation"] != "passed"
            or data["linux_module_loader"] != "enabled" or data["release_eligible"] is not False
            or data["sources"] != load_pins(ROOT / "sources.lock.json")):
        raise ValueError("incompatible diagnostic build")
    inventory = data["inventory"]
    for name, expected in inventory.items():
        path = build / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != expected["size"]
                or digest(path) != expected["sha256"]):
            raise ValueError("invalid LKM input: " + name)
    config = (build / "resolved.config").read_text()
    check_loader(config, dict(re.findall(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", config, re.M)), True)
    release = (build / "kernel.release").read_text().strip()
    module = Elf((build / MODULE).read_bytes(), 1)
    magic = check_probe_identity(module, release)
    kernel = Elf((build / KERNEL).read_bytes())
    link = check_module_link(module, (build / "Module.symvers").read_text(),
                             [s for s in kernel.symbols() if s["table"] == ".symtab"])
    return {"source_run": RUN, "source_report_sha256": REPORT, "release": release,
            "original_execution": data["module_execution"], "vermagic": magic,
            "local_link_audit": link, "inputs": {n: inventory[n] for n in
            (KERNEL, MODULE, "resolved.config", "Module.symvers", "kernel.release")}}


def evaluate(log, release, returncode):
    events = []
    for line in log.splitlines():
        match = re.search(r"(?:^|\s)(LKMTEST |LKMHOST |kernarium-module-probe: ).*$", line)
        if match:
            events.append(match.group().strip())
    expected = [
        "LKMTEST release=" + release, "LKMTEST loading",
        "kernarium-module-probe: execution self-test passed",
        "LKMTEST loaded", "LKMTEST result=42",
        "kernarium-module-probe: unloaded", "LKMTEST absent",
        "LKMTEST complete", "LKMHOST rc=0 status=0 end=1",
    ]
    fault = re.search(r"Kernel panic|Oops:|BUG:|WARNING: CPU:|Unable to handle kernel", log)
    passed = returncode == 0 and events == expected and not fault
    return {"module_execution": "passed" if passed else "failed",
            "events": events, "host_exit": returncode, "fault": fault.group() if fault else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--host", type=Path)
    parser.add_argument("--init", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    report = verify(args.build)
    report.update(module_execution="not-run", release_eligible=False, ios_signed_text="not-tested",
                  android_rom="not-run", environment="macOS arm64 UML with test initramfs")
    if args.host or args.init:
        if not (args.host and args.init and platform.system() == "Darwin" and platform.machine() == "arm64"):
            parser.error("execution requires a macOS arm64 host and both binaries")
        report.update(host_sha256=digest(args.host), init_sha256=digest(args.init),
                      macos=platform.mac_ver()[0], guest_memory_mib=512)
        log = args.output / "console.log"
        with tempfile.TemporaryDirectory(prefix="lkm-") as tmp, log.open("wb") as stream:
            try:
                result = subprocess.run([args.host.resolve(), args.build.resolve(), args.init.resolve()],
                                        cwd=tmp, stdin=subprocess.DEVNULL, stdout=stream,
                                        stderr=subprocess.STDOUT, timeout=120)
                rc = result.returncode
            except subprocess.TimeoutExpired:
                rc = None
                report["timeout"] = True
        text = log.read_text(errors="replace")
        report.update(evaluate(text, report["release"], rc), console_sha256=digest(log))
        print(text[-8000:])
    result_path = args.output / ("guest-report.json" if args.host else "static-report.json")
    result_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if args.host and report["module_execution"] != "passed":
        raise SystemExit("guest lifecycle was not verified")


if __name__ == "__main__":
    main()
