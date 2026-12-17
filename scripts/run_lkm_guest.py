#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify a pinned experimental build and record an independent macOS UML run."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

from check_kernelsu_builtin import check_loader, check_probe_identity
from check_module_backend import Elf, check_module_link
from prepare_sources import load_pins

ROOT = Path(__file__).resolve().parents[1]
RUN = 49963042781
REPORT = "b3d919409cef392f368b4d29fbb880d9a85c5bab92ed44c8015ebbf095061e7c"
KERNEL = "experimental-vmlinux"
MODULE = "kernarium_module_probe.ko"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def printk_relocations(module):
    """List allocated relocations against _printk in the already audited probe."""
    kinds = []
    for index, section in enumerate(module.sections):
        if section["kind"] != 4 or not module.sections[section["info"]]["flags"] & 2:
            continue
        table = section["link"]
        symbols = module.contents(table)
        strings = module.contents(module.sections[table]["link"])
        for _, info, _ in struct.iter_unpack("<QQq", module.contents(index)):
            name, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
            if module.string(strings, name) == "_printk":
                kinds.append(info & 0xffffffff)
    return kinds


def check_receipt(data, builtin, link, magic, kinds):
    if data.get("probe_link_audit") != "passed" or builtin.get("probe_link") != link:
        raise ValueError("missing or inconsistent producer link audit")
    if builtin.get("probe_vermagic") != magic:
        raise ValueError("producer vermagic mismatch")
    for field, name in (("probe_sha256", MODULE), ("kernel_sha256", KERNEL),
                        ("config_sha256", "resolved.config")):
        if builtin.get(field) != data["inventory"][name]["sha256"]:
            raise ValueError("producer hash mismatch: " + name)
    if kinds != [257]:
        raise ValueError("expected a single ABS64 reference to _printk")


def check_rx_source(receipt, symbols):
    topic = receipt["module_relocation_topic"]
    revision = topic.get("probe_rx_commit", "")
    if (not re.fullmatch("[0-9a-f]{40}", revision)
            or topic.get("fresh_replay_verification") != "passed"):
        raise ValueError("unverified module text publication topic")
    for name in ("scripts/apply_module_topic.py",
                 "topics/arm64-module-relocations/arch/um/os-Darwin/module-probe-rx.c"):
        if topic["inputs"].get(name) != digest(ROOT / name):
            raise ValueError("module text input mismatch: " + name)
    if not any(s["name"] == "os_uml_probe_text_rx" and s["type"] == 2
               and s["size"] and s["section_index"] for s in symbols):
        raise ValueError("missing linked module text publisher")
    return revision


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
    symbols = [s for s in kernel.symbols() if s["table"] == ".symtab"]
    revision = check_rx_source(json.loads((build / "source-receipt.json").read_bytes()), symbols)
    link = check_module_link(module, (build / "Module.symvers").read_text(), symbols)
    builtin = json.loads((build / "kernelsu-builtin-audit.json").read_bytes())
    kinds = printk_relocations(module)
    check_receipt(data, builtin, link, magic, kinds)
    return {"probe_rx_commit": revision,
            "printk_relocations": kinds, "source_run": RUN, "source_report_sha256": REPORT, "release": release,
            "original_execution": data["module_execution"], "vermagic": magic,
            "local_link_audit": link, "inputs": {n: inventory[n] for n in
            (KERNEL, MODULE, "resolved.config", "Module.symvers", "kernel.release")}}


def evaluate(log, release, returncode):
    events = []
    for line in log.splitlines():
        match = re.search(r"(?:^|\s)(LKMTEST |LKMHOST |UML probe: |kernarium-module-probe: ).*$", line)
        if match:
            events.append(match.group().strip())
    expected = [
        "LKMTEST release=" + release, "LKMTEST loading",
        "UML probe: verified RX core", "UML probe: verified RX init",
        "kernarium-module-probe: execution self-test passed",
        "LKMTEST loaded", "LKMTEST result=42",
        "kernarium-module-probe: unloaded", "LKMTEST absent",
        "LKMTEST complete", "LKMHOST rc=0 status=0 end=1",
    ]
    fault = re.search(r"Kernel panic|Oops:|BUG:|WARNING: CPU:|Unable to handle kernel", log)
    failure = re.search(r"LKMTEST FAIL ([\w-]+)", log)
    errno = re.search(r"LKMTEST errno=(\d+)", log)
    rela = re.search(r"arm64 UML modules: kernarium_module_probe: .*RELA type (\d+) at (\d+)", log)
    darwin = re.search(r"Darwin POSIX fault signal=(\d+) pc=(0x[\da-fA-F]+) "
                       r"far=(0x[\da-fA-F]+) esr=(0x[\da-fA-F]+)", log)
    detail = None
    if darwin:
        signal, pc, far, esr = (int(value, 0) for value in darwin.groups())
        detail = {"signal": signal, "pc_equals_far": pc == far, "esr": hex(esr),
                  "instruction_permission_fault": esr >> 26 in (0x20, 0x21)
                  and (esr & 0x3c) == 0x0c}
    passed = (returncode == 0 and events == expected and not fault and not rela
              and "Darwin POSIX fault" not in log)
    return {"module_execution": "passed" if passed else "failed",
            "darwin_fault": detail,
            "failure_stage": failure[1] if failure else None,
            "guest_errno": int(errno[1]) if errno else None,
            "rejected_relocation": {"type": int(rela[1]), "index": int(rela[2])} if rela else None,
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
