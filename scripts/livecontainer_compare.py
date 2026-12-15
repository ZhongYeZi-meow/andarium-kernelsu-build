#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare two isolated first launches of the same iOS Simulator .app."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
import zipfile

from apple_test_profile import manager_install_result, settings


GUEST = "com.imxieyi.andarium"
HOST = "com.kdt.livecontainer"
RUNTIME = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
RECEIPT = "Library/TestGuests/lc-comparison/comparison.json"


def run_id():
    return str(int(os.environ["GITHUB_RUN_ID"])) + "-" + str(int(os.environ["GITHUB_RUN_ATTEMPT"]))


def prepare(entry):
    """Only instrument the copy under the disposable Simulator work root."""
    work = Path(os.environ["WORK_ROOT"]).resolve()
    expected = work / "kernarium/Andarium/Andarium/Live/AppEntry.swift"
    if entry.resolve() != expected or os.environ.get("APPLE_PLATFORM") != "ios-simulator":
        raise ValueError("invalid comparison build")
    if os.environ.get("SIMULATOR_PROFILE") != "roomy" or os.environ.get("KERNELSU_FUNCTIONAL") != "0":
        raise ValueError("choose roomy without functional checks")
    source = entry.read_text()
    changes = {
        "        if overrides.screenArea == nil {": """        overrides.instance = "lc-comparison"
        overrides.memoryMiB = 3072
        overrides.vCPUCount = 2
        overrides.displayScale = .points
        if overrides.screenArea == nil {""",
        "        model.jitPolicy = JitLaunchPolicy.launch(in: environment)":
            '        model.jitPolicy = JitLaunchPolicy.launch(in: ["ANDARIUM_JIT": "0", '
            '"ANDARIUM_JIT_DEBUGGER": "0", "KERNARIUM_EXECUTION_ENGINE": "gadgets"])',
        "    func applyDeferred(to model: AppModel) async {": """    func applyDeferred(to model: AppModel) async {
        if overrides.instance == "lc-comparison" {
            await compareColdBoot(model)
            return
        }""",
    }
    for anchor, replacement in changes.items():
        if source.count(anchor) != 1:
            raise ValueError("unexpected AppEntry context: " + anchor)
        source = source.replace(anchor, replacement)
    helper = Path(__file__).resolve().parents[1] / "tests/apple/LiveContainerComparison.swift"
    entry.write_text(source + "\n" + helper.read_text().replace("__COMPARISON_RUN__", run_id()))


def sim(*args, timeout=90):
    return subprocess.check_output(["xcrun", "simctl", *map(str, args)], timeout=timeout, text=True).strip()


def write(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
    tmp.replace(path)


def wait_for(read, seconds, label):
    deadline = time.monotonic() + seconds
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError("waiting for " + label)
        time.sleep(2)


def load_plist(path):
    if path.is_file():
        return plistlib.loads(path.read_bytes())
    return {}


def package_simulator(app, archive):
    # Keep the app bundle (including its signed frameworks) intact. macOS ditto
    # only preserves the immediate parent, so explicitly stage Payload first.
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp) / "Payload"
        payload.mkdir()
        subprocess.run(["ditto", app, payload / "Andarium.app"], check=True, timeout=180)
        subprocess.run(["ditto", "-c", "-k", "--keepParent", "--norsrc", payload, archive],
                       check=True, timeout=480)
    with zipfile.ZipFile(archive) as z:
        prefix = "Payload/Andarium.app/"
        for file in ("Info.plist", "Andarium", "andarium-system/guest/system.img",
                     "andarium-system/kernelsu/Manager.apk"):
            if z.getinfo(prefix + file).file_size != (app / file).stat().st_size:
                raise ValueError("invalid Simulator archive member " + file)
        if plistlib.loads(z.read(prefix + "Info.plist")).get("DTPlatformName") != "iphonesimulator":
            raise ValueError("unexpected guest platform")


def hosted_home(device, container, app, out, stage):
    docs = container / "Documents"
    meta = docs / "Applications" / (GUEST + ".app") / "LCAppInfo.plist"
    if meta.parent.exists():
        raise ValueError("unexpected existing installation")
    stage("packaging")
    archive = docs / "Andarium-simulator.ipa"
    # The archive only exists inside this fresh host's sandbox. LiveContainer
    # handles its import and guest launch through its own documented URL scheme.
    package_simulator(app, archive)
    stage("importing")
    sim("openurl", device, "livecontainer://install?" + urllib.parse.urlencode({"url": archive.as_uri()}))
    wait_for(lambda: isinstance(load_plist(meta).get("installationDate"), datetime.datetime),
             360, "LiveContainer installation date")
    stage("imported")
    sim("io", device, "screenshot", out / "imported.png")
    stage("launch-requested")
    sim("openurl", device, "livecontainer://livecontainer-launch?bundle-name=" + GUEST + ".app")
    folder = wait_for(lambda: load_plist(meta).get("LCDataUUID"), 90, "guest data folder")
    if not isinstance(folder, str) or str(uuid.UUID(folder)) != folder.lower():
        raise ValueError("invalid LiveContainer data directory")
    return docs / "Data/Application" / folder


def observed_result(row, expected_run):
    if not isinstance(row, dict) or row.get("run") != expected_run:
        raise ValueError("missing or stale boot record")
    expected = settings("roomy")
    if (row.get("stage") != "observed" or type(row.get("pid")) is not int or row["pid"] <= 0
            or row.get("vcpus") != expected["vcpus"] or row.get("guest_memory_mib") != expected["guest_memory_mib"]
            or row.get("cpu_engine") != "gadgets" or row.get("android_boot") is not True
            or row.get("kernel") != "kernelsu" or row.get("manager_version_code") != 32767
            or row.get("manager_receipt") is not True or row.get("manager_opened") is not True):
        raise ValueError("incomplete Andarium first boot or unexpected configuration")
    return manager_install_result(row.get("manager_startup"))


def exercise(app, out, device, bundle):
    hosted = bundle == HOST
    out.mkdir(parents=True, exist_ok=True)
    summary = {"run": run_id(), "simulator": device, "host": bundle, "first_result": "not-run",
               "source_executable_sha256": hashlib.sha256((app / "Andarium").read_bytes()).hexdigest()}

    def stage(name):
        summary["stage"] = name
        write(out / "launch.json", summary)
        print(bundle, name, flush=True)

    def poll():
        if not record.exists():
            return False
        current = json.loads(record.read_bytes())
        if current["run"] != run_id():
            raise ValueError("stale receipt")
        if summary["stage"] != current["stage"]:
            write(out / "guest.json", current)
            stage(current["stage"])
        return current if current["stage"] not in ("andarium-started", "boot-requested", "android-booted") else False

    stage("starting")
    info = load_plist(app / "Info.plist")
    if info.get("CFBundleIdentifier") != GUEST or info.get("DTPlatformName") != "iphonesimulator":
        raise ValueError("expected the Andarium Simulator build")
    if not hosted:
        sim("install", device, app, timeout=300)
    container = Path(sim("get_app_container", device, bundle, "data")).resolve(strict=True)
    if hosted:
        home = hosted_home(device, container, app, out, stage)
    else:
        home = container
        if (home / RECEIPT).exists():
            raise ValueError("existing control guest")
        stage("launch-requested")
        sim("launch", device, bundle)
    record = home / RECEIPT
    stage("awaiting-andarium")
    wait_for(record.exists, 180, "Andarium scene")
    current = wait_for(poll, 2200, "Android first boot")
    outcome = observed_result(current, run_id())
    summary["first_result"] = outcome
    stage("completed")
    if outcome != "success":
        raise ValueError("Manager first install: " + outcome)


def compare(output):
    pair = {"run": run_id(), "device_execution": "not-run", "status": "incomplete",
            "livecontainer_revision": os.environ["LC_REVISION"]}
    for name in ("livecontainer", "standalone"):
        folder = output / name
        row = folder / "launch.json"
        pair[name] = json.loads(row.read_bytes()) if row.exists() else {"stage": "not-run"}
    a, b = pair["livecontainer"], pair["standalone"]
    if all(s.get("stage") == "completed" for s in (a, b)):
        if (a["host"] != HOST or b["host"] != GUEST or a["simulator"] == b["simulator"]
                or a["source_executable_sha256"] != b["source_executable_sha256"]):
            raise ValueError("comparison identities disagree")
        for name in ("livecontainer", "standalone"):
            raw = json.loads((output / name / "guest.json").read_bytes())
            if pair[name]["run"] != run_id() or observed_result(raw, run_id()) != pair[name]["first_result"]:
                raise ValueError("comparison evidence mismatch")
        pair["status"] = "passed" if a["first_result"] == b["first_result"] == "success" else "failed"
    write(output / "livecontainer-comparison.json", pair)
    print(json.dumps(pair, indent=2))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            print("## Andarium Simulator cold boots\n\n|Launch|Last stage|First install|\n|---|---|---|", file=f)
            for name in ("livecontainer", "standalone"):
                print(f"|{name}|{pair[name]['stage']}|{pair[name].get('first_result', 'not-run')}|", file=f)
    return pair["status"] == "passed"


def control(app, output):
    out = output / "standalone"
    out.mkdir(parents=True, exist_ok=True)
    device = None
    try:
        devices = json.loads(sim("list", "devices", "available", "-j"))["devices"][RUNTIME]
        pads = [d for d in devices if d["isAvailable"] and d["name"].startswith("iPad")]
        model = next((d for d in pads if d["name"] == "iPad (A16)"), pads[0])
        device = sim("create", "Andarium control", model["deviceTypeIdentifier"], RUNTIME)
        sim("bootstatus", device, "-b", timeout=480)
        exercise(app, out, device, GUEST)
    finally:
        if device:
            for cmd in (("io", device, "screenshot", out / "screen.png"), ("shutdown", device), ("delete", device)):
                try:
                    sim(*cmd)
                except subprocess.SubprocessError as e:
                    print("Simulator cleanup:", e)
        matched = compare(output)
    if not matched:
        raise SystemExit("Incomplete or failed comparison")


if __name__ == "__main__":
    mode, target, *args = sys.argv[1:]
    if mode == "prepare":
        prepare(Path(target))
    elif mode == "hosted" and len(args) == 3 and args[2] == HOST:
        exercise(Path(target), Path(args[0]), args[1], HOST)
    elif mode == "control" and len(args) == 1:
        control(Path(target), Path(args[0]))
    else:
        raise SystemExit("expected prepare, hosted, or control")
