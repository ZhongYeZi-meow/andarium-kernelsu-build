#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare two isolated first launches of the same iOS Simulator .app."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

from apple_test_profile import manager_install_result, settings


GUEST = "com.imxieyi.andarium"
HOST = "com.kdt.livecontainer"
RUNTIME = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
RECEIPT = "Library/TestGuests/lc-comparison/comparison.json"
PATH_OBSERVATION = re.compile(
    r"(?:unknown|missing|permission-denied|parent-not-directory|other-error|"
    r"directory\(mode=[0-7]{1,4},uid=[0-9]{1,10},gid=[0-9]{1,10}\)|"
    r"non-directory\(type=(?:regular file|symbolic link|character special file|block special file|fifo|socket),"
    r"mode=[0-7]{1,4},uid=[0-9]{1,10},gid=[0-9]{1,10}\))"
)
TAB_VIEW_SHA256 = "00346adc9edf462cb9091f135ce01ebb038f70136cda4b6012e27db69d433b73"
APP_INFO_SHA256 = "68f75b9af7e51b78af746895f1276acf8b5bb2b803ffe24e65845156a1a65d85"


def run_id():
    return str(int(os.environ["GITHUB_RUN_ID"])) + "-" + str(int(os.environ["GITHUB_RUN_ATTEMPT"]))


def check_build():
    if os.environ.get("APPLE_PLATFORM") != "ios-simulator":
        raise ValueError("invalid comparison build")
    if os.environ.get("SIMULATOR_PROFILE") != "roomy" or os.environ.get("KERNELSU_FUNCTIONAL") != "0":
        raise ValueError("choose roomy without functional checks")


def prepare(entry):
    """Only instrument the copy under the disposable Simulator work root."""
    check_build()
    work = Path(os.environ["WORK_ROOT"]).resolve()
    expected = work / "kernarium/Andarium/Andarium/Live/AppEntry.swift"
    if entry.resolve() != expected:
        raise ValueError("invalid comparison build")
    source = entry.read_text()
    changes = {
        "        if overrides.screenArea == nil {": """        overrides.instance = environment["ANDARIUM_UI_FIRST_BOOT"] == "1" ? "manager-ui" : "lc-comparison"
        overrides.memoryMiB = 3072
        overrides.vCPUCount = 2
        overrides.displayScale = .points
        if overrides.screenArea == nil {""",
        "        model.jitPolicy = JitLaunchPolicy.launch(in: environment)":
            '        model.jitPolicy = JitLaunchPolicy.launch(in: ["ANDARIUM_JIT": "0", '
            '"ANDARIUM_JIT_DEBUGGER": "0", "KERNARIUM_EXECUTION_ENGINE": "gadgets"])',
        "    func applyDeferred(to model: AppModel) async {": """    func applyDeferred(to model: AppModel) async {
        if overrides.instance == "manager-ui" || overrides.instance == "lc-comparison" {
            await compareColdBoot(model)
            return
        }""",
    }
    for anchor, replacement in changes.items():
        if source.count(anchor) != 1:
            raise ValueError("unexpected AppEntry context: " + anchor)
        source = source.replace(anchor, replacement)
    helper = Path(__file__).resolve().parents[1] / "tests/apple/LiveContainerComparison.swift"
    # Only the Simulator comparison has a UI test observer. Keep this out of device builds.
    scene = entry.parent.parent / "Shared/AndariumApp.swift"
    original = scene.read_text()
    anchor = "        // Toggles take the jade accent too, not the system green."
    if original.count(anchor) != 1:
        raise ValueError("unexpected live scene context")
    scene.write_text(original.replace(anchor, """        .overlay(alignment: .top) {
            if entry.overrides.instance == "manager-ui" {
                ManagerUIReceipt()
            }
        }
""" + anchor) + "\n" + (helper.parent / "ManagerUIReceipt.swift").read_text())
    entry.write_text(source + "\n" + helper.read_text().replace("__COMPARISON_RUN__", run_id()))


def patch_host_sources(tab_source, app_source, helper, comparison_id):
    anchor = "        .onOpenURL { url in"
    if tab_source.count(anchor) != 1:
        raise ValueError("unexpected LiveContainer URL handler")
    task = """        #if targetEnvironment(simulator)
        .task { await compareSimulatorLaunch() }
        #endif
"""
    import_anchor = '#import "../../LiveContainer/LCSharedUtils.h"'
    patch_anchor = "    if (!LCSharedUtils.certificatePassword || self.is32bit || self.dontSign) {"
    if app_source.count(import_anchor) != 1 or app_source.count(patch_anchor) != 1:
        raise ValueError("unexpected LiveContainer signing context")
    ad_hoc = '''#if TARGET_OS_SIMULATOR
    // The upstream path skips signing without a device certificate. Its Mach-O
    // patch has changed code pages, so Simulator otherwise kills dlopen with
    // CODESIGNING/Invalid Page before the guest reaches its entry point.
    if (!LCSharedUtils.certificatePassword && !self.is32bit && !self.dontSign) {
        BOOL ok = [SecuritySigner adhocSignMachOAtPath:[NSURL fileURLWithPath:execPath]
                                               bundleId:infoPlist[@"CFBundleIdentifier"]
                                        entitlementData:[NSData data]];
        if (!ok) {
            [NSUserDefaults.standardUserDefaults removeObjectForKey:@"SigningInProgress"];
            completetionHandler(NO, @"Simulator ad hoc signing failed");
            return;
        }
    }
#endif
'''
    return (tab_source.replace(anchor, task + anchor) + "\n" +
            helper.replace("__COMPARISON_RUN__", comparison_id),
            app_source.replace(import_anchor, import_anchor + '\n#import "../codesign/CodeSigner.h"')
            .replace(patch_anchor, ad_hoc + patch_anchor))


def prepare_host(src):
    """Feed fixed requests into the pinned host and sign its Simulator guest."""
    check_build()
    expected = Path(os.environ["GITHUB_WORKSPACE"]).resolve() / ".work/livecontainer"
    entry = src / "LiveContainerSwiftUI/Views/LCTabView.swift"
    app_info = src / "LiveContainerSwiftUI/Models/LCAppInfo.m"
    if src.resolve() != expected or any(path.resolve() != expected / path.relative_to(src)
                                        for path in (entry, app_info)):
        raise ValueError("expected the disposable LiveContainer checkout")
    if hashlib.sha256(entry.read_bytes()).hexdigest() != TAB_VIEW_SHA256:
        raise ValueError("unexpected LiveContainer tab view")
    if hashlib.sha256(app_info.read_bytes()).hexdigest() != APP_INFO_SHA256:
        raise ValueError("unexpected LiveContainer app info source")
    helper = Path(__file__).resolve().parents[1] / "tests/apple/LiveContainerHostComparison.swift"
    tab_source, app_source = patch_host_sources(
        entry.read_text(encoding="utf-8"), app_info.read_text(encoding="utf-8"),
        helper.read_text(encoding="utf-8"), run_id(),
    )
    entry.write_text(tab_source, encoding="utf-8")
    app_info.write_text(app_source, encoding="utf-8")
    print("LiveContainer Simulator signing patch", hashlib.sha256(app_info.read_bytes()).hexdigest())
    print("LiveContainer comparison UI driver", run_id(), hashlib.sha256(entry.read_bytes()).hexdigest())


def sim(*args, timeout=240):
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
        subprocess.run(["ditto", app, payload / "Andarium.app"], check=True, timeout=420)
        subprocess.run(["ditto", "-c", "-k", "--keepParent", "--norsrc", payload, archive],
                       check=True, timeout=720)
    with zipfile.ZipFile(archive) as z:
        prefix = "Payload/Andarium.app/"
        for file in ("Info.plist", "Andarium", "andarium-system/guest/system.img",
                     "andarium-system/kernelsu/Manager.apk"):
            if z.getinfo(prefix + file).file_size != (app / file).stat().st_size:
                raise ValueError("invalid Simulator archive member " + file)
        if plistlib.loads(z.read(prefix + "Info.plist")).get("DTPlatformName") != "iphonesimulator":
            raise ValueError("unexpected guest platform")
        if z.read(prefix + "Andarium") != (app / "Andarium").read_bytes():
            raise ValueError("archived executable differs from the build")


def host_request(docs, action):
    if action not in ("import", "launch"):
        raise ValueError("invalid host action")
    name = docs / f"lc-ci-{run_id()}-{action}"
    ack = name.with_suffix(".received")
    if ack.exists():
        raise ValueError("unexpected prior host request")
    name.with_suffix(".request").touch(exist_ok=False)
    wait_for(ack.is_file, 180, "host UI to receive " + action)


def hosted_home(device, container, app, out, stage):
    docs = container / "Documents"
    meta = docs / "Applications" / (GUEST + ".app") / "LCAppInfo.plist"
    if meta.parent.exists():
        raise ValueError("unexpected existing installation")
    stage("waiting-for-host-ui")
    wait_for((docs / f"lc-ci-{run_id()}-ready").is_file, 180, "LiveContainer comparison UI")
    stage("packaging")
    archive = docs / "Andarium-simulator.ipa"
    # Keep the archive in the fresh Simulator host. Its SwiftUI handler receives
    # the same local file URL that opening an IPA in the host would deliver.
    package_simulator(app, archive)
    stage("import-requested")
    host_request(docs, "import")
    stage("importing")
    wait_for(lambda: isinstance(load_plist(meta).get("installationDate"), datetime.datetime),
             900, "LiveContainer installation date")
    stage("imported")
    sim("io", device, "screenshot", out / "imported.png")
    stage("launch-requested")
    host_request(docs, "launch")
    stage("launch-received")
    folder = wait_for(lambda: load_plist(meta).get("LCDataUUID"), 240, "guest data folder")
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
            or row.get("boot_completed") != "1" or row.get("selinux") != "Enforcing"
            or not isinstance(row.get("kernel_release"), str)
            or not re.fullmatch(r"6\.18\.67(?:[-+][A-Za-z0-9._+-]*)?", row["kernel_release"])
            or row.get("kernel") != "kernelsu" or row.get("manager_version_code") != 32767
            or row.get("manager_receipt") is not True or row.get("manager_opened") is not True):
        raise ValueError("incomplete Andarium first boot or unexpected configuration")
    startup = row.get("manager_startup")
    outcome = manager_install_result(startup)
    if any(type(startup.get(flag)) is not bool for flag in ("directory_error", "driver_unavailable")):
        raise ValueError("missing Manager diagnostics")
    for key in ("data_path", "kernelsu_data_path"):
        value = startup.get(key)
        if not isinstance(value, str) or PATH_OBSERVATION.fullmatch(value) is None:
            raise ValueError("missing or malformed Android path observation")
    if outcome != "unknown":
        cost = startup.get("first_cost_ms")
        if type(cost) is not int or not 0 <= cost <= 0xFFFFFFFF:
            raise ValueError("missing or invalid first installation duration")
    return outcome


def exercise(app, out, device, bundle):
    hosted = bundle == HOST
    out.mkdir(parents=True, exist_ok=True)
    summary = {"run": run_id(), "simulator": device, "host": bundle, "first_result": "not-run",
               "source_executable_sha256": hashlib.sha256((app / "Andarium").read_bytes()).hexdigest()}
    started = time.monotonic()

    def stage(name):
        summary["stage"] = name
        summary.setdefault("elapsed_seconds", {})[name] = round(time.monotonic() - started, 2)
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
        stage("installing")
        sim("install", device, app, timeout=1200)
        stage("installed")
    container = Path(sim("get_app_container", device, bundle, "data")).resolve(strict=True)
    if hosted:
        home = hosted_home(device, container, app, out, stage)
    else:
        home = container
        if (home / RECEIPT).exists():
            raise ValueError("existing control guest")
        stage("launch-requested")
        sim("launch", "--stdout=" + str(out / "app.stdout"), "--stderr=" + str(out / "app.stderr"),
            device, bundle)
    record = home / RECEIPT
    stage("awaiting-andarium")
    wait_for(record.exists, 300, "Andarium scene")
    current = wait_for(poll, 2200, "Android first boot")
    outcome = observed_result(current, run_id())
    summary["first_result"] = outcome
    stage("completed")
    if outcome != "success":
        raise ValueError("Manager first install: " + outcome)


def compare(output):
    pair = {"run": run_id(), "device_execution": "not-run", "status": "incomplete",
            "livecontainer_revision": os.environ["LC_REVISION"]}
    for name, bundle in (("livecontainer", HOST), ("standalone", GUEST)):
        folder = output / name
        launch = folder / "launch.json"
        guest = folder / "guest.json"
        if not launch.is_file():
            if guest.exists():
                raise ValueError("guest without a launch record")
            pair[name] = {"stage": "not-run"}
            continue
        row = json.loads(launch.read_bytes())
        if (row.get("run") != pair["run"] or row.get("host") != bundle or not row.get("simulator")
                or not re.fullmatch("[0-9a-f]{64}", row.get("source_executable_sha256", ""))):
            raise ValueError("unexpected launch identity for " + name)
        raw = json.loads(guest.read_bytes()) if guest.exists() else None
        if raw is not None and raw.get("run") != pair["run"]:
            raise ValueError("stale guest record for " + name)
        if row["stage"] == "completed":
            if observed_result(raw, pair["run"]) != row["first_result"]:
                raise ValueError("comparison evidence mismatch")
        elif row["first_result"] != "not-run":
            raise ValueError("result without a completed observation")
        pair[name] = row
    a, b = pair["livecontainer"], pair["standalone"]
    if ("simulator" in a and "simulator" in b and (a["simulator"] == b["simulator"]
            or a["source_executable_sha256"] != b["source_executable_sha256"])):
        raise ValueError("comparison identities disagree")
    if all(s["stage"] == "completed" for s in (a, b)):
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
        sim("bootstatus", device, "-b", timeout=720)
        exercise(app, out, device, GUEST)
    finally:
        if device:
            for cmd in (("io", device, "screenshot", out / "screen.png"), ("shutdown", device), ("delete", device)):
                try:
                    sim(*cmd)
                except subprocess.SubprocessError as e:
                    print("Simulator cleanup:", e)


if __name__ == "__main__":
    mode, target, *args = sys.argv[1:]
    if mode == "prepare":
        prepare(Path(target))
    elif mode == "prepare-host" and not args:
        prepare_host(Path(target))
    elif mode == "hosted" and len(args) == 3 and args[2] == HOST:
        exercise(Path(target), Path(args[0]), args[1], HOST)
    elif mode == "control" and len(args) == 1:
        control(Path(target), Path(args[0]))
    elif mode == "compare" and not args:
        if not compare(Path(target)):
            raise SystemExit("Incomplete or failed comparison")
    else:
        raise SystemExit("expected prepare, prepare-host, hosted, control, or compare")
