# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic receipts for local contract tests. No Simulator or device is used."""
import json


BOOTS = ("initial", "stock", "restored")
UDID = "ipad-fixture"
MARKER = "a" * 32


def summary(index, udid=UDID):
    counts = {"passedTests": 1, "failedTests": 0, "expectedFailures": 0, "skippedTests": 0}
    destination = {"device": {"deviceId": udid, "platform": "iOS Simulator"}, **counts}
    return {"result": "Passed", "totalTestCount": 1, **counts, "devicesAndConfigurations": [destination],
            "startTime": 100 + 20 * index, "finishTime": 110 + 20 * index}


def guest(boot, marker=MARKER, profile="standard"):
    enabled = boot != "stock"
    result = {"status": "passed", "boot": boot, "profile": profile, "vcpus": 2,
              "guest_memory_mib": {"constrained": 1536, "standard": 2048, "roomy": 3072}[profile],
              "cpu_engine": "gadgets", "debugger_attached": False, "android_boot": "1",
              "selinux": "Enforcing", "ksu_config": "builtin" if enabled else "absent", "linux_modules": "disabled",
              "android_kernel": "kernelsu" if enabled else "stock", "ramdisk": "stock", "root_on": enabled,
              "manager_version_code": 32767, "manager_receipt": True, "manager_opened_on_install": True,
              "guest_marker": marker, "process_id": 101 + BOOTS.index(boot)}
    if boot == "initial":
        result["manager_startup"] = {"first_result": "success", "log_access": "readable",
                                     "saw_success": True, "saw_failure": False,
                                     "bundled_error": False, "fallback_error": False,
                                     "data_path": "directory(mode=771,uid=1000,gid=1000)",
                                     "kernelsu_data_path": "directory(mode=755,uid=0,gid=0)"}
    return result


def functional(boot, marker=MARKER):
    result = {"status": "passed", "manager_package": "me.weishu.kernelsu", "selinux": "Enforcing",
              "boot": boot, "guest_marker": marker, "process_id": 101 + BOOTS.index(boot)}
    control = {"screen_text": "Superuser", "reader": "accessibility", "profile_label": "KSU CI Probe",
               "package_name": "org.example.kernelsu.ciprobe", "profile_title": "App Profile",
               "tap_x": 720, "tap_y": 950, "screen_width": 1640, "screen_height": 2360}
    if boot == "initial":
        result.update(manager_unmodified=True, manager_identification="passed",
                      manager_grant_control=control, uapi={"status": "passed", "uid": 2000, "version": 32765,
                      "uapi": 7, "flags": 32, "grant_errno": 1, "profile_write_errno": 1})
        probes = [("unprivileged_denial", "before", False), ("root_grant", "allowed", True)]
    elif boot == "stock":
        probes = [("stock_denial", "stock", False)]
    else:
        result["manager_revoke_control"] = control
        probes = [("restored_grant", "restored", True), ("root_revocation", "revoked", False)]
    for key, phase, allowed in probes:
        result[key] = {"status": "completed", "phase": phase, "guest_marker": marker,
                       "root": allowed, "caller_uid": 10234, "caller_context": "u:r:untrusted_app_34:s0:c1,c2",
                       "exit_code": 0 if allowed else -1, "output": "uid=0(root)\nu:r:ksu:s0\nEnforcing"
                       if allowed else 'Cannot run program "/system/bin/su": error=2, No such file or directory'}
    return result


def write_functional(folder, record):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "result.json").write_text(json.dumps(record))
    for item in record.values():
        if isinstance(item, dict) and "phase" in item:
            (folder / ("probe-" + item["phase"] + ".json")).write_text(json.dumps(item))
