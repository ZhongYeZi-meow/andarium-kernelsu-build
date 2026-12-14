#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Require a real ordinary-app deny/grant/revoke cycle before reporting root success."""
import json
from pathlib import Path

from apple_test_profile import boot_sequence, require_first_install


# The stock test must happen while the same app still has a saved grant. The
# restored test observes it before Manager is opened for the final revocation.
PROBES = {
    "initial": (("unprivileged_denial", "before", False), ("root_grant", "allowed", True)),
    "stock": (("stock_denial", "stock", False),),
    "restored": (("restored_grant", "restored", True), ("root_revocation", "revoked", False)),
}


def validate_manager(initial, restored):
    if initial.get("manager_unmodified") is not True or initial.get("manager_identification") != "passed":
        raise ValueError("Manager functional evidence is incomplete")
    for key, record in (("manager_grant_control", initial), ("manager_revoke_control", restored)):
        control = record.get(key)
        if (not isinstance(control, dict) or control.get("screen_text") != "Superuser"
                or control.get("reader") not in ("accessibility", "vision_ocr")
                or control.get("profile_label") != "KSU CI Probe"
                or control.get("package_name") != "org.example.kernelsu.ciprobe"
                or control.get("profile_title") != "App Profile"):
            raise ValueError("Manager grant/revoke UI interaction evidence is incomplete: " + key)
        if (any(type(control.get(name)) is not int for name in ("screen_width", "screen_height", "tap_x", "tap_y"))
                or not 0 < control.get("tap_x", -1) < control["screen_width"]
                or not 0 < control.get("tap_y", -1) < control["screen_height"]):
            raise ValueError("Manager UI tap is outside its captured screen: " + key)
    uapi = initial.get("uapi", {})
    if (not isinstance(uapi, dict) or uapi.get("status") != "passed" or uapi.get("uid") != 2000
            or type(uapi.get("version")) is not int or uapi["version"] <= 0 or uapi.get("uapi") != 7
            or type(uapi.get("flags")) is not int or uapi["flags"] & 3
            or uapi.get("grant_errno") != 1 or uapi.get("profile_write_errno") != 1):
        raise ValueError("KernelSU UAPI or unprivileged access checks did not pass")


def validate_probe(probe, phase, root, marker):
    if (not isinstance(probe, dict) or probe.get("status") != "completed" or probe.get("phase") != phase
            or probe.get("guest_marker") != marker or probe.get("root") is not root
            or type(probe.get("caller_uid")) is not int or probe["caller_uid"] < 10000
            or type(probe.get("exit_code")) is not int or not isinstance(probe.get("output"), str)
            or not isinstance(probe.get("caller_context"), str)
            or not probe["caller_context"].startswith("u:r:untrusted_app")):
        raise ValueError("ordinary-app authorization evidence missing: " + phase)
    code, text = probe["exit_code"], probe["output"]
    if root:
        if code != 0 or not all(item in text for item in ("uid=0(root)", "u:r:ksu:s0", "Enforcing")):
            raise ValueError("su did not demonstrate root under enforcing SELinux")
    elif (code == 0 or "uid=0(root)" in text or code < -1
          or (code == -1 and not ("/system/bin/su" in text and ("error=2," in text or "error=13," in text)))):
        raise ValueError("missing denial or inconsistent su result: " + phase)
    return probe["caller_uid"]


def validate(directory: Path, launches):
    """Check all five probes against the independently validated guest launches."""
    observations, caller_uids = {}, set()
    for boot in boot_sequence(True):
        path = directory / boot
        evidence = json.loads((path / "result.json").read_bytes())
        guest = launches.get(boot)
        if (not isinstance(guest, dict) or not isinstance(evidence, dict) or evidence.get("status") != "passed"
                or evidence.get("boot") != boot or evidence.get("selinux") != "Enforcing"
                or evidence.get("manager_package") != "me.weishu.kernelsu"
                or type(evidence.get("process_id")) is not int or evidence["process_id"] != guest.get("process_id")
                or not evidence.get("guest_marker") or evidence["guest_marker"] != guest.get("guest_marker")):
            raise ValueError("functional evidence does not match guest launch: " + boot)
        if boot == "initial":
            require_first_install(guest)
        observations[boot] = evidence
        for key, phase, root in PROBES[boot]:
            probe = evidence.get(key)
            caller_uids.add(validate_probe(probe, phase, root, evidence["guest_marker"]))
            raw = json.loads((path / f"probe-{phase}.json").read_bytes())
            if raw != probe or validate_probe(raw, phase, root, evidence["guest_marker"]) != probe["caller_uid"]:
                raise ValueError("probe file and functional result differ: " + phase)
    validate_manager(observations["initial"], observations["restored"])
    if len(caller_uids) != 1:
        raise ValueError("all boots and authorization checks must concern the same app UID")
    return observations
