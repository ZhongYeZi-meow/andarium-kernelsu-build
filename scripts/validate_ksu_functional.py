#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Require a real ordinary-app deny/grant/revoke cycle before reporting root success."""
import json
from pathlib import Path


def validate(path: Path):
    evidence = json.loads(path.read_text())
    if (evidence.get("status") != "passed" or evidence.get("manager_unmodified") is not True
            or evidence.get("manager_package") != "me.weishu.kernelsu"
            or evidence.get("manager_identification") != "passed"
            or evidence.get("userspace_installation") != "passed" or evidence.get("selinux") != "Enforcing"):
        raise ValueError("Manager or SELinux functional evidence is incomplete")
    for key in ("manager_grant_control", "manager_revoke_control"):
        control = evidence.get(key)
        if (not isinstance(control, dict) or control.get("screen_text") != "Superuser"
                or control.get("reader") not in ("accessibility", "vision_ocr")
                or control.get("profile_label") != "KSU CI Probe"
                or control.get("package_name") != "org.example.kernelsu.ciprobe"
                or control.get("profile_title") != "App Profile"):
            raise ValueError("Manager grant/revoke UI interaction evidence is incomplete: " + key)
        if (not isinstance(control.get("screen_width"), int)
                or not isinstance(control.get("screen_height"), int)
                or not 0 < control.get("tap_x", -1) < control["screen_width"]
                or not 0 < control.get("tap_y", -1) < control["screen_height"]):
            raise ValueError("Manager UI tap is outside its captured screen: " + key)
    uapi = evidence.get("uapi", {})
    if (not isinstance(uapi, dict) or uapi.get("status") != "passed" or uapi.get("uid") != 2000
            or uapi.get("version", 0) <= 0 or uapi.get("uapi") != 7 or uapi.get("flags", 3) & 3
            or uapi.get("grant_errno") != 1 or uapi.get("profile_write_errno") != 1):
        raise ValueError("KernelSU UAPI or unprivileged access checks did not pass")
    caller_uids = set()
    for key, phase, root in (("unprivileged_denial", "before", False), ("root_grant", "allowed", True),
                             ("root_revocation", "revoked", False)):
        probe = evidence.get(key, {})
        if (not isinstance(probe, dict) or probe.get("status") != "completed" or probe.get("phase") != phase
                or probe.get("root") is not root or probe.get("caller_uid", 0) < 10000
                or "untrusted_app" not in probe.get("caller_context", "")):
            raise ValueError("ordinary-app authorization evidence missing: " + key)
        caller_uids.add(probe["caller_uid"])
        if root and (probe.get("exit_code") != 0 or not all(marker in probe.get("output", "")
                    for marker in ("uid=0(root)", "u:r:ksu:s0", "Enforcing"))):
            raise ValueError("su did not demonstrate root under enforcing SELinux")
        if not root and (probe.get("exit_code") == 0 or "uid=0(root)" in probe.get("output", "")):
            raise ValueError("a denied app still ran a root command")
    if len(caller_uids) != 1:
        raise ValueError("grant and revocation must concern the same app UID")
    return evidence
