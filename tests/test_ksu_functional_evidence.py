# SPDX-License-Identifier: GPL-2.0-or-later
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validate_ksu_functional import validate


class FunctionalEvidence(unittest.TestCase):
    def evidence(self):
        result = {"status": "passed", "manager_package": "me.weishu.kernelsu", "manager_unmodified": True,
                  "manager_identification": "passed", "userspace_installation": "passed", "selinux": "Enforcing",
                  "manager_grant_control": {"screen_text": "Superuser", "reader": "accessibility",
                                             "profile_label": "KSU CI Probe", "package_name": "org.example.kernelsu.ciprobe",
                                             "profile_title": "App Profile", "tap_x": 720, "tap_y": 950,
                                             "screen_width": 1640, "screen_height": 2360},
                  "manager_revoke_control": {"screen_text": "Superuser", "reader": "accessibility",
                                              "profile_label": "KSU CI Probe", "package_name": "org.example.kernelsu.ciprobe",
                                              "profile_title": "App Profile", "tap_x": 720, "tap_y": 950,
                                              "screen_width": 1640, "screen_height": 2360},
                  "uapi": {"status": "passed", "uid": 2000, "version": 32765, "uapi": 7, "flags": 32,
                           "grant_errno": 1, "profile_write_errno": 1}}
        for key, phase, allowed in (("unprivileged_denial", "before", False), ("root_grant", "allowed", True),
                                     ("root_revocation", "revoked", False)):
            result[key] = {"status": "completed", "phase": phase, "root": allowed, "caller_uid": 10234,
                           "caller_context": "u:r:untrusted_app:s0:c1,c2", "exit_code": 0 if allowed else -1,
                           "output": "uid=0(root)\nu:r:ksu:s0\nEnforcing" if allowed else "Permission denied"}
        return result

    def check(self, result):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(json.dumps(result))
            return validate(path)

    def test_complete_real_uid_cycle(self):
        self.assertEqual(self.check(self.evidence())["status"], "passed")

    def test_false_success_and_incomplete_authorization_are_rejected(self):
        for group, field, value in ((None, "selinux", "Permissive"), (None, "manager_unmodified", False),
                                    ("uapi", "grant_errno", 0), ("uapi", "uapi", 0),
                                    ("root_grant", "caller_uid", 0), ("root_grant", "output", "uid=0(root)"),
                                    ("root_revocation", "root", True), ("root_revocation", "exit_code", 0),
                                    ("root_revocation", "caller_uid", 10456)):
            result = copy.deepcopy(self.evidence())
            (result[group] if group else result)[field] = value
            with self.subTest(group=group, field=field), self.assertRaises(ValueError):
                self.check(result)

    def test_ocr_ui_fallback_requires_in_bounds_taps_on_the_probe_profile(self):
        result = self.evidence()
        result["manager_ui_reader"] = "vision_ocr_after_accessibility_tree_unavailable"
        for key in ("manager_grant_control", "manager_revoke_control"):
            result[key] = {"screen_text": "Superuser", "reader": "vision_ocr", "profile_label": "KSU CI Probe",
                           "package_name": "org.example.kernelsu.ciprobe", "profile_title": "App Profile", "screen_width": 1640,
                           "screen_height": 2360, "tap_x": 1541, "tap_y": 1020}
        self.assertEqual(self.check(result)["status"], "passed")
        for field, value in (("tap_x", 1640), ("tap_y", 2360), ("profile_label", "Other app"),
                             ("package_name", "org.example.other"), ("screen_text", "Other setting"),
                             ("profile_title", "Settings"), ("reader", "xml")):
            broken = copy.deepcopy(result)
            broken["manager_grant_control"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(broken)
