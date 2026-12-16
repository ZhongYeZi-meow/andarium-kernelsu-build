# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate ordinary-app observations using three independent synthetic boots."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apple_evidence import BOOTS, functional, guest, write_functional
from validate_ksu_functional import validate


class FunctionalEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.launches = {boot: guest(boot) for boot in BOOTS}
        self.records = {boot: functional(boot) for boot in BOOTS}
        for boot, record in self.records.items():
            write_functional(self.directory / boot, record)

    def check(self):
        return validate(self.directory, self.launches)

    def test_complete_same_uid_cycle(self):
        self.assertEqual(self.check(), self.records)

    def test_later_functional_success_cannot_replace_the_first_observation(self):
        # A legacy producer inferred this field after reopening Manager.
        old = dict(self.records["initial"], userspace_installation="passed")
        write_functional(self.directory / "initial", old)
        initial = self.launches["initial"]
        startup = initial.pop("manager_startup")
        with self.assertRaisesRegex(ValueError, "missing or malformed Manager startup"):
            self.check()
        initial["manager_startup"] = dict(startup, first_result="failure", saw_failure=True, saw_success=True)
        with self.assertRaisesRegex(ValueError, "install: failure"):
            self.check()

    def test_false_success_and_incomplete_authorization_are_rejected(self):
        for boot, group, field, value in (
                ("initial", None, "selinux", "Permissive"), ("initial", None, "manager_unmodified", False),
                ("initial", "uapi", "grant_errno", 0), ("initial", "uapi", "uapi", 0),
                ("initial", "root_grant", "caller_uid", 0), ("initial", "root_grant", "output", "uid=0(root)"),
                ("stock", None, "process_id", 101), ("stock", None, "boot", "initial"),
                ("stock", None, "guest_marker", "b" * 32), ("stock", "stock_denial", "guest_marker", "b" * 32),
                ("stock", "stock_denial", "root", True), ("stock", "stock_denial", "caller_uid", 10456),
                ("stock", "stock_denial", "phase", "revoked"), ("stock", "stock_denial", "exit_code", 0),
                ("stock", "stock_denial", "output", "I/O timeout"), ("stock", "stock_denial", "exit_code", False),
                ("restored", "restored_grant", "root", False), ("restored", "restored_grant", "phase", "allowed"),
                ("restored", "root_revocation", "root", True), ("restored", "root_revocation", "exit_code", 0),
                ("restored", "root_revocation", "caller_uid", 10456)):
            with self.subTest(boot=boot, group=group, field=field):
                record = copy.deepcopy(self.records[boot])
                (record[group] if group else record)[field] = value
                write_functional(self.directory / boot, record)
                with self.assertRaises(ValueError):
                    self.check()
                write_functional(self.directory / boot, self.records[boot])

    def test_missing_or_mismatched_raw_probe_is_rejected(self):
        path = self.directory / "stock/probe-stock.json"
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.check()
        path.write_text(json.dumps(self.records["restored"]["root_revocation"]))
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_restored_grant_cannot_be_replaced_by_initial_grant(self):
        restored = self.records["restored"]
        del restored["restored_grant"]
        write_functional(self.directory / "restored", restored)
        with self.assertRaises(ValueError):
            self.check()

    def test_ocr_ui_fallback_requires_in_bounds_taps_on_the_probe_profile(self):
        for boot, key in (("initial", "manager_grant_control"), ("restored", "manager_revoke_control")):
            self.records[boot][key].update(reader="vision_ocr", tap_x=1541, tap_y=1020)
            write_functional(self.directory / boot, self.records[boot])
        self.assertEqual(self.check(), self.records)
        for field, value in (("tap_x", 1640), ("tap_y", 2360), ("profile_label", "Other app"),
                             ("package_name", "org.example.other"), ("screen_text", "Other setting"),
                             ("profile_title", "Settings"), ("reader", "xml")):
            broken = copy.deepcopy(self.records["initial"])
            broken["manager_grant_control"][field] = value
            write_functional(self.directory / "initial", broken)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check()

    def test_system_ui_diagnostics_are_best_effort_and_profile_ocr_waits_for_refresh(self):
        source = (Path(__file__).resolve().parents[1] / "tests/apple/KernelSUFunctionalChecks.swift").read_text()
        self.assertIn("try? await operations.shell(\n                \"logcat -b events", source)
        self.assertNotIn("try? await shell(\"logcat -b events", source)
        self.assertIn('nodes.contains(where: { $0.text == "Refreshed successfully" })', source)
        self.assertIn('shell("input keyevent 4", name: "manager-profile-back")', source)
        settled = source.index('nodes = try await tree("superuser-list-settled")')
        tap = source.index("try await tap(app)", settled)
        self.assertLess(settled, tap)
        self.assertIn("if wrongProfile {", source)
        wrong_profile = source.index("if wrongProfile {", tap)
        self.assertIn("continue", source[wrong_profile:source.index('Issue.record("Manager profile', wrong_profile)])
