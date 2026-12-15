# SPDX-License-Identifier: GPL-2.0-or-later
"""First boot through the live UI must stand on its own."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import first_boot_ui as ui
import livecontainer_compare as lc
from apple_evidence import guest


class ManagerHome(unittest.TestCase):
    def setUp(self):
        self.row = guest("initial", profile="roomy")
        self.row.update(input="xcui", stage="observed", pid=101, run="42-2", android_boot=True,
                        kernel="kernelsu", manager_opened=True)
        self.row["manager_startup"]["first_cost_ms"] = 113

    def test_complete(self):
        self.assertEqual(ui.confirm(self.row, "42-2"), "success")

    def test_other_boot_or_model_cannot_replace_clicks(self):
        for change in (dict(run="42-1"), dict(input="model"), dict(stage="android-booted"),
                       dict(kernel="stock"), dict(manager_opened=False), dict(manager_receipt=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ui.confirm({**self.row, **change}, "42-2")

    def test_duration_must_be_from_the_first_event(self):
        for cost in (None, True, -1, "0", 1 << 32):
            with self.subTest(cost=cost), self.assertRaises(ValueError):
                self.row["manager_startup"]["first_cost_ms"] = cost
                ui.confirm(self.row, "42-2")

    def test_retry_does_not_hide_failure(self):
        self.row["manager_startup"].update(first_result="failure", saw_failure=True, saw_success=True)
        with self.assertRaisesRegex(ValueError, "failure"):
            ui.confirm(self.row, "42-2")

    def test_scene_only_in_simulator(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, WORK_ROOT=temp,
                SIMULATOR_PROFILE="roomy", KERNELSU_FUNCTIONAL="0", APPLE_PLATFORM="ios-simulator",
                GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="2"):
            root = Path(temp) / "kernarium/Andarium/Andarium"
            entry = root / "Live/AppEntry.swift"
            scene = root / "Shared/AndariumApp.swift"
            for file in (entry, scene):
                file.parent.mkdir(parents=True)
            entry.write_text("        if overrides.screenArea == nil {\n"
                             "        model.jitPolicy = JitLaunchPolicy.launch(in: environment)\n"
                             "    func applyDeferred(to model: AppModel) async {\n")
            scene.write_text("        // Toggles take the jade accent too, not the system green.\n")
            with patch.dict(os.environ, APPLE_PLATFORM="ios"), self.assertRaises(ValueError):
                lc.prepare(entry)
            lc.prepare(entry)
            self.assertIn("ManagerUIReceipt()", scene.read_text())
            source = entry.read_text()
            self.assertIn('"42-2"', source)
            bootstrap = source.split('if overrides.instance == "manager-ui" {', 1)[1].split(
                'if overrides.instance == "lc-comparison" {', 1)[0]
            self.assertIn("model.create(Self.launchGuest(launch, on: model))", bootstrap)
            self.assertIn("guard await Self.idle(model) else { return }", bootstrap)
            ui_branch = source.split("if fromUI {", 1)[1].split("} else {", 1)[0]
            self.assertIn('save("waiting-for-ui")', ui_branch)
            for call in ("model.start", "model.setRoot", "model.confirmRoot"):
                self.assertNotIn(call, ui_branch)
