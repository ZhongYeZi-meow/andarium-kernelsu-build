# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the optional ROM source overlay and the resulting target-files contract."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare_sources
from check_rom_locale import check


class LocaleOverlay(unittest.TestCase):
    def test_only_requested_builds_apply_and_record_the_locale_patch(self):
        root = prepare_sources.ROOT
        pins = prepare_sources.load_pins(root / "sources.lock.json")
        overlay = root / "patches/kernarium-rom-zh-CN.patch"
        self.assertEqual([line for line in overlay.read_text().splitlines()
                          if line.startswith("+PRODUCT_LOCALES")], ["+PRODUCT_LOCALES += zh_CN"])
        for apple, locale in ((True, False), (False, True), (True, True)):
            with self.subTest(apple=apple, locale=locale), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                def git(path, *args, **kwargs):
                    if args == ("rev-parse", "HEAD"):
                        return pins[path.name]["commit"]
                with patch.object(prepare_sources, "git", side_effect=git) as run:
                    prepare_sources.prepare(work, apple_build=apple, rom_zh_cn=locale)
                receipt = json.loads((work / "source-receipt.json").read_bytes())
                self.assertEqual("apple_dual_kernel_patch_sha256" in receipt, apple)
                self.assertEqual("rom_locale_patch_sha256" in receipt, locale)
                applied = [call.args[1:] for call in run.call_args_list if call.args[-1] == str(overlay)]
                self.assertEqual(applied, [("apply", "--check", str(overlay)), ("apply", str(overlay))]
                                 if locale else [])
                if locale:
                    self.assertEqual(receipt["rom_locale_patch_sha256"], hashlib.sha256(overlay.read_bytes()).hexdigest())


class TargetFiles(unittest.TestCase):
    system = "SYSTEM/build.prop"
    product = "PRODUCT/etc/build.prop"
    locale = "ro.product.locale=zh-CN\n"
    name = "ro.product.product.name=lineage_andarium\n"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.archive = Path(tmp.name) / "target-files.zip"

    def write(self, entries):
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)

    def test_both_partitions_match_and_evidence_binds_the_archive(self):
        self.write([(self.system, "# ro.product.locale=en-US\n" + self.locale),
                    (self.product, self.name + self.locale)])
        result = check(self.archive)
        self.assertEqual(result["default_locale"], "zh-CN")
        self.assertEqual(result["target_files_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertEqual(result["guest_execution"], "not-run")

    def test_reject_missing_wrong_duplicate_and_conflicting_properties(self):
        for data in ("", "ro.product.locale=zh_CN", "ro.product.locale=en-US", self.locale * 2,
                     self.locale + "ro.product.locale=en-US", "# " + self.locale):
            for path in (self.system, self.product):
                with self.subTest(path=path, data=data):
                    self.write([(self.system, data if path == self.system else self.locale),
                                (self.product, self.name + (data if path == self.product else self.locale))])
                    with self.assertRaisesRegex(ValueError, "ro.product.locale"):
                        check(self.archive)

    def test_reject_missing_duplicate_oversized_files_and_unrelated_product(self):
        system = (self.system, self.locale)
        product = (self.product, self.name + self.locale)
        for entries in ([system], [product], [system, product, product],
                        [system, (self.product, self.name.replace("andarium", "other") + self.locale)],
                        [(self.system, self.locale + "#" * (1 << 20)), product]):
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
                self.write(entries)
            with self.assertRaises(ValueError):
                check(self.archive)
