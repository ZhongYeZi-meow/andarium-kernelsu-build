# SPDX-License-Identifier: GPL-2.0-or-later
"""The stock and KernelSU bundles carry the same verified host/kernel ABI."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import dual_kernel


class KernelPair(unittest.TestCase):
    abi = {"version": 30, "fingerprint": "0xaa85df28ff16d6b5"}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stock, self.ksu = self.root / "stock", self.root / "ksu"
        self.stock_identity = self.bundle(self.stock, self.abi, False)
        self.ksu_identity = self.bundle(self.ksu, self.abi, True)
        (self.root / "apple-assets.lock.json").write_text(json.dumps({"stock_kernel": self.stock_identity}))

    @staticmethod
    def bundle(folder, abi, enabled):
        kernel = folder / "kernel"
        kernel.mkdir(parents=True)
        image = b"stock kernel" if not enabled else b"KernelSU kernel"
        config = ("CONFIG_SECURITY_SELINUX=y\n# CONFIG_MODULES is not set\n"
                  + ("CONFIG_KSU=y\n" if enabled else "# CONFIG_KSU is not set\n")).encode()
        (kernel / "vmlinux").write_bytes(image)
        (kernel / "config").write_bytes(config)
        (folder / "kernel-artifact.json").write_text(json.dumps({
            "abi": abi, "family": "android-6.18", "slice": "arm64", "page_size": 4096,
        }))
        return {"kernel_sha256": hashlib.sha256(image).hexdigest(),
                "config_sha256": hashlib.sha256(config).hexdigest()}

    def check(self):
        with patch.object(dual_kernel, "ROOT", self.root):
            return dual_kernel.check_kernel_pair(self.stock, self.ksu, self.ksu_identity)

    def test_stock_and_kernelsu_use_the_shared_source_abi(self):
        self.assertEqual(self.check(), {"stock": self.stock_identity["kernel_sha256"],
                                        "kernelsu": self.ksu_identity["kernel_sha256"]})

    def test_different_kernel_abi_is_rejected(self):
        manifest = json.loads((self.ksu / "kernel-artifact.json").read_text())
        manifest["abi"] = {"version": 31, "fingerprint": "0xbb85df28ff16d6b5"}
        (self.ksu / "kernel-artifact.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "ABI identities differ: kernelsu"):
            self.check()

    def test_malformed_kernel_abi_is_rejected(self):
        for abi in ({"version": True, "fingerprint": "0xaa85df28ff16d6b5"},
                    {"version": 30, "fingerprint": "not-a-fingerprint"}):
            with self.subTest(abi=abi):
                manifest = json.loads((self.stock / "kernel-artifact.json").read_text())
                manifest["abi"] = abi
                (self.stock / "kernel-artifact.json").write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, "incompatible kernel: stock"):
                    self.check()


if __name__ == "__main__":
    unittest.main()
