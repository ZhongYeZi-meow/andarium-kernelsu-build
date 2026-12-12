# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_kernelsu_builtin import initcall_targets


class Image:
    def __init__(self, relocations):
        self.data = bytes(16) + b"".join(struct.pack("<QQq", *r) for r in relocations)
        self.sections = [
            {"kind": 1, "address": 0x1000, "flags": 3, "offset": 0, "size": 16},
            {"kind": 4, "address": 0x2000, "flags": 2, "offset": 16,
             "size": len(self.data) - 16, "entry_size": 24}]

    def bounded(self, offset, size):
        return self.data[offset:offset + size]

    def contents(self, index):
        section = self.sections[index]
        return self.bounded(section["offset"], section["size"])


class Initcall(unittest.TestCase):
    def test_real_relative_relocations_supply_loader_values(self):
        self.assertEqual(initcall_targets(Image([(0x1000, 1027, 0x9000), (0x1008, 1027, 0xa000)]),
                                          0x1000, 0x1010), [0x9000, 0xa000])

    def test_missing_relocation_does_not_invent_target(self):
        self.assertEqual(initcall_targets(Image([]), 0x1000, 0x1010), [0, 0])

    def test_conflicting_unaligned_and_symbol_relocations_are_rejected(self):
        for entries in ([(0x1000, 1027, 3), (0x1000, 1027, 4)],
                        [(0x1004, 1027, 3)], [(0x1000, 257, 3)]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                initcall_targets(Image(entries), 0x1000, 0x1010)
