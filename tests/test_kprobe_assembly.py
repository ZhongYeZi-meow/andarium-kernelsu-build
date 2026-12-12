# SPDX-License-Identifier: GPL-2.0-or-later
"""Cross-assemble the native trampoline without needing a macOS SDK."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativeTrampoline(unittest.TestCase):
    def test_macho_labels_are_definitions_bound_to_real_instructions(self):
        clang = shutil.which("clang")
        if not clang:
            self.skipTest("Clang is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "trampoline.o"
            reply = subprocess.run(
                [clang, "--target=arm64-apple-macos11", "-c",
                 "-I" + str(ROOT / "tests/kprobes/include"),
                 str(ROOT / "topics/arm64-uml-kprobes/arch/arm64/um/kprobes-trampoline.S"),
                 "-o", str(output)],
                check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(reply.returncode, 0, reply.stdout + reply.stderr)
            data = output.read_bytes()

        magic, cpu, _, kind, count, commands_size, _, _ = struct.unpack_from("<8I", data)
        self.assertEqual((magic, cpu, kind), (0xfeedfacf, 0x0100000c, 1))
        self.assertLessEqual(32 + commands_size, len(data))
        command = 32
        sections = []
        symtab = None
        for _ in range(count):
            cmd, size = struct.unpack_from("<II", data, command)
            self.assertGreaterEqual(size, 8)
            self.assertLessEqual(command + size, 32 + commands_size)
            if cmd == 2:  # LC_SYMTAB
                self.assertIsNone(symtab)
                symtab = struct.unpack_from("<4I", data, command + 8)
            if cmd == 0x19:  # LC_SEGMENT_64
                section_count = struct.unpack_from("<I", data, command + 64)[0]
                self.assertEqual(size, 72 + 80 * section_count)
                for index in range(section_count):
                    at = command + 72 + 80 * index
                    name, segment, addr, length, offset = struct.unpack_from("<16s16sQQI", data, at)
                    self.assertLessEqual(offset + length, len(data))
                    sections.append((name.rstrip(b"\0"), segment.rstrip(b"\0"), addr, length, offset))
            command += size
        self.assertEqual(command, 32 + commands_size)
        self.assertIsNotNone(symtab)
        symoff, symbols, stroff, strsize = symtab
        self.assertLessEqual(symoff + symbols * 16, len(data))
        self.assertLessEqual(stroff + strsize, len(data))
        strings = data[stroff:stroff + strsize]
        expected = {
            "___kretprobe_trampoline": struct.pack("<I", 0xd42000c0),  # BRK #6
            "_uml_kprobe_sync_core": struct.pack("<II", 0xd5033fdf, 0xd65f03c0),  # ISB; RET
        }
        found = set()
        for index in range(symbols):
            name_at, ntype, section, desc, value = struct.unpack_from("<IBBHQ", data, symoff + 16 * index)
            self.assertLess(name_at, len(strings))
            name = strings[name_at:].split(b"\0", 1)[0].decode()
            if name not in expected:
                continue
            self.assertNotIn(name, found)
            found.add(name)
            self.assertEqual(ntype, 0x0f, name)  # N_SECT | N_EXT, not a declaration.
            self.assertEqual(desc & 0xc0, 0, name)  # Neither a weak reference nor definition.
            self.assertTrue(1 <= section <= len(sections), name)
            section_name, segment, addr, length, offset = sections[section - 1]
            self.assertEqual((segment, section_name), (b"__TEXT", b"__text"))
            delta = value - addr
            self.assertGreaterEqual(delta, 0)
            self.assertLessEqual(delta + len(expected[name]), length)
            self.assertEqual(data[offset + delta:offset + delta + len(expected[name])], expected[name])
        self.assertEqual(found, set(expected))


if __name__ == "__main__":
    unittest.main()
