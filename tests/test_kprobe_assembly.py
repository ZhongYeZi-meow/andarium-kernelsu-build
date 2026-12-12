# SPDX-License-Identifier: GPL-2.0-or-later
"""Cross-assemble the native trampoline without needing a macOS SDK."""
from pathlib import Path
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativeTrampoline(unittest.TestCase):
    def test_elf_trampoline_with_pinned_linux_linkage_headers(self):
        clang = shutil.which("clang")
        if not clang:
            self.skipTest("Clang is unavailable")
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            from check_module_backend import Elf
        finally:
            sys.path.pop(0)
        fixture = json.loads((ROOT / "tests/fixtures/kprobe-linkage-context.json").read_text())
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for name, meta in fixture["inputs"].items():
                data = meta["text"].encode()
                self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"])
                self.assertEqual(hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(), meta["blob"])
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            port = ROOT / "topics/arm64-uml-kprobes/arch/arm64/um"
            output = source / "trampoline.o"
            # This is the real Linux linkage include graph, with the UML
            # subarchitecture before native arm64 just as Kbuild orders them.
            reply = subprocess.run(
                [clang, "--target=aarch64-linux-gnu", "-c", "-nostdinc",
                 "-D__ASSEMBLY__", "-D__KERNEL__", "-DCONFIG_UML_ARM64=1",
                 "-DCONFIG_64BIT=1", "-DCONFIG_FUNCTION_ALIGNMENT=0",
                 "-I" + str(source / "include"), "-I" + str(port),
                 "-I" + str(source / "arch/arm64/include"),
                 str(port / "kprobes-trampoline.S"), "-o", str(output)],
                check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(reply.returncode, 0, reply.stdout + reply.stderr)
            elf = Elf(output.read_bytes(), expected_type=1)
        for name, kind, words in (("__kretprobe_trampoline", 0, (0xd42000c0,)),
                                 ("uml_kprobe_sync_core", 2, (0xd5033fdf, 0xd65f03c0))):
            matches = [s for s in elf.symbols() if s["name"] == name]
            self.assertEqual(len(matches), 1)
            symbol = matches[0]
            self.assertEqual((symbol["binding"], symbol["type"], symbol["size"]), (1, kind, 4 * len(words)))
            section = elf.sections[symbol["section_index"]]
            self.assertEqual(section["name"], ".kprobes.text")
            self.assertEqual(section["flags"] & 6, 6)
            offset = symbol["value"] - section["address"]
            self.assertGreaterEqual(offset, 0)
            self.assertLessEqual(offset + symbol["size"], section["size"])
            self.assertEqual(elf.contents(symbol["section_index"])[offset:offset + symbol["size"]],
                             struct.pack("<" + "I" * len(words), *words))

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
