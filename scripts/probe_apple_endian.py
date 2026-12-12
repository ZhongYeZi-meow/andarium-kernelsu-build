#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Capture SDK preprocessor evidence for Mesa's endian detection on Apple."""
from pathlib import Path
import subprocess
import sys

out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)
compiler = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--find", "clang"]).decode().strip()
sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).decode().strip()
base = [compiler, "-target", "arm64-apple-ios26.0", "-isysroot", sdk, "-std=c11", "-x", "c"]
sources = {"endian-first": "#include <endian.h>\n", "stdio-first": "#include <stdio.h>\n#include <endian.h>\n",
           "inttypes-first": "#include <inttypes.h>\n#include <endian.h>\n",
           "unistd-first": "#include <unistd.h>\n#include <endian.h>\n"}
flexes = ["/usr/bin/flex", subprocess.check_output(["brew", "--prefix", "flex"]).decode().strip() + "/bin/flex"]
grammar = out / "probe.l"
grammar.write_text('%{\n#include <endian.h>\n%}\n%option bison-bridge bison-locations reentrant noyywrap\n%%\n. ECHO;\n%%\n')
for i, flex in enumerate(flexes):
    path = out / f"flex-{i}.c"
    subprocess.run([flex, "-o", str(path), str(grammar)], check=True)
    sources[f"flex-{i}"] = path.read_text()
for name, source in sources.items():
    for extension in (False, True):
        command = base + (["-D_DARWIN_C_SOURCE"] if extension else []) + ["-dM", "-E", "-"]
        result = subprocess.run(command, input=source, text=True, capture_output=True)
        suffix = "-darwin" if extension else ""
        (out / (name + suffix + ".txt")).write_text(result.stdout + result.stderr)
        lines = [s for s in result.stdout.splitlines() if "ENDIAN" in s or "BYTE_ORDER" in s or "POSIX" in s or "DARWIN_C_" in s]
        print(name + suffix, "exit", result.returncode, "\n" + "\n".join(lines))
