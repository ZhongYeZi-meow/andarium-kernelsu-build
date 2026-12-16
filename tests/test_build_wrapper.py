# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise shell orchestration with mocks, not a kernel build or execution."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = os.environ.get("CI_TEST_BASH") or shutil.which("bash")


def shell_path(path):
    value = path.resolve().as_posix()
    if os.name == "nt" and len(path.drive) == 2:
        return "/" + value[0].lower() + value[2:]
    return value


@unittest.skipUnless(BASH, "Bash is required for shell orchestration tests")
class BuildWrapper(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="build-wrapper-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.work = self.root / "sources"
        self.kernarium = self.work / "kernarium"
        self.volume = self.root / "volume"
        self.volume.mkdir()
        self.output = self.root / "output"
        self.trace = self.root / "trace.txt"
        self.write("dependencies/prepare.sh", 'printf "deps %s\\n" "$*" >> "$TRACE"\n')
        self.write("dependencies/build-kernel-host-tools.sh", 'echo host >> "$TRACE"\n')
        self.write("kernel/mainline-6.18/scripts/prepare-source.sh", """
IFS= read -r configured < kernel/mainline-6.18/source-location.conf
test "$configured" = "UML_KERNEL_SOURCE_DIR=$KERNEL_VOLUME/linux" || exit 51
case "$configured" in UML_KERNEL_SOURCE_DIR=/*) ;; *) exit 52 ;; esac
printf 'source %s\\n' "$*" >> "$TRACE"
""")
        self.write("kernel/mainline-6.18/build/build-kernel.sh", """
printf 'kernel %s\\n' "$*" >> "$TRACE"
if [ "${FAIL_KERNEL:-0}" = 1 ]; then exit 23; fi
""")
        mock = self.root / "mock-platform.sh"
        mock.write_text("""uname() {
    case "$1" in -s) echo Darwin ;; -m) echo arm64 ;; *) return 2 ;; esac
}
python3() {
    case "$1" in
    */apply_module_topic.py)
        case " $* " in *' --kernelsu '*) echo 'official-topic' >> "$TRACE" ;; esac
        case " $* " in *' --kprobes '*) echo 'topic --kprobes' >> "$TRACE" ;; *) echo topic >> "$TRACE" ;; esac
        if [ "${FAIL_TOPIC:-0}" = 1 ]; then return 24; fi ;;
    */check_module_backend.py)
        case " $* " in *' --kprobes '*) echo 'audit --kprobes' >> "$TRACE" ;; *) echo audit >> "$TRACE" ;; esac
        if [ "${FAIL_AUDIT:-0}" = 1 ]; then return 25; fi ;;
    */check_kprobe_backend.py)
        echo kprobe-audit >> "$TRACE"
        if [ "${FAIL_KPROBE_AUDIT:-0}" = 1 ]; then return 26; fi ;;
    */build_kernelsu.py)
        echo kernelsu >> "$TRACE"
        if [ "${FAIL_KERNELSU:-0}" = 1 ]; then return 27; fi ;;
    */check_kernelsu_builtin.py)
        case " $* " in *' --lkm-probe '*) echo 'lkm-audit' >> "$TRACE" ;; esac
        echo kernelsu-builtin-audit >> "$TRACE"
        if [ "${FAIL_KERNELSU_BUILTIN:-0}" = 1 ]; then return 28; fi ;;
    *) return 99 ;;
    esac
}
""", encoding="utf-8", newline="\n")
        self.env = dict(os.environ, WORK_ROOT=shell_path(self.work),
                        KERNEL_VOLUME=shell_path(self.volume),
                        OUTPUT_ROOT=shell_path(self.output),
                        TRACE=shell_path(self.trace), BASH_ENV=shell_path(mock))

    def write(self, relative, body):
        path = self.kernarium / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/bash\nset -eu\n" + body, encoding="utf-8", newline="\n")

    def run_wrapper(self, profile="module-probe", phase="all"):
        return subprocess.run([BASH, shell_path(ROOT / "scripts/build-darwin.sh"),
                               profile, phase], env=self.env, capture_output=True,
                              text=True, timeout=20, stdin=subprocess.DEVNULL)

    def calls(self):
        return self.trace.read_text(encoding="utf-8").splitlines() if self.trace.exists() else []

    def stage(self):
        return (self.output / "stage.txt").read_text(encoding="utf-8").strip()

    def test_source_location_is_unquoted_and_verified(self):
        result = self.run_wrapper(phase="source")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = self.kernarium / "kernel/mainline-6.18/source-location.conf"
        self.assertEqual(config.read_text(encoding="utf-8"),
                         "UML_KERNEL_SOURCE_DIR=" + shell_path(self.volume) + "/linux\n")
        self.assertEqual(self.calls(), ["source ", "source --verify --no-fetch", "topic"])
        self.assertEqual(self.stage(), "module-relocation-topic")

    def test_host_phase_does_not_replay_or_compile_kernel(self):
        result = self.run_wrapper(phase="host-tools")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["deps --product kernel-host-tools",
                         "deps --archive-manifest dependencies/kernel-host-tools/archives.tsv", "host"])
        self.assertEqual(self.stage(), "host-tools-build")

    def test_module_profile_passes_explicit_probe_flag(self):
        result = self.run_wrapper(phase="kernel")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), 2)
        self.assertIn("--product android --slice arm64", self.calls()[0])
        self.assertTrue(self.calls()[0].endswith("--jobs 3 --module-probe"))
        self.assertEqual(self.calls()[1], "audit")
        self.assertEqual(self.stage(), "compile-complete")

    def test_baseline_does_not_enable_module_probe(self):
        result = self.run_wrapper(profile="baseline", phase="kernel")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--module-probe", self.calls()[0])
        self.assertEqual(len(self.calls()), 1)

    def test_baseline_source_does_not_apply_topic(self):
        result = self.run_wrapper(profile="baseline", phase="source")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["source ", "source --verify --no-fetch"])

    def test_topic_failure_does_not_build_kernel(self):
        self.env["FAIL_TOPIC"] = "1"
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 24, result.stderr)
        self.assertEqual(self.stage(), "module-relocation-topic")
        self.assertFalse(any(call.startswith("kernel ") for call in self.calls()))

    def test_audit_failure_cannot_reach_compile_complete(self):
        self.env["FAIL_AUDIT"] = "1"
        result = self.run_wrapper(phase="kernel")
        self.assertEqual(result.returncode, 25, result.stderr)
        self.assertEqual(self.stage(), "module-relocation-link-audit")

    def test_failed_producer_cannot_reach_compile_complete(self):
        self.env["FAIL_KERNEL"] = "1"
        result = self.run_wrapper(phase="kernel")
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(self.stage(), "android-kernel-build")

    def test_default_all_preserves_phase_order(self):
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line.split()[0] for line in self.calls()],
                         ["deps", "deps", "host", "source", "source", "topic", "kernel", "audit"])
        self.assertEqual(self.stage(), "compile-complete")

    def test_unknown_phase_is_rejected_before_side_effects(self):
        result = self.run_wrapper(phase="invalid")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.output.exists())

    def test_kprobe_profile_selects_topic_and_both_audits(self):
        result = self.run_wrapper(profile="kprobe-probe")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("topic --kprobes", self.calls())
        self.assertTrue(self.calls()[-3].endswith("--jobs 3 --module-probe --kprobe-probe"))
        self.assertEqual(self.calls()[-2:], ["audit --kprobes", "kprobe-audit"])
        self.assertEqual(self.stage(), "compile-complete")

    def test_failed_kprobe_audit_cannot_reach_compile_complete(self):
        self.env["FAIL_KPROBE_AUDIT"] = "1"
        result = self.run_wrapper(profile="kprobe-probe", phase="kernel")
        self.assertEqual(result.returncode, 26, result.stderr)
        self.assertEqual(self.stage(), "kprobe-link-audit")

    def test_kernelsu_phase_does_not_repeat_host_tools_or_source(self):
        result = self.run_wrapper(profile="kernelsu-compile-probe", phase="kernelsu")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["kernelsu"])
        self.assertEqual(self.stage(), "compile-complete")

    def test_kernelsu_failure_is_not_swallowed(self):
        self.env["FAIL_KERNELSU"] = "1"
        result = self.run_wrapper(profile="kernelsu-compile-probe", phase="kernelsu")
        self.assertEqual(result.returncode, 27, result.stderr)
        self.assertEqual(self.stage(), "kernelsu-compile-probe")

    def test_builtin_integration_requires_topic_and_final_audit(self):
        result = self.run_wrapper(profile="kernelsu-builtin-probe")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("official-topic", self.calls())
        kernel_call = next(c for c in self.calls() if c.startswith("kernel "))
        self.assertIn("--kernelsu-builtin-probe", kernel_call)
        self.assertIn("--kprobe-probe", kernel_call)
        self.assertNotIn("--module-probe", kernel_call)
        self.assertNotIn("audit --kprobes", self.calls())
        self.assertEqual(self.calls()[-2:], ["kprobe-audit", "kernelsu-builtin-audit"])
        self.assertEqual(self.calls()[-1], "kernelsu-builtin-audit")
        self.assertEqual(self.stage(), "compile-complete")

    def test_lkm_probe_keeps_builtin_topic_and_requires_all_audits(self):
        result = self.run_wrapper(profile="kernelsu-lkm-probe")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("official-topic", self.calls())
        kernel_call = next(c for c in self.calls() if c.startswith("kernel "))
        self.assertIn("--kernelsu-lkm-probe", kernel_call)
        self.assertIn("--kprobe-probe", kernel_call)
        self.assertNotIn("--module-probe", kernel_call)
        self.assertNotIn("--external-module", kernel_call)
        self.assertEqual(self.calls()[-4:], ["audit --kprobes", "kprobe-audit",
                                             "lkm-audit", "kernelsu-builtin-audit"])

    def test_builtin_audit_failure_is_not_compile_success(self):
        self.env["FAIL_KERNELSU_BUILTIN"] = "1"
        result = self.run_wrapper(profile="kernelsu-builtin-probe", phase="kernel")
        self.assertEqual(result.returncode, 28, result.stderr)
        self.assertEqual(self.stage(), "kernelsu-builtin-link-audit")

    def test_kernelsu_phase_requires_explicit_profile(self):
        for profile in ("baseline", "module-probe", "kprobe-probe"):
            with self.subTest(profile=profile):
                result = self.run_wrapper(profile=profile, phase="kernelsu")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.calls(), [])
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
