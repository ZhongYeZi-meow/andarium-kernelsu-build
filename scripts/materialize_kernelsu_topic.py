#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Import pinned official KernelSU and adapt its arm64 kernel boundary to UML."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

from materialize_kprobe_topic import replace_once

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = ROOT / "topics/official-kernelsu-uml"
DEST = "drivers/kernelsu"


def git(source: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(source), *args], check=True,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=120).stdout


def inputs() -> dict:
    paths = [ROOT / "scripts/materialize_kernelsu_topic.py", ROOT / "scripts/apply_module_topic.py"]
    paths.extend(sorted(PAYLOAD.rglob("*")))
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in paths if p.is_file()}


def official_files(source: Path, pin: str) -> dict[str, bytes]:
    if git(source, "rev-parse", "HEAD").decode().strip() != pin or git(source, "status", "--porcelain"):
        raise ValueError("official KernelSU source must be clean at the pinned commit")
    result = {}
    for record in git(source, "ls-tree", "-rz", pin, "kernel", "uapi").split(b"\0"):
        if not record:
            continue
        meta, raw_name = record.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        name = raw_name.decode()
        if name == "kernel/include/uapi":
            if mode != "120000" or git(source, "show", pin + ":" + name) != b"../../uapi":
                raise ValueError("unreviewed official UAPI link")
            continue
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError("unreviewed upstream object: " + name)
        data = git(source, "show", pin + ":" + name)
        if hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != oid:
            raise ValueError("upstream blob mismatch: " + name)
        relative = name.removeprefix("kernel/") if name.startswith("kernel/") else "include/" + name
        result[relative] = data
    return result


def adapt(original: dict[str, bytes], version: int) -> dict[str, bytes]:
    result = {name: data.decode() for name, data in original.items()}

    def edit(name: str, before: str, after: str) -> None:
        result[name] = replace_once(result[name], before, after, name)

    edit("Kbuild", "ifeq ($(CONFIG_ARM64),y)\n", "ifeq ($(CONFIG_UML),y)\n"
         "kernelsu-objs += hook/uml/patch_memory.o hook/uml/syscall_hook.o\n"
         "else ifeq ($(CONFIG_ARM64),y)\n")
    start = result["Kbuild"].index('MDIR := ')
    end = result["Kbuild"].index('KSU_NEW_DCACHE_FLUSH := ')
    # The imported source has no separate .git. Derive the upstream version
    # from its complete pinned history in the generator, never the Linux tree.
    result["Kbuild"] = result["Kbuild"][:start] + (
        "include $(KSU_KERNEL_DIR)/upstream-version.mk\n"
        "ccflags-y += -DKSU_VERSION=$(KSU_VERSION)\n\n") + result["Kbuild"][end:]
    result["upstream-version.mk"] = ("# SPDX-License-Identifier: GPL-2.0-or-later\n"
                                    "# Derived from the complete pinned official history.\n"
                                    f"KSU_VERSION := {version}\n")
    edit("Kconfig", '\tdepends on KPROBES && EXT4_FS\n',
         '\tdepends on KPROBES && EXT4_FS\n'
         '\tdepends on !UML || (UML_ARM64 && !UML_X86_64_USERSPACE_ONLY)\n')
    edit("Kconfig", '\tdefault y\n', '\tdefault n if UML\n\tdefault y\n')
    edit("include/arch.h", '#if defined(__aarch64__)\n', '''#if defined(CONFIG_UML)
#include <asm/ptrace.h>
#define __PT_PARM1_REG regs.gp[HOST_X0]
#define __PT_SYSCALL_PARM1_REG regs.gp[HOST_X0]
#define __PT_PARM2_REG regs.gp[HOST_X0 + 1]
#define __PT_PARM3_REG regs.gp[HOST_X0 + 2]
#define __PT_SYSCALL_PARM4_REG regs.gp[HOST_X0 + 3]
#define __PT_CCALL_PARM4_REG regs.gp[HOST_X0 + 3]
#define __PT_PARM5_REG regs.gp[HOST_X0 + 4]
#define __PT_PARM6_REG regs.gp[HOST_X0 + 5]
#define __PT_RET_REG regs.gp[HOST_LR]
#define __PT_FP_REG regs.gp[HOST_FP]
#define __PT_RC_REG regs.gp[HOST_X0]
#define __PT_SP_REG regs.gp[HOST_SP]
#define __PT_IP_REG regs.gp[HOST_IP]
#define __PT_ORIG_SYSCALL_REG regs.gp[HOST_X0 + 8]
#define REBOOT_SYMBOL "sys_reboot"
#define SYS_READ_SYMBOL "sys_read"
#define SYS_EXECVE_SYMBOL "sys_execve"
#define SYS_FSTAT_SYMBOL "sys_newfstat"
#elif defined(__aarch64__)
''')
    for name in ("FP", "SP", "IP", "ORIG_SYSCALL"):
        macro = f"#define PT_REGS_{name}(x) (__PT_REGS_CAST(x)->__PT_{name if name != 'ORIG_SYSCALL' else 'ORIG_SYSCALL'}_REG)\n"
        edit("include/arch.h", macro, f"#ifndef PT_REGS_{name}\n" + macro + "#endif\n")
    edit("include/arch.h", "#define PT_REAL_REGS(regs) ((struct pt_regs *)PT_REGS_PARM1(regs))\n",
         "#ifdef CONFIG_UML\n#define PT_REAL_REGS(regs) (regs)\n#else\n"
         "#define PT_REAL_REGS(regs) ((struct pt_regs *)PT_REGS_PARM1(regs))\n#endif\n")
    edit("hook/syscall_hook.h", "#if defined(__x86_64__)\n", "#if defined(CONFIG_UML)\n"
         "typedef long (*syscall_fn_t)(const struct pt_regs *);\n"
         "long ksu_uml_syscall(unsigned int nr, unsigned long a, unsigned long b, unsigned long c,\n"
         "                     unsigned long d, unsigned long e, unsigned long f);\n"
         "#elif defined(__x86_64__)\n")
    edit("hook/patch_memory.h", "#ifdef __aarch64__\n", "#if defined(CONFIG_UML)\n"
         "#include <asm/ptrace.h>\n#elif defined(__aarch64__)\n")
    edit("hook/syscall_hook_manager.c", "#elif defined(__aarch64__)\n        PT_REGS_ORIG_SYSCALL(current_regs) = id;",
         "#elif defined(CONFIG_UML)\n        /* UML dispatches after seccomp through its six-argument table. */\n"
         "        (void)current_regs;\n#elif defined(__aarch64__)\n        PT_REGS_ORIG_SYSCALL(current_regs) = id;")
    for action in ("set", "clear"):
        before = f"#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)\n    {action}_task_syscall_work(t, SYSCALL_TRACEPOINT);"
        edit("hook/tp_marker.h", before,
             f"#if defined(CONFIG_UML)\n    {action}_tsk_thread_flag(t, TIF_SYSCALL_TRACEPOINT);\n#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)\n    {action}_task_syscall_work(t, SYSCALL_TRACEPOINT);")
    before = "#define __ksyscall(name, a, b, c, d, e, f)"
    start = result["include/util.h"].index(before)
    end = result["include/util.h"].index("// https://elixir.bootlin.com/musl", start)
    native = result["include/util.h"][start:end]
    result["include/util.h"] = result["include/util.h"][:start] + '''#ifdef CONFIG_UML
#include "hook/syscall_hook.h"
#define __ksyscall(name, a, b, c, d, e, f) \\
    ksu_uml_syscall(__NR_##name, (unsigned long)(a), (unsigned long)(b), \\
                    (unsigned long)(c), (unsigned long)(d), (unsigned long)(e), (unsigned long)(f))
#else
''' + native + "#endif\n\n" + result["include/util.h"][end:]
    # Built-in Darwin UML can use the regular syscall context. Keep the
    # official normal (non-su) fd, ioctl permissions, and CLOEXEC semantics.
    # No runtime change to executable memory is needed for this handoff.
    driver = "supercall/supercall.c"
    if hashlib.sha256(original[driver]).hexdigest() != (
            "5f2ae1acc6c050838b130fd108dd8ad20150b5fee04246ae7367e14b9e6ff108"):
        raise ValueError("unreviewed upstream driver fd implementation")
    edit(driver, "#include <linux/kprobes.h>\n", "#include <linux/compat.h>\n")
    edit(driver, "#include <linux/task_work.h>\n", "")
    edit(driver, "struct ksu_install_fd_tw {\n    struct callback_head cb;\n    int __user *outp;\n};\n\n", "")
    edit("supercall/supercall.c",
         '    if (!context)\n        return -ENOMEM;\n',
         '    if (!context) {\n'
         '        pr_err("driver-fd context allocation failed pid=%d: %d\\n",\n'
         '               current->pid, -ENOMEM);\n'
         '        return -ENOMEM;\n'
         '    }\n')
    edit("supercall/supercall.c",
         '        pr_err("ksu_install_fd: failed to get unused fd\\n");\n',
         '        pr_err("get_unused_fd_flags failed pid=%d flags=%x: %d\\n",\n'
         '               current->pid, fd_flags, fd);\n')
    edit("supercall/supercall.c",
         '        pr_err("ksu_install_fd: failed to create anon inode file\\n");\n',
         '        pr_err("anon_inode_getfile failed pid=%d name=%s: %ld\\n",\n'
         '               current->pid, name, PTR_ERR(filp));\n')
    for event in (r'"ksu fd released\n"', r'"ksu fd installed: %d for pid %d\n"'):
        edit(driver, f"pr_info({event}", f"pr_debug({event}")
    # The hash above binds the entire replaced callback/registration tail.
    result[driver] = result[driver][:result[driver].index("static void ksu_install_fd_tw_func(")] + r'''/* Called only by the built-in UML guest after normal syscall entry checks.
 * This delivers a control fd only. The official ioctl dispatcher checks
 * permissions separately for every operation.
 */
static bool uml_fd_ready;

void ksu_uml_driver_fd(int magic1, int magic2, unsigned int cmd, void __user *arg);

void ksu_uml_driver_fd(int magic1, int magic2, unsigned int cmd, void __user *arg)
{
    int fd;
    unsigned long uncopied;

    if (magic1 != KSU_INSTALL_MAGIC1 || magic2 != KSU_INSTALL_MAGIC2 || cmd != 0 ||
        in_compat_syscall() || !READ_ONCE(uml_fd_ready))
        return;

    if (!access_ok(arg, sizeof(fd)) || !arg) {
        pr_err_ratelimited("driver-fd invalid output pid=%d\n", current->pid);
        return;
    }

    pr_debug_ratelimited("driver-fd UML builtin request pid=%d\n", current->pid);
    fd = ksu_install_fd();
    uncopied = copy_to_user(arg, &fd, sizeof(fd));
    if (uncopied) {
        if (fd >= 0)
            ksu_close_fd(fd);
        pr_err_ratelimited("driver-fd copy_to_user failed pid=%d uncopied=%lu\n",
                           current->pid, uncopied);
        return;
    }
    pr_debug_ratelimited("driver-fd UML builtin reply pid=%d fd=%d\n", current->pid, fd);
}

void __init ksu_supercalls_init(void)
{
    ksu_supercall_dump_commands();
    WRITE_ONCE(uml_fd_ready, true);
    pr_info("driver-fd UML builtin ready\n");
}

void __exit ksu_supercalls_exit(void)
{
    WRITE_ONCE(uml_fd_ready, false);
    ksu_supercall_cleanup_state();
}
'''
    # UML's shared include directory also owns arch.h. Qualify the KernelSU
    # header so upstream include spelling cannot select the unrelated one.
    for name in result:
        if name.endswith((".c", ".h")) and not name.startswith("preinit/runner/nolibc/"):
            result[name] = result[name].replace('#include "arch.h"', '#include "include/arch.h"')
    # The canonical Linux topic exporter rejects these upstream trailing
    # spaces. Record the byte changes in the same adaptation inventory.
    for name in ("build-all-x64.sh", "supercall/dispatch.c"):
        if name in result:
            result[name] = "\n".join(line.rstrip(" \t") for line in result[name].split("\n"))
    for path in sorted((PAYLOAD / "kernel").rglob("*")):
        if path.is_file():
            name = path.relative_to(PAYLOAD / "kernel").as_posix()
            if name in result:
                raise ValueError("payload overwrites official source: " + name)
            result[name] = path.read_text()
    return {name: text.encode() for name, text in result.items()}


def integrate_reboot(source: str) -> str:
    """Preserve Linux reboot checks and return values for all calls."""
    name = "kernel/reboot.c"
    anchor = "#include <linux/uaccess.h>\n"
    proto = ("#if defined(CONFIG_UML_ARM64) && defined(CONFIG_KSU)\n"
             "void ksu_uml_driver_fd(int magic1, int magic2, unsigned int cmd, void __user *arg);\n"
             "#endif\n")
    if "ksu_uml_driver_fd" in source:
        raise ValueError("duplicate UML driver fd integration")
    source = replace_once(source, anchor, anchor + "\n" + proto, name)
    check = "\t/* We only trust the superuser with rebooting the system. */\n"
    call = ("#if defined(CONFIG_UML_ARM64) && defined(CONFIG_KSU)\n"
            "\tksu_uml_driver_fd(magic1, magic2, cmd, arg);\n"
            "#endif\n\n")
    return replace_once(source, check, call + check, name)


def materialize(source: Path, official: Path, pin: str, version: int) -> dict:
    original = official_files(official, pin)
    modified = adapt(original, version)
    target = source / DEST
    if target.exists() or target.is_symlink():
        raise ValueError("refusing to replace an existing KernelSU tree")
    contexts = {}
    for name in ("drivers/Kconfig", "drivers/Makefile", "arch/um/os-Darwin/Makefile", "kernel/reboot.c"):
        path = source / name
        if not path.is_file() or path.is_symlink():
            raise ValueError("invalid Linux input: " + name)
        contexts[name] = path.read_text()
    contexts["drivers/Kconfig"] = replace_once(contexts["drivers/Kconfig"], "\nendmenu\n",
        '\nsource "drivers/kernelsu/Kconfig"\n\nendmenu\n', "drivers/Kconfig")
    contexts["drivers/Makefile"] += "\nobj-$(CONFIG_KSU) += kernelsu/\n"
    contexts["arch/um/os-Darwin/Makefile"] = replace_once(contexts["arch/um/os-Darwin/Makefile"],
        "USER_OBJS += kprobes.o\n", "USER_OBJS += kprobes.o ksu.o\nobj-$(CONFIG_KSU) += ksu.o\n",
        "arch/um/os-Darwin/Makefile")
    contexts["kernel/reboot.c"] = integrate_reboot(contexts["kernel/reboot.c"])
    host = source / "arch/um/os-Darwin/ksu.c"
    if host.exists() or host.is_symlink():
        raise ValueError("refusing to overwrite host source")
    for name, data in modified.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for name, content in contexts.items():
        (source / name).write_text(content, encoding="utf-8", newline="\n")
    host.write_bytes((PAYLOAD / "arch/um/os-Darwin/ksu.c").read_bytes())
    changed = sorted(name for name in set(original) | set(modified) if original.get(name) != modified.get(name))
    return {"repository": "https://github.com/tiann/KernelSU.git", "commit": pin,
            "upstream_version": version, "integration": "builtin-with-reviewed-UML-adaptation",
            "upstream_files_sha256": {n: hashlib.sha256(d).hexdigest() for n, d in original.items()},
            "integrated_files_sha256": {n: hashlib.sha256(d).hexdigest() for n, d in modified.items()},
            "reboot_sha256": hashlib.sha256(contexts["kernel/reboot.c"].encode()).hexdigest(),
            "changed_paths": changed, "runtime_execution": "not-run"}
