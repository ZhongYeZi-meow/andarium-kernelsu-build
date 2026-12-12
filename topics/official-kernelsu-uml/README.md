# Official KernelSU on Darwin UML

This topic imports the locked official tiann/KernelSU kernel and UAPI sources
and applies an explicit UML adaptation. The original file hashes, the adapted
file hashes and the changed paths are recorded in the source receipt. The
version is derived from the complete history of the pinned upstream commit.

KernelSU is built into the Android arm64 experimental kernel. Its Manager,
application profiles, SELinux policy and preinit runner remain present. The
x86 userspace slice does not enable it. UML syscall adapters preserve the
six-argument table and run after ptrace and seccomp, without changing syscall
numbers; the compat table is unchanged. Host memory writes use stopped vCPUs
and a bounded single-page replacement that retains read-only or RX protection.

`kernelsu-builtin-probe` runs source replay, native BRK/XOL tests, the first-party
kernel builder and a linked-code/object audit. It is not a boot, Manager
authorization, module execution or signed iOS memory qualification. The separate
`kernelsu-compile-probe` retains the unmodified upstream external-build diagnostic.
