# Experimental Darwin arm64 kprobes

This Linux topic implements native A64 breakpoint handling, bounded instruction
decoding, out-of-line execution, branch simulation and kretprobe trampolines for
the arm64-userspace Darwin UML slice. It is opt-in; the x86-64 userspace slice
does not advertise this capability.

The host memory backend publishes immutable RX instruction slots and atomically
replaces RX text pages under the kernel's text mutex and stopped vCPUs. It never
uses RWX mappings. Registration propagates host permission failures; a failure
to remove an installed breakpoint stops the kernel rather than returning a
dangling probe. Signed iOS text replacement is not qualified by the macOS tests.

The decoder rejects unsupported instructions and exception-table sites. Interior
sites in symbols containing exclusive/ordered accesses are conservatively
rejected; a linear scan cannot prove monitor safety across control-flow edges.
Optimized probes, ftrace probes and guest-user uprobes are not
provided. KernelSU integration and device authorization remain separate tests.

`scripts/apply_module_topic.py --kprobes` commits the payload in the managed Linux
topic and invokes Kernarium's canonical generators for both maintained slices.
`tests/kprobes` builds these actual sources against a small test kernel interface;
its Darwin lane additionally executes real A64 BRKs and the host signal/memory
backend. Neither lane substitutes for booting the finished UML kernel.

## Runtime diagnostics

The backend emits one initialization line and rate-limited diagnostics for
rejected sites, XOL allocation failures, and BRK arm/disarm failures. Site
messages include the resolved symbol (`%pS`) and exact runtime address
(`%px`); they include the relevant reason, opcode/expected replacement, and
errno where applicable. It deliberately does not print on every probe hit, so
observing a probe does not perturb its timing.

The built-in KernelSU UML adapter reports when its syscall table is ready and
when each direct/routed hook is installed or rejected, including syscall number,
table slot, handler symbol/address, and error. The supercall adaptation traces
the driver-FD path only: reboot-kprobe registration, matching install magic,
task-work queue/allocation, fd creation, and writeback to the caller's output
pointer. Thus a kernel log can distinguish “the reboot probe never registered/
The stages are:

- reboot-probe registration or BRK arming failed;
- the install-magic request did not reach the pre-handler;
- deferred task-work allocation/queueing failed;
- fd creation failed; or
- the fd could not be copied back to the caller.

All these messages use kernel `printk` levels (`pr_info`, `pr_err`, or
rate-limited warnings/errors). If an Android bugreport includes its `KERNEL LOG`
section, filter for `KernelSU:` and `UML kprobe:`. A missing marker alone is not
proof of a specific failure unless that report's kernel-log section is present
and covers the corresponding boot/request time.
