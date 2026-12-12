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
