# Bounded AArch64 UML module relocation experiment

This topic supplies the real `apply_relocate_add` backend missing from the
pinned Kernarium module experiment. Its kernel C implementation is derived
from Linux's AArch64 relocation semantics and retains GPL-2.0-only licensing.
It does not change the host loader, bridge ABI, executable-memory policy,
SELinux, or either product's release configuration.

The backend supports ABS/PREL data, ADR/ADRP, low-12 ADD/load/store fields,
literal loads, and immediate branches. It checks symbol indices, target
bounds, alignment and checked relocation ranges before each write. It only
relocates unpublished modules. MOVW, GOT/TLS, dynamic relocations, live text
patching and PLT veneers are not implemented and are rejected. A CALL26/JUMP26
target outside the signed 128 MiB branch range fails; the allocator is not
changed to force it into range. `_NC` relocations retain their specified ELF
no-overflow-check semantics, not a general exemption from bounds/alignment.

The source is editable topic input, not a manually authored generated patch.
On case-sensitive APFS, `scripts/apply_module_topic.py` creates a Linux topic
commit, rebases the maintained overlays, and calls Kernarium's canonical
regeneration and fresh-replay verification scripts. The source receipt records
the topic inputs, resulting trees and exported diff. Both arm64 products and
the x86 userspace slice inherit the shared topic; only the Android module-probe
build enables modules in this experiment.

`tests/relocation` compiles this exact C file as a separate translation unit
against small Linux API type/accessor fixtures. The same tests are repeated
against the regenerated Linux file on macOS arm64, with ASan/UBSan. They test
bytes and failures, not just source text. They neither boot a UML kernel nor
execute a module. The kernel is still built solely by Kernarium's Kbuild entry
point.

The post-link gate requires a nonempty, defined guest function and no new
unresolved symbols relative to the previous pinned kernel's import inventory,
excluding its missing `apply_relocate_add`. The reference inventory is a
regression check, not a claim that every host import or module memory mapping
has been validated at runtime. Full module loading, executable memory, cache
publication, unloading and official KernelSU integration remain separate tests.
UML's dynamic linker script localizes internal symbols, so a non-weak local
function in the complete `.symtab` is valid; a dynamic export is not required.
