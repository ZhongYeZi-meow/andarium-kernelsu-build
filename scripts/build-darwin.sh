#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

: "${WORK_ROOT:?set WORK_ROOT to the prepared sources directory}"
: "${KERNEL_VOLUME:?set KERNEL_VOLUME to a case-sensitive APFS mount}"
: "${OUTPUT_ROOT:?set OUTPUT_ROOT to the diagnostic output directory}"
PROFILE=${1:-module-probe}
case "$PROFILE" in baseline|module-probe|kprobe-probe|kernelsu-compile-probe|kernelsu-builtin-probe|kernelsu-lkm-probe) ;; *) echo "unsupported profile: $PROFILE" >&2; exit 2 ;; esac
MODULE_PROBE=0
case "$PROFILE" in module-probe|kprobe-probe|kernelsu-compile-probe|kernelsu-lkm-probe) MODULE_PROBE=1 ;; esac
KPROBES=0
case "$PROFILE" in kprobe-probe|kernelsu-compile-probe|kernelsu-builtin-probe|kernelsu-lkm-probe) KPROBES=1 ;; esac
BUILTIN=0
case "$PROFILE" in kernelsu-builtin-probe|kernelsu-lkm-probe) BUILTIN=1 ;; esac
PHASE=${2:-all}
case "$PHASE" in all|host-tools|source|kernel|kernelsu) ;; *) echo "unsupported phase: $PHASE" >&2; exit 2 ;; esac
if [ "$PHASE" = kernelsu ] && [ "$PROFILE" != kernelsu-compile-probe ]; then
    echo 'The kernelsu phase requires the explicit kernelsu-compile-probe profile.' >&2
    exit 2
fi
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || {
    echo 'The producer needs macOS arm64, not an ordinary Linux UML host.' >&2
    exit 2
}
mkdir -p "$OUTPUT_ROOT"
SCRIPT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
stage() { printf '%s\n' "$1" | tee "$OUTPUT_ROOT/stage.txt"; }
cd "$WORK_ROOT/kernarium"

if [ "$PHASE" = all ] || [ "$PHASE" = host-tools ]; then
    stage host-tools-sources
    if [ "$PROFILE" = kernelsu-lkm-probe ]; then
        # Seed the cache from a mirror while Savannah is intermittent.
        # Keep the canonical origin and let prepare.sh check the manifest pin.
        cache="$WORK_ROOT/kernarium/.build/dependency-cache/git/gawk"
        if [ ! -e "$cache" ]; then
            pin=fbf218a5c15705b108d38a78804f2fe52175e6c7
            git init -q "$cache"
            git -C "$cache" remote add origin https://git.savannah.gnu.org/git/gawk.git
            git -C "$cache" fetch --depth=1 --no-tags https://github.com/GitMirroring/gawk.git "$pin"
            test "$(git -C "$cache" rev-parse FETCH_HEAD)" = "$pin"
            git -C "$cache" update-ref refs/heads/uml-pin "$pin"
        fi
    fi
    bash dependencies/prepare.sh --product kernel-host-tools
    bash dependencies/prepare.sh --archive-manifest dependencies/kernel-host-tools/archives.tsv
    stage host-tools-build
    UML_KERNEL_HOST_TOOLS_JOBS=3 bash dependencies/build-kernel-host-tools.sh
fi

if [ "$PHASE" = all ] || [ "$PHASE" = source ]; then
    stage kernel-source-replay
    # source-location.conf is parsed as data, not sourced as shell code.
    printf 'UML_KERNEL_SOURCE_DIR=%s/linux\n' "$KERNEL_VOLUME" \
        > kernel/mainline-6.18/source-location.conf
    bash kernel/mainline-6.18/scripts/prepare-source.sh
    bash kernel/mainline-6.18/scripts/prepare-source.sh --verify --no-fetch
    if [ "$PROFILE" != baseline ]; then
        stage module-relocation-topic
        arguments=()
        if [ "$KPROBES" = 1 ]; then arguments+=(--kprobes); fi
        if [ "$BUILTIN" = 1 ]; then arguments+=(--kernelsu); fi
        if [ "$PROFILE" = kernelsu-lkm-probe ]; then arguments+=(--probe-rx); fi
        python3 "$SCRIPT_ROOT/apply_module_topic.py" --work "$WORK_ROOT" \
            --source "$KERNEL_VOLUME/linux" --output "$OUTPUT_ROOT" "${arguments[@]}"
    fi
fi

if [ "$PHASE" = all ] || [ "$PHASE" = kernel ]; then
    stage android-kernel-build
    arguments=(--product android --slice arm64 --build "$KERNEL_VOLUME/build-android" --jobs 3)
    if [ "$MODULE_PROBE" = 1 ] && [ "$BUILTIN" = 0 ]; then arguments+=(--module-probe); fi
    if [ "$KPROBES" = 1 ]; then arguments+=(--kprobe-probe); fi
    if [ "$BUILTIN" = 1 ]; then arguments+=("--$PROFILE"); fi
    bash kernel/mainline-6.18/build/build-kernel.sh "${arguments[@]}"

    if [ "$MODULE_PROBE" = 1 ]; then
        stage module-relocation-link-audit
        arguments=()
        if [ "$KPROBES" = 1 ]; then arguments+=(--kprobes); fi
        python3 "$SCRIPT_ROOT/check_module_backend.py" \
            --kernel "$KERNEL_VOLUME/build-android/vmlinux" \
            --output "$OUTPUT_ROOT/module-link-audit.json" "${arguments[@]}"
    fi
    if [ "$KPROBES" = 1 ]; then
        stage kprobe-link-audit
        python3 "$SCRIPT_ROOT/check_kprobe_backend.py" \
            --kernel "$KERNEL_VOLUME/build-android/vmlinux" \
            --config "$KERNEL_VOLUME/build-android/.config" \
            --output "$OUTPUT_ROOT/kprobe-link-audit.json"
    fi
    if [ "$BUILTIN" = 1 ]; then
        stage kernelsu-builtin-link-audit
        arguments=()
        if [ "$MODULE_PROBE" = 1 ]; then arguments+=(--lkm-probe); fi
        python3 "$SCRIPT_ROOT/check_kernelsu_builtin.py" --work "$WORK_ROOT" \
            --volume "$KERNEL_VOLUME" --output "$OUTPUT_ROOT" "${arguments[@]}"
    fi

    if [ "$PROFILE" = kernelsu-compile-probe ]; then
        stage kernel-probe-complete
    else
        stage compile-complete
    fi
    printf '%s\n' 'KernelSU port, module execution, runtime framework and IPA are NOT verified.'
fi

if [ "$PROFILE" = kernelsu-compile-probe ] && { [ "$PHASE" = all ] || [ "$PHASE" = kernelsu ]; }; then
    stage kernelsu-compile-probe
    python3 "$SCRIPT_ROOT/build_kernelsu.py" --work "$WORK_ROOT" \
        --volume "$KERNEL_VOLUME" --output "$OUTPUT_ROOT"
    stage compile-complete
    printf '%s\n' 'Official KernelSU compile probe only; hooks, boot and authorization are NOT runtime verified.'
fi
