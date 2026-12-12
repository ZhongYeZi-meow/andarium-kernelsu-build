#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

: "${WORK_ROOT:?set WORK_ROOT to the prepared sources directory}"
: "${KERNEL_VOLUME:?set KERNEL_VOLUME to a case-sensitive APFS mount}"
: "${OUTPUT_ROOT:?set OUTPUT_ROOT to the diagnostic output directory}"
PROFILE=${1:-module-probe}
case "$PROFILE" in baseline|module-probe) ;; *) echo "unsupported profile: $PROFILE" >&2; exit 2 ;; esac
PHASE=${2:-all}
case "$PHASE" in all|host-tools|source|kernel) ;; *) echo "unsupported phase: $PHASE" >&2; exit 2 ;; esac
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
    # This is the engine's network-enabled dependency entry point. No ad-hoc
    # downloads or source substitutions are performed by the build steps.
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
    if [ "$PROFILE" = module-probe ]; then
        stage module-relocation-topic
        python3 "$SCRIPT_ROOT/apply_module_topic.py" --work "$WORK_ROOT" \
            --source "$KERNEL_VOLUME/linux" --output "$OUTPUT_ROOT"
    fi
fi

if [ "$PHASE" = all ] || [ "$PHASE" = kernel ]; then
    stage android-kernel-build
    arguments=(--product android --slice arm64 --build "$KERNEL_VOLUME/build-android" --jobs 3)
    if [ "$PROFILE" = module-probe ]; then arguments+=(--module-probe); fi
    bash kernel/mainline-6.18/build/build-kernel.sh "${arguments[@]}"

    if [ "$PROFILE" = module-probe ]; then
        stage module-relocation-link-audit
        python3 "$SCRIPT_ROOT/check_module_backend.py" \
            --kernel "$KERNEL_VOLUME/build-android/vmlinux" \
            --output "$OUTPUT_ROOT/module-link-audit.json"
    fi

    stage compile-complete
    printf '%s\n' 'KernelSU port, module execution, runtime framework and IPA are NOT verified.'
fi
