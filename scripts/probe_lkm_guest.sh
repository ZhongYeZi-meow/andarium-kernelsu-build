#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
test "$(uname -m)" = arm64
sw_vers
xcodebuild -version
xcrun --sdk macosx --show-sdk-version
root="$RUNNER_TEMP/lkm-host"
source_dir="$RUNNER_TEMP/kernarium"
test "$(git -C "$source_dir" rev-parse HEAD)" = "$(python3 -c 'import json; print(json.load(open("sources.lock.json"))["kernarium"]["commit"])')"
# Add the consumer only to the disposable, pinned CI checkout.
cat >> "$source_dir/CMakeLists.txt" <<'CMAKE'

add_executable(lkm_guest_runner "$ENV{GITHUB_WORKSPACE}/tests/lkm_guest/host.cpp")
if("$ENV{PROBE_KIND}" STREQUAL "ksu-gki-abi")
    target_compile_definitions(lkm_guest_runner PRIVATE KSU_GKI_REJECTION)
endif()
target_link_libraries(lkm_guest_runner PRIVATE UML::Emulator UML::BootInitramfs)
target_link_options(lkm_guest_runner PRIVATE "LINKER:-export_dynamic" "LINKER:-force_load,$<TARGET_FILE:uml_emulator>")
CMAKE
cmake -S "$source_dir" -B "$root" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$source_dir/cmake/toolchains/Apple.cmake" \
    -DUML_APPLE_PLATFORM=macos -DUML_BUILD_CLI=OFF -DUML_BUILD_ANDROID17_CLI=OFF \
    -DUML_BUILD_UNIT_TESTS=OFF -DUML_BUILD_INTEGRATION_TESTS=OFF -DUML_BUILD_TOOLING_TESTS=OFF \
    -DUML_BUILD_GPU=OFF -DUML_BUILD_AUDIO=OFF -DUML_BUILD_NETWORK_PROVIDER=OFF \
    -DUML_BUILD_KERNEL_RUNNER=ON
cmake --build "$root" --target lkm_guest_runner --parallel 3
init_mode=-UKSU_GKI_REJECTION
if [[ "${PROBE_KIND:-}" = ksu-gki-abi ]]; then init_mode=-DKSU_GKI_REJECTION; fi
xcrun clang "$init_mode" --target=aarch64-linux-gnu -O2 -Wall -Wextra -Werror -ffreestanding \
    -fno-stack-protector -nostdlib -fno-pie -c tests/lkm_guest/init.c -o "$root/init.o"
"$(brew --prefix lld)/bin/ld.lld" -static -e _start "$root/init.o" -o "$root/init"
file "$root/init"
if [[ "$init_mode" = -DKSU_GKI_REJECTION ]]; then
    python3 scripts/check_ksu_gki_abi.py "$RUNNER_TEMP/lkm-input" "$GKI_ASSET" diagnostics \
        --host "$root/lkm_guest_runner" --init "$root/init"
else
    python3 scripts/run_lkm_guest.py "$RUNNER_TEMP/lkm-input" diagnostics --host "$root/lkm_guest_runner" --init "$root/init"
fi
