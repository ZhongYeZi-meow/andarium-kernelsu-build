#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
: "${WORK_ROOT:?}"
: "${OUTPUT_ROOT:?}"
: "${APPLE_PLATFORM:?}"
phase=${1:?select dependencies, runtime, app, or test}
case "$APPLE_PLATFORM" in
    ios) sdk=device; destination='generic/platform=iOS'; platform_id=2 ;;
    ios-simulator) sdk=simulator; destination='generic/platform=iOS Simulator'; platform_id=7 ;;
    *) exit 2 ;;
esac
script_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$OUTPUT_ROOT"
cd "$WORK_ROOT/kernarium"
printf '%s\n' "$phase" > "$OUTPUT_ROOT/apple-stage.txt"
case "$phase" in
dependencies)
    bash dependencies/prepare.sh --product ios-network
    bash dependencies/prepare.sh --product apple-gpu-vulkan-experiment
    if [ "$sdk" = simulator ]; then
        bash dependencies/prepare.sh --archive-manifest dependencies/llvm/archives.tsv
    fi
    bash dependencies/build-ios-network.sh --platform "$APPLE_PLATFORM" --jobs 3
    bash dependencies/build-apple-gpu.sh --platform "$APPLE_PLATFORM" --jobs 3
    ;;
runtime)
    bundle=$(cat "$WORK_ROOT/kernel-bundle-path.txt")
    stock=$(cat "$WORK_ROOT/stock-bundle-path.txt")
    preset="kernarium-ios-$sdk-android"
    stock_sha=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["stock"])' "$OUTPUT_ROOT/kernel-pair.json")
    ksu_sha=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["kernelsu"])' "$OUTPUT_ROOT/kernel-pair.json")
    cmake --preset "$preset" -DANDARIUM_STOCK_BUNDLE="$stock" \
        -DANDARIUM_STOCK_SHA256="$stock_sha" -DANDARIUM_KSU_SHA256="$ksu_sha" \
        -DUML_ANDROID17_KERNEL_ARTIFACT_DIR="$bundle" \
        -DPython3_EXECUTABLE="$(command -v python3)"
    cmake --build --preset "$preset" --parallel 3
    bash Kernarium/scripts/package-ios-frameworks.sh --sdk "$sdk" --runtimes android
    framework=".build/kernarium-xcframeworks/KRuntime_Android_6_18_4K.xcframework/ios-arm64"
    if [ "$sdk" = simulator ]; then framework="$framework-simulator"; fi
    python3 "$script_root/check_apple_carrier.py" \
        --binary "$framework/KRuntime_Android_6_18_4K.framework/KRuntime_Android_6_18_4K" \
        --bundle "$bundle" --stock "$stock" --pair "$OUTPUT_ROOT/kernel-pair.json" --platform "$platform_id" --output "$OUTPUT_ROOT/runtime-audit.json"
    tar -czf "$OUTPUT_ROOT/KernelSU-runtime-$sdk.tar.gz" \
        -C .build/kernarium-xcframeworks KRuntime_Android_6_18_4K.xcframework
    ;;
app)
    bundle=$(cat "$WORK_ROOT/kernel-bundle-path.txt")
    stock=$(cat "$WORK_ROOT/stock-bundle-path.txt")
    derived="$WORK_ROOT/derived-$sdk"
    arguments=(-project Andarium/Andarium.xcodeproj -scheme Andarium -configuration Debug
        -destination "$destination" -derivedDataPath "$derived" -parallelizeTargets -jobs 3
        'EXCLUDED_ARCHS=x86_64'
        "CURRENT_PROJECT_VERSION=$GITHUB_RUN_NUMBER")
    if [ "$sdk" = simulator ]; then
        # Keychain needs the Simulator app's signing entitlements for ADB's key.
        # Xcode's local ad hoc identity requires no developer certificate.
        arguments+=(CODE_SIGNING_ALLOWED=YES CODE_SIGN_IDENTITY=-)
        python3 "$script_root/apple_test_profile.py" prepare --work "$WORK_ROOT" \
            --output "$OUTPUT_ROOT" --profile "${SIMULATOR_PROFILE:-standard}"
        if [ "${LC_COMPARE:-0}" = 1 ]; then
            # Build one self-contained Simulator executable for both cold launches.
            arguments+=(ENABLE_DEBUG_DYLIB=NO)
            cp "$script_root/../tests/apple/ManagerFirstInstallUITests.swift" Andarium/AndariumUITests/
            python3 "$script_root/livecontainer_compare.py" prepare Andarium/Andarium/Live/AppEntry.swift
        fi
        cp "$script_root/../tests/apple/KernelSUGuestTests.swift" Andarium/AndariumTests/
        cp "$script_root/../tests/apple/ManagerBootWait.swift" Andarium/AndariumTests/
        cp "$script_root/../tests/apple/KernelSUFunctionalChecks.swift" Andarium/AndariumTests/
        if [ "${KERNELSU_FUNCTIONAL:-0}" = 1 ]; then
            cp "$WORK_ROOT/ksu-fixtures/ksu-probe" Andarium/AndariumTests/ksu-probe.bin
            cp "$WORK_ROOT/ksu-fixtures/ksu-ci-probe.apk" Andarium/AndariumTests/
        fi
        xcodebuild "${arguments[@]}" build-for-testing
        app="$derived/Build/Products/Debug-iphonesimulator/Andarium.app"
        codesign --verify --deep --strict "$app"
        codesign -d --entitlements - "$app" > "$OUTPUT_ROOT/simulator-entitlements.plist"
        python3 "$script_root/apple_test_profile.py" audit --work "$WORK_ROOT" \
            --output "$OUTPUT_ROOT" --profile "${SIMULATOR_PROFILE:-standard}"
    else
        arguments+=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
        xcodebuild "${arguments[@]}" build
        app="$derived/Build/Products/Debug-iphoneos/Andarium.app"
    fi
    binary="$app/Frameworks/KRuntime_Android_6_18_4K.framework/KRuntime_Android_6_18_4K"
    audit=(--binary "$binary" --app "$app" --bundle "$bundle" --stock "$stock" --pair "$OUTPUT_ROOT/kernel-pair.json" --platform "$platform_id"
        --output "$OUTPUT_ROOT/app-audit.json")
    if [ "$sdk" = device ]; then
        package="$WORK_ROOT/ipa-package"
        mkdir -p "$package/Payload"
        ditto "$app" "$package/Payload/Andarium.app"
        ipa="$OUTPUT_ROOT/Andarium-KernelSU-experimental-unsigned.ipa"
        (cd "$package" && /usr/bin/zip -qry "$ipa" Payload)
        audit+=(--ipa "$ipa")
    fi
    python3 "$script_root/check_apple_carrier.py" "${audit[@]}"
    ;;
test)
    [ "$sdk" = simulator ] || exit 2
    python3 "$script_root/run_apple_tests.py" --work "$WORK_ROOT" --output "$OUTPUT_ROOT"
    ;;
*) exit 2 ;;
esac
printf '%s\n' "$phase passed" >> "$OUTPUT_ROOT/apple-completed.txt"
