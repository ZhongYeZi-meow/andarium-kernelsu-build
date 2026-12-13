#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
: "${ANDROID_HOME:?}"
: "${JAVA_HOME:?}"
: "${KSU_FIXTURES_OUTPUT:?}"
: "${KSU_SOURCE_ROOT:?}"
script_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$script_root")
build="$KSU_FIXTURES_OUTPUT/build"
mkdir -p "$build/classes" "$build/dex"
tools="$ANDROID_HOME/build-tools/35.0.0"
android_jar="$ANDROID_HOME/platforms/android-35/android.jar"
ndk=${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-}}
test -n "$ndk"
clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang++"
"$clang" -std=c++20 -Wall -Wextra -Werror -static-libstdc++ -I "$KSU_SOURCE_ROOT" \
    "$root/tests/android/ksu_probe.cpp" -o "$KSU_FIXTURES_OUTPUT/ksu-probe"
"$JAVA_HOME/bin/javac" --release 8 -classpath "$android_jar" -d "$build/classes" "$root/tests/android/MainActivity.java"
"$tools/d8" --min-api 26 --lib "$android_jar" --output "$build/dex" "$build/classes/org/example/kernelsu/ciprobe/MainActivity.class"
"$tools/aapt2" link -o "$build/probe.apk" -I "$android_jar" --manifest "$root/tests/android/AndroidManifest.xml"
(cd "$build/dex" && zip -q "$build/probe.apk" classes.dex)
"$tools/zipalign" -f 4 "$build/probe.apk" "$build/aligned.apk"
"$JAVA_HOME/bin/keytool" -genkeypair -keystore "$build/fixture.p12" -storepass fixturepass -keypass fixturepass \
    -alias fixture -keyalg RSA -keysize 2048 -validity 7 -dname 'CN=Local CI fixture' -noprompt
"$tools/apksigner" sign --ks "$build/fixture.p12" --ks-pass pass:fixturepass \
    --out "$KSU_FIXTURES_OUTPUT/ksu-ci-probe.apk" "$build/aligned.apk"
"$tools/apksigner" verify --verbose "$KSU_FIXTURES_OUTPUT/ksu-ci-probe.apk"
"$tools/apksigner" verify --verbose --print-certs "$KSU_FIXTURES_OUTPUT/KernelSU_v3.3.2_32767-release.apk" \
    > "$KSU_FIXTURES_OUTPUT/manager-signature.txt"
python3 "$script_root/prepare_ksu_fixtures.py" verify --output "$KSU_FIXTURES_OUTPUT"
