#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Check the real upstream host separately from any guest test.
set -euo pipefail

src=$(cd "$1" && pwd)
scripts=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
derived="$RUNNER_TEMP/lc-derived"
device=""
stage=source
finish() {
  local rc=$?
  trap - EXIT
  set +e
  echo "stage=$stage exit=$rc" | tee -a "$out/result.txt"
  if [[ -n "$device" ]]; then
    xcrun simctl io "$device" screenshot "$out/host.png"
    xcrun simctl spawn "$device" log show --last 12m --style compact \
      --predicate 'process == "LiveContainer" OR process == "Andarium" OR eventMessage CONTAINS[c] "com.kdt.livecontainer"' \
      > "$out/host.log" 2>&1
    for dir in "$HOME/Library/Logs/DiagnosticReports" \
       "$HOME/Library/Developer/CoreSimulator/Devices/$device/data/Library/Logs/CrashReporter"; do
      for report in "$dir"/LiveContainer*.ips "$dir"/LiveContainer*.crash "$dir"/Andarium*.ips; do
        if [[ -f "$report" && "$report" -nt "$out/launch.time" ]]; then
          cp "$report" "$out/"
        fi
      done
    done
    if [[ "$rc" != 0 && -s "$out/host.stderr" ]]; then
      tail -n 35 "$out/host.stderr"
    fi
    xcrun simctl shutdown "$device"
    xcrun simctl delete "$device"
  fi
  exit "$rc"
}
trap finish EXIT
cd "$src"
test "$(git rev-parse HEAD)" = "$LC_REVISION"
{
  echo "LiveContainer $LC_REVISION"
  git submodule status --recursive
  uname -m
  xcodebuild -version
  xcrun simctl list runtimes
  echo 'iOS device not tested.'
  if [[ $# -lt 3 ]]; then echo 'Host only. Andarium and Android not run.'; fi
} | tee "$out/result.txt"

if [[ $# -eq 3 ]]; then
  stage=host-comparison-ui
  python3 "$scripts/livecontainer_compare.py" prepare-host "$src" | tee -a "$out/result.txt"
fi
stage=host-build
xcodebuild -project LiveContainer.xcodeproj -scheme LiveContainer \
  -configuration Release -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  -onlyUsePackageVersionsFromResolvedFile -derivedDataPath "$derived" \
  ARCHS=arm64 build 2>&1 | tee "$out/build.log" | \
  grep -E 'error:|BUILD (SUCCEEDED|FAILED)|undefined symbol|^ld:|^clang:|^Resolve Package'

app="$derived/Build/Products/Release-iphonesimulator/LiveContainer.app"
bundle=$(plutil -extract CFBundleIdentifier raw "$app/Info.plist")
test "$(plutil -extract DTPlatformName raw "$app/Info.plist")" = iphonesimulator
echo "bundle=$bundle" | tee -a "$out/result.txt"
codesign -dvv "$app" 2> "$out/host-signing.txt"
codesign -d --entitlements - "$app" > "$out/host-entitlements.plist"
stage=simulator-boot
runtime=com.apple.CoreSimulator.SimRuntime.iOS-27-2
model=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
pads = [d for d in json.load(sys.stdin)["devices"].get(sys.argv[1], [])
        if d["isAvailable"] and d["name"].startswith("iPad")]
if not pads:
    sys.exit("No available iPad for " + sys.argv[1])
print(next((d for d in pads if d["name"] == "iPad (A16)"), pads[0])["deviceTypeIdentifier"])
' "$runtime")
echo "runtime=$runtime model=$model" | tee -a "$out/result.txt"
device=$(xcrun simctl create 'LiveContainer CI' "$model" "$runtime")
xcrun simctl bootstatus "$device" -b
stage=host-install
echo "$stage $(date -u)" | tee -a "$out/result.txt"
xcrun simctl install "$device" "$app"
stage=host-launch
echo "$stage $(date -u)" | tee -a "$out/result.txt"
touch "$out/launch.time" "$out/host.stdout" "$out/host.stderr"
launch=$(xcrun simctl launch --stdout="$out/host.stdout" --stderr="$out/host.stderr" "$device" "$bundle")
echo "$launch" | tee -a "$out/result.txt"
pid=${launch##* }
[[ "$pid" =~ ^[1-9][0-9]*$ ]]
stage=host-liveness
sleep 15
xcrun simctl spawn "$device" launchctl list | grep -Fi "$bundle" > "$out/host-services.txt"
awk -v pid="$pid" -v bundle="$bundle" \
  '$1 == pid && index($0, bundle) { print; found=1 } END { exit !found }' \
  "$out/host-services.txt" | tee -a "$out/result.txt"
stage=host-alive
if [[ $# -eq 3 ]]; then
  stage=container-guest
  xcrun simctl io "$device" screenshot "$out/before-import.png"
  python3 "$scripts/livecontainer_compare.py" hosted "$3" "$out" "$device" "$bundle"
  stage=container-guest-complete
fi
