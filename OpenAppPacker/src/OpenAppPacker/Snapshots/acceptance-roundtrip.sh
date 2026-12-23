#!/usr/bin/env bash
# Proves the snapshot round trip from the command line, end to end:
#   before snapshot -> create markers -> after snapshot -> diff -> project -> pack.
#
# The capture scope is narrowed to one folder and one key so the expected diff is
# exactly the two markers. Run it from Git Bash:
#   bash Snapshots/acceptance-roundtrip.sh [work-dir]
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
GUI="$ROOT/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
CLI="$ROOT/OpenAppPackerCLI/bin/Release/net48/OpenAppPackerCLI.exe"
WORK="${1:-${TMPDIR:-/tmp}/oapsnap-acceptance}"

FILES="$WORK/files"
BEFORE="$WORK/before.oasnap"
AFTER="$WORK/after.oasnap"
PROJECT="$WORK/from-snapshots.oaproj"
PACKED="$WORK/packed.exe"

rm -rf "$WORK"
mkdir -p "$FILES/ProbeApp"
reg delete "HKCU\\Software\\OAPSnapshotAcceptance" /f >/dev/null 2>&1
reg add "HKCU\\Software\\OAPSnapshotAcceptance" /f >/dev/null

echo "== before =="
"$GUI" --snapshot "$BEFORE" \
  --scope "path:$FILES,key:HKEY_CURRENT_USER\\Software\\OAPSnapshotAcceptance" \
  --log "$WORK/before.log" || exit 1

# The installer would do this.
mkdir -p "$FILES/ProbeApp/sub"
printf 'marker payload 12345' > "$FILES/ProbeApp/sub/marker.dat"
printf 'readme' > "$FILES/ProbeApp/readme.txt"
reg add "HKCU\\Software\\OAPSnapshotAcceptance" /v Marker /t REG_SZ /d "probe-value" /f >/dev/null
reg add "HKCU\\Software\\OAPSnapshotAcceptance" /v Number /t REG_DWORD /d 4242 /f >/dev/null
reg add "HKCU\\Software\\OAPSnapshotAcceptance\\Child" /v Bin /t REG_BINARY /d 0102030405 /f >/dev/null

echo "== after =="
"$GUI" --snapshot "$AFTER" \
  --scope "path:$FILES,key:HKEY_CURRENT_USER\\Software\\OAPSnapshotAcceptance" \
  --log "$WORK/after.log" || exit 1

echo "== diff =="
"$GUI" --snapshot-diff "$BEFORE" "$AFTER" --output "$PROJECT" \
  --input "$CLI" --log "$WORK/diff.log" || exit 1

echo "== assertions =="
fail=0
check() { if grep -qF "$1" "$PROJECT"; then echo "  ok: $1"; else echo "  MISSING: $1"; fail=1; fi; }
check "marker.dat"
check "readme.txt"
check 'name="Marker" kind="String" type="Embedded" data="probe-value"'
check 'name="Number" kind="DWord" type="Embedded" data="4242"'
check 'name="Bin" kind="Binary" type="Embedded" data="0102030405"'
check 'name="Child"'

files=$(grep -c 'directory="false"' "$PROJECT")
echo "  file nodes: $files (expected 2)"
[ "$files" = "2" ] || fail=1

echo "== pack =="
"$CLI" pack "$PROJECT" -o "$PACKED" || exit 1
[ -f "$PACKED" ] || fail=1

echo
if [ "$fail" = "0" ]; then echo "ROUND TRIP PASS"; else echo "ROUND TRIP FAIL"; fi
exit "$fail"
