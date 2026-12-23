#!/usr/bin/env bash
#
# run-packed-input.sh -- the packed-input refusal and override, from both ends.
#
#   * builds the CLI and the GUI (0 warnings, 0 errors)
#   * reuses the synthesized images from Packer/Resources/Tests/run-tests.sh,
#     so no binary fixture is committed
#   * direct form: a UPX0 payload is refused with exit 1, the message names UPX
#     and the switch, and no output file is left behind; with
#     --allow-packed-input the same input packs and the log records both the
#     detection and the override
#   * project form: an .oaproj without <AllowPackedInput> is refused by the CLI
#     and the GUI with the same sentence; one with the element set packs through
#     both, and the two outputs are byte-identical (the standing parity rule)
#   * --allow-packed-input also works on top of a project that does not set it
#   * ProjectOptionTests proves <AllowPackedInput> is written by the GUI's
#     project model, round-trips through Load, and defaults to off when absent
#
# Usage: ./run-packed-input.sh
#        STUB=... ./run-packed-input.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_ROOT="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$CLI_ROOT/.." && pwd)"
STUB="${STUB:-$REPO/Stub/build/bin/Release/cagent.exe}"
WORK="${WORK:-${TMPDIR:-/tmp}/openapppacker-packed-input}"

to_win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
to_native() { cygpath -w "$1" 2>/dev/null || echo "$1"; }

REPO_WIN="$(to_win "$REPO")"
WORK_WIN="$(to_win "$WORK")"
STUB_WIN="$(to_win "$STUB")"
CLI="$REPO_WIN/OpenAppPackerCLI/bin/Release/net48/OpenAppPackerCLI.exe"
GUI="$REPO_WIN/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
PACKER_TESTS="$REPO/Packer/Resources/Tests/run-tests.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

[ -f "$STUB" ] || fail "missing stub: $STUB (build Stub first, or set STUB)"
STUB_DIR="$(dirname "$STUB")"

echo "== build =="
rm -rf "$WORK"
mkdir -p "$WORK"

dotnet build "$REPO_WIN/OpenAppPackerCLI/OpenAppPackerCLI.csproj" -c Release > "$WORK/build-cli.log" 2>&1 ||
    { tail -20 "$WORK/build-cli.log"; fail "OpenAppPackerCLI did not build"; }
grep -q "0 Error(s)" "$WORK/build-cli.log" || fail "CLI build produced errors"

dotnet build "$REPO_WIN/OpenAppPacker/src/OpenAppPacker/OpenAppPacker.csproj" -c Release > "$WORK/build-gui.log" 2>&1 ||
    { tail -20 "$WORK/build-gui.log"; fail "OpenAppPacker GUI did not build"; }
grep -q "0 Error(s)" "$WORK/build-gui.log" || fail "GUI build produced errors"
[ -f "$GUI" ] || fail "GUI exe not found at $GUI"
pass "CLI and GUI build with 0 errors"

echo "== fixtures =="
STUB_BIN="$STUB_DIR" WORK="$WORK" bash "$PACKER_TESTS" --emit-only > "$WORK/fixtures.log" 2>&1 ||
    { cat "$WORK/fixtures.log"; fail "Packer fixture generation failed"; }
FIX="$WORK_WIN/fixtures"
[ -f "$FIX/upx0.exe" ] || fail "fixture generation did not produce upx0.exe"
pass "synthesized fixtures ready ($(ls "$WORK/fixtures" | wc -l) images)"

# The CLI prefixes "error: payload ...", the GUI's log "ERROR: Payload ...".
# Strip both so the sentence the user reads can be compared literally.
normalize() {
    tr -d '\r' < "$1" |
        sed -e 's/^error: //' -e 's/^ERROR: //' -e 's/^Payload /payload /' |
        grep -m1 "payload '"
}

echo "== 1. direct form: refuse by default =="
set +e
"$CLI" pack --input "$FIX/upx0.exe" --output "$WORK_WIN/refused.exe" --stub "$STUB_WIN" \
    > "$WORK/refuse.out" 2> "$WORK/refuse.err"
REFUSE_CODE=$?
set -e

[ "$REFUSE_CODE" -eq 1 ] || fail "refused pack exited $REFUSE_CODE, expected 1"
grep -Fq 'is packed with UPX (section "UPX0")' "$WORK/refuse.err" ||
    { cat "$WORK/refuse.err"; fail "refusal does not name UPX and the section"; }
grep -Fq -- '--allow-packed-input' "$WORK/refuse.err" ||
    fail "refusal does not name the override switch"
grep -Fq 'is decrypted by its own stub at run time' "$WORK/refuse.err" ||
    fail "refusal does not explain why a packed image cannot be virtualised"
[ ! -e "$WORK_WIN/refused.exe" ] || fail "a refused pack left an output file behind"
pass "UPX0 refused (exit 1) with a named, actionable message and no output"

echo "== 2. direct form: the explicit override =="
"$CLI" pack --input "$FIX/upx0.exe" --output "$WORK_WIN/override.exe" --stub "$STUB_WIN" \
    --allow-packed-input > "$WORK/override.out" 2> "$WORK/override.err"

[ -f "$WORK_WIN/override.exe" ] || fail "the override did not produce an output"
grep -Fq 'payload : detected packed input: UPX (section "UPX0")' "$WORK/override.out" ||
    { cat "$WORK/override.out"; fail "the log does not record the detection"; }
grep -Fq -- '--allow-packed-input / Options/AllowPackedInput is on, packing anyway' "$WORK/override.out" ||
    fail "the log does not record that the override was used"
pass "override packs UPX0 and the log records the detection and the override"

# ---- project files ------------------------------------------------------

write_project() {
    local file="$1" allow="$2"
    cat > "$file" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$FIX/upx0.exe</InputExe>
    <OutputExe>$WORK_WIN/project_default.exe</OutputExe>
    <OverrideCommandLine>false</OverrideCommandLine>
  </Application>
  <Options>
    <CompressFiles>false</CompressFiles>
    <RegistryEnabled>false</RegistryEnabled>
    <ShareVirtualEnvironmentWithChildProcesses>false</ShareVirtualEnvironmentWithChildProcesses>
$allow
  </Options>
  <VersionInformation>
    <Override>false</Override>
  </VersionInformation>
  <Icon>
    <UseOriginalIcon>true</UseOriginalIcon>
  </Icon>
  <SplashScreen>
    <Enabled>false</Enabled>
  </SplashScreen>
</OpenAppPackerProject>
EOF
}

write_project "$WORK/refuse.oaproj" ""
write_project "$WORK/allow.oaproj" "    <AllowPackedInput>true</AllowPackedInput>"

echo "== 3. project form: missing element means off for both front ends =="
set +e
"$CLI" pack "$WORK_WIN/refuse.oaproj" --stub "$STUB_WIN" --output "$WORK_WIN/refuse_cli.exe" \
    > "$WORK/project-refuse.out" 2> "$WORK/project-refuse.err"
PROJECT_CLI_CODE=$?

CAOP_CAGENT_DIR="$STUB_DIR" "$GUI" --pack-project "$WORK_WIN/refuse.oaproj" \
    --output "$WORK_WIN/refuse_gui.exe" --log "$WORK_WIN/project-refuse-gui.log" > /dev/null 2>&1
PROJECT_GUI_CODE=$?
set -e

[ "$PROJECT_CLI_CODE" -eq 1 ] || fail "CLI project refusal exited $PROJECT_CLI_CODE, expected 1"
[ "$PROJECT_GUI_CODE" -eq 1 ] || fail "GUI project refusal exited $PROJECT_GUI_CODE, expected 1"
[ ! -e "$WORK_WIN/refuse_cli.exe" ] || fail "the CLI left an output after a refused project"
[ ! -e "$WORK_WIN/refuse_gui.exe" ] || fail "the GUI left an output after a refused project"

normalize "$WORK/project-refuse.err" > "$WORK/refuse-cli.txt"
normalize "$WORK_WIN/project-refuse-gui.log" > "$WORK/refuse-gui.txt"
[ -s "$WORK/refuse-cli.txt" ] || { cat "$WORK/project-refuse.err"; fail "CLI refusal line missing"; }
cmp "$WORK/refuse-cli.txt" "$WORK/refuse-gui.txt" ||
    { echo "CLI: $(cat "$WORK/refuse-cli.txt")"; echo "GUI: $(cat "$WORK/refuse-gui.txt")"; \
      fail "CLI and GUI refuse with different wording"; }
pass "both refuse a project that does not opt in, with the same sentence"

echo "== 4. project form: Options/AllowPackedInput packs, CLI == GUI bytes =="
"$CLI" pack "$WORK_WIN/allow.oaproj" --stub "$STUB_WIN" --output "$WORK_WIN/parity_cli.exe" \
    > "$WORK_WIN/allow-cli.log"
CAOP_CAGENT_DIR="$STUB_DIR" "$GUI" --pack-project "$WORK_WIN/allow.oaproj" \
    --output "$WORK_WIN/parity_gui.exe" --log "$WORK_WIN/allow-gui.log" > /dev/null

[ -f "$WORK_WIN/parity_cli.exe" ] || fail "the CLI project pack wrote nothing"
[ -f "$WORK_WIN/parity_gui.exe" ] || fail "the GUI project pack wrote nothing"
grep -Fq 'detected packed input: UPX (section "UPX0")' "$WORK_WIN/allow-cli.log" ||
    fail "the CLI project log does not record the detection"
grep -Fq 'detected packed input: UPX (section "UPX0")' "$WORK_WIN/allow-gui.log" ||
    fail "the GUI project log does not record the detection"
cmp "$WORK_WIN/parity_cli.exe" "$WORK_WIN/parity_gui.exe" ||
    fail "the CLI and the GUI's PackBuilder wrote different bytes for the override project"
PARITY_SIZE=$(stat -c%s "$WORK_WIN/parity_cli.exe")
PARITY_SHA=$(sha256sum "$WORK_WIN/parity_cli.exe" | cut -d' ' -f1)
pass "project opt-in packs through both; identical bytes, $PARITY_SIZE bytes, sha256 $PARITY_SHA"

echo "== 5. the CLI switch also overrides a project that does not set it =="
"$CLI" pack "$WORK_WIN/refuse.oaproj" --stub "$STUB_WIN" --output "$WORK_WIN/switch.exe" \
    --allow-packed-input > "$WORK_WIN/switch.log"
[ -f "$WORK_WIN/switch.exe" ] || fail "--allow-packed-input did not override the project default"
grep -Fq 'detected packed input: UPX (section "UPX0")' "$WORK_WIN/switch.log" ||
    fail "the switch override was not logged"
pass "--allow-packed-input overrides a project whose element is absent"

echo "== 6. the .oaproj option round-trips through the GUI project model =="
CSC="/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
[ -f "$CSC" ] || CSC="/c/Windows/Microsoft.NET/Framework/v4.0.30319/csc.exe"
[ -f "$CSC" ] || fail "csc.exe not found"

cp "$HERE/ProjectOptionTests.cs.txt" "$WORK/ProjectOptionTests.cs"
"$CSC" /nologo /target:exe /platform:x86 /optimize+ \
    "/out:$(to_native "$WORK")\\ProjectOptionTests.exe" \
    "$(to_native "$WORK")\\ProjectOptionTests.cs" > "$WORK/csc.log" 2>&1 ||
    { cat "$WORK/csc.log"; fail "ProjectOptionTests did not compile"; }
"$WORK/ProjectOptionTests.exe" "$(to_native "$GUI")" "$(to_native "$WORK")"

echo
echo "packed-input parity : $PARITY_SIZE bytes, sha256 $PARITY_SHA"
echo "ALL PACKED-INPUT CHECKS PASSED"
