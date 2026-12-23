#!/usr/bin/env bash
#
# run-acceptance.sh -- reproduces the OpenAppPackerCLI acceptance run.
#
#   * builds the CLI and the shared Packing library, requiring 0 warnings
#     and 0 errors
#   * packs a real payload + embedded data + registry seed from direct flags,
#     reads the container back with "info", and runs the image
#   * packs a container with every entry kind, a splash and header flags,
#     asserts the parsed shape, and runs it
#   * packs the same kind of payload from a GUI-format .oaproj and runs it
#   * proves the CLI and the GUI's PackBuilder write identical bytes for one
#     project, the product's real cross-front-end invariant
#   * proves --help lists every option and that a bad flag exits 1
#
# WHAT REPLACED THE cagent_pack ORACLE, AND WHY
# This script used to require the CLI's output to be byte-identical to the
# former combined tree's cagent_pack.exe. That tool is being removed from the
# product, so the comparison has no right side any more. Three assertions
# replace it, and each states a property of this product rather than of the old
# tool:
#   1. round trip through the container reader: after every pack, "info" parses
#      the image from disk and the script asserts the container version, flags,
#      entry count, every virtual path and every entry's logical size against
#      stat of the source file, so what the reader sees is what went in;
#   2. the packed payload validates its own inputs byte for byte: the fixture
#      compares config.txt with the exact expected text, calls into the embedded
#      DLL and reads the seeded registry value; the compressed fixture compares
#      FNV-1a digests of the container's entries with digests of the source
#      files, computed by digest.py in this run;
#   3. CLI-vs-GUI byte parity on one .oaproj, which is what the product promises
#      and what the old oracle was only standing in for.
# A recorded SHA-256 baseline of the packed image was considered and rejected:
# the image begins with cagent.exe, a binary rebuilt from source, so the hash
# would change on a stub rebuild rather than on a defect.
#
# Usage: ./run-acceptance.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HERE_WIN="$(cygpath -m "$HERE" 2>/dev/null || echo "$HERE")"
ROOT="$(cd "$HERE/.." && pwd)"
ROOT_WIN="$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")"
REPO_WIN="$(cd "$ROOT/.." && pwd)"
REPO_WIN="$(cygpath -m "$REPO_WIN" 2>/dev/null || echo "$REPO_WIN")"

CLI="$ROOT_WIN/bin/Release/net48/OpenAppPackerCLI.exe"
# Fixtures and the stub come from the product's own Stub build. There is no
# fallback to the former combined tree: a missing build is an error that names
# the command that produces it.
FIXTURES="$REPO_WIN/Stub/build/bin/Release"
STUB="${STUB:-$FIXTURES/cagent.exe}"
WORK="$HERE_WIN/work"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }
strip_cr() { tr -d '\r' < "$1"; }

# size_row <info-file> <index> <kind> <source-file> <virtual-path>
# `info` parsed the container from disk. The record it shows for this entry must
# have the documented kind, the source file's exact byte count, and the virtual
# path the pack asked for: that is the reader-level half of the round trip.
size_row() {
    local info="$1" index="$2" kind="$3" source="$4" vpath="$5" got size
    got="$(awk -v i="$index" '$1 == i { print $2, $3, $6; exit }' "$info")"
    [ -n "$got" ] || fail "info has no entry $index in $(basename "$info")"
    size="$(stat -c%s "$source")"
    set -- $got
    [ "$1" = "$kind" ] || fail "entry $index is '$1', expected '$kind' ($(basename "$info"))"
    [ "$2" = "$size" ] || fail "entry $index logical size $2, source is $size bytes ($(basename "$info"))"
    [ "$3" = "$vpath" ] || fail "entry $index path '$3', expected '$vpath' ($(basename "$info"))"
}

for f in "$FIXTURES/payload_app.exe" "$FIXTURES/payload_exe.exe" "$FIXTURES/payload.dll" \
         "$FIXTURES/payload_compress.exe" "$FIXTURES/payload_dll_native.dll" "$STUB"; do
    [ -f "$f" ] || fail "missing fixture: $f (build it first: Stub\\build.ps1 -Arch x64)"
done

echo "== fixtures =="
# A file watcher (clangd, an editor, Defender) can hold one of last run's empty
# directories open; wipe what can be wiped and carry on rather than failing the
# whole run on a directory handle we do not own.
if ! rm -rf "$WORK" 2>/dev/null; then
    find "$WORK" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
fi
mkdir -p "$WORK"

echo "== build =="
# CS1668 is environmental: the C# compiler emits it when the inherited LIB path
# contains directories that do not exist. It says nothing about our code, and it
# appears or disappears with the shell a developer happens to use, so a build that
# reports only CS1668 warnings counts as clean. Any other warning is a failure.
assert_no_code_warnings() {
    local log="$1" label="$2" total cs
    total="$(grep -oE '[0-9]+ Warning\(s\)' "$log" | tail -1 | grep -oE '^[0-9]+')"
    total="${total:-0}"
    cs="$(grep -c 'warning CS1668' "$log" || true)"
    if [ "$total" -ne "$cs" ]; then
        grep -E 'warning [A-Z]+[0-9]+' "$log" | grep -v 'CS1668' | head -10
        fail "$label produced $((total - cs)) non-environmental warning(s) of $total"
    fi
}

dotnet build "$ROOT_WIN/OpenAppPackerCLI.csproj" -c Release > "$WORK/build-cli.log" 2>&1 ||
    { tail -20 "$WORK/build-cli.log"; fail "OpenAppPackerCLI did not build"; }
assert_no_code_warnings "$WORK/build-cli.log" "OpenAppPackerCLI"
grep -q "0 Error(s)" "$WORK/build-cli.log" || fail "CLI build produced errors"

dotnet build "$REPO_WIN/Packer/Packer.csproj" -c Release > "$WORK/build-packer.log" 2>&1 ||
    { tail -20 "$WORK/build-packer.log"; fail "Packer did not build"; }
assert_no_code_warnings "$WORK/build-packer.log" "Packer"
grep -q "0 Error(s)" "$WORK/build-packer.log" || fail "Packer build produced errors"
pass "CLI and Packer build with no code warnings and 0 errors"

cd "$WORK"
printf 'cfg=42\n' > config.txt
printf 'tiny payload kept raw\n' > tiny.txt
python3 - <<'PY'
import struct, zlib, random

def chunk(t, d):
    c = t + d
    return struct.pack(">I", len(d)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)

ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
raw = b"\x00" + b"\xff\x00\x00" * 2 + b"\x00" + b"\x00\x80\xff" * 2
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
open("splash.png", "wb").write(png)
random.seed(99)
open("blob.bin", "wb").write(bytes(random.getrandbits(8) for _ in range(200000)))
open("notes.txt", "wb").write(b"".join(
    b"line %d: the quick brown fox jumps over the lazy dog\n" % i for i in range(4000)))
PY

echo "== 1. direct flags: pack, read back, run =="
"$CLI" pack --input "Z:\payload_app.exe=$FIXTURES/payload_app.exe" \
    --dll "Z:\payload.dll=$FIXTURES/payload.dll" \
    --file "Z:\data\config.txt=config.txt" \
    --reg "HKLM\Software\CAgentDemo#Greeting=REG_SZ:hello-registry" \
    --stub "$STUB" --output direct.exe > direct-pack.log

"$CLI" info direct.exe > direct-info.txt || fail "info failed on the CLI's own direct pack"
grep -Fq "container: version 1," direct-info.txt || fail "direct pack: info did not report container version 1"
grep -Fq "3 entries, 1 registry value, payload #0" direct-info.txt ||
    fail "direct pack: info did not report 3 entries, 1 registry value, payload #0"
size_row direct-info.txt 0 exe "$FIXTURES/payload_app.exe" 'Z:\payload_app.exe'
size_row direct-info.txt 1 dll "$FIXTURES/payload.dll" 'Z:\payload.dll'
size_row direct-info.txt 2 data config.txt 'Z:\data\config.txt'
grep -Fq 'HKLM\Software\CAgentDemo [Greeting] REG_SZ = "hello-registry"' direct-info.txt ||
    fail "direct pack: info did not report the seeded registry value"
pass "direct pack round-trips: the reader sees 3 entries at their exact source sizes plus the registry value"

./direct.exe > direct.log 2>&1 || fail "packed direct.exe exited non-zero"
strip_cr direct.log | grep -qx "NATIVE_OK" || fail "direct payload did not print NATIVE_OK"
pass "direct payload ran: NATIVE_OK ($(strip_cr direct.log | grep -c '^NATIVE_') NATIVE_* lines)"

echo "== 1b. registry value types survive the pack =="
# These two were silently dropped before: the front ends understood a narrower set
# than the container format could carry, so a value created in the GUI reached the
# packer and never reached the packed application.
"$CLI" pack --input "Z:\\rtypes_payload.exe=$FIXTURES/payload_cmdline.exe" \
    --reg "HKLM\\Software\\RTypes#BigEndian=REG_DWORD_BIG_ENDIAN:66" \
    --reg "HKLM\\Software\\RTypes#Wide=REG_QWORD:1234567890123" \
    --stub "$STUB" --output rtypes.exe > rtypes-pack.log 2>&1 ||
    { cat rtypes-pack.log; fail "registry types: pack failed"; }
"$CLI" info rtypes.exe > rtypes-info.txt 2>&1 ||
    { cat rtypes-info.txt; fail "registry types: info failed"; }
grep -Fq "REG_DWORD_BIG_ENDIAN = 0x00000042" rtypes-info.txt ||
    fail "registry types: REG_DWORD_BIG_ENDIAN did not survive the pack"
grep -Fq "REG_QWORD = 1234567890123" rtypes-info.txt ||
    fail "registry types: REG_QWORD did not survive the pack"
pass "registry types: DWORD_BIG_ENDIAN and QWORD pack and read back"

echo "== 2. every entry kind + splash + flags: pack, read back, run =="
"$CLI" pack --input "Z:\payload_app.exe=$FIXTURES/payload_app.exe" \
    --splash splash.png --splash-time 3 --splash-hide-on-window \
    --dll "Z:\payload.dll=$FIXTURES/payload.dll" \
    --file "Z:\data\config.txt=config.txt" \
    --file "Z:\data\blob.bin=blob.bin" \
    --reg "HKLM\Software\CAgentDemo#Greeting=REG_SZ:hello-registry" \
    --reg "HKLM\Software\CAgentDemo#Level=REG_DWORD:42" \
    --reg "HKLM\Software\CAgentDemo=REG_BINARY:deadbeef" \
    --vdelete "C:\Windows\notepad.exe" \
    --vdelete "C:\ghost.txt=C:\real\ghost.txt" \
    --vdelete-key "HKLM\Software\GhostKey" \
    --vdelete-value "HKLM\Software\GhostKey#GhostValue" \
    --vdelete-value "HKLM\Software\GhostKey#" \
    --virtualize-writes --stub "$STUB" --output all.exe > all-pack.log

"$CLI" info all.exe > all-info.txt || fail "info failed on the CLI's own all-kinds pack"
grep -Fq "container: version 2," all-info.txt || fail "all-kinds pack: info did not report container version 2"
grep -Fq "10 entries, 3 registry values, payload #0" all-info.txt ||
    fail "all-kinds pack: info did not report 10 entries, 3 registry values, payload #0"
grep -Fq "flags    : 0x00000001 (VirtualizeWrites)" all-info.txt ||
    fail "all-kinds pack: header flags are not VirtualizeWrites"
grep -Fq "3000 ms" all-info.txt || fail "all-kinds pack: info did not report the splash timing"
grep -Fq 'C:\ghost.txt -> C:\real\ghost.txt' all-info.txt ||
    fail "all-kinds pack: the aliased delete-file entry is missing"
grep -Fq 'HKLM\Software\GhostKey [GhostValue]' all-info.txt ||
    fail "all-kinds pack: the delete-value entry is missing"
grep -Fq 'REG_BINARY = de ad be ef' all-info.txt ||
    fail "all-kinds pack: the binary registry value is missing"
size_row all-info.txt 0 exe "$FIXTURES/payload_app.exe" 'Z:\payload_app.exe'
size_row all-info.txt 2 dll "$FIXTURES/payload.dll" 'Z:\payload.dll'
size_row all-info.txt 3 data config.txt 'Z:\data\config.txt'
size_row all-info.txt 4 data blob.bin 'Z:\data\blob.bin'
pass "all-kinds pack round-trips: v2, VirtualizeWrites, 10 entries, 3 values, every sourced entry at its exact size"

./all.exe > all.log 2>&1 || fail "packed all.exe exited non-zero"
strip_cr all.log | grep -qx "NATIVE_OK" || fail "all-kinds payload did not print NATIVE_OK"
pass "all-kinds payload ran: NATIVE_OK (splash 3000 ms, writes virtualized)"

echo "== 2b. compression: info reports it and the payload inflates it =="
"$CLI" pack --input "Z:\payload_compress.exe=$FIXTURES/payload_compress.exe" \
    --dll "Z:\payload_dll_native.dll=$FIXTURES/payload_dll_native.dll" \
    --file "Z:\data\blob.bin=blob.bin" \
    --file "Z:\data\notes.txt=notes.txt" \
    --file "Z:\data\tiny.txt=tiny.txt" \
    --compress --stub "$STUB" --output compressed.exe > compressed-pack.log
"$CLI" info compressed.exe > compressed-info.txt
grep -Fq "  yes   " compressed-info.txt || fail "--compress stored no compressed entry"

CAG_EXPECT_BLOB="$(python3 "$HERE_WIN/digest.py" blob.bin)" \
CAG_EXPECT_NOTES="$(python3 "$HERE_WIN/digest.py" notes.txt)" \
CAG_EXPECT_DLL="$(python3 "$HERE_WIN/digest.py" "$FIXTURES/payload_dll_native.dll")" \
    ./compressed.exe > compressed.log 2>&1 || fail "packed compressed.exe exited non-zero"
strip_cr compressed.log | grep -qx "COMPRESS_OK" || fail "compressed payload did not print COMPRESS_OK"
pass "compressed pack ran: COMPRESS_OK (blob raw, notes and DLL inflated; every digest matched its source)"

echo "== 2c. command-line override: argv, tokens and the virtual environment =="
WORK_BACK="$(printf '%s' "$WORK" | tr '/' '\\')"
CMDLINE_PAYLOAD="$FIXTURES/payload_cmdline.exe"
[ -f "$CMDLINE_PAYLOAD" ] || fail "missing fixture: $CMDLINE_PAYLOAD (build Stub first)"

printf 'cfg=42\n' > config.txt
printf 'probe contents 42\n' > probe.txt
"$CLI" pack --input "Z:\\cmdline.exe=$CMDLINE_PAYLOAD" \
    --file "C:\\cmdline-probe.txt=probe.txt" \
    --cmdline '<ExeName>|<ExePath>|<ExeDir>|<TempDir>|<SystemDir>|orig=<OriginalCmdLine>|keep:<Bogus> and a lone <' \
    --debug-log --stub "$STUB" --output override.exe > override-pack.log
grep -Fq "cmdline : <ExeName>" override-pack.log || fail "the CLI did not report the command line override"

./override.exe alpha "beta gamma" > override-1.log 2>&1 || fail "packed override.exe (run 1) exited non-zero"
./override.exe delta > override-2.log 2>&1 || fail "packed override.exe (run 2) exited non-zero"

strip_cr override-1.log | grep -qx "CMDLINE_PAYLOAD_OK" || fail "override run 1 did not finish"
strip_cr override-2.log | grep -qx "CMDLINE_PAYLOAD_OK" || fail "override run 2 did not finish"
strip_cr override-1.log | grep -Fq "VFILE    = probe contents 42" ||
    fail "override run 1 lost its virtual file (hooks regressed under an override)"
strip_cr override-1.log | grep -Fq 'orig='"$WORK_BACK"'\override.exe alpha "beta gamma"' ||
    { strip_cr override-1.log | grep '^CMDLINE'; fail "run 1: <OriginalCmdLine> is wrong"; }
strip_cr override-2.log | grep -Fq 'orig='"$WORK_BACK"'\override.exe delta' ||
    { strip_cr override-2.log | grep '^CMDLINE'; fail "run 2: <OriginalCmdLine> is wrong"; }
strip_cr override-1.log | grep -Fq "keep:<Bogus> and a lone <" ||
    fail "an unknown token was not left literally"
strip_cr override-1.log | grep -Fq "|$WORK_BACK|" ||
    fail "run 1: <ExeDir> did not expand to the packed exe's directory"
pass "override: argv follows --cmdline, <OriginalCmdLine> differs per run, virtual file still served"

echo "== 2d. no override: the payload's own command line is untouched =="
"$CLI" pack --input "Z:\\cmdline.exe=$CMDLINE_PAYLOAD" \
    --file "C:\\cmdline-probe.txt=probe.txt" \
    --stub "$STUB" --output plain.exe > plain-pack.log
./plain.exe zzz --other > plain.log 2>&1 || fail "packed plain.exe exited non-zero"
strip_cr plain.log | grep -qx 'CMDLINE  = Z:\\cmdline.exe zzz --other' ||
    { strip_cr plain.log | grep '^CMDLINE'; fail "no-override payload did not keep its own command line"; }
strip_cr plain.log | grep -qx 'ARGV\[0\]  = Z:\\cmdline.exe' || fail "no-override argv[0] changed"
strip_cr plain.log | grep -qx 'ARGV\[1\]  = zzz' || fail "no-override argv lost its first argument"
strip_cr plain.log | grep -qx 'ARGV\[2\]  = --other' || fail "no-override argv lost later arguments"
strip_cr plain.log | grep -qx "CMDLINE_PAYLOAD_OK" || fail "no-override payload did not finish"
pass "no override: args pass through (reference behaviour), argv is [exe, zzz, --other]"

echo "== 2e. debug log: file, decision lines, cap =="
# Pick the newest log without `ls | head`: with pipefail, ls takes SIGPIPE once
# the reader exits, and the assignment turns that into a 141 for the whole run.
DEBUG_LOG=""
for candidate in "$LOCALAPPDATA"/Temp/openapppacker-*.log; do
    [ -f "$candidate" ] || continue
    if [ -z "$DEBUG_LOG" ] || [ "$candidate" -nt "$DEBUG_LOG" ]; then
        DEBUG_LOG="$candidate"
    fi
done
[ -n "$DEBUG_LOG" ] || fail "--debug-log wrote no %TEMP%\\openapppacker-<pid>.log"
grep -Fq "hooks   : engine install ok" "$DEBUG_LOG" || fail "the log has no hook installation result"
grep -Eq "file    : (create|open) " "$DEBUG_LOG" || fail "the log has no file decision"
grep -Eq "^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} " "$DEBUG_LOG" ||
    fail "the log lines are not timestamped"
LOG_SIZE=$(stat -c%s "$DEBUG_LOG")
[ "$LOG_SIZE" -le 4194304 ] || fail "the debug log is larger than its 4 MiB cap ($LOG_SIZE bytes)"
pass "debug log: $(basename "$DEBUG_LOG") ($LOG_SIZE bytes, timestamped, decision lines present)"

echo "== 2f. GUI parity: the same project through the CLI and the GUI's PackBuilder =="
GUI_EXE="$REPO_WIN/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
if [ -f "$GUI_EXE" ]; then
    cat > parity.oaproj <<EOF2
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$CMDLINE_PAYLOAD</InputExe>
    <OutputExe>$WORK/parity_gui_default.exe</OutputExe>
    <OverrideCommandLine>true</OverrideCommandLine>
    <CommandLine>&lt;ExeName&gt; --probe &lt;TempDir&gt; orig=&lt;OriginalCmdLine&gt; &lt;Bogus&gt;</CommandLine>
  </Application>
  <Options>
    <CompressFiles>false</CompressFiles>
    <RegistryEnabled>false</RegistryEnabled>
    <EnableDebugLog>true</EnableDebugLog>
    <ShareVirtualEnvironmentWithChildProcesses>false</ShareVirtualEnvironmentWithChildProcesses>
  </Options>
  <VersionInformation>
    <Override>true</Override>
    <FileVersion>9.8.7.6</FileVersion>
    <FileDescription>Nine field parity</FileDescription>
    <LegalCopyright>Copyright 2026 Nine</LegalCopyright>
    <LegalTrademarks>Nine Mark</LegalTrademarks>
    <OriginalFilename>payload_cmdline.exe</OriginalFilename>
    <ProductName>Nine Product</ProductName>
    <ProductVersion>9.8.7.6</ProductVersion>
    <InternalName>parity-internal</InternalName>
    <CompanyName>Parity Company</CompanyName>
  </VersionInformation>
  <Icon>
    <UseOriginalIcon>true</UseOriginalIcon>
  </Icon>
  <SplashScreen>
    <Enabled>true</Enabled>
    <ImagePath>splash.png</ImagePath>
    <DisplayTime>true</DisplayTime>
    <Seconds>3</Seconds>
    <HideWhenWindowShown>true</HideWhenWindowShown>
  </SplashScreen>
  <FileSystem>
    <Package>
      <Node name="&lt;ExeDir&gt;" virtual="&lt;ExeDir&gt;" directory="true" type="External" predefined="true">
        <Node name="cmdline-probe.txt" virtual="&lt;ExeDir&gt;\cmdline-probe.txt" directory="false" type="Embedded" source="probe.txt" />
      </Node>
    </Package>
  </FileSystem>
</OpenAppPackerProject>
EOF2
    "$CLI" pack parity.oaproj --stub "$STUB" --output parity_cli.exe > parity-cli.log
    CAOP_CAGENT_DIR="$(dirname "$STUB")" \
        "$GUI_EXE" --pack-project parity.oaproj --output parity_gui.exe --log parity-gui.log > /dev/null
    cmp parity_cli.exe parity_gui.exe ||
        fail "the CLI and the GUI's PackBuilder wrote different bytes for one project"
    powershell.exe -NoProfile -Command '$v=(Get-Item (Join-Path (Get-Location) "parity_cli.exe")).VersionInfo; if ($v.InternalName -ne "parity-internal" -or $v.CompanyName -ne "Parity Company") { exit 1 }' ||
        fail "InternalName/CompanyName did not reach the packed version resource"
    grep -q "WARN" parity-gui.log && fail "the GUI still warns about OverrideCommandLine/EnableDebugLog"
    pass "GUI parity: one .oaproj with all nine version fields -> cmp says the CLI and PackBuilder bytes are identical"
else
    echo "skip: $GUI_EXE not built"
fi

echo "== 2g. share environment (bit 5): the flag, GUI parity, a child reads the virtual file =="

# The packed payload is written under %TEMP% because the stub always registers
# C: as a VFS root: the child is spawned at the payload's own path, which only
# resolves to a container EXE entry -- and is therefore attachable -- when that
# path is on a registered root. The fixture source and the logs stay in $WORK.
SHARE_SRC="$HERE/fixtures/payload_share_child.c"
SHARE_MSYS="$(cygpath -u "$LOCALAPPDATA")/Temp/cagent-share-acceptance-$$"
SHARE_WIN="$(cygpath -m "$SHARE_MSYS" 2>/dev/null || echo "$SHARE_MSYS")"
rm -rf "$SHARE_MSYS" 2>/dev/null || true
mkdir -p "$SHARE_MSYS/build"
SHARE_EXE="$SHARE_WIN/build/payload_share_child.exe"

VSWHERE="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
VS_PATH=""
if [ -f "$VSWHERE" ]; then
    VS_PATH="$("$VSWHERE" -latest -products '*' -property installationPath 2>/dev/null | tr -d '\r')"
fi
[ -n "$VS_PATH" ] || fail "vswhere found no Visual Studio (needed to build the bit-5 payload fixture)"
VCVARS="$VS_PATH\\VC\\Auxiliary\\Build\\vcvars64.bat"
[ -f "$(cygpath -u "$VCVARS")" ] || fail "missing $VCVARS (needed to build the bit-5 payload fixture)"

cat > "$SHARE_MSYS/build/build-share.bat" <<EOF2
@echo off
call "$VCVARS" >nul 2>&1
if errorlevel 1 exit /b 1
cd /d "$SHARE_WIN\\build"
cl /nologo /O2 /MT /W3 /DWIN32_LEAN_AND_MEAN "$(cygpath -m "$SHARE_SRC")" /Fe:payload_share_child.exe /link /SUBSYSTEM:CONSOLE
del payload_share_child.obj >nul 2>&1
EOF2
cmd.exe /c "$SHARE_WIN\\build\\build-share.bat" > "$WORK/build-share.log" 2>&1 ||
    { tail -20 "$WORK/build-share.log"; fail "the bit-5 payload fixture did not compile"; }
[ -f "$SHARE_EXE" ] || fail "the bit-5 payload fixture was not produced"

printf 'disk-copy-original\n' > "$SHARE_MSYS/probe.txt"
printf 'container-virtual-ok\n' > "$SHARE_MSYS/probe_src.txt"
SHARE_PROBE="$SHARE_WIN\\probe.txt"
SHARE_ON="$SHARE_WIN\\share_on.exe"
SHARE_OFF="$SHARE_WIN\\share_off.exe"

"$CLI" pack --input "$SHARE_ON=$SHARE_EXE" --file "$SHARE_PROBE=$SHARE_WIN\\probe_src.txt" \
    --virtualize-writes --share-virtual-environment --stub "$STUB" --output "$SHARE_ON" \
    > "$WORK/share-on-pack.log"
"$CLI" pack --input "$SHARE_OFF=$SHARE_EXE" --file "$SHARE_PROBE=$SHARE_WIN\\probe_src.txt" \
    --virtualize-writes --stub "$STUB" --output "$SHARE_OFF" \
    > "$WORK/share-off-pack.log"

"$CLI" info "$SHARE_ON" > "$WORK/share-on-info.txt" || fail "info failed on the share-on image"
"$CLI" info "$SHARE_OFF" > "$WORK/share-off-info.txt" || fail "info failed on the share-off image"
FLAGS_ON="$(grep -m1 '^flags    :' "$WORK/share-on-info.txt" | tr -d '\r')"
FLAGS_OFF="$(grep -m1 '^flags    :' "$WORK/share-off-info.txt" | tr -d '\r')"
echo "  off: $FLAGS_OFF"
echo "  on : $FLAGS_ON"
[ "$FLAGS_OFF" = "flags    : 0x00000001 (VirtualizeWrites)" ] ||
    fail "flag-off header is '$FLAGS_OFF', expected 0x00000001 (VirtualizeWrites)"
[ "$FLAGS_ON" = "flags    : 0x00000021 (VirtualizeWrites, ShareEnvironment)" ] ||
    fail "flag-on header is '$FLAGS_ON', expected 0x00000021 with ShareEnvironment named"

(cd "$SHARE_MSYS" && ./share_on.exe "$SHARE_PROBE") > "$WORK/share-on-run.log" 2>&1 ||
    fail "the flag-on packed app exited non-zero"
strip_cr "$WORK/share-on-run.log" > "$WORK/share-on-run.txt"
grep -qx "PARENT_FILE=container-virtual-ok" "$WORK/share-on-run.txt" ||
    fail "the flag-on parent did not read the container's file"
grep -qx "PARENT_WROTE=ok" "$WORK/share-on-run.txt" ||
    fail "the flag-on parent could not write to the store"
grep -q "^spawn: attached " "$WORK/share-on-run.txt" ||
    fail "the stub did not attach the child (no 'spawn: attached' line)"
grep -qx "CHILD_FILE=container-virtual-ok" "$WORK/share-on-run.txt" ||
    fail "the attached child did not read the virtual bytes"
grep -qx "CHILD_PARENT=parent-write-ok" "$WORK/share-on-run.txt" ||
    fail "the attached child did not see the parent's pre-spawn write"
grep -qx "PARENT_SPAWN_EXIT=0" "$WORK/share-on-run.txt" ||
    fail "the flag-on child did not exit 0"
[ ! -e "$SHARE_MSYS/probe.txt.parent" ] ||
    fail "the parent's write reached the disk instead of the store"

(cd "$SHARE_MSYS" && ./share_off.exe "$SHARE_PROBE") > "$WORK/share-off-run.log" 2>&1 ||
    fail "the flag-off packed app exited non-zero"
strip_cr "$WORK/share-off-run.log" > "$WORK/share-off-run.txt"
grep -qx "PARENT_FILE=container-virtual-ok" "$WORK/share-off-run.txt" ||
    fail "the flag-off parent did not read the container's file"
grep -qx "CHILD_FILE=container-virtual-ok" "$WORK/share-off-run.txt" ||
    fail "the flag-off child did not read its own container"
grep -qx "CHILD_PARENT=(missing:2)" "$WORK/share-off-run.txt" ||
    fail "the flag-off child saw the parent's store (a detour ran with bit 5 clear)"
if grep -q "^spawn: attached " "$WORK/share-off-run.txt"; then
    fail "flag off still installed a spawn detour"
fi
if grep -q "^store   : spawn snapshot replayed" "$WORK/share-off-run.txt"; then
    fail "flag off still replayed a store snapshot"
fi
grep -qx "PARENT_SPAWN_EXIT=0" "$WORK/share-off-run.txt" ||
    fail "the flag-off child did not exit 0"
pass "bit 5: info names ShareEnvironment, the attached child reads the virtual bytes and the parent's pre-spawn write; flag off reads neither"

GUI_EXE="$REPO_WIN/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
if [ -f "$GUI_EXE" ]; then
    cat > "$SHARE_MSYS/share_parity.oaproj" <<EOF3
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$FIXTURES/payload_exe.exe</InputExe>
    <OutputExe>$SHARE_WIN\\share_parity_gui_default.exe</OutputExe>
    <OverrideCommandLine>false</OverrideCommandLine>
  </Application>
  <Options>
    <CompressFiles>false</CompressFiles>
    <RegistryEnabled>true</RegistryEnabled>
    <AllChangesAreVirtual>true</AllChangesAreVirtual>
    <ShareVirtualEnvironmentWithChildProcesses>true</ShareVirtualEnvironmentWithChildProcesses>
  </Options>
  <VersionInformation>
    <Override>true</Override>
    <FileVersion>4.5.6.7</FileVersion>
  </VersionInformation>
  <Icon>
    <UseOriginalIcon>true</UseOriginalIcon>
  </Icon>
  <SplashScreen>
    <Enabled>false</Enabled>
  </SplashScreen>
</OpenAppPackerProject>
EOF3
    "$CLI" pack "$SHARE_WIN\\share_parity.oaproj" --stub "$STUB" \
        --output "$SHARE_WIN\\share_parity_cli.exe" > "$WORK/share-parity-cli.log"
    CAOP_CAGENT_DIR="$(dirname "$STUB")" \
        "$GUI_EXE" --pack-project "$SHARE_WIN\\share_parity.oaproj" \
        --output "$SHARE_WIN\\share_parity_gui.exe" \
        --log "$WORK/share-parity-gui.log" > /dev/null
    cmp "$SHARE_MSYS/share_parity_cli.exe" "$SHARE_MSYS/share_parity_gui.exe" ||
        fail "the CLI and the GUI's PackBuilder disagree with sharing on"
    grep -q "WARN" "$WORK/share-parity-gui.log" &&
        fail "the GUI still warns about an unsupported option with sharing on"
    SHARE_SIZE=$(stat -c%s "$SHARE_MSYS/share_parity_cli.exe")
    SHARE_SHA="$(sha256sum "$SHARE_MSYS/share_parity_cli.exe" | cut -d' ' -f1)"
    pass "share parity: cmp silent, $SHARE_SIZE bytes, sha256 $SHARE_SHA"
else
    echo "skip: $GUI_EXE not built"
fi

echo "== 2h. cache directory: chosen at pack time, carried in the container =="
# The inflated-entry cache is opt-in, and with it on the user picks where the
# payload's inflated bytes are written. The choice travels in the container
# (entry kind 9), so the packed exe needs no switch of its own. What is asserted
# here is the disk: the packed app writes THERE and not under %LOCALAPPDATA%,
# with the cache off it writes nowhere, and a directory that cannot work is
# refused while the project is open rather than silently ignored at run time.
DEFAULT_CACHE="$(printf '%s' "$LOCALAPPDATA" | tr '\\' '/')/OpenAppPacker/cache"
DEFAULT_CACHE_WIN="$(printf '%s' "$DEFAULT_CACHE" | tr '/' '\\\\')"
CUSTOM_CACHE="$WORK/cache-custom"
CUSTOM_CACHE_WIN="$(printf '%s' "$CUSTOM_CACHE" | tr '/' '\\\\')"
CACHE_OFF="$WORK/cache-off"

cache_files() {
    # lists the *.bin names in a cache directory (nothing when it is absent)
    if [ -d "$1" ]; then
        find "$1" -maxdepth 1 -type f -name '*.bin' -printf '%f\n' 2>/dev/null | sort
    fi
}
cache_new() { # $1 = dir, $2 = snapshot file; prints the names that appeared
    cache_files "$1" | comm -13 "$2" -
}
cache_clean() { # $1 = dir, $2 = snapshot file; deletes what appeared
    cache_files "$1" | comm -13 "$2" - | while IFS= read -r name; do
        rm -f "$1/$name"
    done
}
cache_digest_env() {
    CAG_EXPECT_BLOB="$(python3 "$HERE_WIN/digest.py" blob.bin)"
    CAG_EXPECT_NOTES="$(python3 "$HERE_WIN/digest.py" notes.txt)"
    CAG_EXPECT_DLL="$(python3 "$HERE_WIN/digest.py" "$FIXTURES/payload_dll_native.dll")"
    export CAG_EXPECT_BLOB CAG_EXPECT_NOTES CAG_EXPECT_DLL
}

rm -rf "$CUSTOM_CACHE"
cache_files "$DEFAULT_CACHE" > "$WORK/cache-default-1.txt"
cache_digest_env

# a. the chosen directory is where the packed app writes; the default is not touched
"$CLI" pack --input "Z:\\payload_compress.exe=$FIXTURES/payload_compress.exe" \
    --dll "Z:\\payload_dll_native.dll=$FIXTURES/payload_dll_native.dll" \
    --file "Z:\\data\\blob.bin=blob.bin" \
    --file "Z:\\data\\notes.txt=notes.txt" \
    --file "Z:\\data\\tiny.txt=tiny.txt" \
    --compress --cache-uncompressed --cache-dir "$CUSTOM_CACHE" \
    --stub "$STUB" --output cache_custom.exe > cache-custom-pack.log
grep -Fq "cache   : directory $CUSTOM_CACHE_WIN (written into the container)" cache-custom-pack.log ||
    fail "the pack log does not report the cache directory it wrote"
"$CLI" info cache_custom.exe > cache-custom-info.txt || fail "info failed on the cache-dir pack"
grep -Fq "cache dir: $CUSTOM_CACHE_WIN" cache-custom-info.txt ||
    fail "info does not report the cache directory the container carries"
grep -Eq "^  *[0-9]+  cache-dir +0 +0 +no " cache-custom-info.txt ||
    fail "info does not list the kind 9 cache-directory entry"
./cache_custom.exe > cache-custom-run.log 2>&1 || fail "the packed app with a chosen cache directory exited non-zero"
strip_cr cache-custom-run.log | grep -qx "COMPRESS_OK" || fail "the cached pack did not finish"
strip_cr cache-custom-run.log | grep -Fq "cache   : inflated entries cached under $CUSTOM_CACHE_WIN" ||
    fail "the stub did not report the chosen cache directory"
CUSTOM_FILES="$(cache_files "$CUSTOM_CACHE" | wc -l)"
[ "$CUSTOM_FILES" -ge 1 ] || fail "the packed app wrote no cache file into the chosen directory"
for cache_file in "$CUSTOM_CACHE"/*.bin; do
    [ -f "$cache_file" ] || continue
    [ "$(stat -c%s "$cache_file")" -gt 48 ] || fail "cache file $(basename "$cache_file") is smaller than its header"
    head -c 4 "$cache_file" | grep -q "CAGC" || fail "cache file $(basename "$cache_file") has no CAGC magic"
done
[ "$(cache_new "$DEFAULT_CACHE" "$WORK/cache-default-1.txt" | wc -l)" -eq 0 ] ||
    fail "the packed app wrote to the default cache directory despite a chosen one"
pass "cache dir: $CUSTOM_FILES cache file(s) in the chosen directory, none in $DEFAULT_CACHE_WIN"

# b. cache on and no directory given: the historical default, and no new entry
cache_files "$DEFAULT_CACHE" > "$WORK/cache-default-2.txt"
"$CLI" pack --input "Z:\\payload_compress.exe=$FIXTURES/payload_compress.exe" \
    --dll "Z:\\payload_dll_native.dll=$FIXTURES/payload_dll_native.dll" \
    --file "Z:\\data\\blob.bin=blob.bin" \
    --file "Z:\\data\\notes.txt=notes.txt" \
    --file "Z:\\data\\tiny.txt=tiny.txt" \
    --compress --cache-uncompressed --stub "$STUB" --output cache_default.exe > cache-default-pack.log
"$CLI" info cache_default.exe > cache-default-info.txt
if grep -q "^cache dir:" cache-default-info.txt; then
    fail "a pack with no --cache-dir still carries a kind 9 entry"
fi
./cache_default.exe > cache-default-run.log 2>&1 || fail "the default-cache pack exited non-zero"
strip_cr cache-default-run.log | grep -qx "COMPRESS_OK" || fail "the default-cache pack did not finish"
strip_cr cache-default-run.log | grep -Fq "cache   : inflated entries cached under $DEFAULT_CACHE_WIN" ||
    fail "the stub did not fall back to the default cache directory"
[ "$(cache_new "$DEFAULT_CACHE" "$WORK/cache-default-2.txt" | wc -l)" -ge 1 ] ||
    fail "the fallback run wrote nothing to the default cache directory"
cache_clean "$DEFAULT_CACHE" "$WORK/cache-default-2.txt"
pass "cache dir: no --cache-dir keeps the default exactly as before (nothing new in the container)"

# c. cache off: nothing is written anywhere, and the stored directory is not packed
rm -rf "$CACHE_OFF"
cat > cacheoff.oaproj <<EOF2
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$FIXTURES/payload_compress.exe</InputExe>
    <OutputExe>$WORK/cache_off.exe</OutputExe>
  </Application>
  <Options>
    <CompressFiles>true</CompressFiles>
    <CacheUncompressedFiles>false</CacheUncompressedFiles>
    <CacheDirectory>$CACHE_OFF</CacheDirectory>
    <RegistryEnabled>false</RegistryEnabled>
    <ShareVirtualEnvironmentWithChildProcesses>false</ShareVirtualEnvironmentWithChildProcesses>
  </Options>
  <FileSystem>
    <Package>
      <Node name="Z:" virtual="Z:" directory="true" type="External" predefined="true">
        <Node name="data" virtual="Z:\\data" directory="true" type="Embedded">
          <Node name="blob.bin" virtual="Z:\\data\\blob.bin" directory="false" type="Embedded" source="blob.bin" />
          <Node name="notes.txt" virtual="Z:\\data\\notes.txt" directory="false" type="Embedded" source="notes.txt" />
          <Node name="tiny.txt" virtual="Z:\\data\\tiny.txt" directory="false" type="Embedded" source="tiny.txt" />
        </Node>
        <Node name="payload_dll_native.dll" virtual="Z:\\payload_dll_native.dll" directory="false" type="Embedded" source="$FIXTURES/payload_dll_native.dll" />
      </Node>
    </Package>
  </FileSystem>
</OpenAppPackerProject>
EOF2
cache_files "$DEFAULT_CACHE" > "$WORK/cache-default-3.txt"
"$CLI" pack cacheoff.oaproj --stub "$STUB" --output cache_off.exe > cache-off-pack.log
"$CLI" info cache_off.exe > cache-off-info.txt || fail "info failed on the cache-off pack"
if grep -q "^cache dir:" cache-off-info.txt; then fail "a cache-off pack carries a cache directory"; fi
if grep -Eq "flags.*CacheUncompressed" cache-off-info.txt; then fail "a cache-off pack carries the cache flag"; fi
./cache_off.exe > cache-off-run.log 2>&1 || fail "the cache-off pack exited non-zero"
strip_cr cache-off-run.log | grep -qx "COMPRESS_OK" || fail "the cache-off pack did not finish"
[ ! -e "$CACHE_OFF" ] || fail "a cache-off pack created $CACHE_OFF"
[ "$(cache_new "$DEFAULT_CACHE" "$WORK/cache-default-3.txt" | wc -l)" -eq 0 ] ||
    fail "a cache-off pack wrote to the default cache directory"
pass "cache off: compression still works, no directory was created anywhere, the container carries no kind 9"

# d. pack-time validation: each bad directory is refused with a message naming it
expect_cache_refused() { # $1 = label, $2 = expected fragment, rest = extra pack arguments
    local label="$1" fragment="$2"
    shift 2
    rm -f cache-bad.exe
    set +e
    "$CLI" pack --input "Z:\\payload_exe.exe=$FIXTURES/payload_exe.exe" \
        --cache-uncompressed "$@" --stub "$STUB" --output cache-bad.exe \
        > cache-bad.out 2> cache-bad.err
    local code=$?
    set -e
    [ "$code" -eq 1 ] || fail "$label: exited $code, expected 1"
    grep -Fq "$fragment" cache-bad.err || { cat cache-bad.err; fail "$label: the message does not name the problem ('$fragment')"; }
    [ ! -e cache-bad.exe ] || fail "$label: a refused pack left an output file behind"
}
expect_cache_refused "relative cache directory" "is not an absolute drive path" --cache-dir "cache-relative"
expect_cache_refused "device cache directory" "device or UNC path" --cache-dir '\\?\C:\cache-device'
expect_cache_refused "traversal cache directory" "contains a '..' component" --cache-dir 'C:\cache\..\other'
LONG_DIR="C:\\$(python3 -c "print('a' * 600)")"
expect_cache_refused "over-long cache directory" "CAG_CACHE_DIR_CHARS" --cache-dir "$LONG_DIR"
set +e
"$CLI" pack --input "Z:\\payload_exe.exe=$FIXTURES/payload_exe.exe" \
    --cache-dir "C:\\cache-alone" --stub "$STUB" --output cache-bad.exe > cache-bad.out 2> cache-bad.err
CACHE_ONLY_CODE=$?
set -e
[ "$CACHE_ONLY_CODE" -eq 1 ] || fail "--cache-dir without --cache-uncompressed exited $CACHE_ONLY_CODE, expected 1"
grep -Fq "needs --cache-uncompressed" cache-bad.err || fail "--cache-dir alone does not name the missing switch"
# The reader's own limit is above the Windows command line's, so it is reached
# through a project file.
python3 - "$WORK/cache-toolong.oaproj" "$FIXTURES/payload_exe.exe" "$WORK/cache-toolong.exe" <<'PY'
import sys
path, input_exe, output_exe = sys.argv[1], sys.argv[2], sys.argv[3]
xml = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<OpenAppPackerProject version="1">\n'
    '  <Application>\n'
    f'    <InputExe>{input_exe}</InputExe>\n'
    f'    <OutputExe>{output_exe}</OutputExe>\n'
    '  </Application>\n'
    '  <Options>\n'
    '    <CompressFiles>true</CompressFiles>\n'
    '    <CacheUncompressedFiles>true</CacheUncompressedFiles>\n'
    f'    <CacheDirectory>C:\\{"a" * 40000}</CacheDirectory>\n'
    '  </Options>\n'
    '</OpenAppPackerProject>\n'
)
open(path, "w", encoding="utf-8").write(xml)
PY
rm -f cache-toolong.exe
set +e
"$CLI" pack "$WORK/cache-toolong.oaproj" --stub "$STUB" --output cache-toolong.exe \
    > cache-toolong.out 2> cache-toolong.err
TOOLONG_CODE=$?
set -e
[ "$TOOLONG_CODE" -eq 1 ] || fail "a 40000-character cache directory exited $TOOLONG_CODE, expected 1"
grep -Fq "CAG_CONT_MAX_PATH_CHARS" cache-toolong.err ||
    { cat cache-toolong.err; fail "a path above the reader's limit does not name that limit"; }
[ ! -e cache-toolong.exe ] || fail "a refused project pack left an output file behind"
pass "cache dir: relative, device, traversal, over-long, reader-limit and flag-less uses are all refused by name"

# e. the project form: GUI-format XML -> CLI pack -> info -> run; GUI writes the same bytes
rm -rf "$WORK/cache-proj"
cat > cacheproj.oaproj <<EOF2
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$FIXTURES/payload_compress.exe</InputExe>
    <OutputExe>$WORK/cache_proj_cli.exe</OutputExe>
  </Application>
  <Options>
    <CompressFiles>true</CompressFiles>
    <CacheUncompressedFiles>true</CacheUncompressedFiles>
    <CacheDirectory>$WORK/cache-proj</CacheDirectory>
    <RegistryEnabled>false</RegistryEnabled>
    <ShareVirtualEnvironmentWithChildProcesses>false</ShareVirtualEnvironmentWithChildProcesses>
  </Options>
  <FileSystem>
    <Package>
      <Node name="Z:" virtual="Z:" directory="true" type="External" predefined="true">
        <Node name="data" virtual="Z:\\data" directory="true" type="Embedded">
          <Node name="blob.bin" virtual="Z:\\data\\blob.bin" directory="false" type="Embedded" source="blob.bin" />
          <Node name="notes.txt" virtual="Z:\\data\\notes.txt" directory="false" type="Embedded" source="notes.txt" />
          <Node name="tiny.txt" virtual="Z:\\data\\tiny.txt" directory="false" type="Embedded" source="tiny.txt" />
        </Node>
        <Node name="payload_dll_native.dll" virtual="Z:\\payload_dll_native.dll" directory="false" type="Embedded" source="$FIXTURES/payload_dll_native.dll" />
      </Node>
    </Package>
  </FileSystem>
</OpenAppPackerProject>
EOF2
"$CLI" pack cacheproj.oaproj --stub "$STUB" --output cache_proj_cli.exe > cache-proj-pack.log
"$CLI" info cache_proj_cli.exe > cache-proj-info.txt || fail "info failed on the project cache-dir pack"
grep -Fq "cache dir: $(printf '%s' "$WORK/cache-proj" | tr '/' '\\\\')" cache-proj-info.txt ||
    fail "the project's <CacheDirectory> did not reach the container"
./cache_proj_cli.exe > cache-proj-run.log 2>&1 || fail "the project cache-dir pack exited non-zero"
strip_cr cache-proj-run.log | grep -qx "COMPRESS_OK" || fail "the project cache-dir pack did not finish"
[ "$(cache_files "$WORK/cache-proj" | wc -l)" -ge 1 ] ||
    fail "the project's cache directory received no cache file"
pass "cache dir: <CacheDirectory> survives project -> container -> run ($(cache_files "$WORK/cache-proj" | wc -l) cache file(s))"

GUI_EXE="$REPO_WIN/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
if [ -f "$GUI_EXE" ]; then
    CAOP_CAGENT_DIR="$(dirname "$STUB")" \
        "$GUI_EXE" --pack-project cacheproj.oaproj --output "$WORK/cache_proj_gui.exe" \
        --log "$WORK/cache-proj-gui.log" > /dev/null
    cmp cache_proj_cli.exe "$WORK/cache_proj_gui.exe" ||
        fail "the CLI and the GUI's PackBuilder disagree on a project with a cache directory"
    grep -q "WARN" "$WORK/cache-proj-gui.log" &&
        fail "the GUI warns about a supported cache directory"
    pass "cache dir parity: cmp silent, the GUI and the CLI write identical bytes for one .oaproj"
else
    echo "skip: $GUI_EXE not built"
fi

echo "== 3. project file form: pack, run =="
cat > project.oaproj <<EOF
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>$FIXTURES/payload_exe.exe</InputExe>
    <OutputExe>$WORK/project_out.exe</OutputExe>
    <OverrideCommandLine>false</OverrideCommandLine>
    <CommandLine></CommandLine>
  </Application>
  <Options>
    <CompressFiles>false</CompressFiles>
    <RegistryEnabled>true</RegistryEnabled>
  </Options>
  <VersionInformation>
    <Override>true</Override>
    <FileVersion>1.2.3.4</FileVersion>
    <FileDescription>OpenAppPacker CLI acceptance payload</FileDescription>
    <ProductName>OpenAppPacker</ProductName>
    <ProductVersion>1.2.3.4</ProductVersion>
  </VersionInformation>
  <Icon>
    <UseOriginalIcon>true</UseOriginalIcon>
    <IconPath></IconPath>
  </Icon>
  <SplashScreen>
    <Enabled>false</Enabled>
    <ImagePath></ImagePath>
    <DisplayTime>false</DisplayTime>
    <Seconds>2</Seconds>
    <HideWhenWindowShown>true</HideWhenWindowShown>
  </SplashScreen>
  <FileSystem>
    <Package>
      <Node name="&lt;ExeDir&gt;" virtual="&lt;ExeDir&gt;" directory="true" type="External" predefined="true">
        <Node name="config.txt" virtual="&lt;ExeDir&gt;\config.txt" directory="false" type="Embedded" source="config.txt" />
        <Node name="blob.bin" virtual="&lt;ExeDir&gt;\data\blob.bin" directory="false" type="Embedded" source="blob.bin" />
      </Node>
    </Package>
  </FileSystem>
  <Registry>
    <Key name="HKEY_LOCAL_MACHINE" type="External" predefined="true">
      <Key name="Software" type="External" predefined="true">
        <Key name="CAgentCliDemo" type="External">
          <Value name="Greeting" kind="String" type="Embedded" data="hello-project" />
          <Value name="Level" kind="DWord" type="Embedded" data="7" />
          <Value name="" kind="Binary" type="Embedded" data="c0ffee" />
        </Key>
      </Key>
    </Key>
  </Registry>
</OpenAppPackerProject>
EOF

"$CLI" pack project.oaproj --stub "$STUB" --verbose > project-pack.log
[ -f project_out.exe ] || fail "project pack did not write project_out.exe"
./project_out.exe > project.log 2>&1 || fail "packed project_out.exe exited non-zero"
strip_cr project.log | grep -qx "PAYLOAD_OK" || fail "project payload did not print PAYLOAD_OK"
strip_cr project.log | grep -Fqx 'PAYLOAD_IMAGE_PATH=C:\payload_exe.exe' ||
    fail "project payload did not run at C:\\payload_exe.exe"
# A project written before <CacheDirectory> existed loads with no directory, so
# the container carries no kind 9 entry and the stub keeps its default.
"$CLI" info project_out.exe > project-info.txt || fail "info failed on the project pack"
if grep -q "^cache dir:" project-info.txt; then
    fail "a project without <CacheDirectory> produced a cache-directory entry"
fi
pass "project pack ran: PAYLOAD_OK at C:\\payload_exe.exe (version resource applied, no cache directory)"

echo "== 4. repack: a carried container is replaced, not appended to =="
# all.exe is itself a packed stub. Packing onto it must keep only its PE image
# as the prefix. The proof needs no second tool: packing the same payload onto
# the clean stub has to produce the same bytes, because the prefix is identical.
"$CLI" pack --input "Z:\payload_exe.exe=$FIXTURES/payload_exe.exe" \
    --stub all.exe --output forced.exe > forced-pack.log
grep -Fq "replacing the existing container" forced-pack.log ||
    fail "the CLI did not report replacing the carried container"
"$CLI" pack --input "Z:\payload_exe.exe=$FIXTURES/payload_exe.exe" \
    --stub "$STUB" --output forced_fresh.exe > forced-fresh-pack.log
cmp forced.exe forced_fresh.exe ||
    fail "repacking over a packed stub differs from packing onto the clean stub"
"$CLI" info forced.exe > forced-info.txt || fail "info failed on the repacked image"
grep -Fq "1 entry, 0 registry values, payload #0" forced-info.txt ||
    fail "repack did not leave exactly one entry (the old overlay survived)"
grep -Fq "bytes at offset $(stat -c%s "$STUB")" forced-info.txt ||
    fail "repack did not keep exactly the clean stub's PE image as its prefix"
pass "repack over an existing container replaces it without --force and equals a fresh pack byte for byte"

echo "== 5. help and exit codes =="
"$CLI" --help > help.txt || fail "--help exited non-zero"
for flag in --input --output --file --dll --reg --vdelete --vdelete-key --vdelete-value \
            --icon --version --splash --splash-time --splash-hide-on-window \
            --virtualize-writes --cmdline --debug-log --compress --stub --verbose --project \
            --run-as-virtual-exe --share-virtual-environment --allow-packed-input \
            --cache-uncompressed --cache-dir; do
    grep -Fq -- "$flag" help.txt || fail "--help does not document $flag"
done
grep -Fq "exit codes:" help.txt || fail "--help does not document exit codes"
grep -Fq "0  success" help.txt || fail "--help does not document exit code 0"

set +e
"$CLI" pack --bogus > bad.out 2> bad.err
BAD_CODE=$?
set -e
[ "$BAD_CODE" -eq 1 ] || fail "bad flag exited $BAD_CODE, expected 1"
grep -Fq "unknown option '--bogus'" bad.err || fail "bad flag message is unclear"
if grep -Fq "   at " bad.err; then fail "bad flag printed a stack trace"; fi
pass "--help lists every option; a bad flag exits 1 with a clear message"

set +e
"$CLI" info "$STUB" > /dev/null 2> info-plain.err
INFO_CODE=$?
set -e
[ "$INFO_CODE" -eq 2 ] || fail "info on a plain stub exited $INFO_CODE, expected 2"
pass "info on a file without a container exits 2"

echo
echo "== summary =="
echo "stub           : $STUB"
ls -l direct.exe all.exe project_out.exe forced.exe forced_fresh.exe | awk '{print $5, $9}'
echo "direct payload :"
strip_cr direct.log | grep '^NATIVE_' | sed 's/^/  /'
echo "project payload:"
strip_cr project.log | grep '^PAYLOAD_' | sed 's/^/  /'
echo
echo "ALL ACCEPTANCE CHECKS PASSED"
