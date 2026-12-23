#!/usr/bin/env bash
#
# run-tests.sh -- reproduces the container writer verification end to end.
#
#   * compiles Packer/Container in isolation (the shared Packer.csproj may be
#     mid-edit; the library sources are the same)
#   * builds the harness in tests/ContainerTests.cs.txt
#   * packs every entry kind, then reads the image back through the container
#     reader: the reader inflates every entry, each entry is extracted and
#     compared byte for byte with the file it came from, and the header and
#     record shape are asserted from the parsed dump
#   * proves the writer is deterministic: the same inputs pack to the same bytes
#   * runs the packed executables against the real cagent.exe stub
#
# WHAT REPLACED THE ORACLE, AND WHY
# The former combined tree's cagent_pack.exe used to be the oracle: this suite
# packed the same inputs with both writers and required byte-identical output.
# That tool is being removed from the product, so the comparison has no right
# side any more. In its place, four assertions that need no external reference:
#   1. `verify` reads every entry back through ContainerReader and inflates
#      compressed ones, so a broken record or deflate stream fails here;
#   2. `extract` + `cmp` proves each entry's logical bytes are identical to the
#      source file, which is the property the oracle was standing in for;
#   3. `dump` asserts the container header (version, flags, entry/value counts,
#      payload index) and each record's virtual path, so a layout change is
#      visible instead of merely "different from the old tool";
#   4. a second pack of the same inputs must produce the same bytes, so the
#      writer cannot become nondeterministic unnoticed.
# A recorded SHA-256 baseline of the packed image was considered and rejected:
# the image starts with cagent.exe, which is rebuilt from source, so its bytes
# legitimately change on a stub rebuild. The baseline would fail for that
# reason, not for a writer defect. Fixture digests are already asserted at run
# time (CAG_EXPECT_*), against values computed from the sources in this run.
#
# Usage:  ./run-tests.sh
#         PACKER_ROOT=... STUB_ROOT=... ./run-tests.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
# Native MSBuild cannot read an MSYS path; -m gives a mixed C:/... form.
PACKER_ROOT="${PACKER_ROOT:-$(cygpath -m "$REPO_ROOT/Packer" 2>/dev/null || echo "$REPO_ROOT/Packer")}"
STUB_ROOT="${STUB_ROOT:-$(cygpath -m "$REPO_ROOT/Stub" 2>/dev/null || echo "$REPO_ROOT/Stub")}"
BIN="${STUB_BIN:-$STUB_ROOT/build/bin/Release}"
WORK="${WORK:-${TMPDIR:-/tmp}/packer-container-tests}"
# Native MSBuild cannot read an MSYS /tmp path; -m gives a mixed C:/... form
# that both bash and the Windows tooling accept.
WORK="$(cygpath -m "$WORK" 2>/dev/null || echo "$WORK")"

STUB="$BIN/cagent.exe"

for f in "$STUB" "$BIN/payload_app.exe" "$BIN/payload.dll" \
         "$BIN/payload_compress.exe" "$BIN/payload_dll_native.dll" \
         "$BIN/payload_vdelete.exe"; do
    [ -f "$f" ] || { echo "missing fixture: $f (build Stub first: Stub\\build.ps1)" >&2; exit 1; }
done

rm -rf "$WORK"
mkdir -p "$WORK/lib" "$WORK/harness" "$WORK/data"

cat > "$WORK/lib/Lib.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net48</TargetFramework>
    <LangVersion>7.3</LangVersion>
    <AssemblyName>OpenAppPacker.Packing</AssemblyName>
    <RootNamespace>OpenAppPacker.Packing</RootNamespace>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <GenerateAssemblyInfo>false</GenerateAssemblyInfo>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="CONTAINER_DIR/*.cs" />
  </ItemGroup>
</Project>
EOF
sed -i "s#CONTAINER_DIR#$PACKER_ROOT/Container#" "$WORK/lib/Lib.csproj"

cat > "$WORK/harness/Harness.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net48</TargetFramework>
    <LangVersion>7.3</LangVersion>
    <AssemblyName>packertest</AssemblyName>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <GenerateAssemblyInfo>false</GenerateAssemblyInfo>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Program.cs" />
    <Reference Include="OpenAppPacker.Packing">
      <HintPath>../lib/bin/Release/net48/OpenAppPacker.Packing.dll</HintPath>
    </Reference>
  </ItemGroup>
</Project>
EOF

cp "$HERE/ContainerTests.cs.txt" "$WORK/harness/Program.cs"
TOOL="$WORK/harness/bin/Release/net48/packertest.exe"

echo "== build container writer =="
dotnet build "$WORK/lib/Lib.csproj" -c Release -v quiet
echo "== build harness =="
dotnet build "$WORK/harness/Harness.csproj" -c Release -v quiet

cd "$WORK/data"
printf 'cfg=42\n' > config.txt
printf 'tiny payload kept raw\n' > tiny.txt

python3 - <<'PY'
import struct, zlib, random

def chunk(t, d):
    c = t + d
    return struct.pack(">I", len(d)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)

ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
raw = b"\x00\xff\x00\x00"
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
open("splash.png", "wb").write(png)

random.seed(1234)
words = [b"alpha ", b"bravo ", b"charlie ", b"delta ", b"echo ", b"foxtrot ", b"golf "]
blob = bytearray()
while len(blob) < 1024 * 1024:
    if random.random() < 0.7:
        blob += random.choice(words)
    else:
        blob += bytes(random.getrandbits(8) for _ in range(8))
open("blob.bin", "wb").write(blob[:1024 * 1024])
open("notes.txt", "wb").write(b"".join(
    b"line %d: the quick brown fox jumps over the lazy dog\n" % i for i in range(4000)))
PY

fail() { echo "FAIL: $*" >&2; exit 1; }

# entry_index <image> <virtual-path>
# `dump` prints one line per record whose last field is path='<virtual path>'.
# Compare the whole quoted tail in bash, not in awk: -v would eat the
# backslashes in a Windows path.
entry_index() {
    local image="$1" want="path='$2'" line rest
    while IFS= read -r line; do
        line="${line%$'\r'}"
        case "$line" in
            entry\ *) ;;
            *) continue ;;
        esac
        [ "${line: -${#want}}" = "$want" ] || continue
        rest="${line#entry }"
        echo "${rest%% *}"
        return
    done < <("$TOOL" dump "$image")
}

# roundtrip <image> <virtual-path> <source>
# The reader hands the entry's logical bytes back (inflating if needed); they
# must equal the file the entry was built from, byte for byte.
roundtrip() {
    local image="$1" vpath="$2" source="$3" index
    index="$(entry_index "$image" "$vpath")"
    [ -n "$index" ] || fail "entry '$vpath' is missing from $(basename "$image")"
    "$TOOL" extract "$image" "$index" roundtrip.bin > /dev/null
    cmp roundtrip.bin "$source" ||
        fail "entry '$vpath' in $(basename "$image") differs from $source byte for byte"
    echo "   $vpath == $(basename "$source") ($(stat -c%s "$source") bytes)"
}

# dump_has <image> <literal text that must appear in the parsed dump>
dump_has() {
    "$TOOL" dump "$1" | grep -Fq -- "$2" || fail "$(basename "$1"): parsed dump has no '$2'"
}

echo "== 1. native pack: reader round-trip, determinism, run =="
"$TOOL" pack --stub "$STUB" --out native_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry

"$TOOL" pack --stub "$STUB" --out native_cs2.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry

cmp native_cs.exe native_cs2.exe || fail "the same inputs packed to different bytes"
echo "   deterministic: two packs of one input are byte-identical"

"$TOOL" verify native_cs.exe | grep -q 'VERIFY OK' || fail "reader could not read the native pack back"
roundtrip native_cs.exe 'Z:\payload_app.exe' "$BIN/payload_app.exe"
roundtrip native_cs.exe 'Z:\payload.dll' "$BIN/payload.dll"
roundtrip native_cs.exe 'Z:\data\config.txt' config.txt
dump_has native_cs.exe 'version=1'
dump_has native_cs.exe 'flags=0'
dump_has native_cs.exe 'entries=3 values=1 payload=0'
dump_has native_cs.exe "name='Greeting' type=1"
echo "   header: version 1 (no v2 record needed), flags 0, 3 entries, 1 registry value, payload #0"

./native_cs.exe > native.log 2>&1 || fail "packed native payload exited non-zero"
grep -q '^NATIVE_OK$' native.log || fail "packed native payload did not print NATIVE_OK"
echo "   payload ran: $(grep -c '^NATIVE_' native.log) NATIVE_* checks, exit 0"

echo "== 2. every entry kind + splash + flags: reader round-trip + determinism =="
"$TOOL" pack --stub "$STUB" --out all_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --splash splash.png splash.png 2500 1 \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --file 'Z:\data\blob.bin' blob.bin \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --reg 'HKLM\Software\CAgentDemo' Level dword 42 \
    --reg 'HKLM\Software\CAgentDemo' - hex deadbeef \
    --delete-file 'C:\Windows\notepad.exe' \
    --delete-file 'C:\ghost.txt=C:\real\ghost.txt' \
    --delete-key 'HKLM\Software\GhostKey' \
    --delete-value 'HKLM\Software\GhostKey' GhostValue \
    --delete-value 'HKLM\Software\GhostKey' - \
    --virtualize-writes

"$TOOL" pack --stub "$STUB" --out all_cs2.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --splash splash.png splash.png 2500 1 \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --file 'Z:\data\blob.bin' blob.bin \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --reg 'HKLM\Software\CAgentDemo' Level dword 42 \
    --reg 'HKLM\Software\CAgentDemo' - hex deadbeef \
    --delete-file 'C:\Windows\notepad.exe' \
    --delete-file 'C:\ghost.txt=C:\real\ghost.txt' \
    --delete-key 'HKLM\Software\GhostKey' \
    --delete-value 'HKLM\Software\GhostKey' GhostValue \
    --delete-value 'HKLM\Software\GhostKey' - \
    --virtualize-writes

cmp all_cs.exe all_cs2.exe || fail "the same inputs packed to different bytes"
echo "   deterministic: two packs of one input are byte-identical"

"$TOOL" verify all_cs.exe | grep -q 'VERIFY OK' || fail "reader could not read the all-kinds pack back"
roundtrip all_cs.exe 'Z:\payload_app.exe' "$BIN/payload_app.exe"
roundtrip all_cs.exe 'Z:\payload.dll' "$BIN/payload.dll"
roundtrip all_cs.exe 'Z:\data\config.txt' config.txt
roundtrip all_cs.exe 'Z:\data\blob.bin' blob.bin
dump_has all_cs.exe 'version=2'
dump_has all_cs.exe 'flags=1'
dump_has all_cs.exe 'entries=10 values=3 payload=0'
dump_has all_cs.exe "splash label='splash.png' timeout=2500 flags=1"
dump_has all_cs.exe "path='C:\Windows\notepad.exe'"
dump_has all_cs.exe "extra='C:\real\ghost.txt'"
dump_has all_cs.exe "path='C:\ghost.txt'"
dump_has all_cs.exe "path='HKLM\Software\GhostKey'"
echo "   header: v2, VirtualizeWrites, 10 entries, 3 values, splash 2500 ms, delete kinds 5-7"

echo "== 3. compression: reader round-trip + run =="
"$TOOL" pack --stub "$STUB" --out comp_cs.exe \
    --payload 'C:\payload_compress.exe' "$BIN/payload_compress.exe" \
    --dll 'Z:\payload_dll_native.dll' "$BIN/payload_dll_native.dll" \
    --file 'Z:\data\blob.bin' blob.bin \
    --file 'Z:\data\notes.txt' notes.txt \
    --file 'Z:\data\tiny.txt' tiny.txt \
    --compress-dll --compress-file

VERIFY_OUT="$("$TOOL" verify comp_cs.exe)"
echo "$VERIFY_OUT" | grep -q 'VERIFY OK' || fail "reader could not inflate the packed entries"
INFLATED="$(echo "$VERIFY_OUT" | grep -c '(inflated)' || true)"
[ "$INFLATED" -ge 3 ] || fail "only $INFLATED entries were compressed, expected the DLL and two data files"
roundtrip comp_cs.exe 'C:\payload_compress.exe' "$BIN/payload_compress.exe"
roundtrip comp_cs.exe 'Z:\payload_dll_native.dll' "$BIN/payload_dll_native.dll"
roundtrip comp_cs.exe 'Z:\data\blob.bin' blob.bin
roundtrip comp_cs.exe 'Z:\data\notes.txt' notes.txt
roundtrip comp_cs.exe 'Z:\data\tiny.txt' tiny.txt
echo "   reader inflated and byte-compared $INFLATED compressed entries; tiny.txt stayed raw"

digest() {
    python3 - "$1" <<'PY'
import sys
h = 0xcbf29ce484222325
d = open(sys.argv[1], "rb").read()
for b in d:
    h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
print("%d:%x" % (len(d), h))
PY
}

CAG_EXPECT_BLOB="$(digest blob.bin)" \
CAG_EXPECT_NOTES="$(digest notes.txt)" \
CAG_EXPECT_DLL="$(digest "$BIN/payload_dll_native.dll")" \
    ./comp_cs.exe > comp.log 2>&1 || fail "packed compressed payload exited non-zero"

grep -q '^COMPRESS_OK$' comp.log || fail "compressed payload did not print COMPRESS_OK"
grep -q 'COMPRESS_DLL_OK' comp.log || fail "compressed DLL did not load"
echo "   payload ran: COMPRESS_OK (3 compressed entries + compressed DLL load)"

echo "== 4. delete entries (kinds 5-7) at run time =="
mkdir -p vd/fixture/hidden
printf 'secret\n' > vd/fixture/secret.txt
printf 'control\n' > vd/fixture/control.txt
printf 'alias\n' > vd/fixture/alias_real.txt
printf 'aliasctrl\n' > vd/fixture/alias_control.txt
printf 'inner\n' > vd/fixture/hidden/inner.txt
DIR_WIN="$(cygpath -w "$WORK/data/vd/fixture" 2>/dev/null || echo "$WORK/data/vd/fixture")"
DIR_WIN="${DIR_WIN//\//\\}"

reg.exe add 'HKCU\Software\CAgentVDelete-Test' /v Secret /t REG_SZ /d secret /f > /dev/null
reg.exe add 'HKCU\Software\CAgentVDelete-Test' /ve /t REG_SZ /d default-secret /f > /dev/null
reg.exe add 'HKCU\Software\CAgentVDelete-Test' /v Control /t REG_SZ /d control /f > /dev/null
reg.exe add 'HKCU\Software\CAgentVDelete-Test\HiddenKey\Innermost' /f > /dev/null
reg.exe add 'HKCU\Software\CAgentVDelete-Test\KeepKey' /f > /dev/null

"$TOOL" pack --stub "$STUB" --out vdel_cs.exe \
    --payload 'C:\payload_vdelete.exe' "$BIN/payload_vdelete.exe" \
    --delete-file "$DIR_WIN\\secret.txt" \
    --delete-file "C:\\cagent-vdelete-alias.txt=$DIR_WIN\\alias_real.txt" \
    --delete-file "$DIR_WIN\\hidden" \
    --delete-key 'HKCU\Software\CAgentVDelete-Test\HiddenKey' \
    --delete-value 'HKCU\Software\CAgentVDelete-Test' Secret \
    --delete-value 'HKCU\Software\CAgentVDelete-Test' -

CAG_VDELETE_DIR="$DIR_WIN" \
CAG_VDELETE_FILE="$DIR_WIN\\secret.txt" \
CAG_VDELETE_CONTROL="$DIR_WIN\\control.txt" \
CAG_VDELETE_HIDDEN_DIR="$DIR_WIN\\hidden" \
CAG_VDELETE_INNER="$DIR_WIN\\hidden\\inner.txt" \
CAG_VDELETE_ALIAS_REAL="$DIR_WIN\\alias_real.txt" \
CAG_VDELETE_ALIAS_CTRL="$DIR_WIN\\alias_control.txt" \
CAG_VDELETE_KEY='Software\CAgentVDelete-Test' \
    ./vdel_cs.exe > vdel.log 2>&1 || fail "vdelete payload exited non-zero"

grep -q 'VDELETE OK' vdel.log || fail "vdelete payload reported a mismatch"
echo "   payload ran: VDELETE OK (kinds 5, 6 and 7 applied by the stub)"

reg.exe delete 'HKCU\Software\CAgentVDelete-Test' /f > /dev/null 2>&1 || true

echo "== 5. the writer's limits: compression, value-name and registry-key length =="
"$TOOL" limits

# The longest value name the reader accepts is 32766 characters: a
# NUL-terminated field, so one less than the 32767-unit string ceiling. It must
# pack, seed in the real stub and leave the payload running. One more character
# must be refused by the writer, with the limit in the message.
"$TOOL" pack --stub "$STUB" --out longname_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --reg-name-chars 32766 > longname-pack.log ||
    fail "a 32766-character value name did not pack"
grep -q 'WROTE' longname-pack.log || fail "the long-value-name pack wrote nothing"

./longname_cs.exe > longname.log 2>&1 || fail "packed exe with a 32766-character value name exited non-zero"
grep -q '^NATIVE_OK$' longname.log || fail "the stub did not seed a 32766-character value name"
echo "   value name at the limit (32766): packs, seeds in the stub, payload ran"

if "$TOOL" pack --stub "$STUB" --out longname_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --reg-name-chars 32767 > overname.log 2>&1; then
    fail "the writer accepted a 32767-character value name"
fi
grep -q '32766' overname.log || fail "the refusal does not name the 32766-character limit"
echo "   value name one past the limit (32767): refused, the message names the limit"

# The stub's registry store expands a hive root and copies the result into
# CAG_REG_MAX_PATH characters (1024, NUL included), then refuses a longer key at
# seed time. HKEY_LOCAL_MACHINE expands to "\Registry\Machine", one character
# shorter, so 1024 characters is the boundary that both packs and seeds; a key
# one character longer must be refused while the user is looking at the project,
# not produce an executable that exits with "cannot seed registry value".
"$TOOL" pack --stub "$STUB" --out longkey_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --reg-key-chars 1024 > longkey-pack.log ||
    fail "a 1024-character registry key did not pack"
grep -q 'WROTE' longkey-pack.log || fail "the long-key pack wrote nothing"

./longkey_cs.exe > longkey.log 2>&1 || fail "packed exe with a 1024-character registry key exited non-zero"
grep -q '^NATIVE_OK$' longkey.log || fail "the stub did not seed a 1024-character registry key"
echo "   registry key at the limit (1024): packs, seeds in the stub, payload ran"

if "$TOOL" pack --stub "$STUB" --out longkey_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --reg-key-chars 1025 > overkey.log 2>&1; then
    fail "the writer accepted a 1025-character registry key"
fi
grep -q '1024' overkey.log || fail "the refusal does not name the 1024-character limit"
echo "   registry key one past the limit (1025): refused, the message names the limit"

# The store also caps an expanded key path at 96 components, the hive's own
# counted in, so an HKEY_LOCAL_MACHINE key may carry 95 of its own.
"$TOOL" pack --stub "$STUB" --out deepkey_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --reg-components 95 > deepkey-pack.log ||
    fail "a 95-component registry key did not pack"
grep -q 'WROTE' deepkey-pack.log || fail "the deep-key pack wrote nothing"

./deepkey_cs.exe > deepkey.log 2>&1 || fail "packed exe with a 95-component registry key exited non-zero"
grep -q '^NATIVE_OK$' deepkey.log || fail "the stub did not seed a 95-component registry key"
echo "   registry key at the component limit (95 + hive = 96): packs, seeds in the stub, payload ran"

if "$TOOL" pack --stub "$STUB" --out deepkey_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --reg-components 96 > overdeep.log 2>&1; then
    fail "the writer accepted a 96-component registry key"
fi
grep -q '96' overdeep.log || fail "the refusal does not name the 96-component limit"
echo "   one component past the limit: refused, the message names 96"

# Delete-key and delete-value entries carry the same key path, so they go
# through the same cap; both must still apply in the real stub at 1024.
"$TOOL" pack --stub "$STUB" --out delkey_cs.exe \
    --payload 'Z:\payload_app.exe' "$BIN/payload_app.exe" \
    --dll 'Z:\payload.dll' "$BIN/payload.dll" \
    --file 'Z:\data\config.txt' config.txt \
    --reg 'HKLM\Software\CAgentDemo' Greeting sz hello-registry \
    --delete-key-chars 1024 --delete-value-chars 1024 > delkey-pack.log ||
    fail "a 1024-character delete-key/delete-value entry did not pack"
grep -q 'WROTE' delkey-pack.log || fail "the long-delete pack wrote nothing"

./delkey_cs.exe > delkey.log 2>&1 || fail "packed exe with 1024-character delete entries exited non-zero"
grep -q '^NATIVE_OK$' delkey.log || fail "the payload did not run with 1024-character delete entries"
grep -q 'vdel key' delkey.log || fail "the stub did not apply the 1024-character delete-key entry"
grep -q 'vdel value' delkey.log || fail "the stub did not apply the 1024-character delete-value entry"
if grep -q 'warning: cannot hide' delkey.log; then
    fail "the stub refused a 1024-character delete entry"
fi
echo "   delete-key and delete-value at 1024: pack, apply in the stub, payload ran"

echo "== 6. the shipped C reader at the same boundaries =="
VSWHERE="${VSWHERE:-/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe}"
VCVARS="${VCVARS:-}"
if [ -z "$VCVARS" ] && [ -f "$VSWHERE" ]; then
    VS_INSTALL="$("$VSWHERE" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>/dev/null | tr -d '\015' | head -1)"
    if [ -n "$VS_INSTALL" ] && [ -f "$VS_INSTALL/VC/Auxiliary/Build/vcvars64.bat" ]; then
        VCVARS="$VS_INSTALL/VC/Auxiliary/Build/vcvars64.bat"
    fi
fi
if [ -z "$VCVARS" ]; then
    CANDIDATES=(
        "/c/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Auxiliary/Build/vcvars64.bat"
        "/c/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Auxiliary/Build/vcvars64.bat"
        "/c/Program Files/Microsoft Visual Studio/2022/Community/VC/Auxiliary/Build/vcvars64.bat"
        "/c/Program Files/Microsoft Visual Studio/2022/Professional/VC/Auxiliary/Build/vcvars64.bat"
        "/c/Program Files/Microsoft Visual Studio/2022/Enterprise/VC/Auxiliary/Build/vcvars64.bat"
    )
    for v in "${CANDIDATES[@]}"; do
        if [ -f "$v" ]; then VCVARS="$v"; break; fi
    done
fi

if [ -z "$VCVARS" ]; then
    echo "skip: no MSVC found, cannot build the C reader contract test"
else
    mkdir -p "$WORK/reader"
    cp "$HERE/ReaderContract.c.txt" "$WORK/reader/ReaderContract.c"
    STUB_SRC_WIN="$(cygpath -m "$STUB_ROOT")"
    WORK_WIN="$(cygpath -m "$WORK")"
    VCVARS_WIN="$(cygpath -w "$VCVARS")"
    # Forward slashes only: the .bat needs no escaping and cl accepts them.
    {
        echo "@echo off"
        echo "call \"$VCVARS_WIN\" >nul || exit /b 1"
        echo "cd /d \"$WORK_WIN/reader\""
        echo "cl /nologo /W4 /I \"$STUB_SRC_WIN/include\" /I \"$STUB_SRC_WIN/src\" ReaderContract.c \"$STUB_SRC_WIN/src/container_read.c\" \"$STUB_SRC_WIN/src/cag_util.c\" /Fe:ReaderContract.exe"
    } > "$WORK/reader/build.bat"
    cmd.exe /c "$(cygpath -w "$WORK/reader/build.bat")" > reader-build.log 2>&1 ||
        { cat reader-build.log; fail "could not compile the C reader contract test"; }
    "$WORK/reader/ReaderContract.exe" || fail "the shipped C reader disagrees with the writer's limits"
fi

echo
echo "ALL CONTAINER WRITER TESTS PASSED"
