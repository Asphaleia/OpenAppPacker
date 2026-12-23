#!/usr/bin/env bash
#
# run-tests.sh -- the packed-input detector, end to end at the library level.
#
#   * builds Packer (the shared validation path all three front ends use)
#   * compiles PayloadImageTests.cs.txt into a harness against the built DLL
#   * synthesizes every image the checks need (no binaries are committed):
#     UPX0/UPX1, .vmp0, .themida, .mpress1, .aspack, .enigma1, .petite,
#     .pklst, .yP, .neolit, case and padding variants, an unnamed packer with a
#     high-entropy RWX section, a small entry-point stub that must be accepted
#     beside a large one that must not, a section that lies about its raw size,
#     a UPX0 name with trailing garbage, three large-header images, and three
#     images the entropy rule must NOT flag
#   * compiles a real anycpu managed exe with the framework csc, so the .NET
#     false-positive check is against a real CLR image rather than a mock
#   * checks the normal compiled fixture and the managed exe are accepted, that
#     every signature is refused by name, that the entropy signal names its
#     section, and that the explicit override reports what it let through
#
# The fixtures are also emitted for OpenAppPackerCLI/tests/run-packed-input.sh,
# which proves the CLI and GUI refuse and override with the same words and the
# same bytes. Pass --emit-only to write them and stop.
#
# Usage:  ./run-tests.sh [--emit-only]
#         STUB_BIN=... ./run-tests.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PACKER_ROOT="$(cd "$HERE/../.." && pwd)"
REPO_ROOT="$(cd "$PACKER_ROOT/.." && pwd)"
STUB_BIN="${STUB_BIN:-$REPO_ROOT/Stub/build/bin/Release}"
STUB_BIN_WIN="$(cygpath -m "$STUB_BIN" 2>/dev/null || echo "$STUB_BIN")"
WORK="${WORK:-${TMPDIR:-/tmp}/packer-payload-tests}"
EMIT_ONLY="${1:-}"

WORK_WIN="$(cygpath -m "$WORK" 2>/dev/null || echo "$WORK")"
WORK_NATIVE="$(cygpath -w "$WORK" 2>/dev/null || echo "$WORK")"
HERE_WIN="$(cygpath -m "$HERE" 2>/dev/null || echo "$HERE")"
PACKER_WIN="$(cygpath -m "$PACKER_ROOT" 2>/dev/null || echo "$PACKER_ROOT")"

NORMAL="$STUB_BIN_WIN/payload_app.exe"
[ -f "$NORMAL" ] || {
    echo "missing fixture: $NORMAL (build Stub first, or set STUB_BIN)" >&2
    exit 1
}

echo "== build Packer =="
dotnet build "$PACKER_WIN/Packer.csproj" -c Release -v quiet

echo "== build harness =="
rm -rf "$WORK"
mkdir -p "$WORK/harness" "$WORK/managed"

cat > "$WORK/harness/Harness.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net48</TargetFramework>
    <LangVersion>7.3</LangVersion>
    <AssemblyName>PayloadImageTests</AssemblyName>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <GenerateAssemblyInfo>false</GenerateAssemblyInfo>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Program.cs" />
    <Reference Include="OpenAppPacker.Packing">
      <HintPath>PACKER_BIN</HintPath>
    </Reference>
  </ItemGroup>
</Project>
EOF
sed -i "s#PACKER_BIN#$PACKER_WIN/bin/Release/net48/OpenAppPacker.Packing.dll#" "$WORK/harness/Harness.csproj"

cp "$HERE/PayloadImageTests.cs.txt" "$WORK/harness/Program.cs"
TOOL="$WORK/harness/bin/Release/net48/PayloadImageTests.exe"

dotnet build "$WORK_WIN/harness/Harness.csproj" -c Release -v quiet

echo "== build a real anycpu managed exe =="
CSC="/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
[ -f "$CSC" ] || CSC="/c/Windows/Microsoft.NET/Framework/v4.0.30319/csc.exe"
[ -f "$CSC" ] || { echo "csc.exe not found; cannot build the .NET fixture" >&2; exit 1; }

cat > "$WORK/managed/ManagedProbe.cs" <<'EOF'
internal static class ManagedProbe
{
    private static int Main()
    {
        return 0;
    }
}
EOF

"$CSC" /nologo /target:exe /platform:anycpu /optimize+ \
    "/out:$WORK_NATIVE\\managed\\ManagedProbe.exe" "$WORK_NATIVE\\managed\\ManagedProbe.cs" > /dev/null
MANAGED="$WORK_WIN/managed/ManagedProbe.exe"

if [ "$EMIT_ONLY" = "--emit-only" ]; then
    "$TOOL" "$NORMAL" "$MANAGED" "$WORK_WIN/fixtures" --emit-only
    echo "fixtures emitted in $WORK_WIN/fixtures"
    exit 0
fi

echo "== PayloadImage checks =="
"$TOOL" "$NORMAL" "$MANAGED" "$WORK_WIN/fixtures"
