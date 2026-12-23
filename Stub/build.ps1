[CmdletBinding()]
param(
    [switch]$Clean,
    [ValidateSet('x64', 'Win32')]
    [string]$Arch = 'x64'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Definition

# One build tree per target architecture, the same convention as the Stub tree's
# other build directories: build/ for x64, build32/ for Win32. A shared tree would keep stale objects,
# because CMake refuses to switch the generator platform of an existing cache.
if ($Arch -eq 'Win32') {
    $build = Join-Path $root 'build32'
} else {
    $build = Join-Path $root 'build'
}

if ($Clean -and (Test-Path $build)) {
    Remove-Item -Recurse -Force $build
}

Write-Host "Configuring OpenAppPacker Stub for $Arch -> $build"
# Prefer the Visual Studio 17 2022 generator where it is installed. Newer build
# hosts (for example the windows-2025-vs2026 runner image) ship only a later
# Visual Studio, so fall back to CMake's default generator in that case.
$preferred = "Visual Studio 17 2022"
cmake -S $root -B $build -G $preferred -A $Arch
if ($LASTEXITCODE -ne 0) {
    if (Test-Path $build) { Remove-Item -Recurse -Force $build }
    Write-Host "Generator '$preferred' is not available; retrying with CMake's default generator"
    cmake -S $root -B $build -A $Arch
}
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed ($LASTEXITCODE)" }

cmake --build $build --config Release --parallel
if ($LASTEXITCODE -ne 0) { throw "cmake build failed ($LASTEXITCODE)" }

Write-Host ""
Write-Host "Build OK ($Arch) -> $build\bin\Release"
Get-ChildItem (Join-Path $build 'bin\Release') -File -ErrorAction SilentlyContinue |
    Format-Table Name, Length -AutoSize
