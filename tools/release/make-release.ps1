[CmdletBinding()]
param(
    # Release version, e.g. 0.1.0 or 0.1.0-rc.1. A leading 'v' is accepted.
    # When omitted, -Tag is used, else the exact git tag at HEAD, else
    # 0.0.0-dev.<short-sha>.
    [string]$Version = '',

    # Release tag, e.g. v0.1.0; kept as a convenience for callers that have a
    # tag rather than a bare version.
    [string]$Tag = '',

    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    # Where the staging folder and the zip are written. Default: <repo>\dist.
    [string]$OutputDir = '',

    # Use the outputs already in the build trees instead of building first.
    [switch]$SkipBuild,

    # Stage the folder but do not zip it.
    [switch]$NoZip
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repo 'dist'
}

function Normalize-Version([string]$raw) {
    $v = $raw.Trim()
    if ($v.StartsWith('v') -or $v.StartsWith('V')) {
        $v = $v.Substring(1)
    }
    if ($v -notmatch '^(\d+(?:\.\d+){0,2})(?:-([0-9A-Za-z][0-9A-Za-z.-]*))?$') {
        throw "version '$raw' is not a numeric version; expected e.g. 0.1.0, 0.1.0-rc.1 or tag v0.1.0"
    }
    $nums = @($Matches[1].Split('.'))
    while ($nums.Count -lt 3) {
        $nums += '0'
    }
    $out = $nums -join '.'
    if ($Matches[2]) {
        $out = "$out-" + $Matches[2]
    }
    return $out
}

function Get-PeMachine([string]$path) {
    $stream = [System.IO.File]::OpenRead($path)
    try {
        $reader = New-Object System.IO.BinaryReader($stream)
        $stream.Position = 0x3C
        $lfanew = $reader.ReadInt32()
        if ($lfanew -le 0 -or ($lfanew + 6) -gt $stream.Length) {
            throw "not a PE file: $path"
        }
        $stream.Position = $lfanew + 4
        return [int]$reader.ReadUInt16()
    } finally {
        $stream.Dispose()
    }
}

function Invoke-Checked([string]$label, [scriptblock]$body) {
    Write-Host "== $label"
    & $body
    if ($LASTEXITCODE -ne 0) {
        throw "$label failed (exit $LASTEXITCODE)"
    }
}

# ------------------------------------------------------------------ version --

if (-not [string]::IsNullOrWhiteSpace($Tag)) {
    $rawVersion = $Tag
} elseif (-not [string]::IsNullOrWhiteSpace($Version)) {
    $rawVersion = $Version
} else {
    $headTags = @(& git -C $repo tag --points-at HEAD 2>$null | Where-Object { $_ -match '^v\d' } | Sort-Object)
    if ($headTags.Count -gt 0) {
        $rawVersion = $headTags[0]
    } else {
        $sha = @(& git -C $repo rev-parse --short HEAD 2>$null)
        if ($sha.Count -gt 0 -and $sha[0]) {
            $rawVersion = '0.0.0-dev.' + $sha[0].Trim()
        } else {
            $rawVersion = '0.0.0-dev'
        }
    }
}

$Version = Normalize-Version $rawVersion
$stageName = "OpenAppPacker-$Version-win"
Write-Host "OpenAppPacker release $Version"

# -------------------------------------------------------------------- build --

$stubBuild = Join-Path $repo 'Stub\build.ps1'
$dotnetProjects = @(
    @{ Name = 'Packer'; Path = 'Packer\Packer.csproj' },
    @{ Name = 'OpenAppPackerCLI'; Path = 'OpenAppPackerCLI\OpenAppPackerCLI.csproj' },
    @{ Name = 'OpenAppPacker GUI'; Path = 'OpenAppPacker\src\OpenAppPacker\OpenAppPacker.csproj' }
)

if (-not $SkipBuild) {
    $ErrorActionPreference = 'Stop'
    Write-Host "== Stub x64 build"
    & $stubBuild -Arch x64
    if ($LASTEXITCODE -ne 0) { throw "Stub x64 build failed (exit $LASTEXITCODE)" }

    Write-Host "== Stub x86 build"
    & $stubBuild -Arch Win32
    if ($LASTEXITCODE -ne 0) { throw "Stub x86 build failed (exit $LASTEXITCODE)" }

    foreach ($project in $dotnetProjects) {
        $projPath = Join-Path $repo $project.Path
        Invoke-Checked "dotnet build $($project.Name) -c $Configuration" {
            & dotnet build $projPath -c $Configuration -nologo "-p:Version=$Version"
        }
    }
} else {
    Write-Host "== Skipping build (-SkipBuild); using existing outputs"
}

# -------------------------------------------------------------------- stage --

$binaries = @(
    @{ Src = "OpenAppPacker\src\OpenAppPacker\bin\$Configuration\net48\OpenAppPacker.exe"; Dst = 'OpenAppPacker.exe' },
    @{ Src = "OpenAppPackerCLI\bin\$Configuration\net48\OpenAppPackerCLI.exe"; Dst = 'OpenAppPackerCLI.exe' },
    @{ Src = "Packer\bin\$Configuration\net48\OpenAppPacker.Packing.dll"; Dst = 'OpenAppPacker.Packing.dll' },
    @{ Src = "Stub\build\bin\$Configuration\cagent.exe"; Dst = 'stub\cagent.exe' },
    @{ Src = "Stub\build\bin\$Configuration\clr_bootstrap.dll"; Dst = 'stub\clr_bootstrap.dll' },
    @{ Src = "Stub\build32\bin\$Configuration\cagent.exe"; Dst = 'stub\x86\cagent.exe' },
    @{ Src = "Stub\build32\bin\$Configuration\clr_bootstrap.dll"; Dst = 'stub\x86\clr_bootstrap.dll' }
)

foreach ($binary in @($binaries)) {
    $src = Join-Path $repo $binary.Src
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "missing build output: $src (run without -SkipBuild, or build the stub/front ends first)"
    }
    if ($binary.Dst.EndsWith('.exe')) {
        $cfg = $src + '.config'
        if (Test-Path -LiteralPath $cfg -PathType Leaf) {
            $binaries += @{ Src = $binary.Src + '.config'; Dst = $binary.Dst + '.config' }
        }
    }
}

foreach ($check in @(
    @{ Path = 'Stub\build\bin\' + $Configuration + '\cagent.exe'; Machine = 0x8664; Label = 'x64 stub' },
    @{ Path = 'Stub\build32\bin\' + $Configuration + '\cagent.exe'; Machine = 0x014c; Label = 'x86 stub' }
)) {
    $full = Join-Path $repo $check.Path
    $machine = Get-PeMachine $full
    if ($machine -ne $check.Machine) {
        throw ("{0} at {1} has PE machine 0x{2:X4}, expected 0x{3:X4}" -f $check.Label, $full, $machine, $check.Machine)
    }
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
$stage = Join-Path $OutputDir $stageName
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stage | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'stub\x86') | Out-Null

foreach ($binary in $binaries) {
    $src = Join-Path $repo $binary.Src
    $dst = Join-Path $stage $binary.Dst
    $parent = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

# Release notes/README: stamp the version into the shipped README.txt.
$readmeTemplate = Join-Path $PSScriptRoot 'RELEASE-README.txt'
$readmeText = [System.IO.File]::ReadAllText($readmeTemplate).Replace('{{VERSION}}', $Version)
[System.IO.File]::WriteAllText(
    (Join-Path $stage 'README.txt'),
    $readmeText,
    (New-Object System.Text.UTF8Encoding($false)))

# Project docs, when the tree carries them.
foreach ($doc in @('LICENSE', 'README.md', 'THIRD-PARTY-NOTICES.md')) {
    $docPath = Join-Path $repo $doc
    if (Test-Path -LiteralPath $docPath -PathType Leaf) {
        Copy-Item -LiteralPath $docPath -Destination (Join-Path $stage $doc) -Force
    }
}

# The Inter typeface is embedded in OpenAppPacker.exe; OFL 1.1 requires its
# licence text to travel with every copy of the font.
$oflSource = Join-Path $repo 'OpenAppPacker\src\OpenAppPacker\Assets\fonts\OFL-Inter.txt'
if (-not (Test-Path -LiteralPath $oflSource -PathType Leaf)) {
    throw "OFL-Inter.txt not found at $oflSource"
}
Copy-Item -LiteralPath $oflSource -Destination (Join-Path $stage 'OFL-Inter.txt') -Force

$required = @(
    'OpenAppPacker.exe',
    'OpenAppPackerCLI.exe',
    'OpenAppPacker.Packing.dll',
    'stub/cagent.exe',
    'stub/clr_bootstrap.dll',
    'stub/x86/cagent.exe',
    'stub/x86/clr_bootstrap.dll',
    'OFL-Inter.txt'
)

Write-Host ""
Write-Host "Staged ${stageName}:"
Get-ChildItem -LiteralPath $stage -Recurse -File |
    Sort-Object FullName |
    ForEach-Object {
        $rel = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
        Write-Host ("  {0,-34} {1,10} bytes" -f $rel, $_.Length)
    }

foreach ($item in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $stage ($item.Replace('/', '\'))))) {
        throw "staged folder is missing required entry: $item"
    }
}

if ($NoZip) {
    Write-Host ""
    Write-Host "Skipped zip (-NoZip). Stage folder: $stage"
    return
}

# ---------------------------------------------------------------------- zip --

Add-Type -AssemblyName System.IO.Compression | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem | Out-Null

$zip = Join-Path $OutputDir "$stageName.zip"
if (Test-Path -LiteralPath $zip) {
    Remove-Item -LiteralPath $zip -Force
}

$files = @(Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName)
$stream = [System.IO.File]::Open($zip, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite)
try {
    # Entry names are written with forward slashes explicitly so the zip is
    # readable by any extractor, not only Windows tools.
    $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($file in $files) {
            $rel = $file.FullName.Substring($stage.Length + 1).Replace('\', '/')
            $entry = $archive.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = [DateTimeOffset]$file.LastWriteTime
            $input = [System.IO.File]::OpenRead($file.FullName)
            try {
                $output = $entry.Open()
                try {
                    $input.CopyTo($output)
                } finally {
                    $output.Dispose()
                }
            } finally {
                $input.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
} finally {
    $stream.Dispose()
}

# Read the zip back and prove the required entries are at the root.
$verify = [System.IO.Compression.ZipFile]::OpenRead($zip)
try {
    $names = @($verify.Entries | ForEach-Object { $_.FullName })
    foreach ($item in $required) {
        if ($names -notcontains $item) {
            throw "zip is missing required entry: $item"
        }
    }
    $entryCount = $names.Count
} finally {
    $verify.Dispose()
}

$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$shaFile = "$zip.sha256"
[System.IO.File]::WriteAllText(
    $shaFile,
    "$hash  $([System.IO.Path]::GetFileName($zip))`n",
    (New-Object System.Text.UTF8Encoding($false)))

$zipSize = (Get-Item -LiteralPath $zip).Length
Write-Host ""
Write-Host "Release zip: $zip"
Write-Host ("  size   : {0} bytes ({1} entries)" -f $zipSize, $entryCount)
Write-Host "  sha256 : $hash"
Write-Host "  sha file: $shaFile"
