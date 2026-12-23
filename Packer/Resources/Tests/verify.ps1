#requires -Version 5.1
<#
    Acceptance run for PeResourcePatcher.

    Patches a copy of a real Windows binary with a version resource and with an
    icon extracted from that same binary, then reads the result back through the
    shell's version provider and System.Drawing (the two places Explorer reads),
    checks the section table across repeated applications, and confirms the
    patched image still starts.

    Every check prints PASS/FAIL; the script exits non-zero if any failed.

    usage:
        powershell -ExecutionPolicy Bypass -File Resources\Tests\verify.ps1
#>
[CmdletBinding()]
param(
    [string]$SourceExe = "$env:SystemRoot\System32\notepad.exe",
    [string]$AssemblyPath,
    [string]$WorkDir
)

if (-not $AssemblyPath) {
    $AssemblyPath = Join-Path $PSScriptRoot '..\..\bin\agentD\OpenAppPacker.Packing.dll'
}
if (-not $WorkDir) {
    $WorkDir = Join-Path $PSScriptRoot '..\..\bin\agentD\acceptance'
}

$ErrorActionPreference = 'Stop'
$script:failures = 0

function Check([string]$name, [bool]$condition, [string]$detail) {
    if ($condition) {
        Write-Host ("PASS  {0}" -f $name) -ForegroundColor Green
    } else {
        Write-Host ("FAIL  {0}  ({1})" -f $name, $detail) -ForegroundColor Red
        $script:failures++
    }
}

function Get-FileSha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
}

function Get-PeLayout([string]$path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $lfanew = [BitConverter]::ToInt32($bytes, 0x3C)
    $count = [BitConverter]::ToUInt16($bytes, $lfanew + 6)
    $optionalSize = [BitConverter]::ToUInt16($bytes, $lfanew + 20)
    $optional = $lfanew + 24
    $table = $optional + $optionalSize
    $names = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $count; $i++) {
        $offset = $table + $i * 40
        $name = [System.Text.Encoding]::ASCII.GetString($bytes, $offset, 8).TrimEnd([char]0)
        $names.Add($name)
    }
    [pscustomobject]@{
        Sections    = $count
        Names       = $names
        Resource2   = $names.Contains('.rsrc2')
        SizeOfImage = [BitConverter]::ToUInt32($bytes, $optional + 56)
    }
}

function New-VersionFields {
    $fields = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $fields['FileDescription'] = 'OpenAppPacker Test'
    $fields['ProductName'] = 'Probe'
    $fields['FileVersion'] = '2.3.4.5'
    $fields['ProductVersion'] = '2.3.4.5'
    return $fields
}

if (-not (Test-Path -LiteralPath $AssemblyPath)) {
    throw "assembly not found: $AssemblyPath (build packer first)"
}
Add-Type -Path (Resolve-Path -LiteralPath $AssemblyPath)
Add-Type -AssemblyName System.Drawing

if (Test-Path -LiteralPath $WorkDir) {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force
}
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$source = Join-Path $WorkDir 'source.exe'
Copy-Item -LiteralPath $SourceExe -Destination $source
Write-Host ("source : {0} ({1} bytes)" -f $SourceExe, (Get-Item -LiteralPath $source).Length)

$patcher = New-Object OpenAppPacker.Packing.Resources.PeResourcePatcher

# ---- icon: take the binary's own icon, save it as a real .ico -----------------
$icon = [System.Drawing.Icon]::ExtractAssociatedIcon($source)
if ($null -eq $icon) { throw "ExtractAssociatedIcon returned null for $source" }
$icoPath = Join-Path $WorkDir 'extracted.ico'
$stream = [System.IO.File]::Create($icoPath)
try { $icon.Save($stream) } finally { $stream.Dispose() }
$iconBytes = [System.IO.File]::ReadAllBytes($icoPath)
Write-Host ("icon   : {0} bytes from the source binary" -f $iconBytes.Length)

# ---- apply icon + version in one rebuild -------------------------------------
$originalBytes = [System.IO.File]::ReadAllBytes($source)
$fields = New-VersionFields
$patched = $patcher.Apply($originalBytes, $iconBytes, $fields)
$out1 = Join-Path $WorkDir 'out.exe'
[System.IO.File]::WriteAllBytes($out1, $patched)
Write-Host ("out    : {0} ({1} bytes, was {2})" -f $out1, $patched.Length, $originalBytes.Length)

# ---- what the shell's version provider reports --------------------------------
$info = (Get-Item -LiteralPath $out1).VersionInfo
Write-Host ("version: FileDescription='{0}' FileVersion='{1}' ProductVersion='{2}' ProductName='{3}'" -f `
            $info.FileDescription, $info.FileVersion, $info.ProductVersion, $info.ProductName)
Check 'VersionInfo.FileDescription' ($info.FileDescription -eq 'OpenAppPacker Test') $info.FileDescription
Check 'VersionInfo.FileVersion'     ($info.FileVersion -eq '2.3.4.5')                $info.FileVersion
Check 'VersionInfo.ProductVersion'  ($info.ProductVersion -eq '2.3.4.5')             $info.ProductVersion
Check 'VersionInfo.ProductName'     ($info.ProductName -eq 'Probe')                  $info.ProductName

# ---- what Explorer reads for the icon ----------------------------------------
$extracted = [System.Drawing.Icon]::ExtractAssociatedIcon($out1)
Check 'ExtractAssociatedIcon(out.exe)' ($null -ne $extracted) 'null icon'
if ($null -ne $extracted) { $extracted.Dispose() }

# ---- section table, first pass -----------------------------------------------
$layout1 = Get-PeLayout $out1
Write-Host ("sections 1x: {0} [{1}] .rsrc2={2} SizeOfImage=0x{3:X}" -f `
            $layout1.Sections, ($layout1.Names -join ','), $layout1.Resource2, $layout1.SizeOfImage)
Check '1x .rsrc2 present' ($layout1.Resource2) 'missing'

# ---- apply a second time: must strip and replace, never stack ----------------
$patched2 = $patcher.Apply($patched, $iconBytes, $fields)
$out2 = Join-Path $WorkDir 'out2.exe'
[System.IO.File]::WriteAllBytes($out2, $patched2)
$layout2 = Get-PeLayout $out2
Write-Host ("sections 2x: {0} [{1}] .rsrc2={2} SizeOfImage=0x{3:X}" -f `
            $layout2.Sections, ($layout2.Names -join ','), $layout2.Resource2, $layout2.SizeOfImage)
Check '2x section count unchanged' ($layout2.Sections -eq $layout1.Sections) `
      ("{0} -> {1}" -f $layout1.Sections, $layout2.Sections)
Check '2x only one .rsrc2' (($layout2.Names | Where-Object { $_ -eq '.rsrc2' }).Count -eq 1) `
      ($layout2.Names -join ',')
$info2 = (Get-Item -LiteralPath $out2).VersionInfo
Check '2x version survives' ($info2.FileDescription -eq 'OpenAppPacker Test' -and $info2.FileVersion -eq '2.3.4.5') `
      ("{0} / {1}" -f $info2.FileDescription, $info2.FileVersion)

# ---- no-op must be byte identical --------------------------------------------
$noop = Join-Path $WorkDir 'noop.exe'
[System.IO.File]::WriteAllBytes($noop, $patcher.Apply($originalBytes, $null, $null))
$hashBefore = Get-FileSha256 $source
$hashAfter = Get-FileSha256 $noop
Write-Host ("no-op  : {0}" -f $hashAfter)
Check 'no-op byte identical' ($hashBefore -eq $hashAfter) ("{0} != {1}" -f $hashBefore, $hashAfter)

# ---- a version-only patch still emits a FileVersion string --------------------
$onlyDescription = New-Object 'System.Collections.Generic.Dictionary[string,string]'
$onlyDescription['FileDescription'] = 'Only A Description'
$out3 = Join-Path $WorkDir 'description-only.exe'
[System.IO.File]::WriteAllBytes($out3, $patcher.Apply($originalBytes, $null, $onlyDescription))
$info3 = (Get-Item -LiteralPath $out3).VersionInfo
Write-Host ("fallback: FileVersion='{0}' FileDescription='{1}'" -f $info3.FileVersion, $info3.FileDescription)
Check 'description-only keeps a FileVersion' (-not [string]::IsNullOrEmpty($info3.FileVersion)) 'empty'
Check 'description-only keeps its text' ($info3.FileDescription -eq 'Only A Description') $info3.FileDescription

# ---- the patched image still starts ------------------------------------------
$process = Start-Process -FilePath $out1 -PassThru
Start-Sleep -Milliseconds 1500
$process.Refresh()
if ($process.HasExited) {
    Write-Host ("launch : exited with code 0x{0:X8}" -f $process.ExitCode)
    # 0xC000007B / 0xC0000142 are the loader's "image is broken" codes.
    Check 'out.exe starts' (($process.ExitCode -eq 0) -or (($process.ExitCode -band 0xFFFF0000) -ne 0xC0000000)) `
          ("exit 0x{0:X8}" -f $process.ExitCode)
} else {
    Write-Host ("launch : running (pid {0})" -f $process.Id)
    Check 'out.exe starts' $true ''
    Stop-Process -Id $process.Id -Force
    $process.WaitForExit()
}

# notepad.exe on Windows 11 hands off to the packaged app and exits at once, so
# a live PID is proven on a second, long-running image patched the same way.
$hostExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (Test-Path -LiteralPath $hostExe) {
    $hostCopy = Join-Path $WorkDir 'patched-host.exe'
    Copy-Item -LiteralPath $hostExe -Destination $hostCopy
    [System.IO.File]::WriteAllBytes($hostCopy, $patcher.Apply(
        [System.IO.File]::ReadAllBytes($hostCopy), $iconBytes, $fields))
    $hostInfo = (Get-Item -LiteralPath $hostCopy).VersionInfo
    Write-Host ("host   : FileVersion='{0}' FileDescription='{1}'" -f $hostInfo.FileVersion, $hostInfo.FileDescription)
    Check 'patched host keeps the version' ($hostInfo.FileVersion -eq '2.3.4.5' -and $hostInfo.FileDescription -eq 'OpenAppPacker Test') `
          ("{0} / {1}" -f $hostInfo.FileDescription, $hostInfo.FileVersion)

    $hostProcess = Start-Process -FilePath $hostCopy -WindowStyle Hidden -PassThru `
                                 -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 20'
    Start-Sleep -Seconds 2
    $alive = $null -ne (Get-Process -Id $hostProcess.Id -ErrorAction SilentlyContinue)
    Write-Host ("launch : patched host pid {0} alive={1}" -f $hostProcess.Id, $alive)
    Check 'patched host process exists' $alive ("pid {0}" -f $hostProcess.Id)
    if ($alive) {
        Stop-Process -Id $hostProcess.Id -Force
        $hostProcess.WaitForExit()
        Check 'patched host process killed' ($null -eq (Get-Process -Id $hostProcess.Id -ErrorAction SilentlyContinue)) 'still running'
    }
}

if ($script:failures -ne 0) {
    Write-Host ("`n{0} check(s) FAILED" -f $script:failures) -ForegroundColor Red
    exit 1
}
Write-Host "`nALL CHECKS PASSED" -ForegroundColor Green
exit 0
