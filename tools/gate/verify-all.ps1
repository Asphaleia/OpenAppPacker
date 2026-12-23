# verify-all.ps1 -- companion for verify-all.sh.
#
# The bash harness owns the checks and the pass/fail decisions.  This script
# provides the two things bash/MSYS cannot do reliably on Windows:
#
#   Run       launch one child with redirected stdout/stderr, a hard timeout,
#             kill the whole process tree if it hangs, and prove the tree died.
#   RunTests  the same for every test_*.exe in a directory, in one PowerShell
#             process so the per-suite overhead stays small.
#   Report    turn the harness's tab-separated check records into the
#             machine-readable JSON and the human-readable verify-latest.txt.
#   Hygiene   pre-build cleanup: terminate leftover product/test processes that
#             would hold build outputs or skew tests, wait, and verify they are
#             gone.  Prints what it killed; exits 0 either way because the bash
#             harness owns the pass/fail decision (survivors are its failure).
#
# It never decides that a check passed: statuses arrive from verify-all.sh.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Run', 'RunTests', 'Report', 'Hygiene')]
    [string]$Action,

    # Run
    [string]$Exe,
    [string]$Arguments = '',
    [string]$WorkDir,
    [string]$OutFile,
    [string]$ErrFile,
    [string]$MetaFile,
    [int]$TimeoutSec = 300,

    # RunTests
    [string]$Dir,
    [string]$OutDir,

    # Report
    [string]$Records,
    [string]$OutJson,
    [string]$OutTxt,
    [string]$RepoRoot = '',
    [string]$RunId = '',
    [long]$TotalMs = 0,
    [string]$TestsTable = ''
)

$ErrorActionPreference = 'Stop'

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-Alive {
    param([int]$ProcId)
    return [bool](Get-Process -Id $ProcId -ErrorAction SilentlyContinue)
}

function Get-DescendantIds {
    param([int]$RootId)
    $result = New-Object System.Collections.Generic.List[int]
    try {
        $all = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId)
    } catch {
        return @()
    }
    $queue = New-Object System.Collections.Generic.Queue[int]
    $queue.Enqueue($RootId)
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        foreach ($proc in $all) {
            $childId = [int]$proc.ProcessId
            if ([int]$proc.ParentProcessId -eq $current -and -not $result.Contains($childId)) {
                $result.Add($childId)
                $queue.Enqueue($childId)
            }
        }
    }
    return @($result.ToArray())
}

# Kill the started process and every descendant, then prove none survived.
function Stop-ProcessTree {
    param([int]$RootId)

    $descendants = @(Get-DescendantIds -RootId $RootId)
    $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
    if (Test-Path -LiteralPath $taskkill) {
        & $taskkill /PID $RootId /T /F 2>$null | Out-Null
    } else {
        Stop-Process -Id $RootId -Force -ErrorAction SilentlyContinue
    }

    Start-Sleep -Milliseconds 400

    $tracked = @($RootId) + $descendants
    $stillAlive = @()
    foreach ($id in $tracked) {
        if (Test-Alive -ProcId $id) { $stillAlive += $id }
    }
    foreach ($id in $stillAlive) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
    }
    if ($stillAlive.Count -gt 0) { Start-Sleep -Milliseconds 300 }

    $survivors = @()
    foreach ($id in $tracked) {
        if (Test-Alive -ProcId $id) { $survivors += $id }
    }

    return [pscustomobject]@{
        KillVerified = ($survivors.Count -eq 0)
        Survivors    = @($survivors)
        Tracked      = @($tracked)
    }
}

function Invoke-ChildProcess {
    param(
        [string]$ExePath,
        [string]$ArgLine,
        [string]$WorkingDirectory,
        [string]$StdOutPath,
        [string]$StdErrPath,
        [int]$Timeout
    )

    if (-not (Test-Path -LiteralPath $ExePath)) {
        if ($StdOutPath) { Write-Utf8NoBom -Path $StdOutPath -Text '' }
        if ($StdErrPath) { Write-Utf8NoBom -Path $StdErrPath -Text "verify-all.ps1: executable not found: $ExePath" }
        return [pscustomobject]@{
            ExitCode     = 127
            TimedOut     = $false
            DurationMs   = [long]0
            Pid          = 0
            KillVerified = $true
            Leftover     = $false
            Survivors    = @()
        }
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $ArgLine
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    $startedId = $proc.Id
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $exited = $proc.WaitForExit($Timeout * 1000)
    $timedOut = $false
    $killVerified = $true
    $survivors = @()

    if (-not $exited) {
        $timedOut = $true
        $kill = Stop-ProcessTree -RootId $startedId
        $killVerified = $kill.KillVerified
        $survivors = @($kill.Survivors)
        [void]$proc.WaitForExit(10000)
    } else {
        $proc.WaitForExit()
    }

    try { $stdout = $stdoutTask.Result } catch { $stdout = '' }
    try { $stderr = $stderrTask.Result } catch { $stderr = '' }
    $watch.Stop()

    if ($StdOutPath) { Write-Utf8NoBom -Path $StdOutPath -Text $stdout }
    if ($StdErrPath) { Write-Utf8NoBom -Path $StdErrPath -Text $stderr }

    $exitCode = 124
    if (-not $timedOut -and $proc.HasExited) { $exitCode = $proc.ExitCode }
    $leftover = Test-Alive -ProcId $startedId

    return [pscustomobject]@{
        ExitCode     = $exitCode
        TimedOut     = $timedOut
        DurationMs   = [long]$watch.ElapsedMilliseconds
        Pid          = $startedId
        KillVerified = $killVerified
        Leftover     = $leftover
        Survivors    = @($survivors)
    }
}

function Format-Meta {
    param($Result)
    $lines = @(
        ('exit_code={0}' -f $Result.ExitCode),
        ('timed_out={0}' -f $Result.TimedOut.ToString().ToLowerInvariant()),
        ('duration_ms={0}' -f $Result.DurationMs),
        ('pid={0}' -f $Result.Pid),
        ('kill_verified={0}' -f $Result.KillVerified.ToString().ToLowerInvariant()),
        ('leftover={0}' -f $Result.Leftover.ToString().ToLowerInvariant()),
        ('survivors={0}' -f (@($Result.Survivors) -join ','))
    )
    return ($lines -join "`n") + "`n"
}

# ------------------------------------------------------------- hygiene -----
#
# A GUI or CLI left running from an interactive pass keeps
# bin\Release\net48\*.exe open.  MSBuild then cannot copy over it and emits
# MSB3026 retries plus MSB3027/MSB3021 errors, so the gate goes red for a clean
# tree.  Kill those leftovers before the first build, wait, and prove they are
# gone.  Targets: product image names (OpenAppPacker, OpenAppPackerCLI, cagent)
# anywhere, and payload_*/test_* images only when their path is inside the repo
# (the generic prefixes belong to other software outside it).

function Get-ProcessSnapshot {
    try {
        return @(Get-CimInstance Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath)
    } catch {
        return @()
    }
}

function Test-ProductImageName {
    param([string]$Name)
    $base = [System.IO.Path]::GetFileNameWithoutExtension($Name)
    if (-not $base) { return $false }
    foreach ($known in @('OpenAppPacker', 'OpenAppPackerCLI', 'cagent')) {
        if ([string]::Equals($base, $known, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-PathUnderRoot {
    param([string]$Path, [string]$Root)
    if (-not $Path -or -not $Root) { return $false }
    $full = $Path.Replace('/', '\')
    $base = $Root.TrimEnd('\', '/').Replace('/', '\')
    return $full.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase)
}

# The harness's own process chain must never be a target, even if somebody
# renamed a wrapper to test_*.exe.
function Get-AncestorIds {
    param($Snapshot, [int]$StartId)
    $parentOf = @{}
    foreach ($proc in $Snapshot) { $parentOf[[int]$proc.ProcessId] = [int]$proc.ParentProcessId }
    $ids = New-Object System.Collections.Generic.List[int]
    $current = $StartId
    for ($i = 0; $i -lt 64; $i++) {
        if (-not $parentOf.ContainsKey($current)) { break }
        $parent = $parentOf[$current]
        if ($parent -le 0 -or $ids.Contains($parent)) { break }
        $ids.Add($parent)
        $current = $parent
    }
    return @($ids.ToArray())
}

function Get-HygieneTargets {
    param($Snapshot, [string]$Root, [int[]]$ExcludeIds)

    $targets = New-Object System.Collections.Generic.List[object]
    foreach ($proc in $Snapshot) {
        $procId = [int]$proc.ProcessId
        if ($ExcludeIds -contains $procId) { continue }
        $name = [string]$proc.Name
        if (-not $name) { continue }
        $base = [System.IO.Path]::GetFileNameWithoutExtension($name)
        $why = ''
        if (Test-ProductImageName $name) {
            $why = 'product image name'
        } elseif (($base -like 'payload_*') -or ($base -like 'test_*')) {
            $exePath = [string]$proc.ExecutablePath
            # Never touch a concurrent working tree: .analysis\wt-* belongs to a
            # parallel agent whose tests run for minutes at a time, and killing
            # one of those is interference, not hygiene.
            $inWorktree = $exePath -match '[\\/]\.analysis[\\/]wt-[^\\/]+[\\/]'
            if ((-not $inWorktree) -and (Test-PathUnderRoot $exePath $Root)) {
                $why = 'test/payload image inside repo'
            }
        }
        if ($why) {
            $targets.Add([pscustomobject]@{
                ProcessId = $procId
                Name      = $name
                Path      = [string]$proc.ExecutablePath
                Why       = $why
            })
        }
    }
    return @($targets.ToArray())
}

function Invoke-Hygiene {
    param([string]$Root, [string]$MetaPath)

    $snapshot = Get-ProcessSnapshot
    $ancestors = @(Get-AncestorIds -Snapshot $snapshot -StartId $PID)
    $exclude = @([int]$PID) + @($ancestors)
    $targets = @(Get-HygieneTargets -Snapshot $snapshot -Root $Root -ExcludeIds $exclude)

    $killed = New-Object System.Collections.Generic.List[object]
    $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
    foreach ($target in $targets) {
        # Re-check identity immediately before killing: Windows reuses PIDs, and
        # striking a recycled PID would kill an unrelated process.
        $live = Get-Process -Id $target.ProcessId -ErrorAction SilentlyContinue
        if (-not $live) { continue }
        $liveBase = [System.IO.Path]::GetFileNameWithoutExtension($live.ProcessName)
        $wantBase = [System.IO.Path]::GetFileNameWithoutExtension($target.Name)
        if (-not [string]::Equals($liveBase, $wantBase, [StringComparison]::OrdinalIgnoreCase)) { continue }

        if (Test-Path -LiteralPath $taskkill) {
            & $taskkill /PID $target.ProcessId /T /F 2>$null | Out-Null
        } else {
            Stop-Process -Id $target.ProcessId -Force -ErrorAction SilentlyContinue
        }
        $killed.Add($target)
    }

    # Wait for handles to drop, then verify that nothing still matches. A test
    # process killed inside a syscall can outlive taskkill's immediate return, and
    # a process that is already exiting must not be reported as "refused to die":
    # that is a false red in the stage that exists to prevent false reds. So wait
    # up to 15 s, re-issue the kill twice for anything still alive, and only then
    # call it a survivor.
    $survivors = @()
    $waitStart = Get-Date
    $deadline = $waitStart.AddSeconds(15)
    $rekillAt = @(2, 6)
    $rekillDone = @{}
    do {
        Start-Sleep -Milliseconds 250
        $after = Get-ProcessSnapshot
        $survivors = @(Get-HygieneTargets -Snapshot $after -Root $Root -ExcludeIds $exclude)
        if ($survivors.Count -eq 0) { break }
        $elapsed = ((Get-Date) - $waitStart).TotalSeconds
        foreach ($mark in $rekillAt) {
            if ($elapsed -ge $mark -and -not $rekillDone.ContainsKey($mark)) {
                $rekillDone[$mark] = $true
                foreach ($s in $survivors) {
                    if (Test-Path -LiteralPath $taskkill) {
                        & $taskkill /PID $s.ProcessId /T /F 2>$null | Out-Null
                    } else {
                        Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    } while ($survivors.Count -gt 0 -and (Get-Date) -lt $deadline)
    $waitedMs = [int](((Get-Date) - $waitStart).TotalMilliseconds)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('scanned=' + $snapshot.Count)
    $lines.Add('targets=' + $targets.Count)
    $lines.Add('killed=' + $killed.Count)
    $lines.Add('survivors=' + $survivors.Count)
    $lines.Add('waited_ms=' + $waitedMs)
    foreach ($k in $killed) {
        $lines.Add('kill=' + $k.ProcessId + "`t" + $k.Name + "`t" + $k.Path + "`t" + $k.Why)
    }
    foreach ($s in $survivors) {
        $lines.Add('survivor=' + $s.ProcessId + "`t" + $s.Name + "`t" + $s.Path + "`t" + $s.Why)
    }
    Write-Utf8NoBom -Path $MetaPath -Text (($lines -join "`n") + "`n")

    Write-Output ('HYGIENE_SCANNED=' + $snapshot.Count)
    Write-Output ('HYGIENE_TARGETS=' + $targets.Count)
    Write-Output ('HYGIENE_KILLED=' + $killed.Count)
    Write-Output ('HYGIENE_SURVIVORS=' + $survivors.Count)
}

# ---------------------------------------------------------------- actions ---

if ($Action -eq 'Run') {
    if (-not $OutFile -or -not $MetaFile) {
        Write-Error 'Run: -OutFile and -MetaFile are required'
        exit 2
    }
    $result = Invoke-ChildProcess -ExePath $Exe -ArgLine $Arguments -WorkingDirectory $WorkDir `
        -StdOutPath $OutFile -StdErrPath $ErrFile -Timeout $TimeoutSec
    Write-Utf8NoBom -Path $MetaFile -Text (Format-Meta -Result $result)
    exit 0
}

if ($Action -eq 'Hygiene') {
    if (-not $MetaFile) {
        Write-Error 'Hygiene: -MetaFile is required'
        exit 2
    }
    Invoke-Hygiene -Root $RepoRoot -MetaPath $MetaFile
    exit 0
}

if ($Action -eq 'RunTests') {
    if (-not $Dir -or -not $OutDir) {
        Write-Error 'RunTests: -Dir and -OutDir are required'
        exit 2
    }
    if (-not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    }

    $exes = @(Get-ChildItem -LiteralPath $Dir -Filter 'test_*.exe' -File | Sort-Object Name)
    $manifest = New-Object System.Collections.Generic.List[string]

    # NOTE: this must not be named $exe. PowerShell variable names are
    # case-insensitive, so $exe would collide with the script's [string]$Exe
    # parameter, coerce the FileInfo to a string, and make .FullName empty.
    foreach ($testExe in $exes) {
        $base = [System.IO.Path]::GetFileNameWithoutExtension($testExe.Name)
        $stdoutPath = Join-Path $OutDir ($base + '.stdout.txt')
        $stderrPath = Join-Path $OutDir ($base + '.stderr.txt')
        $result = Invoke-ChildProcess -ExePath $testExe.FullName -ArgLine '' -WorkingDirectory $Dir `
            -StdOutPath $stdoutPath -StdErrPath $stderrPath -Timeout $TimeoutSec
        $manifest.Add(($testExe.Name + "`t" + $result.ExitCode + "`t" +
            $result.TimedOut.ToString().ToLowerInvariant() + "`t" + $result.DurationMs + "`t" +
            $result.KillVerified.ToString().ToLowerInvariant() + "`t" + $result.Leftover.ToString().ToLowerInvariant()))
    }

    Write-Utf8NoBom -Path (Join-Path $OutDir 'manifest.tsv') -Text (($manifest -join "`n") + "`n")
    exit 0
}

if ($Action -eq 'Report') {
    if (-not $Records -or -not $OutJson -or -not $OutTxt) {
        Write-Error 'Report: -Records, -OutJson and -OutTxt are required'
        exit 2
    }
    if (-not (Test-Path -LiteralPath $Records)) {
        Write-Error "Report: records file not found: $Records"
        exit 2
    }

    $rows = @(Import-Csv -LiteralPath $Records -Delimiter "`t" -Header `
        Stage, Id, Name, Status, DurationMs, Expected, Actual, Detail)

    $checks = New-Object System.Collections.Generic.List[object]
    foreach ($row in $rows) {
        if (-not $row.Id) { continue }
        $ms = [long]0
        [void][long]::TryParse([string]$row.DurationMs, [ref]$ms)
        $checks.Add([pscustomobject]@{
            stage       = [string]$row.Stage
            id          = [string]$row.Id
            name        = [string]$row.Name
            status      = [string]$row.Status
            duration_ms = $ms
            expected    = [string]$row.Expected
            actual      = [string]$row.Actual
            detail      = [string]$row.Detail
        })
    }

    $passCount = @($checks | Where-Object { $_.status -eq 'PASS' }).Count
    $failCount = @($checks | Where-Object { $_.status -eq 'FAIL' }).Count
    $skipCount = @($checks | Where-Object { $_.status -eq 'SKIP' }).Count
    $overall = 'FAIL'
    if ($checks.Count -gt 0 -and $failCount -eq 0 -and $skipCount -eq 0) { $overall = 'PASS' }

    $stageOrder = @('hygiene', 'build', 'test', 'parity', 'runtime', 'security')
    foreach ($extra in @($checks | ForEach-Object { $_.stage } | Select-Object -Unique)) {
        if ($stageOrder -notcontains $extra) { $stageOrder += $extra }
    }

    $stages = New-Object System.Collections.Generic.List[object]
    foreach ($stageName in $stageOrder) {
        $group = @($checks | Where-Object { $_.stage -eq $stageName })
        if ($group.Count -eq 0) { continue }
        $stageChecks = New-Object System.Collections.Generic.List[object]
        foreach ($check in $group) {
            $stageChecks.Add([pscustomobject]@{
                id          = $check.id
                name        = $check.name
                status      = $check.status
                duration_ms = $check.duration_ms
                expected    = $check.expected
                actual      = $check.actual
                detail      = $check.detail
            })
        }
        $stages.Add([pscustomobject]@{
            name   = $stageName
            checks = @($stageChecks.ToArray())
        })
    }

    $generated = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $jsonObject = [pscustomobject]@{
        schema        = 1
        harness       = 'verify-all'
        generated_utc = $generated
        run_id        = $RunId
        repo_root     = $RepoRoot
        duration_ms   = $TotalMs
        overall       = $overall
        counts        = [pscustomobject]@{
            total = $checks.Count
            pass  = $passCount
            fail  = $failCount
            skip  = $skipCount
        }
        stages        = @($stages.ToArray())
    }

    $json = $jsonObject | ConvertTo-Json -Depth 10
    Write-Utf8NoBom -Path $OutJson -Text ($json + "`n")

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('OpenAppPacker acceptance harness -- verify-all')
    [void]$sb.AppendLine('Generated (UTC): ' + $generated)
    [void]$sb.AppendLine('Repo          : ' + $RepoRoot)
    [void]$sb.AppendLine('Run id        : ' + $RunId)
    [void]$sb.AppendLine(('Duration      : {0:N1} s' -f ($TotalMs / 1000.0)))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine(('SUMMARY: {0}  ({1} checks: {2} pass, {3} fail, {4} skip)' -f `
        $overall, $checks.Count, $passCount, $failCount, $skipCount))

    foreach ($stage in $stages) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('== ' + $stage.name.ToUpperInvariant() + ' ==')
        foreach ($check in $stage.checks) {
            $line = '  {0,-4} {1,-38} {2,8} ms  {3}' -f `
                $check.status, $check.id, $check.duration_ms, $check.actual
            [void]$sb.AppendLine($line.TrimEnd())
        }
    }

    if ($TestsTable -and (Test-Path -LiteralPath $TestsTable)) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('TEST SUITE COUNTS')
        foreach ($line in [System.IO.File]::ReadAllLines($TestsTable)) {
            [void]$sb.AppendLine('  ' + $line.TrimEnd())
        }
    }

    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('FAILURES AND SKIPS')
    $problem = @($checks | Where-Object { $_.status -ne 'PASS' })
    if ($problem.Count -eq 0) {
        [void]$sb.AppendLine('  none')
    } else {
        foreach ($check in $problem) {
            [void]$sb.AppendLine(('  [{0}] {1} -- {2}' -f $check.status, $check.id, $check.name))
            [void]$sb.AppendLine('      expected: ' + $check.expected)
            [void]$sb.AppendLine('      actual  : ' + $check.actual)
            [void]$sb.AppendLine('      where   : ' + $check.detail)
        }
    }

    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('RESULT: ' + $overall)
    Write-Utf8NoBom -Path $OutTxt -Text $sb.ToString()

    Write-Output ('REPORT_OVERALL=' + $overall)
    Write-Output ('REPORT_PASS=' + $passCount)
    Write-Output ('REPORT_FAIL=' + $failCount)
    Write-Output ('REPORT_SKIP=' + $skipCount)
    exit 0
}

Write-Error ('unknown action: ' + $Action)
exit 2
