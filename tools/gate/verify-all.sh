#!/usr/bin/env bash
# verify-all.sh -- the one-command acceptance gate for OpenAppPacker.
#
#   bash tools/gate/verify-all.sh
#
# Stages (each check is PASS, FAIL or SKIP; SKIP is never a pass):
#   hygiene    Pre-build cleanup, always first: terminate leftover
#              OpenAppPacker/OpenAppPackerCLI/cagent processes anywhere, and
#              payload_*/test_* images inside the repo, that would hold build
#              outputs or skew tests.  Kills are recorded as informational;
#              a process that refuses to die is a failure naming its PID and
#              image path.
#   build      Stub x64 + Win32 via Stub/build.ps1, then Packer, CLI, GUI via
#              dotnet build -c Release.  CS1668 "Invalid search path" warnings
#              are counted separately as environmental and cannot mask a new
#              warning.  A build that fails only on MSB3026/MSB3027/MSB3021
#              (an output held by another process) is reported as one
#              "BLOCKED BY RUNNING PROCESS" failure naming the holder, and the
#              derived warnings check for that build is suppressed.
#   test       every test_*.exe in Stub/build[32]/bin/Release.  Suite totals
#              are parsed from the suite's own output; x64 and x86 totals are
#              compared.
#   parity     one fixture .oaproj (payload, embedded file, DLL, registry
#              value, compression on) packed by OpenAppPackerCLI and by the
#              GUI's headless --pack-project switch; outputs must be
#              byte-identical.
#   runtime    each packed output must exit 0 and print CMDLINE_PAYLOAD_OK;
#              OpenAppPackerCLI info must parse with the expected entry count
#              and header flags.
#   security   cag_stub.lib has no pack-time symbols, cagent.exe imports
#              exactly the five expected DLLs, and the product stub sources
#              contain no WinVerifyTrust/CryptCATAdmin signature forgery.
#
# Writes tools/gate/reports/verify-<UTC>.json and verify-latest.txt.
# Exit 0 only when every check passed; SKIP also makes the gate exit non-zero.
#
# Optional environment:
#   VERIFY_CLEAN=1              pass -Clean to both Stub builds (destructive to
#                               Stub\build and Stub\build32, off by default)
#   VERIFY_FIXTURE_PROJECT=...  use another .oaproj for the parity/runtime
#                               stages (used by the negative control)
#   VERIFY_EXPECT_ENTRIES=N     expected info entry count (default 4)
#   VERIFY_EXPECT_FLAGS=0x...   expected info header flags (default 0x00000000)

set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ROOT_WIN="$(cd "$ROOT" && pwd -W 2>/dev/null || printf '%s' "$ROOT")"
TOOLS="$SCRIPT_DIR"
TOOLS_WIN="$ROOT_WIN/tools/gate"
PS1="$TOOLS_WIN/verify-all.ps1"

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_ID="${RUN_TS}-$$"
WORK="$TOOLS/work/run-$RUN_ID"
REPORTS="$ROOT/tools/gate/reports"
RECORDS="$WORK/checks.tsv"
MATRIX="$WORK/tests-matrix.txt"
mkdir -p "$WORK" "$REPORTS"

REPORT_BASE="$REPORTS/verify-$RUN_TS"
n=1
while [ -e "$REPORT_BASE.json" ]; do
    REPORT_BASE="$REPORTS/verify-${RUN_TS}_$n"
    n=$((n + 1))
done
REPORT_JSON="$REPORT_BASE.json"
REPORT_TXT="$REPORTS/verify-latest.txt"
# A run that dies before write_report must not leave an older green
# verify-latest.txt behind looking like the current result.
rm -f "$REPORT_TXT" 2>/dev/null || true

DOTNET="$(command -v dotnet 2>/dev/null || true)"
PWSH="$(command -v powershell.exe 2>/dev/null || command -v powershell 2>/dev/null || true)"

N_PASS=0
N_FAIL=0
N_SKIP=0
STAGE_PRINTED=""
declare -A STATUS_BY_ID=()
declare -A X64_CHECKS=()
declare -A X86_CHECKS=()
SUITE_ORDER=()
declare -A SEEN_SUITE=()
ARCH_TOTAL_X64=0
ARCH_TOTAL_X86=0
ARCH_OK_X64=SKIP
ARCH_OK_X86=SKIP
PROCESS_RUNS=0
PROCESS_LEAK=0
PS_META=""
PS_LAST_RC=0

now_ms() { date +%s%3N; }
sanitize() { printf '%s' "${1:-}" | tr '\t\r\n' '   ' | tr '"' "'"; }
rel() {
    local p="${1:-}"
    case "$p" in
        "$ROOT"/*) printf '%s' "${p#"$ROOT"/}" ;;
        "$ROOT_WIN"/*) printf '%s' "${p#"$ROOT_WIN"/}" ;;
        *) printf '%s' "$p" ;;
    esac
}

abs_msys() {
    local p="${1:-}"
    case "$p" in
        [A-Za-z]:/*) printf '%s' "$p" ;;
        /*) printf '%s' "$p" ;;
        *) printf '%s/%s' "$ROOT" "$p" ;;
    esac
}

# Convert an MSYS or repo-relative path to a native D:/... path.
win_path() {
    local p d f
    p="$(abs_msys "${1:-}")"
    case "$p" in
        [A-Za-z]:/*) printf '%s' "$p"; return ;;
    esac
    # Paths inside the repo map directly; comparing after trailing-slash
    # normalisation keeps the repo root itself from being doubled.
    if [ "$p" = "$ROOT" ]; then printf '%s' "$ROOT_WIN"; return; fi
    case "$p" in
        "$ROOT"/*) printf '%s%s' "$ROOT_WIN" "${p#"$ROOT"}"; return ;;
    esac
    # Anything outside the repo: let the shell tell us its native form.
    d="$(dirname "$p")"
    f="$(basename "$p")"
    if [ -d "$d" ]; then
        printf '%s/%s' "$(cd "$d" 2>/dev/null && { pwd -W 2>/dev/null || pwd; })" "$f"
    else
        printf '%s' "$p"
    fi
}

stage_header() {
    if [ "$STAGE_PRINTED" != "$1" ]; then
        printf '\n== %s ==\n' "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')"
        STAGE_PRINTED="$1"
    fi
}

record() {
    local stage="$1" id="$2" name="$3" status="$4" ms="$5" expected="$6" actual="$7" detail="$8"
    local e a d
    e="$(sanitize "$expected")"
    a="$(sanitize "$actual")"
    d="$(sanitize "$detail")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$stage" "$id" "$name" "$status" "$ms" "$e" "$a" "$d" >>"$RECORDS"
    STATUS_BY_ID["$id"]="$status"
    case "$status" in
        PASS) N_PASS=$((N_PASS + 1)) ;;
        FAIL) N_FAIL=$((N_FAIL + 1)) ;;
        SKIP) N_SKIP=$((N_SKIP + 1)) ;;
    esac
    stage_header "$stage"
    printf '  [%-4s] %-42s %7s ms  %s\n' "$status" "$id" "$ms" "$a"
    if [ "$status" != PASS ]; then
        printf '           expected: %s\n' "$e"
        printf '           where   : %s\n' "$d"
    fi
}

status_of() { printf '%s' "${STATUS_BY_ID[${1:-}]:-MISSING}"; }
is_pass() { [ "$(status_of "$1")" = PASS ]; }

meta_val() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    grep -m1 "^${key}=" "$file" 2>/dev/null | cut -d= -f2- | tr -d '\r'
}

# Repeated key=value records (one per process) from the hygiene meta file.
meta_lines() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    grep -a "^${key}=" "$file" 2>/dev/null | cut -d= -f2- | tr -d '\r'
}

# pid<TAB>name<TAB>path<TAB>why -> "name (PID pid, path)"
fmt_proc_records() {
    awk -F'\t' 'NF >= 3 {
        line = $2 " (PID " $1
        if ($3 != "") { line = line ", " $3 }
        line = line ")"
        out = (out == "" ? line : out "; " line)
    } END { printf "%s", out }'
}

# One line that explains a failed child: stderr first, then stdout, then the
# last stdout line.  The CLI writes errors to stderr; the GUI writes its
# "ERROR: ..." lines to stdout, so a stderr-only message would be blank.
diagnose() {
    local out="${1:-}" err="${2:-}" msg=""
    if [ -f "$err" ]; then
        msg="$(grep -aE 'ERROR|error:|Error|failed|FAILED' "$err" 2>/dev/null | head -1)"
    fi
    if [ -z "$msg" ] && [ -f "$out" ]; then
        msg="$(grep -aE 'ERROR|error:|Error|failed|FAILED' "$out" 2>/dev/null | head -1)"
    fi
    if [ -z "$msg" ] && [ -f "$out" ]; then
        msg="$(tail -n 1 "$out" 2>/dev/null)"
    fi
    printf '%s' "$msg" | tr -d '\r' | cut -c1-220
}

ps_available() { [ -n "$PWSH" ] && [ -f "$PS1" ]; }

# Run one child through verify-all.ps1.  Sets PS_META and PS_LAST_RC.
ps_run_inner() {
    local exe="$1" args="$2" prefix="$3" timeout="$4" workdir="$5"
    local meta="${prefix}.meta"
    mkdir -p "$(dirname "$prefix")"
    rm -f "$meta" 2>/dev/null || true
    "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$PS1" \
        -Action Run \
        -Exe "$(win_path "$exe")" \
        -Arguments "$args" \
        -OutFile "$(win_path "${prefix}.stdout.txt")" \
        -ErrFile "$(win_path "${prefix}.stderr.txt")" \
        -MetaFile "$(win_path "$meta")" \
        -TimeoutSec "$timeout" \
        -WorkDir "$(win_path "$workdir")" \
        >"${prefix}.ps.log" 2>&1
    PS_LAST_RC=$?
    PS_META="$meta"
    if [ -f "$meta" ]; then
        PROCESS_RUNS=$((PROCESS_RUNS + 1))
        local kv lo
        kv="$(meta_val "$meta" kill_verified)"
        lo="$(meta_val "$meta" leftover)"
        if [ "$kv" != "true" ] || [ "$lo" != "false" ]; then
            PROCESS_LEAK=1
        fi
    fi
}

# -------------------------------------------------------------- hygiene -----
#
# Always the first stage.  A product or test process left behind by an earlier
# interactive pass keeps build outputs open; MSBuild then fails the copy and
# the gate goes red for a clean tree.  The companion script kills the matches,
# waits, verifies, and reports; this stage decides PASS/FAIL and records the
# kills as information rather than noise.

hygiene_stage() {
    stage_header hygiene
    local meta="$WORK/hygiene.txt" plog="$WORK/hygiene.log"

    if ! ps_available; then
        record hygiene hygiene:scan "Pre-build process scan" SKIP 0 \
            "process inventory scanned" "skipped: PowerShell runner unavailable" \
            "see build:toolchain-powershell"
        record hygiene hygiene:leftover-processes "Leftover build/test processes" SKIP 0 \
            "0 leftover OpenAppPacker/cagent/payload_*/test_* processes" \
            "skipped: PowerShell runner unavailable" "see build:toolchain-powershell"
        return
    fi

    local t0 rc ms
    t0="$(now_ms)"
    "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$PS1" \
        -Action Hygiene \
        -RepoRoot "$ROOT_WIN" \
        -MetaFile "$(win_path "$meta")" >"$plog" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))

    local scanned targets killed survivors
    scanned="$(meta_val "$meta" scanned)"
    targets="$(meta_val "$meta" targets)"
    killed="$(meta_val "$meta" killed)"
    survivors="$(meta_val "$meta" survivors)"

    if [ "$rc" -ne 0 ] || [ ! -f "$meta" ] || [ -z "$scanned" ]; then
        record hygiene hygiene:scan "Pre-build process scan" FAIL "$ms" \
            "process inventory scanned" \
            "scan failed: exit $rc, meta $([ -f "$meta" ] && echo present || echo missing)" \
            "$(rel "$plog")"
        record hygiene hygiene:leftover-processes "Leftover build/test processes" SKIP "$ms" \
            "0 leftover OpenAppPacker/cagent/payload_*/test_* processes" \
            "skipped: the pre-build scan did not complete" "see hygiene:scan"
        return
    fi

    record hygiene hygiene:scan "Pre-build process scan" PASS "$ms" \
        "process inventory scanned" \
        "$scanned processes; matched OpenAppPacker/OpenAppPackerCLI/cagent by image name and payload_*/test_* under the repo" \
        "$(rel "$meta"); decision is made by verify-all.sh"

    local killed_list survivor_list status actual detail
    killed_list="$(meta_lines "$meta" kill | fmt_proc_records)"
    survivor_list="$(meta_lines "$meta" survivor | fmt_proc_records)"

    if [ "${survivors:-0}" -gt 0 ]; then
        status=FAIL
        local waited
        waited="$(meta_val "$meta" waited_ms)"
        waited=$(( ${waited:-15000} / 1000 ))
        actual="still alive after ${waited}s and repeated kills: $survivor_list"
        detail="$(rel "$meta"); a surviving process can still hold build outputs or test state"
    else
        status=PASS
        if [ "${killed:-0}" -gt 0 ]; then
            actual="killed $killed: $killed_list"
            printf '  [INFO] pre-build cleanup killed %s: %s\n' "$killed" "$killed_list"
        else
            actual="none found ($scanned processes scanned)"
        fi
        detail="$(rel "$meta"); scanned image names: OpenAppPacker, OpenAppPackerCLI, cagent, payload_*/test_* inside the repo"
    fi
    [ -n "$targets" ] && actual="$actual; $targets matched"

    record hygiene hygiene:leftover-processes "Leftover build/test processes" "$status" 0 \
        "0 leftover OpenAppPacker/cagent/payload_*/test_* processes" "$actual" "$detail"
}

# ---------------------------------------------------------------- build -----

# MSBuild reports a copy blocked by another process as MSB3027 (exceeded the
# retry count) plus MSB3021 (copy failed), preceded by MSB3026 retry warnings.
# The trailing "The file is locked by: "Name (PID)"" names the holder.
lock_holder() {
    local who
    who="$(grep -aoE 'The file is locked by: "[^"]+"' "${1:-}" 2>/dev/null \
        | tail -1 | sed 's/^.*: "//; s/"$//' | tr -d '\r')"
    printf '%s' "$who"
}

# The destination path MSBuild could not copy to.
lock_target() {
    grep -aE 'error MSB302[17]' "${1:-}" 2>/dev/null | head -1 \
        | sed -n 's/.* to "\([^"]*\)".*/\1/p' | tr -d '\r'
}

# Best-effort full image path for a still-running PID (empty if it has exited).
lock_image_path() {
    local pid="${1:-}"
    case "$pid" in ''|*[!0-9]*) return 0 ;; esac
    [ -n "${PWSH:-}" ] || return 0
    "$PWSH" -NoProfile -Command "(Get-Process -Id $pid -ErrorAction SilentlyContinue).Path" \
        2>/dev/null | tr -d '\r' | head -1
}

record_build_result() {
    local id="$1" name="$2" log="$3" rc="$4" ms="$5" kind="$6"
    local errors warnings benign unexpected
    local se sw le lw

    se="$(grep -aEo '[0-9]+ Error\(s\)' "$log" 2>/dev/null | tail -1 | grep -oE '[0-9]+' || true)"
    sw="$(grep -aEo '[0-9]+ Warning\(s\)' "$log" 2>/dev/null | tail -1 | grep -oE '[0-9]+' || true)"
    le="$(grep -acE 'error [A-Z]+[0-9]+' "$log" 2>/dev/null || true)"
    lw="$(grep -acE 'warning [A-Z]+[0-9]+' "$log" 2>/dev/null || true)"
    le="${le:-0}"
    lw="${lw:-0}"

    errors="${se:-0}"
    [ "$le" -gt "$errors" ] && errors="$le"
    if [ "$rc" -ne 0 ] && [ "$errors" -eq 0 ]; then errors=1; fi

    warnings="$lw"
    if [ -n "$sw" ] && [ "$sw" -gt "$warnings" ]; then warnings="$sw"; fi

    benign="$(grep -acE 'warning CS1668' "$log" 2>/dev/null || true)"
    benign="${benign:-0}"

    # A file lock is one environmental root cause, not N code warnings.  Only
    # classify as lock-blocked when every error in the log is MSB3021/MSB3027
    # and the log actually shows a lock (a "locked by" line or MSB3026 retries);
    # a lone MSB3021 from a full disk or ACL must stay a generic failure.
    local lock_who lock_dest lock_retry lock_fail nonlock_codes lock_blocked
    local lock_name lock_pid lock_desc lock_image
    lock_who="$(lock_holder "$log")"
    lock_dest="$(lock_target "$log")"
    lock_retry="$(grep -acE 'warning MSB3026' "$log" 2>/dev/null || true)"; lock_retry="${lock_retry:-0}"
    lock_fail="$(grep -acE 'error MSB302[17]' "$log" 2>/dev/null || true)"; lock_fail="${lock_fail:-0}"
    # MSBuild repeats the retry/error block in its failure summary, so raw line
    # counts double.  Messages use distinct retry ordinals and error codes; the
    # warning arithmetic still uses the raw count so nothing new slips through.
    local lock_retry_n lock_fail_n
    lock_retry_n="$(grep -a 'warning MSB3026' "$log" 2>/dev/null \
        | sed -n 's/.*Beginning retry \([0-9][0-9]*\) in.*/\1/p' | sort -un | wc -l | tr -d ' ')"
    [ "${lock_retry_n:-0}" -gt 0 ] 2>/dev/null || lock_retry_n="$lock_retry"
    lock_fail_n="$(grep -aoE 'error MSB302[17]' "$log" 2>/dev/null | sort -u | wc -l | tr -d ' ')"
    [ "${lock_fail_n:-0}" -gt 0 ] 2>/dev/null || lock_fail_n="$lock_fail"
    nonlock_codes="$(grep -aoE 'error [A-Z]+[0-9]+' "$log" 2>/dev/null \
        | grep -avE '^error MSB302[17]$' | sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')"

    lock_name=""; lock_pid=""
    if [ -n "$lock_who" ]; then
        case "$lock_who" in
            *" ("*")")
                lock_name="${lock_who% (*}"
                lock_pid="${lock_who##* (}"
                lock_pid="${lock_pid%)}"
                ;;
            *) lock_name="$lock_who" ;;
        esac
        case "$lock_pid" in ''|*[!0-9]*) lock_pid="" ;; esac
    fi
    lock_desc=""
    if [ -n "$lock_name" ] && [ -n "$lock_pid" ]; then
        lock_desc="$lock_name (PID $lock_pid)"
    elif [ -n "$lock_name" ]; then
        lock_desc="$lock_name (PID not reported by MSBuild)"
    elif [ "$lock_retry" -gt 0 ] || [ "$lock_fail" -gt 0 ]; then
        lock_desc="an unidentified process"
    fi

    lock_blocked=0
    if [ "$rc" -ne 0 ] && [ -n "$lock_dest" ] && [ -z "$nonlock_codes" ] \
       && { [ -n "$lock_who" ] || [ "$lock_retry" -gt 0 ]; }; then
        lock_blocked=1
    fi

    if [ "$lock_blocked" -eq 1 ]; then
        lock_image="$(lock_image_path "$lock_pid")"
        record build "$id" "$name" FAIL "$ms" \
            "0 errors (no file lock)" \
            "BLOCKED BY RUNNING PROCESS: $lock_desc holds $lock_dest; $lock_retry_n MSB3026 retries, $lock_fail_n lock errors (MSB3027/MSB3021); no compiler errors" \
            "$(rel "$log"); kill the named process and rerun${lock_image:+; image $lock_image}"
        # Suppress the derived symptom avalanche: the retry lines belong to
        # this one root cause, so there is no second verdict to report.
        record build "$id:warnings" "$name warnings" SKIP 0 \
            "0 unexpected warnings (CS1668 classified separately as benign)" \
            "suppressed: build blocked by $lock_desc; its $lock_retry_n MSB3026 retries are that same lock, not code warnings" \
            "$(rel "$log")"
        return
    fi

    # MSB3026 is a retry that eventually succeeded: environmental, never a code
    # warning, so it is excluded from "unexpected" and called out separately.
    unexpected=$((warnings - benign - lock_retry))
    [ "$unexpected" -lt 0 ] && unexpected=0

    local bstatus=PASS
    if [ "$rc" -ne 0 ] || [ "$errors" -gt 0 ]; then bstatus=FAIL; fi

    local bactual="$errors errors"
    if [ "$rc" -ne 0 ]; then bactual="$bactual; exit $rc"; fi
    bactual="$bactual; $kind"
    if [ "$lock_retry" -gt 0 ] || [ "$lock_fail" -gt 0 ]; then
        bactual="$bactual; $lock_retry_n MSB3026 retries, $lock_fail_n lock errors (output was momentarily held)"
    fi

    record build "$id" "$name" "$bstatus" "$ms" "0 errors" \
        "$bactual" "$(rel "$log"); command output is the build log"

    local wstatus=PASS
    [ "$unexpected" -gt 0 ] && wstatus=FAIL
    local wactual="$unexpected unexpected; $warnings total; $benign known-benign CS1668"
    [ "$lock_retry" -gt 0 ] && wactual="$wactual; $lock_retry MSB3026 lock-retries excluded as environmental"
    record build "$id:warnings" "$name warnings" "$wstatus" 0 \
        "0 unexpected warnings (CS1668 classified separately as benign)" \
        "$wactual" "$(rel "$log"); CS1668 'Invalid search path' and MSB3026 copy retries are environmental and excluded"
}

run_stub_build() {
    local arch="$1" builddir="$2" id="$3" label="$4" log="$5"
    local existed=0
    [ -d "$ROOT/Stub/$builddir" ] && existed=1
    local cmd=("$PWSH" -NoProfile -ExecutionPolicy Bypass -File "Stub/build.ps1" -Arch "$arch")
    [ "${VERIFY_CLEAN:-0}" = "1" ] && cmd+=(-Clean)

    local t0 rc ms written kind bindir stamp
    bindir="$ROOT/Stub/$builddir/bin/Release"
    stamp="$WORK/.stub-$arch.stamp"
    : >"$stamp"
    t0="$(now_ms)"
    ( cd "$ROOT" && "${cmd[@]}" ) >"$log" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))
    # The VS generator's MSBuild log does not print a "Building C object"
    # line, so count output files that are newer than the stamp instead.
    written="$(find "$bindir" -type f -newer "$stamp" 2>/dev/null | wc -l | tr -d ' ')"
    written="${written:-0}"

    if [ "$existed" -eq 0 ]; then
        kind="clean (fresh build tree, $written outputs written)"
    elif [ "${VERIFY_CLEAN:-0}" = "1" ]; then
        kind="clean (-Clean, $written outputs written)"
    elif [ "$written" -gt 0 ]; then
        kind="incremental ($written outputs rebuilt)"
    else
        kind="incremental (up-to-date, 0 outputs rewritten)"
    fi
    record_build_result "$id" "$label" "$log" "$rc" "$ms" "$kind"
}

run_dotnet_build() {
    local id="$1" label="$2" project="$3" log="$4"
    local t0 rc ms
    t0="$(now_ms)"
    ( cd "$ROOT" && "$DOTNET" build "$project" -c Release ) >"$log" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))
    record_build_result "$id" "$label" "$log" "$rc" "$ms" \
        "incremental (dotnet build -c Release; MSBuild decides what recompiles)"
}

build_stage() {
    if [ -n "$PWSH" ]; then
        record build build:toolchain-powershell "PowerShell available" PASS 0 \
            "powershell.exe on PATH" "$PWSH" "used for Stub builds and process control"
    else
        record build build:toolchain-powershell "PowerShell available" FAIL 0 \
            "powershell.exe on PATH" "not found" "install Windows PowerShell; Stub builds cannot run"
    fi
    if [ -n "$DOTNET" ]; then
        record build build:toolchain-dotnet "dotnet available" PASS 0 \
            "dotnet on PATH" "$("$DOTNET" --version 2>/dev/null | tr -d '\r' | head -1)" "used for Packer/CLI/GUI builds"
    else
        record build build:toolchain-dotnet "dotnet available" FAIL 0 \
            "dotnet on PATH" "not found" "install the .NET SDK"
    fi

    if [ -n "$PWSH" ]; then
        run_stub_build x64 build build:stub-x64 "Stub x64 build" "$WORK/build-stub-x64.log"
        run_stub_build Win32 build32 build:stub-win32 "Stub Win32 build" "$WORK/build-stub-win32.log"
    else
        record build build:stub-x64 "Stub x64 build" SKIP 0 "0 errors" \
            "skipped: powershell.exe not found" "see build:toolchain-powershell"
        record build build:stub-win32 "Stub Win32 build" SKIP 0 "0 errors" \
            "skipped: powershell.exe not found" "see build:toolchain-powershell"
    fi

    if [ -n "$DOTNET" ]; then
        run_dotnet_build build:packer "Packer build" "Packer/Packer.csproj" "$WORK/build-packer.log"
        run_dotnet_build build:cli "OpenAppPackerCLI build" "OpenAppPackerCLI/OpenAppPackerCLI.csproj" "$WORK/build-cli.log"
        run_dotnet_build build:gui "OpenAppPacker GUI build" "OpenAppPacker/src/OpenAppPacker/OpenAppPacker.csproj" "$WORK/build-gui.log"
    else
        for pair in "build:packer|Packer build" "build:cli|OpenAppPackerCLI build" "build:gui|OpenAppPacker GUI build"; do
            id="${pair%%|*}"; label="${pair#*|}"
            record build "$id" "$label" SKIP 0 "0 errors" \
                "skipped: dotnet not found" "see build:toolchain-dotnet"
        done
    fi
}

# ----------------------------------------------------------------- test -----

parse_check_count() {
    local file="$1" n=""
    if [ -f "$file" ]; then
        n="$(grep -aoE '[0-9]+ (checks|passed)' "$file" 2>/dev/null | tail -1 | grep -oE '^[0-9]+' || true)"
        if [ -z "$n" ]; then
            n="$(grep -acE '^PASS' "$file" 2>/dev/null || true)"
        fi
    fi
    printf '%s' "${n:-0}"
}

count_fail_lines() {
    local file="$1" n
    n="$(grep -acE '^FAIL' "$file" 2>/dev/null || true)"
    printf '%s' "${n:-0}"
}

run_tests_for_arch() {
    local arch="$1" build_id="$2" bindir="$3" outdir="$4"
    local label="x86" build_log="build-stub-win32.log"
    [ "$arch" = "x64" ] && label="x64" && build_log="build-stub-x64.log"

    if ! is_pass "$build_id"; then
        record test "test:$label:runner" "Stub $label test runner" SKIP 0 \
            "all $label suites run" "skipped: $build_id did not pass" \
            "see $(rel "$WORK/$build_log")"
        return
    fi
    if [ ! -d "$bindir" ]; then
        record test "test:$label:runner" "Stub $label test runner" FAIL 0 \
            "test directory exists" "missing: $(rel "$bindir")" "$(rel "$bindir")"
        return
    fi
    if ! ps_available; then
        record test "test:$label:runner" "Stub $label test runner" SKIP 0 \
            "all $label suites run" "skipped: PowerShell runner unavailable" "see build:toolchain-powershell"
        return
    fi

    mkdir -p "$outdir"
    local t0 rc ms manifest runner_log
    runner_log="$WORK/runtests-$label.log"
    t0="$(now_ms)"
    "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$PS1" \
        -Action RunTests \
        -Dir "$(win_path "$bindir")" \
        -OutDir "$(win_path "$outdir")" \
        -TimeoutSec 300 >"$runner_log" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))
    manifest="$outdir/manifest.tsv"

    if [ "$rc" -ne 0 ] || [ ! -f "$manifest" ]; then
        record test "test:$label:runner" "Stub $label test runner" FAIL "$ms" \
            "PowerShell runner exit 0 and a manifest" "exit $rc, manifest $([ -f "$manifest" ] && echo present || echo missing)" \
            "$(rel "$runner_log")"
        return
    fi

    local total=0 suites=0 failing=0 sum_ms=0
    local name exit_code timed_out duration_ms kill_verified leftover
    local base stdout_file checks fail_lines status actual
    while IFS=$'\t' read -r name exit_code timed_out duration_ms kill_verified leftover; do
        [ -n "$name" ] || continue
        suites=$((suites + 1))
        base="${name%.exe}"
        stdout_file="$outdir/$base.stdout.txt"
        checks="$(parse_check_count "$stdout_file")"
        fail_lines="$(count_fail_lines "$stdout_file")"
        total=$((total + checks))
        sum_ms=$((sum_ms + ${duration_ms:-0}))
        if [ -z "${SEEN_SUITE[$name]:-}" ]; then
            SUITE_ORDER+=("$name")
            SEEN_SUITE["$name"]=1
        fi
        if [ "$label" = "x64" ]; then X64_CHECKS["$name"]="$checks"; else X86_CHECKS["$name"]="$checks"; fi

        status=PASS
        if [ "$timed_out" = "true" ]; then status=FAIL; fi
        if [ "$kill_verified" != "true" ]; then status=FAIL; fi
        if [ "$leftover" = "true" ]; then status=FAIL; fi
        if [ "${exit_code:-1}" -ne 0 ] 2>/dev/null; then status=FAIL; fi
        if [ "$fail_lines" -gt 0 ]; then status=FAIL; fi
        if [ "$checks" -eq 0 ]; then status=FAIL; fi
        [ "$status" = FAIL ] && failing=$((failing + 1))

        actual="exit ${exit_code:-?}, $checks checks, $fail_lines FAIL lines, ${duration_ms:-0} ms"
        [ "$timed_out" = "true" ] && actual="$actual, TIMED OUT (tree kill verified=$kill_verified)"
        [ "$kill_verified" != "true" ] && actual="$actual, PROCESS LEAK (kill not verified)"
        [ "$leftover" = "true" ] && actual="$actual, PID STILL ALIVE"
        [ "$checks" -eq 0 ] && actual="$actual, no PASS/count summary recognized"

        record test "test:$label:$base" "$label/$base" "$status" "${duration_ms:-0}" \
            "exit 0, 0 FAIL lines, >=1 check" "$actual" "$(rel "$stdout_file")"
    done <"$manifest"

    if [ "$suites" -eq 0 ]; then
        record test "test:$label:total" "Stub $label test total" FAIL "$ms" \
            "at least one test_*.exe" "0 suites found in $(rel "$bindir")" "$(rel "$runner_log")"
        return
    fi

    local tstatus=PASS
    [ "$failing" -gt 0 ] && tstatus=FAIL
    record test "test:$label:total" "Stub $label test total" "$tstatus" "$sum_ms" \
        "all suites pass, >=1 check each" \
        "$total checks from $suites suites, $failing failing" \
        "per-suite stdout under $(rel "$outdir")"

    if [ "$label" = "x64" ]; then
        ARCH_TOTAL_X64="$total"; ARCH_OK_X64="$tstatus"
    else
        ARCH_TOTAL_X86="$total"; ARCH_OK_X86="$tstatus"
    fi
}

test_stage() {
    run_tests_for_arch x64 build:stub-x64 "$ROOT/Stub/build/bin/Release" "$WORK/tests-x64"
    run_tests_for_arch Win32 build:stub-win32 "$ROOT/Stub/build32/bin/Release" "$WORK/tests-x86"

    local pstatus=PASS pactual
    if [ "$ARCH_OK_X64" = SKIP ] || [ "$ARCH_OK_X86" = SKIP ]; then
        pstatus=SKIP
        pactual="skipped: one arch did not run (x64=$ARCH_OK_X64, x86=$ARCH_OK_X86)"
    elif [ "$ARCH_TOTAL_X64" -eq 0 ] || [ "$ARCH_TOTAL_X86" -eq 0 ]; then
        pstatus=FAIL
        pactual="x64=$ARCH_TOTAL_X64, x86=$ARCH_TOTAL_X86 (one arch counted no checks)"
    elif [ "$ARCH_TOTAL_X64" -ne "$ARCH_TOTAL_X86" ]; then
        pstatus=FAIL
        pactual="x64=$ARCH_TOTAL_X64, x86=$ARCH_TOTAL_X86 (differ by $((ARCH_TOTAL_X64 - ARCH_TOTAL_X86)))"
    else
        pactual="x64=$ARCH_TOTAL_X64, x86=$ARCH_TOTAL_X86"
    fi
    record test test:arch-parity "x64/x86 check-count parity" "$pstatus" 0 \
        "equal, non-zero totals" "$pactual" "per-suite counts in $(rel "$MATRIX")"

    {
        printf '%-26s %10s %10s\n' 'suite' 'x64' 'Win32'
        local s
        for s in "${SUITE_ORDER[@]}"; do
            printf '%-26s %10s %10s\n' "${s%.exe}" "${X64_CHECKS[$s]:-0}" "${X86_CHECKS[$s]:-0}"
        done
        printf '%-26s %10s %10s\n' 'TOTAL' "$ARCH_TOTAL_X64" "$ARCH_TOTAL_X86"
    } >"$MATRIX"
}

# --------------------------------------------------------------- parity -----

ensure_fixture() {
    local fixture="$TOOLS/fixtures/verify-fixture.oaproj"
    local data="$TOOLS/fixtures/verify-payload-data.txt"
    mkdir -p "$TOOLS/fixtures"
    if [ ! -f "$data" ]; then
        printf 'verify-payload-42\n' >"$data"
    fi
    if [ ! -f "$fixture" ]; then
        cat >"$fixture" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<OpenAppPackerProject version="1">
  <Application>
    <InputExe>../../../Stub/build/bin/Release/payload_cmdline.exe</InputExe>
    <OutputExe></OutputExe>
    <OverrideCommandLine>true</OverrideCommandLine>
    <CommandLine>&lt;ExeName&gt; --verify-fixture &lt;TempDir&gt;</CommandLine>
  </Application>
  <Options>
    <ShareVirtualEnvironmentWithChildProcesses>false</ShareVirtualEnvironmentWithChildProcesses>
    <EnableDebugLog>false</EnableDebugLog>
    <HideVirtualFilesFromFileDialog>false</HideVirtualFilesFromFileDialog>
    <AllChangesAreVirtual>false</AllChangesAreVirtual>
    <CompressFiles>true</CompressFiles>
    <CacheUncompressedFiles>false</CacheUncompressedFiles>
    <RunAsVirtualExe>false</RunAsVirtualExe>
    <RegistryEnabled>true</RegistryEnabled>
  </Options>
  <VersionInformation>
    <Override>false</Override>
    <FileVersion>0.0.0.0</FileVersion>
  </VersionInformation>
  <Icon>
    <UseOriginalIcon>true</UseOriginalIcon>
  </Icon>
  <SplashScreen>
    <Enabled>false</Enabled>
    <DisplayTime>false</DisplayTime>
    <Seconds>2</Seconds>
    <HideWhenWindowShown>false</HideWhenWindowShown>
  </SplashScreen>
  <FileSystem>
    <Package>
      <Node name="&lt;ExeDir&gt;" virtual="&lt;ExeDir&gt;" directory="true" type="External" predefined="true">
        <Node name="cmdline-probe.txt" virtual="&lt;ExeDir&gt;\cmdline-probe.txt" directory="false" type="Embedded" source="verify-payload-data.txt" />
        <Node name="payload_dll_native.dll" virtual="&lt;ExeDir&gt;\payload_dll_native.dll" directory="false" type="Embedded" source="../../../Stub/build/bin/Release/payload_dll_native.dll" />
      </Node>
    </Package>
  </FileSystem>
  <Registry>
    <Key name="HKEY_LOCAL_MACHINE" type="External" predefined="true">
      <Key name="Software" type="External" predefined="true">
        <Key name="CAgentDemo" type="External">
          <Value name="Greeting" kind="String" type="Embedded" data="hello-registry" />
          <Value name="Level" kind="DWord" type="Embedded" data="42" />
        </Key>
      </Key>
    </Key>
  </Registry>
</OpenAppPackerProject>
XML
    fi
}

parity_stage() {
    local fixture
    if [ -n "${VERIFY_FIXTURE_PROJECT:-}" ]; then
        fixture="$(abs_msys "$VERIFY_FIXTURE_PROJECT")"
    else
        ensure_fixture
        fixture="$TOOLS/fixtures/verify-fixture.oaproj"
    fi

    local fstatus=PASS fdetail=""
    if [ ! -f "$fixture" ]; then
        fstatus=FAIL; fdetail="missing fixture: $(rel "$fixture")"
    else
        grep -aq '<CompressFiles>true' "$fixture" || fdetail="$fdetail missing CompressFiles=true;"
        grep -aq '<InputExe>' "$fixture" || fdetail="$fdetail missing InputExe;"
        grep -aq '<Node ' "$fixture" || fdetail="$fdetail missing embedded files;"
        grep -aq '<Value ' "$fixture" || fdetail="$fdetail missing registry value;"
        [ -n "$fdetail" ] && fstatus=FAIL
    fi
    record parity parity:fixture "Parity fixture project" "$fstatus" 0 \
        "payload + embedded file + DLL + registry value + CompressFiles=true" \
        "fixture $(rel "$fixture")" "$fdetail"

    local stub="$ROOT/Stub/build/bin/Release/cagent.exe"
    local cli_out="$WORK/parity-cli.exe"
    local gui_out="$WORK/parity-gui.exe"
    local cli_exe="$ROOT/OpenAppPackerCLI/bin/Release/net48/OpenAppPackerCLI.exe"
    local gui_exe="$ROOT/OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe"
    [ -f "$cli_exe" ] || cli_exe="$(ls -1 "$ROOT/OpenAppPackerCLI/bin/Release/"*/OpenAppPackerCLI.exe 2>/dev/null | head -1)"
    [ -f "$gui_exe" ] || gui_exe="$(ls -1 "$ROOT/OpenAppPacker/src/OpenAppPacker/bin/Release/"*/OpenAppPacker.exe 2>/dev/null | head -1)"

    # --- CLI pack
    if ! is_pass build:cli || ! is_pass build:stub-x64; then
        record parity parity:cli-pack "CLI pack (project)" SKIP 0 \
            "exit 0, output exists" "skipped: build:cli/build:stub-x64 did not pass" \
            "see $(rel "$WORK/build-cli.log")"
    elif ! ps_available; then
        record parity parity:cli-pack "CLI pack (project)" SKIP 0 \
            "exit 0, output exists" "skipped: PowerShell runner unavailable" "see build:toolchain-powershell"
    else
        local t0 ms rc timedout kv lo stdout stderr status actual
        stdout="$WORK/pack-cli.stdout.txt"; stderr="$WORK/pack-cli.stderr.txt"
        t0="$(now_ms)"
        ps_run_inner "$cli_exe" \
            "pack \"$(win_path "$fixture")\" --output \"$(win_path "$cli_out")\" --stub \"$(win_path "$stub")\"" \
            "$WORK/pack-cli" 180 "$ROOT"
        ms=$(( $(now_ms) - t0 ))
        rc="$(meta_val "$PS_META" exit_code)"
        timedout="$(meta_val "$PS_META" timed_out)"
        kv="$(meta_val "$PS_META" kill_verified)"
        lo="$(meta_val "$PS_META" leftover)"
        status=PASS
        if [ "$PS_LAST_RC" -ne 0 ] || [ ! -f "$PS_META" ]; then status=FAIL; fi
        [ "$timedout" = "true" ] && status=FAIL
        [ "$kv" != "true" ] && status=FAIL
        [ "$lo" != "false" ] && status=FAIL
        [ "${rc:-1}" -ne 0 ] 2>/dev/null && status=FAIL
        [ ! -f "$cli_out" ] && status=FAIL
        if [ "$status" = PASS ]; then
            actual="exit 0; $(stat -c %s "$cli_out") bytes; $(grep -aoE '[0-9]+ entries' "$stdout" | tail -1)"
        else
            actual="exit ${rc:-?}; $(diagnose "$stdout" "$stderr")"
        fi
        record parity parity:cli-pack "CLI pack (project)" "$status" "$ms" \
            "exit 0, output exists, 4 entries" "$actual" \
            "stdout $(rel "$stdout"); stderr $(rel "$stderr")"
    fi

    # --- GUI headless pack
    local gui_log="$WORK/parity-gui.log"
    if ! is_pass build:gui || ! is_pass build:stub-x64; then
        record parity parity:gui-pack "GUI headless pack (project)" SKIP 0 \
            "exit 0, output exists" "skipped: build:gui/build:stub-x64 did not pass" \
            "see $(rel "$WORK/build-gui.log")"
    elif ! ps_available; then
        record parity parity:gui-pack "GUI headless pack (project)" SKIP 0 \
            "exit 0, output exists" "skipped: PowerShell runner unavailable" "see build:toolchain-powershell"
    else
        local t0 ms rc timedout kv lo stdout stderr status actual
        stdout="$WORK/pack-gui.stdout.txt"; stderr="$WORK/pack-gui.stderr.txt"
        t0="$(now_ms)"
        ps_run_inner "$gui_exe" \
            "--pack-project \"$(win_path "$fixture")\" --output \"$(win_path "$gui_out")\" --log \"$(win_path "$gui_log")\"" \
            "$WORK/pack-gui" 180 "$ROOT"
        ms=$(( $(now_ms) - t0 ))
        rc="$(meta_val "$PS_META" exit_code)"
        timedout="$(meta_val "$PS_META" timed_out)"
        kv="$(meta_val "$PS_META" kill_verified)"
        lo="$(meta_val "$PS_META" leftover)"
        status=PASS
        if [ "$PS_LAST_RC" -ne 0 ] || [ ! -f "$PS_META" ]; then status=FAIL; fi
        [ "$timedout" = "true" ] && status=FAIL
        [ "$kv" != "true" ] && status=FAIL
        [ "$lo" != "false" ] && status=FAIL
        [ "${rc:-1}" -ne 0 ] 2>/dev/null && status=FAIL
        [ ! -f "$gui_out" ] && status=FAIL
        grep -aq 'PACK OK' "$stdout" || status=FAIL
        if [ "$status" = PASS ]; then
            actual="exit 0; $(stat -c %s "$gui_out") bytes; PACK OK"
        else
            actual="exit ${rc:-?}; $(diagnose "$stdout" "$stderr")"
        fi
        record parity parity:gui-pack "GUI headless pack (project)" "$status" "$ms" \
            "exit 0, output exists, PACK OK" "$actual" \
            "stdout $(rel "$stdout"); stderr $(rel "$stderr"); gui log $(rel "$gui_log")"
    fi

    # --- byte comparison
    if [ ! -f "$cli_out" ] || [ ! -f "$gui_out" ]; then
        record parity parity:byte-identical "CLI/GUI byte parity" SKIP 0 \
            "cmp exit 0" "skipped: one pack output is missing" \
            "cli=$([ -f "$cli_out" ] && echo present || echo missing), gui=$([ -f "$gui_out" ] && echo present || echo missing)"
    else
        local t0 ms cmp_rc cmp_msg size_cli size_gui sha_cli sha_gui status actual detail
        t0="$(now_ms)"
        cmp_msg="$(cmp "$cli_out" "$gui_out" 2>&1)"
        cmp_rc=$?
        ms=$(( $(now_ms) - t0 ))
        size_cli="$(stat -c %s "$cli_out")"; size_gui="$(stat -c %s "$gui_out")"
        sha_cli="$(sha256sum "$cli_out" | cut -d' ' -f1)"
        sha_gui="$(sha256sum "$gui_out" | cut -d' ' -f1)"
        status=PASS; [ "$cmp_rc" -ne 0 ] && status=FAIL
        actual="sizes $size_cli/$size_gui; sha256 $sha_cli / $sha_gui"
        [ "$cmp_rc" -ne 0 ] && actual="$actual; cmp: $(printf '%s' "$cmp_msg" | head -1)"
        detail="cmp $(rel "$cli_out") $(rel "$gui_out"); outputs under $(rel "$WORK")"
        record parity parity:byte-identical "CLI/GUI byte parity" "$status" "$ms" \
            "cmp exit 0 (byte-identical)" "$actual" "$detail"
        printf '        CLI size %s  sha256 %s\n' "$size_cli" "$sha_cli"
        printf '        GUI size %s  sha256 %s\n' "$size_gui" "$sha_gui"
    fi
}

# -------------------------------------------------------------- runtime -----

run_packed_output() {
    local label="$1" exe="$2"
    local id="runtime:$label:run"
    if [ ! -f "$exe" ]; then
        record runtime "$id" "$label packed output" SKIP 0 \
            "exit 0, CMDLINE_PAYLOAD_OK, VFILE = verify-payload-42" \
            "skipped: packed output missing" "expected $(rel "$exe")"
        return
    fi
    if ! ps_available; then
        record runtime "$id" "$label packed output" SKIP 0 \
            "exit 0, CMDLINE_PAYLOAD_OK" "skipped: PowerShell runner unavailable" "see build:toolchain-powershell"
        return
    fi

    local prefix="$WORK/runtime-$label"
    local t0 ms rc timedout kv lo
    t0="$(now_ms)"
    ps_run_inner "$exe" "" "$prefix" 60 "$WORK"
    ms=$(( $(now_ms) - t0 ))
    rc="$(meta_val "$PS_META" exit_code)"
    timedout="$(meta_val "$PS_META" timed_out)"
    kv="$(meta_val "$PS_META" kill_verified)"
    lo="$(meta_val "$PS_META" leftover)"

    local norm="$prefix.norm.txt"
    tr -d '\r' <"$prefix.stdout.txt" >"$norm" 2>/dev/null || : >"$norm"
    local cmdline_line vfile_line marker_line status actual
    cmdline_line="$(grep -a '^CMDLINE  =' "$norm" | head -1)"
    vfile_line="$(grep -a '^VFILE    =' "$norm" | head -1)"
    marker_line="$(grep -a '^CMDLINE_PAYLOAD_OK$' "$norm" | head -1)"

    status=PASS
    if [ "$PS_LAST_RC" -ne 0 ] || [ ! -f "$PS_META" ]; then status=FAIL; fi
    [ "$timedout" = "true" ] && status=FAIL
    [ "$kv" != "true" ] && status=FAIL
    [ "$lo" != "false" ] && status=FAIL
    [ "${rc:-1}" -ne 0 ] 2>/dev/null && status=FAIL
    [ -z "$marker_line" ] && status=FAIL
    [ "$vfile_line" != "VFILE    = verify-payload-42" ] && status=FAIL

    actual="exit ${rc:-?}; marker=$([ -n "$marker_line" ] && echo yes || echo no); ${vfile_line:-(no VFILE line)}"
    [ "$timedout" = "true" ] && actual="$actual; TIMED OUT (kill verified=$kv)"
    record runtime "$id" "$label packed output" "$status" "$ms" \
        "exit 0, CMDLINE_PAYLOAD_OK, VFILE = verify-payload-42" "$actual" \
        "exact: ${cmdline_line:-(missing)} | ${vfile_line:-(missing)} | ${marker_line:-(missing)}; stdout $(rel "$prefix.stdout.txt")"

    printf '        exact: %s\n' "${cmdline_line:-(missing CMDLINE line)}"
    printf '        exact: %s\n' "${vfile_line:-(missing VFILE line)}"
    printf '        exact: %s\n' "${marker_line:-(missing CMDLINE_PAYLOAD_OK)}"
}

run_info() {
    local label="$1" exe="$2"
    local id="runtime:$label:info"
    local cli_exe="$ROOT/OpenAppPackerCLI/bin/Release/net48/OpenAppPackerCLI.exe"
    [ -f "$cli_exe" ] || cli_exe="$(ls -1 "$ROOT/OpenAppPackerCLI/bin/Release/"*/OpenAppPackerCLI.exe 2>/dev/null | head -1)"

    if [ ! -f "$exe" ]; then
        record runtime "$id" "$label info" SKIP 0 \
            "entries=$EXPECT_ENTRIES, flags=$EXPECT_FLAGS" "skipped: packed output missing" "expected $(rel "$exe")"
        return
    fi
    if [ ! -f "$cli_exe" ] || ! ps_available; then
        record runtime "$id" "$label info" SKIP 0 \
            "entries=$EXPECT_ENTRIES, flags=$EXPECT_FLAGS" "skipped: CLI or PowerShell runner unavailable" \
            "cli=$([ -f "$cli_exe" ] && echo present || echo missing)"
        return
    fi

    local prefix="$WORK/info-$label" t0 ms rc
    t0="$(now_ms)"
    ps_run_inner "$cli_exe" "info \"$(win_path "$exe")\"" "$prefix" 60 "$WORK"
    ms=$(( $(now_ms) - t0 ))
    rc="$(meta_val "$PS_META" exit_code)"

    local norm="$prefix.norm.txt"
    tr -d '\r' <"$prefix.stdout.txt" >"$norm" 2>/dev/null || : >"$norm"
    local header entries regs flags comp kinds status actual
    header="$(grep -a '^container:' "$norm" | head -1)"
    entries="$(printf '%s' "$header" | sed -n 's/.*, \([0-9][0-9]*\) entries,.*/\1/p')"
    regs="$(printf '%s' "$header" | sed -n 's/.*entries, \([0-9][0-9]*\) registry values.*/\1/p')"
    flags="$(sed -n 's/^flags    : \(0x[0-9A-Fa-f]*\).*/\1/p' "$norm" | head -1)"
    comp="$(grep -aE '^[[:space:]]+[0-9]+[[:space:]]+(dll|data)' "$norm" | grep -c ' yes ' || true)"
    kinds=""
    grep -aq ' exe ' "$norm" && kinds="$kinds exe"
    grep -aq ' dll ' "$norm" && kinds="$kinds dll"
    grep -aq ' data ' "$norm" && kinds="$kinds data"
    grep -aq ' command-line ' "$norm" && kinds="$kinds command-line"

    status=PASS
    [ "${rc:-1}" -ne 0 ] 2>/dev/null && status=FAIL
    [ "$entries" != "$EXPECT_ENTRIES" ] && status=FAIL
    [ "$regs" != "2" ] && status=FAIL
    [ "$flags" != "$EXPECT_FLAGS" ] && status=FAIL
    [ "${comp:-0}" -lt 1 ] && status=FAIL
    for k in exe dll data command-line; do
        case " $kinds " in *" $k "*) ;; *) status=FAIL ;; esac
    done

    actual="entries=${entries:-?}, registry=${regs:-?}, flags=${flags:-?}, compressed=${comp:-0}, kinds=${kinds:-none}"
    record runtime "$id" "$label info" "$status" "$ms" \
        "entries=$EXPECT_ENTRIES, registry=2, flags=$EXPECT_FLAGS, compressed>=1, kinds exe+dll+data+command-line" \
        "$actual" "$(rel "$norm"); stderr $(rel "$prefix.stderr.txt")"
}

runtime_stage() {
    run_packed_output cli "$WORK/parity-cli.exe"
    run_packed_output gui "$WORK/parity-gui.exe"
    run_info cli "$WORK/parity-cli.exe"
    run_info gui "$WORK/parity-gui.exe"

    local status=PASS actual
    if [ "$PROCESS_RUNS" -eq 0 ]; then
        status=SKIP; actual="skipped: no child processes were run"
    elif [ "$PROCESS_LEAK" -eq 0 ]; then
        actual="$PROCESS_RUNS child runs; every started PID exited; 0 leftovers"
    else
        status=FAIL
        actual="$PROCESS_RUNS child runs; at least one kill could not be verified"
    fi
    record runtime runtime:process-cleanup "Process cleanup" "$status" 0 \
        "all started PIDs gone, 0 survivors" "$actual" "per-run .meta files under $(rel "$WORK")"
}

# ------------------------------------------------------------- security -----

discover_dumpbin() {
    if [ -n "${DUMPBIN:-}" ] && [ -f "$DUMPBIN" ]; then return 0; fi
    DUMPBIN=""
    if [ -f "$WORK/build-stub-x64.log" ]; then
        local p
        p="$(grep -a 'Split gate: using ' "$WORK/build-stub-x64.log" | head -1 | sed 's/.*Split gate: using //' | tr -d '\r')"
        p="${p//\\//}"
        if [ -n "$p" ] && [ -f "$p" ]; then DUMPBIN="$p"; return 0; fi
    fi
    local vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
    if [ -x "$vswhere" ]; then
        local vs
        vs="$("$vswhere" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>/dev/null | tr -d '\r' | head -1)"
        vs="${vs//\\//}"
        if [ -n "$vs" ]; then
            local p
            p="$(ls -1d "$vs"/VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe 2>/dev/null | sort -V | tail -1)"
            if [ -n "$p" ] && [ -f "$p" ]; then DUMPBIN="$p"; return 0; fi
        fi
    fi
    local p
    p="$(command -v dumpbin.exe 2>/dev/null || true)"
    if [ -n "$p" ] && [ -f "$p" ]; then DUMPBIN="$p"; return 0; fi
    return 1
}

check_symbols() {
    local arch="$1" lib="$2"
    local id="security:stub-symbols-$arch"
    if ! is_pass "build:stub-$arch"; then
        record security "$id" "$arch cag_stub.lib symbols" SKIP 0 \
            "no pack-time symbols" "skipped: build:stub-$arch did not pass" "refusing to inspect a stale library"
        return
    fi
    if [ ! -f "$lib" ]; then
        record security "$id" "$arch cag_stub.lib symbols" FAIL 0 \
            "library exists" "missing: $(rel "$lib")" "$(rel "$lib")"
        return
    fi
    if [ -z "$DUMPBIN" ]; then
        record security "$id" "$arch cag_stub.lib symbols" SKIP 0 \
            "no pack-time symbols" "skipped: dumpbin.exe not found" "install the VS C++ build tools or set DUMPBIN"
        return
    fi

    local out="$WORK/symbols-$arch.txt" t0 ms rc hits status actual
    t0="$(now_ms)"
    "$DUMPBIN" /nologo /symbols "$(win_path "$lib")" >"$out" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))
    if [ "$rc" -ne 0 ]; then
        record security "$id" "$arch cag_stub.lib symbols" SKIP "$ms" \
            "no pack-time symbols" "skipped: dumpbin /symbols exit $rc" "$(rel "$out")"
        return
    fi
    hits="$(grep -aoiE 'cag_container_build|cag_deflate|cag_res_patch|cag_res_options_active' "$out" | sort -u | tr '\n' ' ')"
    status=PASS; [ -n "$hits" ] && status=FAIL
    actual="${hits:-0 forbidden symbols (container-build/deflate/res_patch)}"
    record security "$id" "$arch cag_stub.lib symbols" "$status" "$ms" \
        "no cag_container_build/cag_deflate/cag_res_patch symbols" "$actual" \
        "dumpbin /symbols $(rel "$lib"); output $(rel "$out")"
}

check_imports() {
    local arch="$1" exe="$2"
    local id="security:cagent-imports-$arch"
    if ! is_pass "build:stub-$arch"; then
        record security "$id" "$arch cagent.exe imports" SKIP 0 \
            "exactly 5 expected DLLs" "skipped: build:stub-$arch did not pass" "refusing to inspect a stale binary"
        return
    fi
    if [ ! -f "$exe" ]; then
        record security "$id" "$arch cagent.exe imports" FAIL 0 \
            "executable exists" "missing: $(rel "$exe")" "$(rel "$exe")"
        return
    fi
    if [ -z "$DUMPBIN" ]; then
        record security "$id" "$arch cagent.exe imports" SKIP 0 \
            "exactly 5 expected DLLs" "skipped: dumpbin.exe not found" "install the VS C++ build tools or set DUMPBIN"
        return
    fi

    local out="$WORK/imports-$arch.txt" t0 ms rc actual expected status
    expected="advapi32.dll,gdi32.dll,kernel32.dll,ntdll.dll,user32.dll"
    t0="$(now_ms)"
    "$DUMPBIN" /nologo /imports "$(win_path "$exe")" >"$out" 2>&1
    rc=$?
    ms=$(( $(now_ms) - t0 ))
    if [ "$rc" -ne 0 ]; then
        record security "$id" "$arch cagent.exe imports" SKIP "$ms" \
            "$expected" "skipped: dumpbin /imports exit $rc" "$(rel "$out")"
        return
    fi
    actual="$(grep -aoiE '[A-Za-z0-9_.-]+\.dll' "$out" | tr 'A-Z' 'a-z' | sort -u | tr '\n' ',' | sed 's/,$//')"
    status=PASS; [ "$actual" != "$expected" ] && status=FAIL
    record security "$id" "$arch cagent.exe imports" "$status" "$ms" \
        "$expected" "$actual" "dumpbin /imports $(rel "$exe"); output $(rel "$out")"
}

check_trust_forgery() {
    local id="security:stub-no-trust-forgery"
    if [ ! -d "$ROOT/Stub/src" ]; then
        record security "$id" "Stub source trust forgery" SKIP 0 \
            "0 WinVerifyTrust/CryptCATAdmin references" "skipped: Stub/src missing" "Stub/src"
        return
    fi
    local hits count actual
    hits="$(grep -RinE 'WinVerifyTrust|CryptCATAdmin' "$ROOT/Stub/src" "$ROOT/Stub/include" 2>/dev/null || true)"
    if [ -z "$hits" ]; then count=0; else count="$(printf '%s\n' "$hits" | wc -l | tr -d ' ')"; fi
    if [ "$count" -eq 0 ]; then
        actual="0 references in product stub sources"
    else
        actual="$count reference(s): $(printf '%s' "$hits" | head -3 | tr '\n' ' ')"
    fi
    local status=PASS; [ "$count" -gt 0 ] && status=FAIL
    record security "$id" "Stub source trust forgery" "$status" 0 \
        "0 WinVerifyTrust/CryptCATAdmin references" "$actual" \
        "scanned Stub/src + Stub/include; Stub/tests/fixtures calls the APIs to assert verification parity and is excluded"
}

security_stage() {
    discover_dumpbin || true
    check_symbols x64 "$ROOT/Stub/build/lib/Release/cag_stub.lib"
    check_symbols win32 "$ROOT/Stub/build32/lib/Release/cag_stub.lib"
    check_imports x64 "$ROOT/Stub/build/bin/Release/cagent.exe"
    check_imports win32 "$ROOT/Stub/build32/bin/Release/cagent.exe"
    check_trust_forgery
}

# --------------------------------------------------------------- report -----

check_coverage() {
    local missing="" s n total
    for s in hygiene build test parity runtime security; do
        n="$(awk -F'\t' -v st="$s" '$1==st {c++} END {print c+0}' "$RECORDS")"
        [ "$n" -eq 0 ] && missing="$missing $s"
    done
    total="$(awk 'END {print NR+0}' "$RECORDS")"
    local status=PASS actual
    if [ -n "$missing" ]; then
        status=FAIL; actual="missing stage records:$missing"
    else
        actual="all 6 stages recorded, $total pre-report checks"
    fi
    record report report:coverage "Report stage coverage" "$status" 0 \
        "hygiene/build/test/parity/runtime/security each have at least one check" "$actual" "$(rel "$RECORDS")"
}

write_report() {
    local total_ms="$1"
    local report_out="$WORK/report.out"
    "$PWSH" -NoProfile -ExecutionPolicy Bypass -File "$PS1" \
        -Action Report \
        -Records "$(win_path "$RECORDS")" \
        -OutJson "$(win_path "$REPORT_JSON")" \
        -OutTxt "$(win_path "$REPORT_TXT")" \
        -RepoRoot "$ROOT_WIN" \
        -RunId "$RUN_ID" \
        -TotalMs "$total_ms" \
        -TestsTable "$(win_path "$MATRIX")" >"$report_out" 2>&1
    local rc=$?
    if [ "$rc" -ne 0 ] || [ ! -f "$REPORT_JSON" ] || [ ! -f "$REPORT_TXT" ]; then
        printf '\nreport generation FAILED (exit %s)\n' "$rc"
        sed -n '1,40p' "$report_out" 2>/dev/null
        return 1
    fi
    grep -m1 '^REPORT_OVERALL=' "$report_out" | cut -d= -f2-
}

# ------------------------------------------------------------------ main ----

EXPECT_ENTRIES="${VERIFY_EXPECT_ENTRIES:-4}"
EXPECT_FLAGS="${VERIFY_EXPECT_FLAGS:-0x00000000}"

printf 'OpenAppPacker acceptance harness\n'
printf '  repo    : %s\n' "$ROOT_WIN"
printf '  run id  : %s\n' "$RUN_ID"
printf '  work    : %s\n' "$(rel "$WORK")"
printf '  reports : %s\n' "$(rel "$REPORTS")"

TOTAL_T0="$(now_ms)"

hygiene_stage
build_stage
test_stage
parity_stage
runtime_stage
security_stage
check_coverage

TOTAL_MS=$(( $(now_ms) - TOTAL_T0 ))

if ! ps_available; then
    printf '\nFATAL: PowerShell companion not available; cannot write the report.\n'
    exit 2
fi

REPORT_OVERALL="$(write_report "$TOTAL_MS")"
if [ -z "$REPORT_OVERALL" ]; then
    exit 2
fi

EXPECTED_OVERALL=PASS
if [ "$N_FAIL" -gt 0 ] || [ "$N_SKIP" -gt 0 ] || [ $((N_PASS + N_FAIL + N_SKIP)) -eq 0 ]; then
    EXPECTED_OVERALL=FAIL
fi

if [ "$REPORT_OVERALL" != "$EXPECTED_OVERALL" ]; then
    printf '\nFATAL: report overall %s disagrees with harness counts (%s).\n' \
        "$REPORT_OVERALL" "$EXPECTED_OVERALL"
    exit 2
fi

printf '\nSUMMARY: %s  (%d checks: %d pass, %d fail, %d skip) in %.1f s\n' \
    "$REPORT_OVERALL" "$((N_PASS + N_FAIL + N_SKIP))" "$N_PASS" "$N_FAIL" "$N_SKIP" \
    "$(awk -v ms="$TOTAL_MS" 'BEGIN { printf "%.1f", ms / 1000.0 }')"
printf 'JSON    : %s\n' "$(rel "$REPORT_JSON")"
printf 'TEXT    : %s\n' "$(rel "$REPORT_TXT")"

if [ "$REPORT_OVERALL" = PASS ]; then
    printf 'RESULT: PASS\n'
    exit 0
fi

printf 'RESULT: FAIL\n'
if [ "$N_FAIL" -gt 0 ]; then
    printf 'Failed checks:\n'
    awk -F'\t' '$4=="FAIL" {
        printf "  - %s\n      expected: %s\n      actual  : %s\n      where   : %s\n", $2, $6, $7, $8
    }' "$RECORDS"
fi
if [ "$N_SKIP" -gt 0 ]; then
    printf 'Skipped checks (never counted as passes):\n'
    awk -F'\t' '$4=="SKIP" { print "  - " $2 " (" $6 ")" }' "$RECORDS"
fi
exit 1
