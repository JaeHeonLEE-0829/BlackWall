<#
.SYNOPSIS
    BlackWall Phase 1~2 end-to-end verification for an isolated Windows VM.

.DESCRIPTION
    One script that proves a BlackWall build does what Phase 1 and Phase 2 promise, on a
    throwaway Windows VM (Hyper-V / VirtualBox snapshot), without any malicious code:

      A. prerequisites   - VM guest identity first (see below), then Windows, elevation,
                           PS version, safe sandbox path, binaries/MSI,
      B. one-click MSI   - installs `BlackWall-Setup-x64.msi`, then verifies the Session 0
                           service (`BlackWall`, LocalSystem, auto-start, running), the
                           crash-recovery actions authored through `util:ServiceConfig`,
                           the ProgramData folder layout, the logon Run entry, the ARP
                           entry, and that the service really deploys the four canaries;
                           optional clean upgrade from `-PreviousMsiPath`,
      C. runtime pipeline- starts `blackwall-svc.exe --console` against a sandbox, runs
                           `blackwall-sim.exe` (dummy AES-256 key in RAM + canary rewrite),
                           proves the simulator is *suspended* (alive, CPU frozen, incident
                           frozen=true/terminated=false), checks `fast_rw_dump.bin`,
                           `incident.json` and `key_candidates.json` (planted key recovered),
                           drives the headless tray IPC (`--status`, `--print-menu`,
                           `--print-dashboard`), runs the decoy watchdog scenario D (kill a
                           `blackwall-wd-N.exe` decoy -> attacker frozen), and measures the
                           60-second idle Working Set of the service and tray,
      D. uninstall       - `msiexec /x`, then verifies the service, binaries, Run entry and
                           ARP entry are gone,
      E. cleanup+report  - removes the sandbox, writes a PASS/FAIL table, a .log and a .json
                           next to `ci-artifacts\`, and exits non-zero on any failure,
      F. kernel driver   - optional (`-DriverDir`): runs `driver-verify.ps1`, which
                           installs `blackwall_flt.sys`, loads it with `fltmc`, proves
                           that the first canary write is refused before it reaches the
                           disk, and that `taskkill /F` on the service is denied.

    PowerShell 5.1 compatible (KH-004, KH-012, KH-021):
      * no `&&` / `||` / `??` / ternary, native calls go through `Invoke-NativeCaptured`
        (issue #15) and their exit code is checked - a standard error under
        `$ErrorActionPreference = "Stop"` would otherwise end the script (KH-183),
      * every wait has a deadline, no WMI probes, no unbounded blocking reads,
      * file writes use `-Encoding utf8` (the report is UTF-8 with BOM, readable by both
        PowerShell 5.1 and Notepad).

    Modes
      * `-MsiPath <msi>`  : install verification first, then the runtime pipeline, then
                            uninstall. Needs an elevated prompt.
      * no `-MsiPath`     : runtime pipeline with the built binaries (`target\<config>`).

    VM guest gate (issue #4): the first thing section A does is read the firmware identity
    (Win32_ComputerSystem manufacturer/model, Win32_ComputerSystemProduct
    vendor/name/version, Win32_BIOS manufacturer - never the BIOS serial number or BIOS
    version, and every token on a word boundary; issue #3-1). On anything that is not a VM
    guest the script stops with **exit 4 before the MSI is installed or a service runs**: an
    MSI install registers a LocalSystem service and a Run entry, and the runtime pipeline
    freezes processes and installs WFP filters - all of it on the machine it was started on.
    `-ConfirmVmGuest` is the one way past an unreadable identity, and it is handed on to
    `driver-verify.ps1` only when it was given here (KH-159, KH-160).

    Exit codes: 0 = PASS, 1 = FAIL, 4 = REFUSED (not a VM guest; nothing was installed or
    started).

    Known split (documented, not a bug): the installed service has no arguments, so it
    protects `%ProgramData%\BlackWall\Protected` (its Session 0 watch folder). The
    simulator refuses ProgramData by design, so the freeze/key-recovery assertions run
    against `blackwall-svc --console --watch-dir <SandboxDir>` with the same binaries.

.PARAMETER MsiPath
    Path to `BlackWall-Setup-x64.msi`. Omit to run only the runtime pipeline.

.PARAMETER PreviousMsiPath
    Older MSI to install first; the run then installs `-MsiPath` over it (major upgrade).

.PARAMETER SandboxDir
    Throwaway directory the simulator may touch. Its name must contain 'BlackWallSandbox'.

.PARAMETER ConfirmVmGuest
    Assert that this computer is a throwaway VM guest. Needed only when a VM's firmware
    identity cannot be read (the gate then says "unknown" instead of guessing). It never
    makes a physical PC a VM: the caller states the fact, and the log records who stated it.

.PARAMETER Configuration
    Cargo profile of the binaries used for the runtime pipeline.

.PARAMETER IdleSeconds
    How long the service/tray must sit idle before the Working Set is measured (default 60).

.PARAMETER RamBudgetMb
    Idle Working Set budget for `blackwall-svc` + `blackwall-tray` (default 46 MB), and
    `-ServiceRamBudgetMb` / `-TrayRamBudgetMb` for the two processes (32 / 14 MB).

    Working Set counts **shared** pages, and a statically linked executable (issue #6,
    `+crt-static`) maps most of them: measured on the Windows CI runner with
    `scripts/ci-smoke-windows.ps1`'s idle probe, an idle service had Working Set 16.21 MB of
    which 12.88 MB was image and shared system pages, its own resident pages only 3.33 MB and
    its commit 5.30 MB (the 7.71 MB executable on disk). The budget therefore has two halves:
    a Working Set ceiling with headroom for those reclaimable pages, and
    `-ServicePrivateBudgetMb` / `-TrayPrivateBudgetMb` / `-PairPrivateBudgetMb`
    (10 / 5 / 15 MB) on Private Bytes - the memory the product actually commits, which is what
    the TDD's "< 25 MB" was protecting (KH-172).

.EXAMPLE
    # Runtime pipeline only, with the release binaries already built:
    & .\scripts\vm-test\run-e2e.ps1

.EXAMPLE
    # Full one-click install -> protect -> uninstall cycle on a clean Windows 11 VM:
    & .\scripts\vm-test\run-e2e.ps1 -MsiPath .\installer\dist\BlackWall-Setup-x64.msi
#>
[CmdletBinding()]
param(
    [string]$MsiPath = "",

    [string]$PreviousMsiPath = "",

    [string]$SandboxDir = "C:\BlackWallSandbox",

    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",

    # Service name registered by the MSI. Must equal SERVICE_NAME in
    # crates/blackwall-svc/src/service.rs; the older description "BlackWallSvc" is accepted
    # as an alias when the real name is not registered.
    [string]$ServiceName = "BlackWall",

    [int]$TimeoutSec = 180,
    [int]$StartupTimeoutSec = 45,
    [int]$FreezeTimeoutSec = 40,
    [int]$IdleSeconds = 60,

    # Issue #7 request 4 put the Working Set ceilings ~30 % over the measured values, because most
    # of a Working Set is image and shared system pages. Issue #17 raised them once more, and only
    # for the same reason: the 2026-12-16 VM run measured service 26.95, tray 10.44, pair 37.39 MB
    # with ETW consuming and after a full response (688 KB dump), while the *private* number - the
    # memory the product commits - stayed at 6.48 MB inside its 10 MB budget. The image/shared part
    # of that service Working Set was 20.47 MB against the CI probe's 12.88 MB, and it is
    # reclaimable, file-backed code: the ETW consumer (ferrisetw/TDH) and the TLS stack the first
    # program-update cycle maps (KH-186). So the ceilings keep ~19-23 % headroom (32 / 14 / 46)
    # and the private budgets stay where they were: a regression that actually commits memory
    # still fails, and so does a Working Set that keeps growing.
    [double]$RamBudgetMb = 46,
    [double]$ServiceRamBudgetMb = 32,
    [double]$TrayRamBudgetMb = 14,
    [double]$ServicePrivateBudgetMb = 10,
    [double]$TrayPrivateBudgetMb = 5,
    [double]$PairPrivateBudgetMb = 15,

    # Phase 3: when set, the kernel minifilter section runs first through
    # scripts/vm-test/driver-verify.ps1 (needs testsigning + a built driver).
    [string]$DriverDir = "",

    # Issue #4: this computer is a throwaway VM guest, stated by the caller. Only forward it
    # to driver-verify.ps1 when it was given here - never unconditionally (KH-159, KH-160).
    [switch]$ConfirmVmGuest,

    [switch]$SkipInstallCheck,
    [switch]$SkipConsolePipeline,
    [switch]$SkipWatchdog,
    [switch]$SkipIdle,
    [switch]$SkipUninstall,
    [switch]$KeepSandbox,

    [string]$ReportPath = ""
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- paths and state

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
$binDir = Join-Path $repoRoot (Join-Path "target" $Configuration)
$svcExe = Join-Path $binDir "blackwall-svc.exe"
$simExe = Join-Path $binDir "blackwall-sim.exe"
$trayExe = Join-Path $binDir "blackwall-tray.exe"
$artifactsDir = Join-Path $repoRoot "ci-artifacts"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (-not (Test-Path $artifactsDir)) {
    New-Item -ItemType Directory -Path $artifactsDir -Force | Out-Null
}
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $artifactsDir ("vm-e2e-" + $stamp + ".log")
}
$ReportJson = [System.IO.Path]::ChangeExtension($ReportPath, ".json")

$workDir = Join-Path $env:TEMP ("BlackWallE2E_" + $stamp)
$quarantineDir = Join-Path $workDir "quarantine"
$allowlistPath = Join-Path $quarantineDir "allowlist.json"
$watchdogDir = Join-Path $quarantineDir "watchdogs"
$watchdogRegistry = Join-Path $watchdogDir "registry.json"
$watchdogReportDir = Join-Path $quarantineDir "watchdog-attempts"
$svcLog = Join-Path $workDir "svc.log"
$svcOut = Join-Path $workDir "svc-stdout.log"
$svcErr = Join-Path $workDir "svc-stderr.log"
$simOut = Join-Path $workDir "sim-stdout.log"
$simErr = Join-Path $workDir "sim-stderr.log"
$programDataBlackWall = Join-Path $env:ProgramData "BlackWall"
$programFilesBlackWall = Join-Path $env:ProgramFiles "BlackWall"

$script:checks = @()
$script:failures = 0
$script:skips = 0
$script:svcProcess = $null
$script:simProcess = $null
$script:trayProcess = $null
$script:installed = $false
$script:serviceWasStopped = $false
$script:prereqOk = $true
$script:refused = $false
$script:traySeq = 0

# ---------------------------------------------------------------- reporting helpers

function Invoke-NativeCaptured {
    # Runs a native program (or another PowerShell script) and answers with its merged output and
    # its exit code (issue #15).
    #
    # Windows PowerShell 5.1 turns a native program's standard error into an ErrorRecord, and
    # under `$ErrorActionPreference = "Stop"` the `2>&1` that merges it hands that record to the
    # pipeline as a *terminating* error. The calls a harness makes *because* a program may refuse
    # are exactly that case - `taskkill /F` against a self-protected service, `fltmc unload` or
    # `sc delete` on an artefact that is already gone, `logman query` on a session that has
    # ended - and the refusal is the answer, not a failure of the harness. The VM measured it in
    # `driver-verify.ps1` at line 881 of the version it ran: the refusal became
    # `RESULT: FAIL (exception)` and the thread-handle and clean-shutdown assertions after it
    # never ran (issue #15).
    #
    # The preference is lowered for the length of the one call and restored in `finally`, so an
    # error anywhere else still stops the script. The caller judges `ExitCode` and `Output`
    # rather than an exception, and gets both even when the program's only output is stderr.
    #
    # `-Arguments` is for native programs, whose arguments are positional switches. A PowerShell
    # script with named parameters must use `-NamedArguments`: an array splat binds positionally
    # (KH-160), so `@("-RepoRoot", $path)` arrives as two positional values and the second one
    # fails with "A positional parameter cannot be found that accepts argument '<path>'".
    #
    # This text is identical in every script that carries it (`driver-verify.ps1`,
    # `run-e2e.ps1`, `ci-smoke-windows.ps1`), and `Test-NativeCapture.ps1` runs the copy found in
    # them - the same rule as the VM guest gate (issue #4), so one fix is every fix.
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [object[]]$Arguments = @(),
        [hashtable]$NamedArguments = @{}
    )
    $previous = $ErrorActionPreference
    $exitCode = $null
    try {
        $ErrorActionPreference = "Continue"
        if ($NamedArguments.Count -gt 0) {
            $merged = (& $FilePath @NamedArguments 2>&1 | Out-String)
        } else {
            $merged = (& $FilePath @Arguments 2>&1 | Out-String)
        }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $captured = New-Object psobject
    $captured | Add-Member -MemberType NoteProperty -Name Output -Value ([string]$merged)
    $captured | Add-Member -MemberType NoteProperty -Name ExitCode -Value $exitCode
    return $captured
}

function Write-ReportLine {
    param([string]$Line)
    Write-Host $Line
    Add-Content -Path $ReportPath -Value $Line -Encoding utf8
}

function Add-Info {
    param([string]$Message)
    Write-ReportLine ("[e2e] INFO " + $Message)
}

function Add-Check {
    # Records one PASS/FAIL assertion and returns its boolean.
    param(
        [string]$Section,
        [string]$Name,
        [bool]$Condition,
        [string]$Detail = ""
    )
    $status = "PASS"
    if (-not $Condition) {
        $status = "FAIL"
        $script:failures = $script:failures + 1
    }
    $entry = New-Object psobject
    $entry | Add-Member -MemberType NoteProperty -Name Section -Value $Section
    $entry | Add-Member -MemberType NoteProperty -Name Name -Value $Name
    $entry | Add-Member -MemberType NoteProperty -Name Status -Value $status
    $entry | Add-Member -MemberType NoteProperty -Name Detail -Value $Detail
    $script:checks += $entry
    Write-ReportLine ("[e2e] " + $status + " [" + $Section + "] " + $Name + " - " + $Detail)
    return $Condition
}

function Add-Skip {
    param([string]$Section, [string]$Name, [string]$Detail = "")
    $script:skips = $script:skips + 1
    $entry = New-Object psobject
    $entry | Add-Member -MemberType NoteProperty -Name Section -Value $Section
    $entry | Add-Member -MemberType NoteProperty -Name Name -Value $Name
    $entry | Add-Member -MemberType NoteProperty -Name Status -Value "SKIP"
    $entry | Add-Member -MemberType NoteProperty -Name Detail -Value $Detail
    $script:checks += $entry
    Write-ReportLine ("[e2e] SKIP [" + $Section + "] " + $Name + " - " + $Detail)
}

function Add-Failure {
    param([string]$Section, [string]$Message)
    Add-Check -Section $Section -Name "unexpected error" -Condition $false -Detail $Message | Out-Null
}

function Add-Refused {
    # A refusal is neither PASS nor FAIL: nothing was attempted, and reporting "PASS" for a
    # run that stopped at the gate would be a lie in the artifact (issue #4). The exit code
    # is 4 and the summary says REFUSED.
    param([string]$Section, [string]$Name, [string]$Detail = "")
    $script:refused = $true
    $entry = New-Object psobject
    $entry | Add-Member -MemberType NoteProperty -Name Section -Value $Section
    $entry | Add-Member -MemberType NoteProperty -Name Name -Value $Name
    $entry | Add-Member -MemberType NoteProperty -Name Status -Value "REFUSED"
    $entry | Add-Member -MemberType NoteProperty -Name Detail -Value $Detail
    $script:checks += $entry
    Write-ReportLine ("[e2e] REFUSED [" + $Section + "] " + $Name + " - " + $Detail)
}

function Show-LogTail {
    param([string]$Path, [int]$Lines = 40)
    if (-not (Test-Path $Path)) { return }
    Write-ReportLine ("[e2e] ----- tail of " + $Path + " -----")
    foreach ($line in (Get-Content -Path $Path -Tail $Lines -ErrorAction SilentlyContinue)) {
        Write-ReportLine ("[e2e] | " + $line)
    }
}

function Read-TextFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return "" }
    $text = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
    if ($null -eq $text) { return "" }
    return [string]$text
}

function Get-JsonField {
    param($Document, [string]$Name)
    if ($null -eq $Document) { return $null }
    $property = $Document.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-DecoyWatchdogSummary {
    # One line from `watchdogs\health.json` (issue #7): what the service decided about a decoy
    # that is not alive — the exit code it read, whether the breaker suspended the restarts,
    # and when the next replacement is due. Empty when the file is not there yet.
    param([string]$Path)
    if (-not (Test-Path $Path)) { return "health: not written yet" }
    try {
        $health = Get-Content -Path $Path -Raw -ErrorAction Stop | ConvertFrom-Json
    } catch {
        return ("health: unreadable (" + $_.Exception.Message + ")")
    }
    if ($null -eq $health) { return "health: empty" }
    $live = @(Get-JsonField -Document $health -Name "decoys").Count
    $target = Get-JsonField -Document $health -Name "target"
    $text = "health: " + $live + "/" + $target + " alive, restarts=" + (Get-JsonField -Document $health -Name "restarts") +
        ", ends=" + (Get-JsonField -Document $health -Name "ends") +
        ", kills=" + (Get-JsonField -Document $health -Name "kills") +
        ", suspended=" + (Get-JsonField -Document $health -Name "suspended")
    $next = Get-JsonField -Document $health -Name "next_restart_at_ms"
    if ($null -ne $next) {
        try {
            $remaining = ([double]$next - [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())) / 1000
            if ($remaining -lt 0) { $remaining = 0 }
            $text = $text + ", next in " + [math]::Round($remaining, 1) + " s"
        } catch { }
    }
    $last = Get-JsonField -Document $health -Name "last_exit"
    if ($null -ne $last) {
        $code = Get-JsonField -Document $last -Name "exit_code"
        $codeText = "unreadable"
        if ($null -ne $code) {
            try { $codeText = "0x" + ([uint32]$code).ToString("X8") } catch { $codeText = [string]$code }
        }
        $text = $text + "; last=" + (Get-JsonField -Document $last -Name "kind") +
            " exit=" + $codeText +
            " after " + (Get-JsonField -Document $last -Name "uptime_ms") + " ms (" +
            (Get-JsonField -Document $last -Name "detail") + ")"
    }
    return $text
}

# ---------------------------------------------------------------- process helpers

function Get-ProcessCpuSeconds {
    param([int]$ProcessId)
    $process = Get-Process -Id $ProcessId -ErrorAction Stop
    return $process.TotalProcessorTime.TotalSeconds
}

function Measure-CpuDelta {
    param([int]$ProcessId, [double]$Seconds)
    $before = Get-ProcessCpuSeconds -ProcessId $ProcessId
    Start-Sleep -Milliseconds ([int]($Seconds * 1000))
    $after = Get-ProcessCpuSeconds -ProcessId $ProcessId
    return [math]::Round(($after - $before), 3)
}

function Get-ProcessByImage {
    # Returns the first process whose image name matches (without .exe).
    param([string]$Name)
    $candidates = @(Get-Process -Name $Name -ErrorAction SilentlyContinue)
    if ($candidates.Count -eq 0) { return $null }
    return $candidates[0]
}

function Wait-ForCondition {
    param([scriptblock]$Condition, [int]$TimeoutSec = 30, [int]$IntervalMs = 250)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $result = $false
        try { $result = [bool](& $Condition) } catch { $result = $false }
        if ($result) { return $true }
        Start-Sleep -Milliseconds $IntervalMs
    }
    return $false
}

function Stop-TrackedProcess {
    param($Process, [string]$Label = "process")
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            Write-ReportLine ("[e2e] stopped " + $Label + " id=" + $Process.Id)
        }
    } catch {
        Write-ReportLine ("[e2e] could not stop " + $Label + " id=" + $Process.Id + ": " + $_.Exception.Message)
    }
}

function Stop-DecoyProcesses {
    $decoys = @(Get-Process -Name "blackwall-wd-*" -ErrorAction SilentlyContinue)
    foreach ($decoy in $decoys) {
        try { Stop-Process -Id $decoy.Id -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($decoys.Count -gt 0) {
        Write-ReportLine ("[e2e] stopped " + $decoys.Count + " leftover decoy process(es)")
    }
}

function Remove-DirectoryWithRetry {
    param([string]$Path, [int]$Attempts = 4)
    if (-not (Test-Path $Path)) { return }
    for ($i = 1; $i -le $Attempts; $i++) {
        try {
            Remove-Item -Path $Path -Recurse -Force -ErrorAction Stop
            Write-ReportLine ("[e2e] removed " + $Path)
            return
        } catch {
            Write-ReportLine ("[e2e] remove attempt " + $i + " failed for " + $Path + ": " + $_.Exception.Message)
            Start-Sleep -Milliseconds 500
        }
    }
    Write-ReportLine ("[e2e] WARNING: could not fully remove " + $Path)
}

function Get-PrivateBytesMb {
    # Private Bytes (commit charge) of one process, in MB: the memory this process would cost the
    # machine even if none of its pages were shared. See Measure-IdleBudget for why both numbers
    # are read.
    param([int]$ProcessId)
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $process) { return 0 }
    return [math]::Round(($process.PrivateMemorySize64 / 1MB), 2)
}

function Get-WorkingSetMb {
    param([int]$ProcessId)
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $process) { return -1 }
    return [math]::Round(($process.WorkingSet64 / 1MB), 2)
}

function Get-WorkingSetPrivateMb {
    # "Working Set - Private" (KH-172): the resident pages that belong to nobody else. Working Set
    # minus Private Bytes is not the same thing - a private page that was paged out is counted in
    # Private Bytes and not resident - so this reads the counter the CI probe reads, and reports
    # `$null` (not 0) when the counter is unavailable: the caller then says "n/a" instead of
    # publishing a wrong number. Counters are localised, so the instance name can fail on a
    # Korean Windows and the answer is still usable without this one (issue #17).
    param([int]$ProcessId)
    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        $name = $process.ProcessName
        $counter = Get-Counter ("\Process(" + $name + ")\Working Set - Private") -MaxSamples 1 -ErrorAction Stop
        return [math]::Round(([double]$counter.CounterSamples[0].CookedValue / 1MB), 2)
    } catch {
        return $null
    }
}

# ---------------------------------------------------------------- tray IPC helpers

function ConvertTo-ArgumentLine {
    # Start-Process joins -ArgumentList with single spaces and does not quote, so one argument
    # that contains a space (a user folder, a note) arrives at the child as several arguments.
    # Quote it here — and double a trailing backslash first, because the Win32 command-line
    # parser reads a backslash-quote pair as an escaped quote: `"C:\Users\me\My Folder\"` would
    # otherwise swallow its own closing quote and merge with the next argument (KH-093).
    # Korean text needs no quoting by itself, but a Korean folder under `C:\Users\<name>`
    # usually brings a space somewhere in the path, so both travel together.
    param([string[]]$Arguments)
    $parts = @()
    foreach ($argument in $Arguments) {
        $text = [string]$argument
        if ($text -match '[\s"]') {
            $trailing = [regex]::Match($text, '\\+$').Value
            if ($trailing.Length -gt 0) {
                $text = $text.Substring(0, $text.Length - $trailing.Length) + ($trailing + $trailing)
            }
            $text = $text -replace '"', '\"'
            $text = '"' + $text + '"'
        }
        $parts += $text
    }
    return ($parts -join " ")
}

function Invoke-Tray {
    # Runs blackwall-tray.exe headlessly with a 15 s deadline (a wedged child must not hang
    # the run, KH-021/KH-022) and returns @{ ExitCode; Output }.
    param([string[]]$TrayArgs)
    $text = ""
    $code = 3
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $script:traySeq = $script:traySeq + 1
        $outPath = Join-Path $workDir ("tray-" + $script:traySeq + ".log")
        $errPath = $outPath + ".err"
        $argLine = ConvertTo-ArgumentLine $TrayArgs
        $child = Start-Process -FilePath $trayExe -ArgumentList $argLine -PassThru -NoNewWindow -RedirectStandardOutput $outPath -RedirectStandardError $errPath
        if ($null -eq $child) {
            $text = "failed to start blackwall-tray.exe"
            $code = 3
            break
        }
        # Windows PowerShell 5.1: `Start-Process -PassThru` returns a Process object whose
        # `ExitCode` stays empty after `WaitForExit` unless the *process handle* was opened
        # while the process was alive. Reading `.Handle` once here is that open (issue #7:
        # every `tray ... exit ` line in the VM run was this, not a tray defect).
        try { $null = $child.Handle } catch { Write-ReportLine ("[e2e] WARNING: could not open the tray process handle: " + $_.Exception.Message) }
        if (-not $child.WaitForExit(15000)) {
            Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
            Write-ReportLine ("[e2e] WARNING: blackwall-tray " + ($TrayArgs -join " ") + " did not exit within 15s")
            $text = "timeout"
            $code = 3
            break
        }
        Start-Sleep -Milliseconds 50
        $text = (Read-TextFile -Path $outPath) + (Read-TextFile -Path $errPath)
        $code = $child.ExitCode
        if ($code -ne 3) { break }
        Start-Sleep -Milliseconds 300
    }
    return (New-Object psobject -Property @{ ExitCode = $code; Output = $text })
}

function Invoke-TrayExpect {
    # Read-only tray commands may land in the pipe re-arm window (KH-018), so poll.
    param([string[]]$TrayArgs, [string]$Expected, [int]$Attempts = 4)
    $result = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $result = Invoke-Tray -TrayArgs $TrayArgs
        if ($result.Output.Contains($Expected)) { return $result }
        Start-Sleep -Milliseconds 400
    }
    return $result
}

# ---------------------------------------------------------------- environment helpers

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-ServiceName {
    # The MSI registers "BlackWall" (SERVICE_NAME). Accept the older "BlackWallSvc"
    # description only when the real name is not registered.
    $names = @($ServiceName, "BlackWall", "BlackWallSvc")
    foreach ($candidate in $names) {
        $service = Get-Service -Name $candidate -ErrorAction SilentlyContinue
        if ($null -ne $service) { return $candidate }
    }
    return $ServiceName
}

function Get-ServiceProcess {
    param([string]$ExpectedPath = "")
    $process = Get-ProcessByImage -Name "blackwall-svc"
    if ($null -eq $process) { return $null }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedPath)) {
        $candidates = @(Get-Process -Name "blackwall-svc" -ErrorAction SilentlyContinue)
        foreach ($candidate in $candidates) {
            try {
                if ($null -ne $candidate.Path -and $candidate.Path.ToLower() -eq $ExpectedPath.ToLower()) {
                    return $candidate
                }
            } catch { }
        }
    }
    return $process
}

function Invoke-Msi {
    # Runs msiexec with a verbose log and returns the raw exit code (0/3010/1641 = success).
    param([string]$PackagePath, [string]$LogPath, [string]$Action = "/i")
    $argLine = $Action + ' "' + $PackagePath + '" /qn /norestart /l*v "' + $LogPath + '"'
    Write-ReportLine ("[e2e] msiexec " + $argLine)
    $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $argLine -Wait -PassThru
    if ($null -eq $process) { return -1 }
    # Same 5.1 rule as Invoke-Tray: open the handle before `-Wait` reaps it, or `ExitCode` is empty.
    try { $null = $process.Handle } catch { }
    return $process.ExitCode
}

function Test-MsiSuccess {
    param([int]$ExitCode)
    if ($ExitCode -eq 0) { return $true }
    if ($ExitCode -eq 3010) { return $true }
    if ($ExitCode -eq 1641) { return $true }
    return $false
}

function Get-BlackWallProducts {
    # ARP entries. Read from the registry directly: Get-Package can be slow and needs the
    # MSI provider cache, and WMI is avoided on purpose (KH-021).
    #
    # `-Roots` exists so the helper can be tested without touching HKLM: the test
    # (scripts/vm-test/Test-RunE2eHelpers.ps1) seeds a throwaway key under HKCU and reads it
    # back. The default is the two real ARP roots.
    param([string[]]$Roots = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ))
    $roots = @($Roots)
    $found = @()
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($key in (Get-ChildItem -Path $root -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -Path $key.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $props) { continue }
            $displayName = $props.DisplayName
            if ($null -eq $displayName) { continue }
            if ($displayName -like "*BlackWall*") {
                $entry = New-Object psobject -Property @{
                    DisplayName = [string]$displayName
                    DisplayVersion = [string]$props.DisplayVersion
                    ProductCode = [string]$key.PSChildName
                    UninstallString = [string]$props.UninstallString
                }
                $found += $entry
            }
        }
    }
    # Issue #8, corrected by issue #11: Windows PowerShell 5.1 unrolls a one-element array on the
    # way out of a function, so a bare `return $found` handed `$products = Get-BlackWallProducts`
    # a single psobject (and the VM measured `.Count` as `$null`). The first fix wrapped the
    # array itself (`return ,$found`) *and* left `@(...)` at every call site - and that pair is
    # wrong: `@(,array)` is a one-element array whose element is the array, so 0 entries counted
    # as 1 and 2 entries counted as 1 (the VM measured `entries=1` on an empty ARP).
    #
    # The rule now: the function returns its list plainly, every call site normalises it with
    # `@(...)`. That is the shape that survives both traps - `@()` on nothing is 0, `@()` on one
    # psobject is 1, and no call site can turn an empty list into a non-empty one. `@()` at every
    # call site is asserted by Test-RunE2eHelpers.ps1, which counts 0/1/2 entries through the
    # same `@(...)` shape the script uses (KH-180).
    return $found
}

function Describe-AclRule {
    # One access-control entry as a line the VM log can be read from (issue #8): the permission
    # *value*, whether it is inherited, the inheritance/propagation flags and the SID — everything
    # the diagnosis needs, so the next run does not have to guess which entry failed.
    #
    # It takes both the numeric mask and the parsed rule because `FileSystemRights` prints as a
    # localized, comma-joined flag list whose meaning depends on the display language, while the
    # number is what the write mask is compared against.
    param([string]$Sid, [int64]$Rights, $Rule)
    $inheritance = "not-readable"
    $propagation = "not-readable"
    $isInherited = "not-readable"
    $rightsText = "not-readable"
    try { $inheritance = [string]$Rule.InheritanceFlags } catch { }
    try { $propagation = [string]$Rule.PropagationFlags } catch { }
    try { $isInherited = [string]([bool]$Rule.IsInherited) } catch { }
    try { $rightsText = [string]$Rule.FileSystemRights } catch { }
    return ("SID=" + $Sid + " rights=0x" + $Rights.ToString("X8") + " (" + $rightsText + ") isInherited=" + $isInherited + " inheritance=" + $inheritance + " propagation=" + $propagation)
}

function Get-DataFolderAclReport {
    # Reads one data folder's DACL and answers what the product promises about it, with the entries
    # that break a promise already named (issue #8).
    #
    # `icacls` output is localized (KH-063-adjacent trap), so the rules are read with .NET and the
    # built-in groups are compared by SID: BUILTIN\Users = S-1-5-32-545, everyone = S-1-1-0,
    # authenticated users = S-1-5-11, CREATOR OWNER = S-1-3-0.
    #
    # Four questions, because three of them passed while the fourth failed on the VM:
    #   Protected     - `AreAccessRulesProtected`: the parent's ACEs stop arriving (the one the
    #                   installer could not set before `--harden-data-acl` existed),
    #   UsersRead     - the unelevated tray can still open incident.json,
    #   UsersCanWrite - a standard user cannot change the allowlist or plant a rule bundle,
    #   SystemFull    - the service can work in its own folder.
    param([string]$Path)
    $usersSid = "S-1-5-32-545"
    $systemSid = "S-1-5-18"
    $creatorOwnerSid = "S-1-3-0"
    $writeMask = 0x10000000 -bor 0x40000000 -bor 0x00080000 -bor 0x00040000 -bor 0x00010000 -bor 0x00000010 -bor 0x00000004 -bor 0x00000002
    $report = New-Object psobject -Property @{
        Path = $Path
        Protected = $false
        Owner = ""
        UsersRead = $false
        UsersCanWrite = $false
        SystemFull = $false
        InheritedRules = 0
        RuleCount = 0
        Findings = @()
        Error = ""
        Summary = ""
    }
    try {
        $acl = Get-Acl -LiteralPath $Path
        $report.Protected = [bool]$acl.AreAccessRulesProtected
        if ($null -ne $acl.Owner) { $report.Owner = [string]$acl.Owner }
        $findings = @()
        $usersMask = [int64]0
        foreach ($rule in @($acl.Access)) {
            $report.RuleCount = $report.RuleCount + 1
            if ($rule.AccessControlType -ne "Allow") { continue }
            $sid = ""
            try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$rule.IdentityReference }
            $rights = [int64]0
            try { $rights = [int64]$rule.FileSystemRights } catch { $rights = [int64]0 }
            $inherited = $false
            try { $inherited = [bool]$rule.IsInherited } catch { $inherited = $false }
            if ($inherited) { $report.InheritedRules = $report.InheritedRules + 1 }
            if ($sid -eq $systemSid -and ($rights -band 0x1F01FF) -eq 0x1F01FF) { $report.SystemFull = $true }
            if ($sid -eq $usersSid) {
                if ($rights -ne 0) { $usersMask = $usersMask -bor $rights }
                if (($rights -band 0x00020089) -ne 0 -and -not $inherited) { $report.UsersRead = $true }
            }
            $mayWrite = (($rights -band $writeMask) -ne 0)
            if ($mayWrite -and ($sid -eq $usersSid -or $sid -eq "S-1-1-0" -or $sid -eq "S-1-5-11" -or $sid -eq $creatorOwnerSid)) {
                $report.UsersCanWrite = $true
            }
            if ($inherited -or ($mayWrite -and ($sid -eq $usersSid -or $sid -eq "S-1-1-0" -or $sid -eq "S-1-5-11" -or $sid -eq $creatorOwnerSid))) {
                $findings += (Describe-AclRule -Sid $sid -Rights $rights -Rule $rule)
            }
        }
        $report.Findings = @($findings)
        $report.Summary = ("protected=" + $report.Protected + " owner=" + $report.Owner + " rules=" + $report.RuleCount + " inherited=" + $report.InheritedRules + " usersMask=0x" + $usersMask.ToString("X8"))
    } catch {
        $report.Error = $_.Exception.Message
        $report.Summary = "unreadable: " + $_.Exception.Message
    }
    return $report
}

function Assert-SandboxPath {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $trimmed = $full.TrimEnd('\')
    if ($trimmed -match '^[A-Za-z]:$') {
        return ("refusing a drive root: " + $full)
    }
    $forbidden = @("windows", "system32", "syswow64", "winsxs", "program files", "program files (x86)", "programdata", "desktop", "documents", "downloads", "pictures", "music", "videos", "onedrive", "appdata")
    foreach ($part in ($trimmed -split '\\')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        if ($forbidden -contains $part.ToLower()) {
            return ("refusing a system/user path component '" + $part + "' in " + $full)
        }
    }
    if (-not $trimmed.ToLower().Contains("blackwallsandbox")) {
        return ("sandbox directory name must contain 'BlackWallSandbox': " + $full)
    }
    return ""
}

# ---------------------------------------------------------------- vm guest gate
# Issue #4: the same firmware-identity gate as driver/sign-driver.ps1 and
# scripts/vm-test/driver-verify.ps1, kept character-identical and enforced by an
# assertion in scripts/ci-smoke-windows.ps1. Section A runs it before the MSI is
# installed or a service is started, because both of those land on the machine this
# script was started on.

function Get-CimInstanceSafe {
    # Get-CimInstance is the supported way and exists in PowerShell 5.1 and 7. Get-WmiObject
    # is the fallback for a session whose CimCmdlets module did not load (it is absent from
    # PowerShell 7, which is why it comes second). `wmic` is not used: Windows 11 24H2
    # removed it.
    param([string]$ClassName)
    $instance = $null
    try {
        $instance = Get-CimInstance -ClassName $ClassName -ErrorAction Stop
    } catch {
        $instance = $null
    }
    if ($null -eq $instance) {
        try {
            $instance = Get-WmiObject -Class $ClassName -ErrorAction Stop
        } catch {
            $instance = $null
        }
    }
    return $instance
}

function Get-VirtualMachineEvidence {
    # Issue #2-1: "a hypervisor exists" is NOT evidence of a VM guest - Virtualization Based
    # Security and Hyper-V report that on a physical PC too, and a hypervisor *host* is a
    # real machine. Only the guest identity the firmware reports is used: the
    # manufacturer/model of the computer system, the SMBIOS product vendor/name/version and
    # the BIOS manufacturer. An unreadable identity is reported as such (the caller then
    # needs -ConfirmVmGuest), never turned into a guess.
    #
    # Issue #3-1: the BIOS **serial number** and the BIOS **version** are deliberately not
    # read any more. Those two fields hold asset tags, service tags and firmware build
    # strings ("...VBOX...", "KVM", a vendor's "Xen" codename), and a physical PC whose
    # serial or BIOS version happens to contain a token would have been judged a VM guest -
    # which *opens* the gate on the machine the gate exists to protect. Only fields that
    # name the machine's identity are compared, and every token is matched on a **word
    # boundary** so "KVM" matches a field that says KVM, not "KVMX1234567" or a serial with
    # the letters inside a longer word (issue #3-1).
    $evidence = New-Object psobject
    $evidence | Add-Member -MemberType NoteProperty -Name IsGuest -Value $false
    $evidence | Add-Member -MemberType NoteProperty -Name Vendor -Value ""
    $evidence | Add-Member -MemberType NoteProperty -Name Model -Value ""
    $evidence | Add-Member -MemberType NoteProperty -Name Product -Value ""
    $evidence | Add-Member -MemberType NoteProperty -Name Bios -Value ""
    $evidence | Add-Member -MemberType NoteProperty -Name Detection -Value ""

    $system = Get-CimInstanceSafe -ClassName "Win32_ComputerSystem"
    $product = Get-CimInstanceSafe -ClassName "Win32_ComputerSystemProduct"
    $bios = Get-CimInstanceSafe -ClassName "Win32_BIOS"

    $vendor = ""
    $model = ""
    if ($null -ne $system) {
        if ($null -ne $system.Manufacturer) { $vendor = [string]$system.Manufacturer }
        if ($null -ne $system.Model) { $model = [string]$system.Model }
    }
    $productText = ""
    if ($null -ne $product) {
        $productText = ((([string]$product.Vendor) + " " + ([string]$product.Name) + " " + ([string]$product.Version))).Trim()
    }
    # Issue #3-1: BIOS manufacturer only - `SerialNumber` and `SMBIOSBIOSVersion` are not
    # read at all (see the comment above the function).
    $biosText = ""
    if ($null -ne $bios) {
        if ($null -ne $bios.Manufacturer) { $biosText = ([string]$bios.Manufacturer).Trim() }
    }
    $evidence.Vendor = $vendor
    $evidence.Model = $model
    $evidence.Product = $productText
    $evidence.Bios = $biosText

    # Each field is kept apart (label + text) so the log can say *which* field named the
    # guest, and so a word-boundary match is made against one field rather than against a
    # concatenation where a token could straddle two adjacent values (issue #3-1).
    $fields = @(
        @{ Label = "system manufacturer"; Text = $vendor },
        @{ Label = "system model"; Text = $model },
        @{ Label = "product vendor/name/version"; Text = $productText },
        @{ Label = "BIOS manufacturer"; Text = $biosText }
    )
    $readable = 0
    foreach ($field in $fields) {
        if (-not [string]::IsNullOrWhiteSpace([string]$field.Text)) { $readable = $readable + 1 }
    }
    if ($readable -eq 0) {
        $evidence.Detection = "unknown: the machine identity could not be read"
        return $evidence
    }

    $tokens = @(
        "VMware",
        "VirtualBox",
        "VBOX",
        "innotek",
        "QEMU",
        "KVM",
        "Xen",
        "Parallels",
        "Virtual Machine",
        "Hyper-V",
        "Bochs",
        "bhyve",
        "OpenStack",
        "Google Compute Engine",
        "Amazon EC2",
        "Droplet",
        "HVM domU"
    )
    $matched = @()
    foreach ($token in $tokens) {
        # \b on both ends: the token must stand alone in the field. `-match` is
        # case-insensitive by default, so `VBOX` also matches `VBox`.
        $pattern = "\b" + [regex]::Escape($token) + "\b"
        foreach ($field in $fields) {
            $text = [string]$field.Text
            if ([string]::IsNullOrWhiteSpace($text)) { continue }
            if ($text -match $pattern) {
                $hit = $token + " (" + [string]$field.Label + ")"
                if ($matched -notcontains $hit) { $matched += $hit }
            }
        }
    }
    if ($matched.Count -gt 0) {
        $evidence.IsGuest = $true
        $evidence.Detection = "guest identity matched: " + ($matched -join ", ")
        return $evidence
    }
    $evidence.Detection = "no guest identity found (manufacturer/model read as physical hardware)"
    return $evidence
}

# ---------------------------------------------------------------- section A

function Invoke-Prerequisites {
    $section = "prereq"
    Add-Info ("BlackWall Phase 1~2 VM E2E - " + (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"))
    Add-Info ("repo          : " + $repoRoot)
    Add-Info ("binaries      : " + $binDir)
    Add-Info ("report        : " + $ReportPath)
    Add-Info ("work dir      : " + $workDir)
    Add-Info ("OS            : " + [System.Environment]::OSVersion.VersionString + " (" + [System.Environment]::MachineName + ")")
    Add-Info ("PowerShell    : " + $PSVersionTable.PSVersion.ToString())

    # ---- vm guest gate (issue #4)
    # Section B installs an MSI (LocalSystem auto-start service, ProgramData folder, logon Run
    # entry) and section C freezes processes and installs WFP filters. Both land on whatever
    # machine this script was started on, and section D's uninstall is the only way back - one
    # that -SkipUninstall or a failed removal skips. So the firmware identity is read before
    # anything is attempted, exactly as driver\sign-driver.ps1 and driver-verify.ps1 do it,
    # and a non-guest stops the run with exit 4 (nothing installed, nothing started).
    $vm = Get-VirtualMachineEvidence
    Add-Info ("vm guest      : " + $vm.IsGuest + " (" + $vm.Detection + ")")
    Add-Info ("vm identity   : manufacturer='" + $vm.Vendor + "' model='" + $vm.Model + "' product='" + $vm.Product + "' bios='" + $vm.Bios + "'")
    Add-Info "vm identity fields: system manufacturer, system model, product vendor/name/version, BIOS manufacturer (BIOS serial number and BIOS version are not compared; tokens match on word boundaries - issue #3-1)"
    if ($ConfirmVmGuest) {
        Add-Info "vm guest asserted by -ConfirmVmGuest: the caller states this computer is a throwaway VM guest"
    }
    if (-not $vm.IsGuest -and -not $ConfirmVmGuest) {
        Add-Refused -Section $section -Name "VM guest identity" -Detail $vm.Detection
        Add-Info "REFUSED: this computer did not identify itself as a virtual machine guest."
        Add-Info "REFUSED: run it inside the disposable Windows 11 VM, or pass -ConfirmVmGuest when a VM's firmware identity cannot be read."
        Add-Info "REFUSED: nothing was installed, registered or started; this report is all this run did."
        Add-Info "RESULT: REFUSED (not a VM guest)"
        exit 4
    }
    $vmDetail = $vm.Detection
    if ($ConfirmVmGuest -and -not $vm.IsGuest) { $vmDetail = "asserted by -ConfirmVmGuest (" + $vm.Detection + ")" }
    Add-Check -Section $section -Name "VM guest identity" -Condition $true -Detail $vmDetail | Out-Null

    # Not `$isWindows`: that is an automatic variable in PowerShell 6+ (read-only), so a run
    # under pwsh 7 died here with "Cannot overwrite variable IsWindows" before any check could
    # report it (found while testing the issue #4 gate under pwsh 7).
    $onWindows = ($env:OS -eq "Windows_NT")
    if (-not (Add-Check -Section $section -Name "running on Windows" -Condition $onWindows -Detail ([System.Environment]::OSVersion.VersionString))) {
        throw "run-e2e.ps1 must run on Windows"
    }

    $elevated = Test-IsElevated
    if (-not (Add-Check -Section $section -Name "elevated administrator token" -Condition $elevated -Detail "NtSuspendProcess, WFP and the MSI need elevation")) {
        throw "run scripts/vm-test/run-e2e.ps1 from an elevated PowerShell prompt"
    }

    $safe = Assert-SandboxPath -Path $SandboxDir
    if (-not (Add-Check -Section $section -Name "sandbox path is safe" -Condition ([string]::IsNullOrEmpty($safe)) -Detail $safe)) {
        throw $safe
    }

    if (-not [string]::IsNullOrWhiteSpace($MsiPath)) {
        $exists = Test-Path -LiteralPath $MsiPath
        Add-Check -Section $section -Name "MSI exists" -Condition $exists -Detail $MsiPath | Out-Null
        if (-not $exists) { $script:prereqOk = $false }
        if (-not [string]::IsNullOrWhiteSpace($PreviousMsiPath)) {
            $prev = Test-Path -LiteralPath $PreviousMsiPath
            Add-Check -Section $section -Name "previous MSI exists" -Condition $prev -Detail $PreviousMsiPath | Out-Null
            if (-not $prev) { $script:prereqOk = $false }
        }
    }

    if (-not $SkipConsolePipeline) {
        foreach ($binary in @($svcExe, $simExe, $trayExe)) {
            $present = Test-Path -LiteralPath $binary
            Add-Check -Section $section -Name ("binary present: " + (Split-Path -Leaf $binary)) -Condition $present -Detail $binary | Out-Null
            if (-not $present) { $script:prereqOk = $false }
        }
    }

    if ($script:prereqOk) {
        Add-Info "prerequisites complete"
    }
}

# ---------------------------------------------------------------- section B

function Invoke-InstallSection {
    $section = "install"
    $service = Resolve-ServiceName

    $previousProducts = @(Get-BlackWallProducts)
    if ($previousProducts.Count -gt 0) {
        Add-Info ("existing BlackWall product(s): " + (($previousProducts | ForEach-Object { $_.DisplayName + " " + $_.DisplayVersion }) -join "; "))
    }

    if (-not [string]::IsNullOrWhiteSpace($PreviousMsiPath)) {
        $previousExit = Invoke-Msi -PackagePath (Resolve-Path -LiteralPath $PreviousMsiPath).Path -LogPath (Join-Path $workDir "previous-install.log")
        Add-Check -Section $section -Name "previous version installs" -Condition (Test-MsiSuccess -ExitCode $previousExit) -Detail ("msiexec exit " + $previousExit) | Out-Null
        $previousVersion = ""
        $previousEntries = @(Get-BlackWallProducts)
        if ($previousEntries.Count -gt 0) { $previousVersion = $previousEntries[0].DisplayVersion }
        Add-Info ("installed previous version: " + $previousVersion)
        Start-Sleep -Seconds 3
    }

    $installLog = Join-Path $workDir "install.log"
    $installExit = Invoke-Msi -PackagePath (Resolve-Path -LiteralPath $MsiPath).Path -LogPath $installLog
    $installed = Add-Check -Section $section -Name "MSI installs (one-click, /qn)" -Condition (Test-MsiSuccess -ExitCode $installExit) -Detail ("msiexec exit " + $installExit + ", log " + $installLog)
    if (-not $installed) {
        Show-LogTail -Path $installLog -Lines 30
        return
    }
    $script:installed = $true
    if ($installExit -eq 3010) {
        Add-Info "msiexec asked for a reboot (3010); the checks continue without rebooting"
    }

    # The service must appear, be Automatic and reach Running.
    $serviceName = Resolve-ServiceName
    $serviceExists = $null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
    Add-Check -Section $section -Name "service registered (name '" + $serviceName + "')" -Condition $serviceExists -Detail ("SERVICE_NAME in service.rs is 'BlackWall'") | Out-Null
    if (-not $serviceExists) {
        Show-LogTail -Path $installLog -Lines 30
        return
    }

    $running = Wait-ForCondition -Condition {
        $svc = Get-Service -Name (Resolve-ServiceName) -ErrorAction SilentlyContinue
        return ($null -ne $svc -and $svc.Status -eq "Running")
    } -TimeoutSec 60
    Add-Check -Section $section -Name "service reaches Running after install" -Condition $running -Detail "Start='install' (ServiceControl)" | Out-Null

    $currentService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $startType = ""
    if ($null -ne $currentService) { $startType = [string]$currentService.StartType }
    Add-Check -Section $section -Name "service start type is Automatic" -Condition ($startType -eq "Automatic") -Detail ("StartType=" + $startType) | Out-Null

    # The image path proves the MSI installed the binary where the component says.
    $svcProcess = Get-ServiceProcess -ExpectedPath (Join-Path $programFilesBlackWall "blackwall-svc.exe")
    $imagePath = ""
    if ($null -ne $svcProcess) { $imagePath = [string]$svcProcess.Path }
    Add-Check -Section $section -Name "service runs from %ProgramFiles%\BlackWall" -Condition ($imagePath.ToLower().EndsWith("blackwall-svc.exe") -and $imagePath.ToLower().Contains($programFilesBlackWall.ToLower())) -Detail $imagePath | Out-Null

    # Session 0 is the whole point of the service split.
    $sessionId = -1
    if ($null -ne $svcProcess) { $sessionId = $svcProcess.SessionId }
    Add-Check -Section $section -Name "service runs in Session 0" -Condition ($sessionId -eq 0) -Detail ("SessionId=" + $sessionId) | Out-Null

    # Crash recovery authored through util:ServiceConfig.
    # Language-independent evidence: the 5000 ms restart delay can only come from the
    # authored failure actions (the SCM default is 60 000 ms), and the functional proof
    # below actually kills the process. `sc` output is localized, so no action word is
    # matched here.
    $failureCaptured = Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @("qfailure", $serviceName)
    $failureText = $failureCaptured.Output
    $failureExit = $failureCaptured.ExitCode
    $delayOk = $failureText.Contains("5000")
    Add-Check -Section $section -Name "failure actions configured (restart after 5000 ms)" -Condition ($failureExit -eq 0 -and $delayOk) -Detail (($failureText -replace "`r`n", " | ").Trim()) | Out-Null

    # Installed layout.
    $filesOk = (Test-Path (Join-Path $programFilesBlackWall "blackwall-svc.exe")) -and (Test-Path (Join-Path $programFilesBlackWall "blackwall-tray.exe"))
    Add-Check -Section $section -Name "both binaries installed in Program Files" -Condition $filesOk -Detail $programFilesBlackWall | Out-Null

    $folders = @("Quarantine", "Intel", "Protected", "Staging", "Rules")
    foreach ($folder in $folders) {
        $path = Join-Path $programDataBlackWall $folder
        Add-Check -Section $section -Name ("data folder created: " + $folder) -Condition (Test-Path $path) -Detail $path | Out-Null
    }

    $dataRegistryOk = $true
    foreach ($valueName in @("DataDir", "QuarantineDir", "IntelDir", "ProtectedDir")) {
        $value = ""
        $keyPath = "HKLM:\SOFTWARE\BlackWall"
        if (Test-Path $keyPath) {
            $props = Get-ItemProperty -Path $keyPath -Name $valueName -ErrorAction SilentlyContinue
            if ($null -ne $props) { $value = [string]$props.$valueName }
        }
        if ([string]::IsNullOrWhiteSpace($value)) { $dataRegistryOk = $false }
    }
    Add-Check -Section $section -Name "HKLM\SOFTWARE\BlackWall records the data folders" -Condition $dataRegistryOk -Detail "DataDir/QuarantineDir/IntelDir/ProtectedDir" | Out-Null

    # Data folder ACL (hardening wave 12, made real in issue #8). The allowlist and the rule
    # bundles live in %ProgramData%\BlackWall, so a standard user who could write there could
    # decide what BlackWall protects.
    #
    # The package writes the explicit entries and then runs `blackwall-svc --harden-data-acl`,
    # which **protects** the DACL — without that the entries sit beside the ones inherited from
    # `C:\ProgramData` (`(A;CIID;DCLCRPCR;;;BU)` and `(A;OICIIOID;GA;;;CO)`), which is exactly what
    # the VM measured. So the protection flag is a check of its own now, and a failure prints the
    # entries that broke a promise instead of a bare boolean.
    $aclRoots = @($programDataBlackWall) + @($folders | ForEach-Object { Join-Path $programDataBlackWall $_ })
    foreach ($aclRoot in $aclRoots) {
        if (-not (Test-Path -LiteralPath $aclRoot)) { continue }
        $label = Split-Path -Leaf $aclRoot
        $report = Get-DataFolderAclReport -Path $aclRoot
        $detail = $report.Summary
        if (@($report.Findings).Count -gt 0) {
            $detail = $detail + " | " + ((@($report.Findings)) -join " ; ")
        }
        Add-Check -Section $section -Name ("data ACL: DACL protected (no inherited rules) " + $label) -Condition ($report.Protected -and [string]::IsNullOrEmpty($report.Error)) -Detail $detail | Out-Null
        Add-Check -Section $section -Name ("data ACL: Users can read " + $label) -Condition ($report.UsersRead -and [string]::IsNullOrEmpty($report.Error)) -Detail $detail | Out-Null
        Add-Check -Section $section -Name ("data ACL: Users cannot write " + $label) -Condition ((-not $report.UsersCanWrite) -and [string]::IsNullOrEmpty($report.Error)) -Detail $detail | Out-Null
        Add-Check -Section $section -Name ("data ACL: SYSTEM owns " + $label) -Condition ($report.SystemFull -and [string]::IsNullOrEmpty($report.Error)) -Detail $detail | Out-Null
        if (@($report.Findings).Count -gt 0) {
            Add-Info ("data ACL detail " + $label + ": " + ((@($report.Findings)) -join " ; "))
        }
    }
    Add-Info "a standard user writing to %ProgramData%\BlackWall must fail with ACCESS_DENIED; one-line manual check (not elevated): cmd /c echo x > \"%ProgramData%\BlackWall\probe.txt\""
    Add-Info "the descriptor the install must end on: blackwall-svc --harden-data-acl / install_layout::DATA_FOLDER_SDDL = O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

    # Phase 3: the MSI stages the minifilter when it was built with -d DriverDir. Its
    # presence is not a requirement for every MSI (a driver-less build is valid), so the
    # absence is INFO; when the folder and HKLM value exist, the files must be there.
    $driverFolder = Join-Path $programFilesBlackWall "driver"
    $driverDirValue = ""
    if (Test-Path "HKLM:\SOFTWARE\BlackWall") {
        $driverProps = Get-ItemProperty -Path "HKLM:\SOFTWARE\BlackWall" -Name "DriverDir" -ErrorAction SilentlyContinue
        if ($null -ne $driverProps) { $driverDirValue = [string]$driverProps.DriverDir }
    }
    if (Test-Path $driverFolder) {
        $stagedSys = Join-Path $driverFolder "blackwall_flt.sys"
        $stagedInf = Join-Path $driverFolder "blackwall_flt.inf"
        $stagedCat = Join-Path $driverFolder "blackwall_flt.cat"
        Add-Check -Section $section -Name "driver staged by the MSI (blackwall_flt.sys)" -Condition ((Test-Path $stagedSys) -and (Test-Path $stagedInf)) -Detail $driverFolder | Out-Null
        $stagedSignature = "not checked"
        if (Test-Path $stagedSys) {
            try {
                $signature = Get-AuthenticodeSignature -FilePath $stagedSys
                $stagedSignature = [string]$signature.Status
            } catch {
                $stagedSignature = "unreadable: " + $_.Exception.Message
            }
        }
        Add-Info ("staged driver: dir=" + $driverFolder + " signature=" + $stagedSignature + " catalog=" + (Test-Path $stagedCat) + " DriverDir value=" + $driverDirValue)
        Add-Info "the staged driver is not registered by the MSI; scripts/vm-test/driver-verify.ps1 registers the test-signed driver with sc create + fltmc load"
    } else {
        Add-Info "no driver folder in Program Files: this MSI was built without -d DriverDir (no minifilter compiled)"
    }

    # Logon auto-start of the tray.
    $runKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    $runValue = ""
    if (Test-Path $runKey) {
        $props = Get-ItemProperty -Path $runKey -Name "BlackWallTray" -ErrorAction SilentlyContinue
        if ($null -ne $props) { $runValue = [string]$props.BlackWallTray }
    }
    $runOk = $runValue.ToLower().Contains("blackwall-tray.exe")
    Add-Check -Section $section -Name "tray logon auto-start registered (HKLM Run)" -Condition $runOk -Detail $runValue | Out-Null

    # ARP entry / version.
    $products = @(Get-BlackWallProducts)
    Add-Check -Section $section -Name "Add/Remove Programs entry present" -Condition ($products.Count -ge 1) -Detail (($products | ForEach-Object { $_.DisplayName + " " + $_.DisplayVersion }) -join "; ") | Out-Null
    if (-not [string]::IsNullOrWhiteSpace($PreviousMsiPath)) {
        Add-Check -Section $section -Name "major upgrade leaves exactly one product entry" -Condition ($products.Count -eq 1) -Detail ("entries=" + $products.Count) | Out-Null
    }

    # The service really runs: it deploys the four canaries into its Session 0 watch folder.
    $canaryNames = @("!00_bw_canary_01.docx", "!00_bw_canary_02.xlsx", "zzz_bw_canary_03.pdf", "zzz_bw_canary_04.txt")
    $protectedDir = Join-Path $programDataBlackWall "Protected"
    $canaries = Wait-ForCondition -Condition {
        $all = $true
        foreach ($name in $canaryNames) {
            if (-not (Test-Path (Join-Path $protectedDir $name))) { $all = $false }
        }
        return $all
    } -TimeoutSec 45
    Add-Check -Section $section -Name "running service deployed the four canaries" -Condition $canaries -Detail $protectedDir | Out-Null

    # Restart-Service is the closest an unattended script gets to "reboot and come back":
    # the SCM stops and starts the Auto-start service exactly as it does after a boot.
    $beforePid = -1
    $currentSvc = Get-ServiceProcess
    if ($null -ne $currentSvc) { $beforePid = $currentSvc.Id }
    try {
        Restart-Service -Name $serviceName -Force -ErrorAction Stop
        $back = Wait-ForCondition -Condition {
            $svc = Get-Service -Name (Resolve-ServiceName) -ErrorAction SilentlyContinue
            return ($null -ne $svc -and $svc.Status -eq "Running")
        } -TimeoutSec 60
        $afterSvc = Get-ServiceProcess
        $afterPid = -1
        if ($null -ne $afterSvc) { $afterPid = $afterSvc.Id }
        Add-Check -Section $section -Name "service survives a stop/start cycle (boot proxy)" -Condition ($back -and $afterPid -ne $beforePid) -Detail ("pid " + $beforePid + " -> " + $afterPid) | Out-Null
    } catch {
        Add-Check -Section $section -Name "service survives a stop/start cycle (boot proxy)" -Condition $false -Detail $_.Exception.Message | Out-Null
    }

    # Crash recovery in practice: kill the service process and wait for the SCM to restart it.
    $crashTarget = Get-ServiceProcess
    if ($null -ne $crashTarget) {
        $crashedPid = $crashTarget.Id
        try {
            Stop-Process -Id $crashedPid -Force -ErrorAction Stop
            Write-ReportLine ("[e2e] killed service pid=" + $crashedPid + " to test crash recovery")
            $restarted = Wait-ForCondition -Condition {
                $svc = Get-Service -Name (Resolve-ServiceName) -ErrorAction SilentlyContinue
                if ($null -eq $svc -or $svc.Status -ne "Running") { return $false }
                $proc = Get-ServiceProcess
                return ($null -ne $proc -and $proc.Id -ne $crashedPid)
            } -TimeoutSec 45
            $newProcess = Get-ServiceProcess
            $newPid = -1
            if ($null -ne $newProcess) { $newPid = $newProcess.Id }
            Add-Check -Section $section -Name "SCM restarts the crashed service" -Condition $restarted -Detail ("pid " + $crashedPid + " -> " + $newPid) | Out-Null
        } catch {
            Add-Check -Section $section -Name "SCM restarts the crashed service" -Condition $false -Detail $_.Exception.Message | Out-Null
        }
    }

    # Give the restarted service a moment to redeploy its decoys.
    Start-Sleep -Seconds 2
    $installedSvc = Get-ServiceProcess
    if ($null -ne $installedSvc) {
        $ramMb = Get-WorkingSetMb -ProcessId $installedSvc.Id
        Add-Info ("installed service Working Set: " + $ramMb + " MB (pid " + $installedSvc.Id + ")")
    }
}

# ---------------------------------------------------------------- section C

function Invoke-ConsolePipeline {
    $section = "runtime"

    # An installed service would fight over WFP filters and the quarantine folder.
    $installedName = Resolve-ServiceName
    $installedService = Get-Service -Name $installedName -ErrorAction SilentlyContinue
    if ($null -ne $installedService -and $installedService.Status -ne "Stopped") {
        Add-Info ("stopping the installed service '" + $installedName + "' before the console pipeline")
        try {
            Stop-Service -Name $installedName -Force -ErrorAction Stop
            $script:serviceWasStopped = $true
            Start-Sleep -Milliseconds 800
        } catch {
            Add-Info ("could not stop the installed service: " + $_.Exception.Message)
        }
    }

    Remove-DirectoryWithRetry -Path $SandboxDir
    Remove-DirectoryWithRetry -Path $workDir
    New-Item -ItemType Directory -Path $SandboxDir -Force | Out-Null
    New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

    $consoleArgs = @(
        "--console",
        "--watch-dir", $SandboxDir,
        "--quarantine-dir", $quarantineDir,
        "--allowlist-file", $allowlistPath,
        "--max-seconds", ([string]$TimeoutSec),
        "--log-file", $svcLog,
        "--verbose",
        "--max-dump-mb", "64",
        "--watchdog-report-dir", $watchdogReportDir
    )
    Write-ReportLine ("[e2e] starting service: " + $svcExe + " " + ($consoleArgs -join " "))
    $script:svcProcess = Start-Process -FilePath $svcExe -ArgumentList (ConvertTo-ArgumentLine $consoleArgs) -PassThru -NoNewWindow -RedirectStandardOutput $svcOut -RedirectStandardError $svcErr
    if ($null -eq $script:svcProcess) {
        Add-Check -Section $section -Name "console service starts" -Condition $false -Detail "Start-Process returned null" | Out-Null
        return
    }
    # Windows PowerShell 5.1: `.Handle` must be opened while the child is alive, otherwise every
    # later `$svcProcess.ExitCode` (the "service exited with code ..." failures) reads empty (issue #7).
    try { $null = $script:svcProcess.Handle } catch { }
    Add-Info ("console service pid=" + $script:svcProcess.Id)

    $ready = Wait-ForCondition -Condition {
        if ($script:svcProcess.HasExited) { throw ("service exited with code " + $script:svcProcess.ExitCode) }
        $text = Read-TextFile -Path $svcLog
        return ($text.Contains('msg="ready"') -and $text.Contains('msg="watch_started"'))
    } -TimeoutSec $StartupTimeoutSec
    if (-not (Add-Check -Section $section -Name "service ready and watcher armed" -Condition $ready -Detail $svcLog)) {
        Show-LogTail -Path $svcLog -Lines 40
        Show-LogTail -Path $svcErr -Lines 20
        return
    }

    # Issue #17: the idle budget is measured at the end of this section, i.e. after a full
    # response (dump + key scan) and with ETW consuming. This baseline is the same process
    # freshly started, before any freeze: the difference between the two is what the response
    # path costs in resident pages, and without it a 26.95 MB reading cannot be read.
    $script:baselineSvcWs = Get-WorkingSetMb -ProcessId $script:svcProcess.Id
    $script:baselineSvcPrivate = Get-PrivateBytesMb -ProcessId $script:svcProcess.Id

    # Phase 2: kernel ETW session (falls back to a warning in the log when unavailable).
    $logText = Read-TextFile -Path $svcLog
    $memoryReadyLine = @(($logText -split "\r?\n") | Where-Object { $_ -match 'msg="memory"' } | Select-Object -First 1)
    Add-Info ("console service at ready: working set=" + $script:baselineSvcWs + " MB (private=" + $script:baselineSvcPrivate + " MB)" + $(if ($memoryReadyLine.Count -gt 0) { "; " + $memoryReadyLine[0] } else { "" }))
    $etwOk = $logText.Contains('msg="etw_started"')
    $etwDetail = "msg=etw_started (Kernel-Process + Kernel-File)"
    if (-not $etwOk) {
        # `logging.rs` quotes a value only when it contains a space, `=` or is empty, so
        # `detail=EtwNativeError(AlreadyExist)` arrives unquoted (issue #11). Read both shapes.
        $match = [regex]::Match($logText, 'msg="etw_unavailable" detail=(?:"(?<quoted>[^"]*)"|(?<bare>[^\s"]+))')
        if ($match.Success) {
            $reason = $match.Groups["quoted"].Value
            if ([string]::IsNullOrEmpty($reason)) { $reason = $match.Groups["bare"].Value }
            $etwDetail = "etw_unavailable: " + $reason
        }
    }
    Add-Check -Section $section -Name "kernel ETW session started" -Condition $etwOk -Detail $etwDetail | Out-Null
    if (-not $etwOk) {
        # Every `etw_` line the service wrote, not a tail: the reason and the takeover attempt are
        # in there, and the next VM run should not have to guess (issue #11).
        $etwLines = @(($logText -split "\r?\n") | Where-Object { $_ -match 'etw_' })
        if ($etwLines.Count -eq 0) {
            Write-ReportLine "[e2e] no etw_ line in svc.log at all"
        }
        foreach ($etwLine in $etwLines) {
            Write-ReportLine ("[e2e] etw log: " + $etwLine)
        }
    }

    # Phase 2: decoy watchdog registry and a live decoy.
    $registryOk = Wait-ForCondition -Condition { return (Test-Path $watchdogRegistry) } -TimeoutSec 20
    Add-Check -Section $section -Name "decoy watchdog registry published" -Condition $registryOk -Detail $watchdogRegistry | Out-Null
    $decoyPid = 0
    $decoyImage = ""
    if ($registryOk) {
        # A decoy that was just replaced is briefly absent from the registry, and one that could
        # not start is replaced on a backoff; give the service that window before failing the
        # check, and say why it is not alive when it still is not (issue #7).
        $script:liveDecoyPid = 0
        $script:liveDecoyImage = ""
        $decoyAlive = Wait-ForCondition -Condition {
            if (-not (Test-Path $watchdogRegistry)) { return $false }
            try { $document = Get-Content -Path $watchdogRegistry -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $false }
            foreach ($entry in @(Get-JsonField -Document $document -Name "decoys")) {
                $candidatePid = [int](Get-JsonField -Document $entry -Name "pid")
                $candidateImage = [string](Get-JsonField -Document $entry -Name "image")
                if ($candidatePid -gt 0 -and ($candidateImage -match 'blackwall-wd-\d+\.exe$') -and $null -ne (Get-Process -Id $candidatePid -ErrorAction SilentlyContinue)) {
                    $script:liveDecoyPid = $candidatePid
                    $script:liveDecoyImage = $candidateImage
                    return $true
                }
            }
            return $false
        } -TimeoutSec 15
        $decoyPid = $script:liveDecoyPid
        $decoyImage = $script:liveDecoyImage
        $watchdogHealth = Get-DecoyWatchdogSummary -Path (Join-Path $watchdogDir "health.json")
        $decoyDetail = "pid=" + $decoyPid + " image=" + $decoyImage + "; " + $watchdogHealth
        Add-Check -Section $section -Name "decoy watchdog process alive" -Condition $decoyAlive -Detail $decoyDetail | Out-Null
        if (-not $decoyAlive) {
            Write-ReportLine ("[e2e] decoy watchdog is not alive: " + $watchdogHealth)
        }
    }

    # Canaries.
    $canaryNames = @("!00_bw_canary_01.docx", "!00_bw_canary_02.xlsx", "zzz_bw_canary_03.pdf", "zzz_bw_canary_04.txt")
    $missingCanaries = @()
    foreach ($name in $canaryNames) {
        if (-not (Test-Path (Join-Path $SandboxDir $name))) { $missingCanaries += $name }
    }
    Add-Check -Section $section -Name "service deployed the four canaries" -Condition ($missingCanaries.Count -eq 0) -Detail ("missing: " + ($missingCanaries -join ", ")) | Out-Null
    Start-Sleep -Milliseconds 600

    # 1. Encrypt scenario: canary rewrite + dummy AES-256 key in RAM.
    $simArgs = @("--target-dir", $SandboxDir, "--run-seconds", ([string]$TimeoutSec), "--rewrites", "12")
    Write-ReportLine ("[e2e] starting simulator: " + $simExe + " " + ($simArgs -join " "))
    $simStart = Get-Date
    $script:simProcess = Start-Process -FilePath $simExe -ArgumentList (ConvertTo-ArgumentLine $simArgs) -PassThru -NoNewWindow -RedirectStandardOutput $simOut -RedirectStandardError $simErr
    if ($null -eq $script:simProcess) {
        Add-Check -Section $section -Name "simulator starts" -Condition $false -Detail "Start-Process returned null" | Out-Null
        return
    }
    # 5.1: open the handle while it lives, or the "simulator exited with code" text is blank (issue #7).
    try { $null = $script:simProcess.Handle } catch { }
    $simPid = $script:simProcess.Id
    Add-Info ("simulator pid=" + $simPid)

    $suspended = Wait-ForCondition -Condition {
        if ($script:simProcess.HasExited) { throw ("simulator exited with code " + $script:simProcess.ExitCode) }
        return (Read-TextFile -Path $svcLog).Contains('msg="suspended"')
    } -TimeoutSec $FreezeTimeoutSec
    if (-not (Add-Check -Section $section -Name "service suspends the simulator" -Condition $suspended -Detail $svcLog)) {
        Show-LogTail -Path $svcLog -Lines 40
        Show-LogTail -Path $simOut -Lines 20
        return
    }
    $freezeLatency = [int](((Get-Date) - $simStart).TotalMilliseconds)
    Add-Info ("suspension observed after " + $freezeLatency + " ms of wall clock (includes process start-up)")

    # 2. Suspended, not terminated: alive + CPU frozen (KH-012).
    $alive = -not $script:simProcess.HasExited
    Add-Check -Section $section -Name "simulator is alive (suspended, not killed)" -Condition $alive -Detail ("HasExited=" + $script:simProcess.HasExited) | Out-Null
    if ($alive) {
        $cpuDelta = Measure-CpuDelta -ProcessId $simPid -Seconds 1.5
        Add-Check -Section $section -Name "simulator CPU time is frozen (Suspended)" -Condition ($cpuDelta -le 0.05) -Detail ("delta " + $cpuDelta + " s over 1.5 s") | Out-Null
        $threads = 0
        try {
            $process = Get-Process -Id $simPid -ErrorAction Stop
            $threads = $process.Threads.Count
        } catch { }
        Add-Info ("thread count while frozen (informational): " + $threads)
    }

    # 3. Quarantine artifacts.
    $incidentPath = $null
    $keysPath = $null
    $dumpPath = $null
    $found = Wait-ForCondition -Condition {
        $folders = @(Get-ChildItem -Path $quarantineDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        foreach ($folder in $folders) {
            if (Test-Path (Join-Path $folder.FullName "incident.json")) { return $true }
        }
        return $false
    } -TimeoutSec 30
    $folders = @(Get-ChildItem -Path $quarantineDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    foreach ($folder in $folders) {
        $candidateIncident = Join-Path $folder.FullName "incident.json"
        $candidateKeys = Join-Path $folder.FullName "key_candidates.json"
        $candidateDump = Join-Path $folder.FullName "fast_rw_dump.bin"
        if ((Test-Path $candidateIncident) -and $null -eq $incidentPath) {
            $incidentPath = $candidateIncident
            $keysPath = $candidateKeys
            $dumpPath = $candidateDump
            Add-Info ("quarantine folder: " + $folder.FullName)
        }
    }
    Add-Check -Section $section -Name "incident.json written" -Condition ($null -ne $incidentPath) -Detail ([string]$incidentPath) | Out-Null
    Add-Check -Section $section -Name "key_candidates.json written" -Condition ($null -ne $keysPath -and (Test-Path $keysPath)) -Detail ([string]$keysPath) | Out-Null
    $dumpBytes = 0
    if ($null -ne $dumpPath -and (Test-Path $dumpPath)) { $dumpBytes = (Get-Item $dumpPath).Length }
    Add-Check -Section $section -Name "fast_rw_dump.bin written and not empty" -Condition ($dumpBytes -gt 0) -Detail ($dumpBytes.ToString() + " bytes") | Out-Null

    # 4. incident.json contents.
    if ($null -ne $incidentPath -and (Test-Path $incidentPath)) {
        $incident = Get-Content -Path $incidentPath -Raw | ConvertFrom-Json
        $incidentPid = Get-JsonField -Document $incident -Name "pid"
        $incidentScore = Get-JsonField -Document $incident -Name "score"
        $incidentFrozen = Get-JsonField -Document $incident -Name "frozen"
        $incidentTerminated = Get-JsonField -Document $incident -Name "terminated"
        $incidentLatency = Get-JsonField -Document $incident -Name "latency_ms"
        $incidentFreeze = Get-JsonField -Document $incident -Name "freeze_latency_ms"
        $incidentTimings = Get-JsonField -Document $incident -Name "response_timings"
        $timingText = ""
        if ($null -ne $incidentTimings) {
            $timingText = " tree_ms=" + (Get-JsonField -Document $incidentTimings -Name "tree_expand_ms") + " suspend_ms=" + (Get-JsonField -Document $incidentTimings -Name "suspend_ms") + " isolate_ms=" + (Get-JsonField -Document $incidentTimings -Name "isolate_ms") + " quarantine_ms=" + (Get-JsonField -Document $incidentTimings -Name "quarantine_ms") + " dump_ms=" + (Get-JsonField -Document $incidentTimings -Name "dump_ms")
        }
        Add-Info ("incident: pid=" + $incidentPid + " score=" + $incidentScore + " frozen=" + $incidentFrozen + " terminated=" + $incidentTerminated + " latency_ms=" + $incidentLatency + " freeze_latency_ms=" + $incidentFreeze + $timingText)
        Add-Check -Section $section -Name "incident pid matches the simulator" -Condition ($incidentPid -eq $simPid) -Detail ("incident " + $incidentPid + " vs sim " + $simPid) | Out-Null
        Add-Check -Section $section -Name "incident frozen=true" -Condition ($incidentFrozen -eq $true) -Detail ([string]$incidentFrozen) | Out-Null
        Add-Check -Section $section -Name "incident terminated=false (no TerminateProcess)" -Condition ($incidentTerminated -eq $false) -Detail ([string]$incidentTerminated) | Out-Null
        Add-Check -Section $section -Name "incident score is critical (>= 100)" -Condition ([int]$incidentScore -ge 100) -Detail ([string]$incidentScore) | Out-Null
        # Issue #17: the TDD's `< 150 ms` is the window that ends when `NtSuspendProcess` returned
        # (docs/TDD.md, the "detection -> freeze" row). This check used to read `latency_ms`, which
        # also wraps the WFP block and the RAM dump - a 688 KB dump made a 240 ms response look
        # like a 240 ms freeze. `freeze_latency_ms` is the suspend itself; the whole response stays
        # in the report above and in the review check below.
        if ($null -ne $incidentFreeze) {
            Add-Check -Section $section -Name "freeze latency < 150 ms (TDD)" -Condition ([int]$incidentFreeze -lt 150) -Detail ([string]$incidentFreeze + " ms (suspend complete)") | Out-Null
        } elseif ($null -ne $incidentLatency) {
            # An incident.json written by an older build carries no separate freeze number; say
            # so rather than silently checking the wrong thing.
            Add-Info "freeze_latency_ms is missing from this incident (older schema) - checking latency_ms instead"
            Add-Check -Section $section -Name "freeze latency < 150 ms (TDD)" -Condition ([int]$incidentLatency -lt 150) -Detail ([string]$incidentLatency + " ms (whole response, older schema)") | Out-Null
        }
        # The TDD's next row: the WFP block, `< 250 ms` after the freeze.
        if ($null -ne $incidentTimings) {
            $isolateMs = Get-JsonField -Document $incidentTimings -Name "isolate_ms"
            if ($null -ne $isolateMs) {
                Add-Check -Section $section -Name "network isolation < 250 ms (TDD)" -Condition ([int]$isolateMs -lt 250) -Detail ([string]$isolateMs + " ms (WFP block)") | Out-Null
            }
        }
        # Not a TDD number: a bound that only catches a stall (a dump of a huge process, a WFP call
        # that blocked). 240 ms was measured on 2026-12-16, so 2000 ms is a defect, not a budget.
        if ($null -ne $incidentLatency) {
            Add-Check -Section $section -Name "response pipeline total < 2000 ms (review)" -Condition ([int]$incidentLatency -lt 2000) -Detail ([string]$incidentLatency + " ms (suspend + WFP + dump)") | Out-Null
        }
        $steps = @(Get-JsonField -Document $incident -Name "response_steps")
        $isolateStep = "isolate:" + $simPid + ":ok"
        $isolated = $false
        foreach ($step in $steps) {
            Add-Info ("response_step: " + $step)
            if ([string]$step -eq $isolateStep) { $isolated = $true }
        }
        Add-Check -Section $section -Name "WFP blocked the simulator's outbound traffic" -Condition $isolated -Detail $isolateStep | Out-Null
        Copy-Item -Path $incidentPath -Destination (Join-Path $artifactsDir ("vm-e2e-incident-" + $stamp + ".json")) -Force
    }

    # 5. key_candidates.json contains the planted AES-256 key.
    $simText = Read-TextFile -Path $simOut
    $expectedKey = $null
    $keyMatch = [regex]::Match($simText, "expected_aes256_key_hex=([0-9a-f]{64})")
    if ($keyMatch.Success) { $expectedKey = $keyMatch.Groups[1].Value }
    if ($null -eq $expectedKey) {
        $scenarioPath = Join-Path $SandboxDir "blackwall_sim_scenario.json"
        if (Test-Path $scenarioPath) {
            $scenario = Get-Content -Path $scenarioPath -Raw | ConvertFrom-Json
            $expectedKey = Get-JsonField -Document $scenario -Name "expected_aes256_key_hex"
        }
    }
    Add-Check -Section $section -Name "simulator reported the planted AES-256 key" -Condition ($null -ne $expectedKey) -Detail ([string]$expectedKey) | Out-Null

    if ($null -ne $keysPath -and (Test-Path $keysPath)) {
        $keysDocument = Get-Content -Path $keysPath -Raw | ConvertFrom-Json
        $candidates = @($keysDocument.candidates)
        $candidateCount = Get-JsonField -Document $keysDocument -Name "candidate_count"
        Add-Info ("key candidates: count=" + $candidateCount + " entries=" + $candidates.Count)
        $foundKey = $false
        $foundVariant = $false
        foreach ($candidate in $candidates) {
            $hex = Get-JsonField -Document $candidate -Name "key_hex"
            $variant = Get-JsonField -Document $candidate -Name "variant"
            if ($null -ne $hex -and $null -ne $expectedKey -and $hex.ToLower() -eq $expectedKey.ToLower()) {
                $foundKey = $true
                if ($variant -eq "AES-256") { $foundVariant = $true }
                Add-Info ("recovered key offset=" + (Get-JsonField -Document $candidate -Name "offset") + " variant=" + $variant)
            }
        }
        Add-Check -Section $section -Name "at least one key schedule recovered" -Condition ($candidates.Count -gt 0) -Detail ([string]$candidates.Count) | Out-Null
        Add-Check -Section $section -Name "planted AES-256 key recovered from the dump" -Condition $foundKey -Detail ([string]$expectedKey) | Out-Null
        Add-Check -Section $section -Name "recovered schedule labelled AES-256" -Condition $foundVariant -Detail "variant" | Out-Null
        Copy-Item -Path $keysPath -Destination (Join-Path $artifactsDir ("vm-e2e-key-candidates-" + $stamp + ".json")) -Force
    }

    # 6. Headless tray IPC (Phase 1 tray + Phase 2 dashboard view model).
    $statusRun = Invoke-Tray -TrayArgs @("--status")
    Add-Check -Section $section -Name "tray --status reaches the service" -Condition ($statusRun.ExitCode -eq 0 -and $statusRun.Output.Length -gt 0) -Detail ("exit " + $statusRun.ExitCode) | Out-Null
    $menuRun = Invoke-TrayExpect -TrayArgs @("--print-menu") -Expected ("resume:" + $simPid)
    Add-Check -Section $section -Name "tray menu offers resume:<pid>" -Condition ($menuRun.Output.Contains("resume:" + $simPid)) -Detail ("exit " + $menuRun.ExitCode) | Out-Null
    $dashboardRun = Invoke-TrayExpect -TrayArgs @("--print-dashboard") -Expected "dashboard:"
    Add-Check -Section $section -Name "dashboard view model renders" -Condition ($dashboardRun.Output.Contains("dashboard:")) -Detail ("exit " + $dashboardRun.ExitCode) | Out-Null

    # 7. Resume/terminate the frozen simulator before the watchdog run, so the two
    #    simulator processes never overlap (a frozen process holds the decoy handles).
    if ($alive) {
        $terminate = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$simPid)
        Add-Check -Section $section -Name "explicit terminate stops the frozen simulator" -Condition ($terminate.Output.Contains("terminate:" + $simPid + ":ok")) -Detail ($terminate.Output.Trim()) | Out-Null
        $exited = Wait-ForCondition -Condition { return $script:simProcess.HasExited } -TimeoutSec 15
        Add-Check -Section $section -Name "simulator process exited after terminate" -Condition $exited -Detail "user decision only" | Out-Null
    }

    # 8. Scenario D: kill a decoy, the service must freeze the attacker.
    if (-not $SkipWatchdog) {
        Invoke-WatchdogScenario -Section $section
    } else {
        Add-Skip -Section $section -Name "decoy watchdog scenario D" -Detail "-SkipWatchdog"
    }

    # 9. Idle Working Set.
    if (-not $SkipIdle) {
        Measure-IdleBudget -Section $section -Label "console" -TrayPath $trayExe
    } else {
        Add-Skip -Section $section -Name "60-second idle Working Set" -Detail "-SkipIdle"
    }
}

function Invoke-WatchdogScenario {
    param([string]$Section)
    if (-not (Test-Path $watchdogRegistry)) {
        Add-Skip -Section $Section -Name "decoy watchdog scenario D" -Detail "registry.json missing"
        return
    }
    $registry = Get-Content -Path $watchdogRegistry -Raw | ConvertFrom-Json
    $decoysBefore = @(Get-JsonField -Document $registry -Name "decoys")
    if ($decoysBefore.Count -lt 1) {
        Add-Skip -Section $Section -Name "decoy watchdog scenario D" -Detail "no decoy in the registry"
        return
    }
    $decoyPid = [int](Get-JsonField -Document $decoysBefore[0] -Name "pid")

    $watchArgs = @(
        "--target-dir", $SandboxDir,
        "--scenario", "watchdog",
        "--watchdog-registry", $watchdogRegistry,
        "--watchdog-report-dir", $watchdogReportDir,
        "--run-seconds", ([string]$TimeoutSec)
    )
    Write-ReportLine ("[e2e] starting watchdog simulator: " + $simExe + " " + ($watchArgs -join " "))
    $script:simProcess = Start-Process -FilePath $simExe -ArgumentList (ConvertTo-ArgumentLine $watchArgs) -PassThru -NoNewWindow -RedirectStandardOutput $simOut -RedirectStandardError $simErr
    if ($null -eq $script:simProcess) {
        Add-Check -Section $Section -Name "watchdog simulator starts" -Condition $false -Detail "Start-Process returned null" | Out-Null
        return
    }
    try { $null = $script:simProcess.Handle } catch { }
    $watchdogSimPid = $script:simProcess.Id

    $attributed = Wait-ForCondition -Condition {
        $text = Read-TextFile -Path $svcLog
        return ($text.Contains("watchdog_kill_attributed") -and $text.Contains("signals=watchdog_kill_attempt"))
    } -TimeoutSec $FreezeTimeoutSec
    $logText = Read-TextFile -Path $svcLog
    $attribution = [regex]::Match($logText, 'watchdog_kill_attributed suspect_pid=(\d+)')
    $detail = "sim pid=" + $watchdogSimPid
    if ($attribution.Success) { $detail = $detail + ", attributed=" + $attribution.Groups[1].Value }
    Add-Check -Section $Section -Name "decoy kill attempt attributed and frozen" -Condition $attributed -Detail $detail | Out-Null

    $replacement = Wait-ForCondition -Condition {
        $proc = Get-Process -Id $decoyPid -ErrorAction SilentlyContinue
        if ($null -ne $proc) { return $false }
        $current = Get-Content -Path $watchdogRegistry -Raw | ConvertFrom-Json
        $currentDecoys = @(Get-JsonField -Document $current -Name "decoys")
        if ($currentDecoys.Count -lt 1) { return $false }
        foreach ($decoy in $currentDecoys) {
            if ([int](Get-JsonField -Document $decoy -Name "pid") -eq $decoyPid) { return $false }
        }
        return $true
    } -TimeoutSec 30
    Add-Check -Section $Section -Name "killed decoy replaced by a new one" -Condition $replacement -Detail ("old pid " + $decoyPid) | Out-Null

    # Clean up the frozen watchdog simulator (explicit user decision path).
    $terminate = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$watchdogSimPid)
    Add-Check -Section $Section -Name "watchdog simulator terminated for cleanup" -Condition ($terminate.Output.Contains("terminate:" + $watchdogSimPid + ":ok")) -Detail ($terminate.Output.Trim()) | Out-Null
    $exited = Wait-ForCondition -Condition { return $script:simProcess.HasExited } -TimeoutSec 15
    Add-Check -Section $Section -Name "watchdog simulator exited" -Condition $exited -Detail "" | Out-Null
}

function Measure-IdleBudget {
    param([string]$Section, [string]$Label, [string]$TrayPath)
    if ($null -eq $script:svcProcess -or $script:svcProcess.HasExited) {
        Add-Skip -Section $Section -Name "60-second idle Working Set" -Detail "no running service to measure"
        return
    }
    $svcPid = $script:svcProcess.Id
    Add-Info ("idle measurement (" + $Label + "): waiting " + $IdleSeconds + " s before sampling")

    if (-not [string]::IsNullOrWhiteSpace($TrayPath) -and (Test-Path $TrayPath)) {
        try {
            $script:trayProcess = Start-Process -FilePath $TrayPath -PassThru
            # 5.1: the "exited immediately ... exit " detail needs the handle opened now (issue #7).
            try { $null = $script:trayProcess.Handle } catch { }
            Start-Sleep -Seconds 4
            if ($script:trayProcess.HasExited) {
                Add-Skip -Section $Section -Name "tray idle Working Set" -Detail ("blackwall-tray.exe exited immediately (no interactive desktop?): exit " + $script:trayProcess.ExitCode)
                $script:trayProcess = $null
            }
        } catch {
            Add-Skip -Section $Section -Name "tray idle Working Set" -Detail $_.Exception.Message
            $script:trayProcess = $null
        }
    }

    Start-Sleep -Seconds $IdleSeconds

    # Working Set **and** Private Bytes, because they answer different questions (issue #7
    # request 4): Working Set counts every resident page including the file-backed image pages of
    # a statically linked executable and the system DLLs, while Private Bytes is what the process
    # committed - the memory this product actually costs the machine. A budget that only reads
    # Working Set cannot tell "the product grew" from "the image is on disk".
    $svcMax = 0
    $trayMax = 0
    $svcPrivateMax = 0
    $trayPrivateMax = 0
    for ($i = 1; $i -le 5; $i++) {
        $svcMb = Get-WorkingSetMb -ProcessId $svcPid
        if ($svcMb -gt $svcMax) { $svcMax = $svcMb }
        $svcPrivate = Get-PrivateBytesMb -ProcessId $svcPid
        if ($svcPrivate -gt $svcPrivateMax) { $svcPrivateMax = $svcPrivate }
        if ($null -ne $script:trayProcess -and -not $script:trayProcess.HasExited) {
            $trayMb = Get-WorkingSetMb -ProcessId $script:trayProcess.Id
            if ($trayMb -gt $trayMax) { $trayMax = $trayMb }
            $trayPrivate = Get-PrivateBytesMb -ProcessId $script:trayProcess.Id
            if ($trayPrivate -gt $trayPrivateMax) { $trayPrivateMax = $trayPrivate }
        }
        Start-Sleep -Seconds 2
    }

    $decoyMb = 0
    foreach ($decoy in @(Get-Process -Name "blackwall-wd-*" -ErrorAction SilentlyContinue)) {
        $decoyMb = $decoyMb + [math]::Round(($decoy.WorkingSet64 / 1MB), 2)
    }

    # Issue #17: three numbers, because they answer three questions. `ws_private` is the resident
    # part nobody else owns; `image` = working set - that (or - private bytes when the counter is
    # unavailable) is the reclaimable, file-backed share an active ETW consumer and a loaded TLS
    # stack make larger.
    $svcWsPrivate = Get-WorkingSetPrivateMb -ProcessId $svcPid
    $imageText = "n/a"
    if ($null -ne $svcWsPrivate) {
        $imageText = [string]([math]::Round(($svcMax - $svcWsPrivate), 2)) + " MB (working set - working set private)"
    } else {
        $imageText = [string]([math]::Round(($svcMax - $svcPrivateMax), 2)) + " MB (working set - private bytes; the counter was unavailable)"
    }
    $baselineText = ""
    if ($null -ne $script:baselineSvcWs -and $script:baselineSvcWs -gt 0) {
        $baselineText = "; at ready it was " + $script:baselineSvcWs + " MB, so the response+tests added " + [math]::Round(($svcMax - $script:baselineSvcWs), 2) + " MB"
    }
    # What loaded between ready and here: an active ETW session and the TLS stack of the first
    # program-update cycle (`KH-186`). Both are image pages, not committed memory.
    $svcText = Read-TextFile -Path $svcLog
    $appUpdateCycle = 0
    $appUpdateLine = ""
    foreach ($line in ($svcText -split "\r?\n")) {
        if ($line -match 'msg="app_update_cycle"') { $appUpdateCycle = $appUpdateCycle + 1; $appUpdateLine = $line }
    }
    if ($appUpdateCycle -eq 0) { $appUpdateLine = "no app_update_cycle line in svc.log yet" }
    $memoryLines = @(($svcText -split "\r?\n") | Where-Object { $_ -match 'msg="memory"' })
    Add-Info ("idle memory: service=" + $svcMax + " MB working set (" + $svcPrivateMax + " MB private), tray=" + $trayMax + " MB working set (" + $trayPrivateMax + " MB private), decoys=" + $decoyMb + " MB working set (decoys are outside the pair budget)")
    Add-Info ("service working set split: image/shared " + $imageText + "; working set private " + $(if ($null -ne $svcWsPrivate) { [string]$svcWsPrivate + " MB" } else { "n/a" }) + $baselineText)
    Add-Info ("what loaded between ready and now: etw_started=" + $svcText.Contains('msg="etw_started"') + "; program-update cycles=" + $appUpdateCycle + " (" + $appUpdateLine + ")")
    foreach ($memoryLine in $memoryLines) { Add-Info ("service memory line: " + $memoryLine) }
    Add-Info ("the Working Set ceilings (" + $ServiceRamBudgetMb + "/" + $TrayRamBudgetMb + "/" + $RamBudgetMb + " MB) carry the shared image pages of a statically linked build; the private budgets (" + $ServicePrivateBudgetMb + "/" + $TrayPrivateBudgetMb + "/" + $PairPrivateBudgetMb + " MB) guard what the product commits")
    Add-Check -Section $Section -Name ("service idle RAM < " + $ServiceRamBudgetMb + " MB (working set)") -Condition ($svcMax -gt 0 -and $svcMax -lt $ServiceRamBudgetMb) -Detail ($svcMax.ToString() + " MB") | Out-Null
    Add-Check -Section $Section -Name ("service idle private RAM < " + $ServicePrivateBudgetMb + " MB") -Condition ($svcPrivateMax -gt 0 -and $svcPrivateMax -lt $ServicePrivateBudgetMb) -Detail ($svcPrivateMax.ToString() + " MB") | Out-Null
    if ($null -ne $script:trayProcess -and -not $script:trayProcess.HasExited -and $trayMax -gt 0) {
        Add-Check -Section $Section -Name ("tray idle RAM < " + $TrayRamBudgetMb + " MB (working set)") -Condition ($trayMax -lt $TrayRamBudgetMb) -Detail ($trayMax.ToString() + " MB") | Out-Null
        Add-Check -Section $Section -Name ("tray idle private RAM < " + $TrayPrivateBudgetMb + " MB") -Condition ($trayPrivateMax -gt 0 -and $trayPrivateMax -lt $TrayPrivateBudgetMb) -Detail ($trayPrivateMax.ToString() + " MB") | Out-Null
        Add-Check -Section $Section -Name ("service + tray idle RAM < " + $RamBudgetMb + " MB (working set)") -Condition (($svcMax + $trayMax) -lt $RamBudgetMb) -Detail (($svcMax + $trayMax).ToString() + " MB") | Out-Null
        Add-Check -Section $Section -Name ("service + tray idle private RAM < " + $PairPrivateBudgetMb + " MB") -Condition (($svcPrivateMax + $trayPrivateMax) -lt $PairPrivateBudgetMb) -Detail (($svcPrivateMax + $trayPrivateMax).ToString() + " MB") | Out-Null
        Stop-TrackedProcess -Process $script:trayProcess -Label "tray"
    } else {
        Add-Skip -Section $Section -Name ("service + tray idle RAM < " + $RamBudgetMb + " MB (working set)") -Detail "tray could not run in this session"
        Add-Skip -Section $Section -Name ("service + tray idle private RAM < " + $PairPrivateBudgetMb + " MB") -Detail "tray could not run in this session"
    }
}

# ---------------------------------------------------------------- section D

function Invoke-UninstallSection {
    $section = "uninstall"

    # Stop everything the service owns, so the uninstall is not blocked by open files.
    Stop-TrackedProcess -Process $script:svcProcess -Label "console service"
    $script:svcProcess = $null
    $serviceName = Resolve-ServiceName
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        try {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            Write-ReportLine ("[e2e] stopped service " + $serviceName)
        } catch {
            Add-Info ("could not stop the service before uninstall: " + $_.Exception.Message)
        }
    }
    # The tray is closed by the MSI itself (util:CloseApplication), but stopping it here keeps
    # the assertion below unambiguous.
    Stop-TrackedProcess -Process $script:trayProcess -Label "tray"
    $script:trayProcess = $null
    Stop-DecoyProcesses
    Start-Sleep -Milliseconds 800

    # The MSI stages the minifilter but never registers it, so an uninstall can never depend on
    # a driver. If this VM registered one by hand (driver-verify.ps1), unload it first: a loaded
    # .sys is a file in use, and Windows would schedule its delete for the next boot instead.
    $loadedFilter = ""
    try {
        $fltmcOutput = (Invoke-NativeCaptured -FilePath "fltmc.exe" -Arguments @("filters")).Output
        foreach ($line in ($fltmcOutput -split "`r?`n")) {
            if ($line -match "BlackWallFlt") { $loadedFilter = $line.Trim() }
        }
    } catch {
        Add-Info ("fltmc is unavailable: " + $_.Exception.Message)
    }
    if (-not [string]::IsNullOrWhiteSpace($loadedFilter)) {
        Write-ReportLine ("[e2e] unloading the test minifilter: " + $loadedFilter)
        Invoke-NativeCaptured -FilePath "fltmc.exe" -Arguments @("unload", "BlackWallFlt") | Out-Null
        Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @("delete", "BlackWallFlt") | Out-Null
        Start-Sleep -Milliseconds 500
    } else {
        Add-Info "no BlackWallFlt minifilter is loaded (the MSI only stages it)"
    }

    # User data that must survive an uninstall: an allowlist entry the user created and one
    # quarantine incident. Both are seeded here so the assertion means something.
    $dataProbeDir = Join-Path $programDataBlackWall "Quarantine"
    $dataProbeIncident = Join-Path $dataProbeDir "1700000000000-4242"
    $dataProbeAllowlist = "C:\Users\Public\notepad.exe"
    try {
        New-Item -ItemType Directory -Path $dataProbeIncident -Force | Out-Null
        Set-Content -Path (Join-Path $dataProbeIncident "incident.json") -Value '{"schema_version":1}' -Encoding utf8
        $allowlistPath = Join-Path $programDataBlackWall "allowlist.json"
        Set-Content -Path $allowlistPath -Value ('{"version":1,"entries":[{"path":"' + $dataProbeAllowlist + '","note":"e2e"}]}') -Encoding utf8
        Add-Info ("seeded user data before uninstall: " + $dataProbeIncident)
    } catch {
        Add-Info ("could not seed the uninstall data probe: " + $_.Exception.Message)
    }

    # Runtime leftovers are recorded, not deleted: removing user data is a product policy
    # decision, so the MSI's own artifacts are what the next assertions check.
    if (Test-Path $programDataBlackWall) {
        $leftoverCount = @(Get-ChildItem -Path $programDataBlackWall -Recurse -ErrorAction SilentlyContinue).Count
        Add-Info ("ProgramData\BlackWall holds " + $leftoverCount + " runtime item(s) before uninstall (decoy copies, quarantine data)")
    }

    $products = @(Get-BlackWallProducts)
    if ($products.Count -eq 0) {
        Add-Check -Section $section -Name "product is registered before uninstall" -Condition $false -Detail "no ARP entry found" | Out-Null
        return
    }
    $productCode = $products[0].ProductCode
    $uninstallLog = Join-Path $workDir "uninstall.log"
    $argLine = '/x ' + $productCode + ' /qn /norestart /l*v "' + $uninstallLog + '"'
    Write-ReportLine ("[e2e] msiexec " + $argLine)
    $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $argLine -Wait -PassThru
    $exitCode = -1
    # Same 5.1 rule: open the handle before `-Wait` lets the OS reap it (issue #7).
    if ($null -ne $process) {
        try { $null = $process.Handle } catch { }
        $exitCode = $process.ExitCode
    }
    $uninstalled = Add-Check -Section $section -Name "MSI uninstalls" -Condition (Test-MsiSuccess -ExitCode $exitCode) -Detail ("msiexec exit " + $exitCode + ", log " + $uninstallLog)
    if (-not $uninstalled) {
        Show-LogTail -Path $uninstallLog -Lines 30
        return
    }
    $script:installed = $false

    $serviceGone = Wait-ForCondition -Condition {
        return ($null -eq (Get-Service -Name (Resolve-ServiceName) -ErrorAction SilentlyContinue))
    } -TimeoutSec 30
    Add-Check -Section $section -Name "service removed" -Condition $serviceGone -Detail $serviceName | Out-Null

    $filesGone = (-not (Test-Path (Join-Path $programFilesBlackWall "blackwall-svc.exe"))) -and (-not (Test-Path (Join-Path $programFilesBlackWall "blackwall-tray.exe")))
    Add-Check -Section $section -Name "binaries removed from Program Files" -Condition $filesGone -Detail $programFilesBlackWall | Out-Null

    $runValue = ""
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run") {
        $props = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "BlackWallTray" -ErrorAction SilentlyContinue
        if ($null -ne $props) { $runValue = [string]$props.BlackWallTray }
    }
    Add-Check -Section $section -Name "logon Run entry removed" -Condition ([string]::IsNullOrWhiteSpace($runValue)) -Detail $runValue | Out-Null

    $remaining = @(Get-BlackWallProducts)
    Add-Check -Section $section -Name "ARP entry removed" -Condition ($remaining.Count -eq 0) -Detail ("entries=" + $remaining.Count) | Out-Null
    if ($remaining.Count -ne 0) {
        # Name the keys that are still there instead of only counting them (issue #11). The ARP
        # count was being read wrong before, so the next run has to show whether the entry is
        # really there and which key holds it.
        foreach ($entry in $remaining) {
            Write-ReportLine ("[e2e] ARP entry still present: key=" + $entry.ProductCode + " name=" + $entry.DisplayName + " version=" + $entry.DisplayVersion + " uninstall=" + $entry.UninstallString)
        }
    }

    # The point of the uninstall: the program goes, the user's data stays.
    $allowlistKept = Test-Path (Join-Path $programDataBlackWall "allowlist.json")
    Add-Check -Section $section -Name "allowlist.json survives the uninstall" -Condition $allowlistKept -Detail (Join-Path $programDataBlackWall "allowlist.json") | Out-Null
    $incidentKept = Test-Path (Join-Path $dataProbeIncident "incident.json")
    Add-Check -Section $section -Name "quarantine incident survives the uninstall" -Condition $incidentKept -Detail $dataProbeIncident | Out-Null
    $driverGone = -not (Test-Path (Join-Path $programFilesBlackWall "driver\blackwall_flt.sys"))
    Add-Check -Section $section -Name "staged driver files are removed (or scheduled)" -Condition $driverGone -Detail (Join-Path $programFilesBlackWall "driver") | Out-Null

    $settingsKeyGone = -not (Test-Path "HKLM:\SOFTWARE\BlackWall")
    Add-Check -Section $section -Name "HKLM\SOFTWARE\BlackWall removed" -Condition $settingsKeyGone -Detail "DataDir/QuarantineDir/... values are MSI components" | Out-Null

    # ProgramData may keep runtime data (quarantine dumps, decoy copies) on purpose; an
    # empty tree is removed by the authored RemoveFolder entries, otherwise it is reported.
    if (Test-Path $programDataBlackWall) {
        $leftoverCount = @(Get-ChildItem -Path $programDataBlackWall -Recurse -ErrorAction SilentlyContinue).Count
        if ($leftoverCount -eq 0) {
            Add-Skip -Section $section -Name "ProgramData folder removed" -Detail ("folder exists but is empty: " + $programDataBlackWall)
        } else {
            Add-Info ("ProgramData\BlackWall kept " + $leftoverCount + " runtime item(s) after uninstall (not MSI-owned; documented in PROGRESS.md)")
        }
    } else {
        Add-Check -Section $section -Name "ProgramData folder removed" -Condition $true -Detail $programDataBlackWall | Out-Null
    }
}

# ---------------------------------------------------------------- cleanup and report

function Invoke-Cleanup {
    Stop-TrackedProcess -Process $script:simProcess -Label "simulator"
    Stop-TrackedProcess -Process $script:svcProcess -Label "console service"
    Stop-TrackedProcess -Process $script:trayProcess -Label "tray"
    Stop-DecoyProcesses
    Start-Sleep -Milliseconds 600
    if (-not $KeepSandbox) {
        Remove-DirectoryWithRetry -Path $SandboxDir
    } else {
        Add-Info ("keeping sandbox as requested: " + $SandboxDir)
    }
    Remove-DirectoryWithRetry -Path $workDir

    # If a service is still installed and was stopped for the pipeline, put it back.
    if (-not $script:installed -and $script:serviceWasStopped) {
        $name = Resolve-ServiceName
        if ($null -ne (Get-Service -Name $name -ErrorAction SilentlyContinue)) {
            try {
                Start-Service -Name $name -ErrorAction Stop
                Add-Info ("restarted installed service " + $name)
            } catch {
                Add-Info ("could not restart the installed service: " + $_.Exception.Message)
            }
        }
    }
}

function Write-SummaryReport {
    $total = $script:checks.Count
    $passed = 0
    foreach ($check in $script:checks) {
        if ($check.Status -eq "PASS") { $passed = $passed + 1 }
    }

    Write-ReportLine ""
    Write-ReportLine "================ BlackWall VM E2E summary ================"
    Write-ReportLine ("{0,-10} {1,-8} {2}" -f "SECTION", "STATUS", "CHECK")
    foreach ($check in $script:checks) {
        Write-ReportLine ("{0,-10} {1,-8} {2} - {3}" -f $check.Section, $check.Status, $check.Name, $check.Detail)
    }
    Write-ReportLine "----------------------------------------------------------"
    Write-ReportLine ("checks=" + $total + " pass=" + $passed + " fail=" + $script:failures + " skip=" + $script:skips)

    $result = "PASS"
    if ($script:failures -gt 0) { $result = "FAIL" }
    if ($script:refused -and $script:failures -eq 0) { $result = "REFUSED" }
    Write-ReportLine ("RESULT: " + $result)
    Write-ReportLine ("report: " + $ReportPath)
    Write-ReportLine ("json  : " + $ReportJson)
    Write-ReportLine "Known [PENDING_WINDOWS_HOST_VERIFY] items this script cannot cover:"
    Write-ReportLine "  * a real reboot after install (the script restarts the service instead)"
    Write-ReportLine "  * the tray icon and dashboard window as pixels (needs an interactive desktop)"
    Write-ReportLine "  * DHCP permit filters (a VM without a DHCP client cannot show them)"

    $document = New-Object psobject
    $document | Add-Member -MemberType NoteProperty -Name generated_at -Value (Get-Date).ToString("o")
    $document | Add-Member -MemberType NoteProperty -Name machine -Value ([System.Environment]::MachineName)
    $document | Add-Member -MemberType NoteProperty -Name os -Value ([System.Environment]::OSVersion.VersionString)
    $document | Add-Member -MemberType NoteProperty -Name msi -Value $MsiPath
    $document | Add-Member -MemberType NoteProperty -Name configuration -Value $Configuration
    $document | Add-Member -MemberType NoteProperty -Name result -Value $result
    $document | Add-Member -MemberType NoteProperty -Name checks_total -Value $total
    $document | Add-Member -MemberType NoteProperty -Name checks_passed -Value $passed
    $document | Add-Member -MemberType NoteProperty -Name checks_failed -Value $script:failures
    $document | Add-Member -MemberType NoteProperty -Name checks_skipped -Value $script:skips
    $document | Add-Member -MemberType NoteProperty -Name checks -Value $script:checks
    $json = $document | ConvertTo-Json -Depth 5
    Set-Content -Path $ReportJson -Value $json -Encoding utf8
}

# ---------------------------------------------------------------- main

# ---------------------------------------------------------------- section F (Phase 3)

function Invoke-DriverSection {
    # The kernel minifilter has its own lifecycle (install key, fltmc load, port
    # connection, pre-write block, taskkill denial, unload), so it lives in
    # driver-verify.ps1 and this section only folds its verdict into this report.
    # It runs before the MSI section because loading the filter would otherwise
    # interfere with the installed service's WFP isolation checks.
    $section = "driver"
    $scriptPath = Join-Path $scriptRoot "driver-verify.ps1"
    if (-not (Test-Path $scriptPath)) {
        Add-Skip -Section $section -Name "kernel minifilter" -Detail "driver-verify.ps1 not found"
        return
    }
    $driverSandbox = $SandboxDir + "_flt"
    Add-Info ("running driver verification: " + $driverSandbox)
    $driverLog = Join-Path $artifactsDir ("driver-verify-" + $stamp + ".log")
    # Named splatting needs a hashtable (KH-160): an array would splat its elements as
    # positional arguments, so the parameter names would arrive as values. `-ConfirmVmGuest`
    # goes in **only when the caller gave it to this script** - forwarding it unconditionally
    # would turn driver-verify.ps1's own gate off for every run (KH-159).
    $driverParams = @{
        DriverDir = $DriverDir
        SandboxDir = $driverSandbox
        Configuration = $Configuration
        ReportPath = $driverLog
    }
    if ($ConfirmVmGuest) {
        $driverParams["ConfirmVmGuest"] = $true
        Add-Info "driver verification: -ConfirmVmGuest forwarded (it was given to run-e2e.ps1)"
    } else {
        Add-Info "driver verification: no -ConfirmVmGuest forwarded (driver-verify.ps1's own detection decides)"
    }
    & $scriptPath @driverParams
    $code = $LASTEXITCODE
    Add-Check -Section $section -Name "kernel minifilter verification" -Condition ($code -eq 0) `
        -Detail ("driver-verify.ps1 exit=" + $code + " report=" + $driverLog) | Out-Null
    if ($code -ne 0) {
        Show-LogTail -Path $driverLog -Lines 40
    }
}

try {
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    Invoke-Prerequisites

    if (-not $script:prereqOk) {
        throw "prerequisites failed; see the FAIL lines above"
    }

    if (-not [string]::IsNullOrWhiteSpace($DriverDir)) {
        try {
            Invoke-DriverSection
        } catch {
            Add-Failure -Section "driver" -Message $_.Exception.Message
        }
    }

    $useInstall = ($false)
    if (-not [string]::IsNullOrWhiteSpace($MsiPath)) {
        if (-not $SkipInstallCheck) {
            $useInstall = $true
        } else {
            Add-Skip -Section "install" -Name "MSI install checks" -Detail "-SkipInstallCheck"
        }
    }

    if ($useInstall) {
        try {
            Invoke-InstallSection
        } catch {
            Add-Failure -Section "install" -Message $_.Exception.Message
            Show-LogTail -Path (Join-Path $workDir "install.log") -Lines 30
        }
    }

    if (-not $SkipConsolePipeline) {
        try {
            Invoke-ConsolePipeline
        } catch {
            Add-Failure -Section "runtime" -Message $_.Exception.Message
            Show-LogTail -Path $svcLog -Lines 40
            Show-LogTail -Path $svcErr -Lines 20
            Show-LogTail -Path $simOut -Lines 20
            Show-LogTail -Path $simErr -Lines 20
        }
    } else {
        Add-Skip -Section "runtime" -Name "console pipeline" -Detail "-SkipConsolePipeline"
    }

    if ($useInstall -and -not $SkipUninstall) {
        try {
            Invoke-UninstallSection
        } catch {
            Add-Failure -Section "uninstall" -Message $_.Exception.Message
        }
    } elseif ($useInstall) {
        Add-Skip -Section "uninstall" -Name "MSI uninstall checks" -Detail "-SkipUninstall"
    }
}
catch {
    Add-Failure -Section "main" -Message $_.Exception.Message
}
finally {
    try { Invoke-Cleanup } catch { Write-ReportLine ("[e2e] cleanup error: " + $_.Exception.Message) }
    Write-SummaryReport
}

if ($script:failures -ne 0) {
    exit 1
}
exit 0
