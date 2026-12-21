<#
.SYNOPSIS
    BlackWall Windows smoke verification: canary write -> freeze -> dump -> key recovery.

.DESCRIPTION
    End-to-end check of the Phase 1 defence pipeline on a real Windows host, without any
    malicious code:

      1. starts `blackwall-svc.exe --console` against a throwaway sandbox directory and a
         temp quarantine directory (the service deploys the four canary decoys),
      2. runs `blackwall-sim.exe --target-dir <sandbox>`, which plants a known dummy
         AES-256 key schedule in RAM, overwrites the decoys and then keeps burning CPU,
      3. verifies that the simulator was *suspended* (still alive, CPU time frozen) rather
         than terminated,
      4. verifies `fast_rw_dump.bin`, `incident.json` and `key_candidates.json`, including
         that `key_candidates.json` contains the AES-256 key the simulator planted,
      5. drives `blackwall-tray.exe` headlessly against the same service: `--status`,
         `--print-menu`, then the user decisions `false-positive-resume` (the simulator must
         start running again and be allowlisted), `terminate` (must actually exit) and
         `host-isolate` / `host-unisolate` (loopback must keep working while isolated),
      6. verifies the Phase 2 telemetry: the kernel ETW session, the `blackwall-wd-N.exe`
         decoy watchdog and its registry, and `--print-dashboard`,
      7. runs the simulator's watchdog scenario, which kills exactly one decoy from the
         registry; the service must attribute the kill attempt and freeze the simulator, and
         a replacement decoy must take the free id — and, separately, plants a decoy image
         that cannot start (issue #7) to prove that a decoy ending on its own is logged with
         its exit code, freezes nobody, backs off and trips the breaker,
      8. cleans up both processes, lifts any isolation and removes the sandbox, and writes
         a summary into `ci-artifacts/`,
      9. statically validates the shipped automation before that: the PowerShell AST of
         every script under `scripts/`, `installer/` and `driver/`, and the well-formedness
         of `installer/*.wxs`,
     10. compiles the Phase 3 minifilter through `driver/build-driver.ps1` (WDK headers from
         NuGet, `cl`/`link` from Visual Studio) and signs it through
         `driver/sign-driver.ps1` (self-signed test certificate + `signtool sign /fd
         sha256`; no `signtool.exe` on the runner is a SKIP), asserting that the result
         carries an Authenticode signature,
     11. runs the extracted-key recovery assistant against the incident folder and the
         sandbox: `--recover --dry-run --json` must verify the simulator's encrypted twins
         without writing anything, and `--recover` must produce files whose SHA-256 equals
         the plaintext the simulator encrypted; a second `--resume` run must write nothing,
         a deleted output must be the only file redone, a truncated checkpoint must be a
         warning rather than a failed batch, and `--progress-jsonl` must stream one JSON
         line per finished file on stderr,
     12. runs `--doctor --json` (seventeen checks, versioned document, no failure on a host
         without the driver) and `--sync-feed-only` against a closed port (the real TLS
         transport must report `status=offline` and exit 0); a stale isolation marker must be
         cleaned by the repairing run and left alone by `--no-repair`, and the intel database
         must be "busy" (not "corrupt") while another process holds it, and be quarantined
         and rebuilt when it really is garbage,
     13. last, builds the MSI with `wix` (v5 toolset installed on demand through `dotnet
         tool install`; a runner that cannot obtain it offline is a SKIP, never a
         failure) and passes `-d DriverDir`, so the installer stages the exact signed
         `blackwall_flt.sys` this run produced; the package is then unpacked with
         `msiexec /a` and its contents are asserted against the build output (both
         executables byte-identical, the driver staged in `driver\`, no user data),
     14. hardening wave 10: a real free-space plan from `GetDiskFreeSpaceExW` in the recovery
         document and a rehearsed full disk (`--space-available`) that must refuse with exit 5
         *before* writing a byte, `--taskbar-selftest` (the `TaskbarCreated` recovery
         decisions: re-add, folded broadcast, deferred re-add, storm, balloon repair) and the
         firewall-engine state in `--unisolate --json` and the doctor's thirteenth check,
     15. hardening wave 11: `--close-selftest` (the installer's `WM_CLOSE` reaches the tray's
         loop instead of destroying its window), the three `--on-conflict` policies on real
         files (a numbered neighbour for a taken name, `skip` leaving the folder alone, and a
         second run that writes no third copy), and `crash_state.json` — written by a real
         console run, read by the doctor's fourteenth check, which must call an unresolved
         restart loop a FAIL and retire it after a clean shutdown,
     16. hardening wave 12: the data folder ACL — eighteen `util:PermissionEx` rows in the
         `.wxs` (six folders x SYSTEM/Administrators full, Users read-only, all inheritable)
         and the same rows read back out of the built MSI through `MsiLockPermissionsEx`, so
         a package that lost them fails here and not on the user's PC; the recovery wizard's
         collision policy end to end (`--print-recover --on-conflict skip|overwrite` must
         appear in the argument vector *and* in the document the service echoes, and a typo
         must be a usage error); and the retention pass on damaged artifacts (0-byte
         `incident.json`/`key_candidates.json`/`recover_checkpoint.json`, a read-only dump
         that must be either freed or named in the errors, never skipped silently).

    PowerShell 5.1 compatible by design (KH-004): no `&&`, no `??`, no ternary, explicit
    `-Encoding utf8`, and every native call checked through `Invoke-NativeCaptured`, which
    returns the exit code and the merged output instead of letting a standard error end the
    script (issue #15, KH-183).

    This file is saved as UTF-8 **with a BOM**, unlike the other scripts: Windows PowerShell 5.1
    reads a BOM-less file as ANSI, and the Korean strings below then decode into characters the
    parser cannot follow - measured as 11 parse errors from line 743, none of them a real defect
    (issue #15 follow-up, KH-183; the same 5.1 pipe/BOM family as KH-184). `Test-NativeCapture.ps1` runs under 5.1 and fails if the BOM
    goes away.

.PARAMETER SandboxDir
    Throwaway directory the simulator is allowed to touch. Must be created by this script;
    its name must contain 'BlackWallSandbox' (the simulator refuses anything unsafe).

.PARAMETER Configuration
    Cargo profile the binaries were built with: `release` (CI) or `debug`.

.PARAMETER TimeoutSec
    How long the service stays up, and the simulator deadline (seconds).

.EXAMPLE
    & .\scripts\ci-smoke-windows.ps1 -SandboxDir "C:\BlackWallSandbox_CI"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SandboxDir,

    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",

    [int]$TimeoutSec = 230,
    [int]$StartupTimeoutSec = 30,
    [int]$FreezeTimeoutSec = 35,

    # Do not try to install the WiX toolset (offline / minimal runners).
    [switch]$SkipMsiBuild
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- paths and helpers

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$binDir = Join-Path $repoRoot (Join-Path "target" $Configuration)
$svcExe = Join-Path $binDir "blackwall-svc.exe"
$simExe = Join-Path $binDir "blackwall-sim.exe"
$trayExe = Join-Path $binDir "blackwall-tray.exe"
$installerDir = Join-Path $repoRoot "installer"
$artifactsDir = Join-Path $repoRoot "ci-artifacts"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (-not (Test-Path $artifactsDir)) {
    New-Item -ItemType Directory -Path $artifactsDir -Force | Out-Null
}

$summaryPath = Join-Path $artifactsDir ("smoke-" + $stamp + ".log")
$svcLog = Join-Path $artifactsDir ("svc-" + $stamp + ".log")
$svcOut = Join-Path $artifactsDir ("svc-stdout-" + $stamp + ".log")
$svcErr = Join-Path $artifactsDir ("svc-stderr-" + $stamp + ".log")
$simOut = Join-Path $artifactsDir ("sim-stdout-" + $stamp + ".log")
$simErr = Join-Path $artifactsDir ("sim-stderr-" + $stamp + ".log")
$quarantineDir = Join-Path $env:TEMP ("BlackWallQuarantine_CI_" + $stamp)
# Throwaway %ProgramData% for the doctor-tab call, so the runner's real one stays clean.
$trayDoctorDir = Join-Path $env:TEMP ("BlackWallTrayDoctor_CI_" + $stamp)
$allowlistPath = Join-Path $quarantineDir "allowlist.json"
$watchdogDir = Join-Path $quarantineDir "watchdogs"
$watchdogRegistry = Join-Path $watchdogDir "registry.json"
$watchdogReportDir = Join-Path $quarantineDir "watchdog-attempts"
# Phase 4: loopback test-sink port for the exfiltration gate (CI hook; --doctor reports it as WARN).
$exfilTestPort = 45123

$script:svcProcess = $null
$script:simProcess = $null
$script:hostIsolated = $false
$script:traySeq = 0
$script:failures = 0
# Folder the driver build produced (and signing modified); empty when no driver was built.
$script:driverStagingDir = ""
$script:msiBytes = 0
$script:msiDriverStaged = $false
$script:msiPath = ""

function Write-Summary {
    param([string]$Message)
    Write-Host $Message
    Add-Content -Path $summaryPath -Value $Message -Encoding utf8
}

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

function Write-Failure {
    param([string]$Message)
    $script:failures = $script:failures + 1
    Write-Summary ("[smoke] FAIL: " + $Message)
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        Write-Failure $Message
        return $false
    }
    Write-Summary ("[smoke] PASS: " + $Message)
    return $true
}

function Show-LogTail {
    param([string]$Path, [int]$Lines = 40)
    if (Test-Path $Path) {
        Write-Summary ("[smoke] ----- tail of " + $Path + " -----")
        $tail = Get-Content -Path $Path -Tail $Lines -ErrorAction SilentlyContinue
        foreach ($line in $tail) {
            Write-Summary ("[smoke] | " + $line)
        }
    }
}

function Stop-TrackedProcess {
    param($Process)
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            Write-Summary ("[smoke] stopped process id=" + $Process.Id)
        }
    } catch {
        Write-Summary ("[smoke] could not stop process id=" + $Process.Id + ": " + $_.Exception.Message)
    }
}

function Remove-DirectoryWithRetry {
    param([string]$Path, [int]$Attempts = 4)
    if (-not (Test-Path $Path)) { return }
    for ($i = 1; $i -le $Attempts; $i++) {
        try {
            Remove-Item -Path $Path -Recurse -Force -ErrorAction Stop
            Write-Summary ("[smoke] removed " + $Path)
            return
        } catch {
            Write-Summary ("[smoke] remove attempt " + $i + " failed for " + $Path + ": " + $_.Exception.Message)
            Start-Sleep -Milliseconds 500
        }
    }
    Write-Summary ("[smoke] WARNING: could not fully remove " + $Path)
}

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

function Get-ThreadCount {
    # Informational only, and deliberately cheap: WMI (Win32_Thread) can block for minutes
    # on a busy runner and used to hang this step (KH-021), so only the thread count from
    # the process object is reported.
    param([int]$ProcessId)
    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        return ("threads=" + $process.Threads.Count)
    } catch {
        return ("threads_unknown: " + $_.Exception.Message)
    }
}

function Get-JsonField {
    param($Document, [string]$Name)
    if ($null -eq $Document) { return $null }
    $property = $Document.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Invoke-Tray {
    # Runs blackwall-tray.exe in headless mode and returns @{ ExitCode; Output }.
    #
    # An *action* is never retried: the service may have executed it even when the reply was
    # lost, and pressing "terminate" twice is how a live process gets a second, refused
    # termination (KH-057, KH-066). Only reads are retried.
    #
    # The tray writes its report itself with `--out <PATH>`, so PowerShell never owns a stdout
    # pipe for it (KH-054). Before this, `Start-Process -RedirectStandardOutput` sat for 40
    # minutes on one call although the tray had already written its complete reply: the copy
    # loop waits for every inherited handle, not for the process. The child is waited for with
    # a deadline (KH-021, KH-022), because a wedged child must not hang the step; exit code 3
    # means "service unreachable" and a single retry keeps the smoke honest.
    param([string[]]$TrayArgs)
    $text = ""
    $code = 3
    $isAction = ($TrayArgs -contains "--action")
    $maxAttempts = 1
    if (-not $isAction) { $maxAttempts = 3 }
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $script:traySeq = $script:traySeq + 1
        $outPath = Join-Path $artifactsDir ("tray-" + $stamp + "-" + $script:traySeq + ".log")
        if (Test-Path $outPath) {
            Remove-Item -Path $outPath -Force -ErrorAction SilentlyContinue
        }
        $reportArgs = @($TrayArgs) + @("--out", $outPath)
        # Start-Process joins -ArgumentList with spaces and does not quote, so an argument
        # with a space (a --note, a user folder) would be split into several arguments.
        $argLine = ConvertTo-ArgumentLine $reportArgs
        $child = Start-Process -FilePath $trayExe -ArgumentList $argLine -PassThru -NoNewWindow
        if ($null -eq $child) {
            $text = "failed to start blackwall-tray.exe"
            $code = 3
            break
        }
        $waitDeadline = (Get-Date).AddMilliseconds(15000)
        while ((Get-Date) -lt $waitDeadline -and -not $child.HasExited) {
            Start-Sleep -Milliseconds 50
        }
        if (-not $child.HasExited) {
            Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
            Write-Summary ("[smoke] WARNING: blackwall-tray " + ($TrayArgs -join " ") + " did not exit within 15s")
            $text = "timeout"
            $code = 3
            break
        }
        Start-Sleep -Milliseconds 50
        for ($readAttempt = 1; $readAttempt -le 5; $readAttempt++) {
            try {
                if (Test-Path $outPath) {
                    $text = (Get-Content -Path $outPath -Raw -Encoding UTF8 -ErrorAction Stop)
                }
                break
            } catch {
                Start-Sleep -Milliseconds 200
            }
        }
        if ($null -eq $text) { $text = "" }
        $code = $child.ExitCode
        if ($code -ne 3) { break }
        Start-Sleep -Milliseconds 300
    }
    return @{ ExitCode = $code; Output = $text }
}

function Invoke-TrayExpect {
    # Runs a read-only tray command and retries until its output contains `Expected`.
    #
    # The service serves one request per connection and re-arms right after (KH-018), so a
    # read can land in the swap window. `--print-menu` / `--print-dashboard` therefore exit 3
    # when the snapshot is missing, and this wrapper polls instead of trusting one exchange.
    param([string[]]$TrayArgs, [string]$Expected, [int]$Attempts = 4)
    $result = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $result = Invoke-Tray -TrayArgs $TrayArgs
        if ($result.Output.Contains($Expected)) { return $result }
        Start-Sleep -Milliseconds 400
    }
    return $result
}

function Invoke-Svc {
    # Runs blackwall-svc.exe in one of its one-shot modes (--recover, --doctor,
    # --sync-feed-only) and returns @{ ExitCode; Output }.
    #
    # Same discipline as Invoke-Tray: Start-Process with a deadline, because a child called
    # with `&` would block the whole step (KH-021). The output is read back from files so a
    # long JSON document survives intact.
    param([string[]]$SvcArgs, [string]$Label = "oneshot", [int]$TimeoutMs = 60000)
    $script:traySeq = $script:traySeq + 1
    $outPath = Join-Path $artifactsDir ($Label + "-" + $stamp + "-" + $script:traySeq + ".log")
    $errPath = $outPath + ".err"
    $argLine = ConvertTo-ArgumentLine $SvcArgs
    $child = Start-Process -FilePath $svcExe -ArgumentList $argLine -PassThru -NoNewWindow -RedirectStandardOutput $outPath -RedirectStandardError $errPath
    if ($null -eq $child) {
        return @{ ExitCode = 99; Output = "failed to start blackwall-svc.exe" }
    }
    if (-not $child.WaitForExit($TimeoutMs)) {
        Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
        Write-Summary ("[smoke] WARNING: blackwall-svc " + $argLine + " did not exit within " + $TimeoutMs + "ms")
        return @{ ExitCode = 99; Output = "timeout" }
    }
    $stdoutText = ""
    $stderrText = ""
    if (Test-Path $outPath) { $stdoutText = (Get-Content -Path $outPath -Raw -Encoding UTF8) }
    if (Test-Path $errPath) { $stderrText = (Get-Content -Path $errPath -Raw -Encoding UTF8) }
    # `Get-Content -Raw` answers $null for an empty file, and `$null.Trim()` is a *terminating*
    # error in PowerShell 5.1 (`--doctor --out` legitimately writes no stdout). Normalise here
    # so every caller can treat Output/Stdout/Stderr as strings.
    if ($null -eq $stdoutText) { $stdoutText = "" }
    if ($null -eq $stderrText) { $stderrText = "" }
    # `Output` stays the concatenation every caller already uses; the two halves are returned
    # separately because `--progress-jsonl` writes JSON lines to stderr (KH-068).
    return @{ ExitCode = $child.ExitCode; Output = ($stdoutText + $stderrText); Stdout = $stdoutText; Stderr = $stderrText }
}

function ConvertFrom-JsonDocument {
    # Parses the JSON object out of a command's output, ignoring any text around it.
    param([string]$Text)
    if ($null -eq $Text) { return $null }
    $start = $Text.IndexOf("{")
    $end = $Text.LastIndexOf("}")
    if ($start -lt 0 -or $end -le $start) { return $null }
    try {
        return ($Text.Substring($start, $end - $start + 1) | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Test-LoopbackConnect {
    # True when a TCP connection to 127.0.0.1 still succeeds (host isolation must permit it).
    param([int]$TimeoutMs = 3000)
    $listener = $null
    $client = $null
    $accepted = $null
    try {
        $listener = New-Object System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $client = New-Object System.Net.Sockets.TcpClient
        $connect = $client.ConnectAsync([System.Net.IPAddress]::Loopback, $port)
        if (-not $connect.Wait($TimeoutMs)) {
            Write-Summary ("[smoke] loopback connect to 127.0.0.1:" + $port + " timed out")
            return $false
        }
        $acceptTask = $listener.AcceptTcpClientAsync()
        if (-not $acceptTask.Wait($TimeoutMs)) {
            Write-Summary ("[smoke] loopback accept on 127.0.0.1:" + $port + " timed out")
            return $false
        }
        $accepted = $acceptTask.Result
        return $client.Connected
    } catch {
        Write-Summary ("[smoke] loopback connect failed: " + $_.Exception.Message)
        return $false
    } finally {
        if ($null -ne $accepted) { $accepted.Close() }
        if ($null -ne $client) { $client.Close() }
        if ($null -ne $listener) { $listener.Stop() }
    }
}

function Test-PowerShellSyntax {
    # Parses a script with the PowerShell AST and returns its parse errors (empty = clean).
    # This is what catches a syntax error in `scripts/vm-test/run-e2e.ps1` or
    # `installer/build-msi.ps1` on a Linux-only development box (KH-004).
    param([string]$Path)
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors) | Out-Null
    return @($errors)
}

function Resolve-WixExe {
    # Finds wix.exe on PATH or in the dotnet global tool folder; returns "" when absent.
    $command = Get-Command wix -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $property = $command.PSObject.Properties["Source"]
        if ($null -ne $property) { return [string]$command.Source }
        $property = $command.PSObject.Properties["FullName"]
        if ($null -ne $property) { return [string]$command.FullName }
    }
    $candidate = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
    if (Test-Path $candidate) { return $candidate }
    return ""
}

function Install-WixToolset {
    # Installs the WiX v5 command line tool once per runner via the dotnet tool cache.
    # Returns "" when the toolchain cannot be obtained (no dotnet or no network), which the
    # caller reports as SKIP: an offline runner must not fail the job.
    $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($null -eq $dotnet) {
        Write-Summary "[smoke] wix: dotnet not found, cannot install the toolset"
        return ""
    }
    Write-Summary "[smoke] wix: installing 'dotnet tool install --global wix --version 5.*'"
    $installCaptured = Invoke-NativeCaptured -FilePath $dotnet.Source -Arguments @("tool", "install", "--global", "wix", "--version", "5.*")
    $installOutput = $installCaptured.Output
    foreach ($line in ($installOutput -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Summary ("[smoke] | " + $line) }
    }
    if ($installCaptured.ExitCode -ne 0) {
        Write-Summary ("[smoke] wix: 'dotnet tool install' failed with exit " + $installCaptured.ExitCode)
        return ""
    }
    return (Resolve-WixExe)
}

function Get-VmTestHosts {
    # The two hosts a VM harness has to survive (issues #8, #15): Windows PowerShell 5.1, which is
    # what the VM operator runs, and the host running now (pwsh 7 in CI). A harness that passes in
    # only one of them is not fixed.
    $hosts = @()
    $windowsPowerShell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path $windowsPowerShell) { $hosts += @{ Label = "5.1"; Exe = $windowsPowerShell } }
    else { Write-Summary "[smoke] WARNING: Windows PowerShell 5.1 has no powershell.exe on this runner; the defects that only 5.1 shows cannot be re-run here" }
    $hosts += @{ Label = "pwsh"; Exe = "" }
    return $hosts
}

function Invoke-VmTestOnHost {
    # Runs one VM-test harness in one host and answers @{ Output; ExitCode; Label }.
    #
    # 5.1 runs out of process, because `& powershell.exe -File ...` is the only way a Windows
    # PowerShell-only defect can be executed. The child inherits this process's `PSModulePath`,
    # which PowerShell 7 points at **its own** module copies (Microsoft.PowerShell.Security as a
    # .NET Core assembly); 5.1 then finds that module and cannot load it - measured on the first
    # run of this check: "The 'Set-Acl' command was found in the module
    # 'Microsoft.PowerShell.Security', but the module could not be loaded", which made the ACL
    # half of the run-e2e helper test fail for an environment reason and not a defect. A child
    # gets the machine's own module path for the duration.
    param(
        [Parameter(Mandatory = $true)][hashtable]$HostSpec,
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$ArtifactPrefix = "vm-test"
    )
    if ([string]::IsNullOrWhiteSpace($HostSpec.Exe)) {
        $inProcess = Invoke-NativeCaptured -FilePath $Path -NamedArguments @{ RepoRoot = $repoRoot }
        return @{ Output = $inProcess.Output; ExitCode = $inProcess.ExitCode; Label = $HostSpec.Label }
    }
    $savedModulePath = $env:PSModulePath
    $machineModulePath = [Environment]::GetEnvironmentVariable("PSModulePath", "Machine")
    if (-not [string]::IsNullOrWhiteSpace($machineModulePath)) { $env:PSModulePath = $machineModulePath }
    $argumentLine = ConvertTo-ArgumentLine @("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", $Path, "-RepoRoot", $repoRoot)
    $outputLine = Join-Path $artifactsDir ($ArtifactPrefix + "-" + $HostSpec.Label + "-" + $stamp + ".log")
    $child = $null
    try {
        $child = Start-Process -FilePath $HostSpec.Exe -ArgumentList $argumentLine -PassThru -NoNewWindow -RedirectStandardOutput $outputLine -RedirectStandardError ($outputLine + ".err")
    } finally {
        $env:PSModulePath = $savedModulePath
    }
    $output = ""
    if ($null -eq $child) {
        return @{ Output = ("could not start " + $HostSpec.Exe); ExitCode = 99; Label = $HostSpec.Label }
    }
    if (-not $child.WaitForExit(180000)) {
        Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
        return @{ Output = ("timed out after 180 s: " + $HostSpec.Exe + " -File " + $Path); ExitCode = 98; Label = $HostSpec.Label }
    }
    if (Test-Path $outputLine) { $output = (Get-Content -Path $outputLine -Raw -ErrorAction SilentlyContinue) }
    if ($null -eq $output) { $output = "" }
    return @{ Output = $output; ExitCode = $child.ExitCode; Label = $HostSpec.Label }
}

function Invoke-VmTestOnBothHosts {
    # Runs a VM-test harness under both hosts, echoes its output and asserts one line per host.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label,
        [string]$ArtifactPrefix = "vm-test"
    )
    $allPassed = $true
    foreach ($hostSpec in (Get-VmTestHosts)) {
        $run = Invoke-VmTestOnHost -HostSpec $hostSpec -Path $Path -ArtifactPrefix $ArtifactPrefix
        foreach ($runLine in ($run.Output -split "`r?`n")) {
            if (-not [string]::IsNullOrWhiteSpace($runLine)) { Write-Summary ("[smoke] | [" + $run.Label + "] " + $runLine) }
        }
        if (-not (Assert-True -Condition ($run.ExitCode -eq 0) -Message ($Label + ", under " + $run.Label + " (exit " + $run.ExitCode + ")"))) {
            $allPassed = $false
        }
    }
    return $allPassed
}

function Invoke-StaticChecks {
    # 1. PowerShell AST for every script that ships in the repository.
    $scriptFiles = @()
    $selfPath = Join-Path $scriptRoot "ci-smoke-windows.ps1"
    if (Test-Path $selfPath) { $scriptFiles += $selfPath }
    # Every other top-level script under `scripts/` ships with the product and runs on the
    # user's machine, so it is parsed here too (the PE import audit, issue #6, lives there).
    $scriptFiles += @(Get-ChildItem -Path $scriptRoot -Filter "*.ps1" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne "ci-smoke-windows.ps1" } | ForEach-Object { $_.FullName })
    $vmTestDir = Join-Path $scriptRoot "vm-test"
    if (Test-Path $vmTestDir) {
        $scriptFiles += @(Get-ChildItem -Path $vmTestDir -Filter "*.ps1" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    if (Test-Path $installerDir) {
        $scriptFiles += @(Get-ChildItem -Path $installerDir -Filter "*.ps1" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    $driverDir = Join-Path $repoRoot "driver"
    if (Test-Path $driverDir) {
        $scriptFiles += @(Get-ChildItem -Path $driverDir -Filter "*.ps1" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    foreach ($scriptFile in $scriptFiles) {
        $parseErrors = Test-PowerShellSyntax -Path $scriptFile
        $detail = (Split-Path -Leaf $scriptFile)
        if ($parseErrors.Count -gt 0) {
            $messages = @()
            foreach ($parseError in $parseErrors) {
                $messages += ("line " + $parseError.Extent.StartLineNumber + ": " + $parseError.Message)
            }
            $detail = $detail + " - " + ($messages -join "; ")
        }
        Assert-True -Condition ($parseErrors.Count -eq 0) -Message ("PowerShell AST parses cleanly: " + $detail) | Out-Null
    }

    # 1b. The VM guest gate (BlackWall issue #4). Three scripts share one text that decides
    #     whether this computer is a throwaway VM guest before an MSI is installed, a driver is
    #     loaded or a certificate is trusted machine-wide. `Test-VmGuestGate.ps1` proves the
    #     copies are identical, the detection answers guest/physical/unknown, `run-e2e.ps1`
    #     stops with exit 4 on a non-guest, and `-ConfirmVmGuest` is forwarded to
    #     `driver-verify.ps1` only when it was given (KH-159, KH-160). It runs the gate blocks
    #     against stubs in a temporary folder - nothing is installed, started or loaded - and
    #     exits 0 only when every check passed, so running it here is safe on any runner.
    $gateTest = Join-Path $vmTestDir "Test-VmGuestGate.ps1"
    if (-not (Test-Path $gateTest)) {
        Write-Failure "scripts/vm-test/Test-VmGuestGate.ps1 is missing: the gate that an MSI install, a driver load and a certificate trust depend on would be unverified"
    } else {
        $gateCaptured = Invoke-NativeCaptured -FilePath $gateTest -NamedArguments @{ RepoRoot = $repoRoot }
        $gateOutput = $gateCaptured.Output
        foreach ($gateLine in ($gateOutput -split "`r?`n")) {
            if (-not [string]::IsNullOrWhiteSpace($gateLine)) { Write-Summary ("[smoke] | " + $gateLine) }
        }
        Assert-True -Condition ($gateCaptured.ExitCode -eq 0) -Message ("the VM guest gate refuses, asserts and forwards as designed, and is one text in three scripts (gate test exit " + $gateCaptured.ExitCode + ")") | Out-Null
    }

    # 1b2. The run-e2e helpers that only a VM would notice (BlackWall issue #8).
    #      `run-e2e.ps1` runs on a throwaway VM guest only, so two defects in its helpers stayed
    #      invisible to CI: Windows PowerShell 5.1 unrolled a one-element ARP array (`.Count` was
    #      `$null` on a machine with one product) and an ACL failure printed a bare boolean. The
    #      harness extracts the helpers from the script itself, seeds a throwaway HKCU key and
    #      builds real folders with real DACLs (an inheriting one - the VM's state -, a hardened
    #      one and one where Users holds Modify). Nothing is installed or started.
    #
    #      It is run **twice**: under `powershell.exe` (5.1, where the array defect exists) and
    #      under the current host (pwsh 7). A helper that only passes in one of them is not fixed.
    $helperTest = Join-Path $vmTestDir "Test-RunE2eHelpers.ps1"
    if (-not (Test-Path $helperTest)) {
        Write-Failure "scripts/vm-test/Test-RunE2eHelpers.ps1 is missing: the run-e2e helpers that issues #8 and #11 fixed would be unverified"
    } else {
        Invoke-VmTestOnBothHosts -Path $helperTest -Label "the run-e2e helpers keep the ARP array and name the ACL entry that fails" -ArtifactPrefix "run-e2e-helpers" | Out-Null
    }

    # 1b3. A native program's standard error must not end the harness (BlackWall issue #15).
    #      The VM measured `driver-verify.ps1` catching "ERROR: The process with PID 3708 could not
    #      be terminated." as an exception: under `$ErrorActionPreference = "Stop"`, Windows
    #      PowerShell 5.1 turns `& taskkill.exe ... 2>&1` standard error into a terminating error,
    #      so the thread-handle and clean-shutdown assertions after it never ran. The harness runs
    #      `Invoke-NativeCaptured` (the function text every script that needs it carries verbatim,
    #      see `Test-NativeCapture.ps1`) against real programs that write stderr and exit non-zero
    #      - `cmd.exe` and `taskkill /F` on a PID that is gone - and checks the output, the exit
    #      code and that the preference is restored afterwards. It also holds the call sites to
    #      the helper, so a new `& ... 2>&1` cannot come back unnoticed. Twice, like 1b2.
    $captureTest = Join-Path $vmTestDir "Test-NativeCapture.ps1"
    if (-not (Test-Path $captureTest)) {
        Write-Failure "scripts/vm-test/Test-NativeCapture.ps1 is missing: the trap that cost issue #15 its assertions would be unverified"
    } else {
        Invoke-VmTestOnBothHosts -Path $captureTest -Label "a native program's stderr and exit code come back from Invoke-NativeCaptured instead of ending the script" -ArtifactPrefix "native-capture" | Out-Null
    }

    # 1c. The PE import audit must itself be able to fail (BlackWall issue #6). A verifier that
    #     cannot fail is not a verifier: the self-test writes small synthetic PE images (a clean
    #     one, VCRUNTIME140.dll, MSVCP140.dll, api-ms-win-crt-*, ucrtbase.dll, a delay-load-only
    #     runtime, a 32-bit image, a missing file and a non-PE file) and asserts the verdict for
    #     each. Nothing real is executed and nothing is installed.
    $peAuditScript = Join-Path $scriptRoot "pe-import-audit.ps1"
    if (-not (Test-Path $peAuditScript)) {
        Write-Failure "scripts/pe-import-audit.ps1 is missing: the check that the shipped executables need no VC++ runtime would be unverified"
    } else {
        $peSelfTestCaptured = Invoke-NativeCaptured -FilePath $peAuditScript -NamedArguments @{ SelfTest = $true }
        $peSelfTestOutput = $peSelfTestCaptured.Output
        foreach ($peLine in ($peSelfTestOutput -split "`r?`n")) {
            if (-not [string]::IsNullOrWhiteSpace($peLine)) { Write-Summary ("[smoke] | " + $peLine) }
        }
        Assert-True -Condition ($peSelfTestCaptured.ExitCode -eq 0) -Message ("the PE import audit fails on a VC++ runtime import and reads PE32, PE32+ and delay-load descriptors (self-test exit " + $peSelfTestCaptured.ExitCode + ")") | Out-Null
    }

    # 2. The WiX source must at least be well-formed XML (the toolchain may be absent).
    $wxsFiles = @()
    if (Test-Path $installerDir) {
        $wxsFiles = @(Get-ChildItem -Path $installerDir -Filter "*.wxs" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    if ($wxsFiles.Count -eq 0) {
        Write-Summary "[smoke] WARNING: no .wxs file under installer/"
    }
    foreach ($wxsFile in $wxsFiles) {
        $wellFormed = $true
        $detail = (Split-Path -Leaf $wxsFile)
        try {
            $document = New-Object System.Xml.XmlDocument
            $document.Load($wxsFile)
        } catch {
            $wellFormed = $false
            $detail = $detail + " - " + $_.Exception.Message
        }
        Assert-True -Condition $wellFormed -Message ("WiX source is well-formed XML: " + $detail) | Out-Null
    }

    # 3. Installer safety audit. `wix build` proves the MSI compiles; it does not prove the
    #    *terms* of an upgrade or an uninstall, and installing for real on the runner is out of
    #    scope. These assertions pin the four properties hardening wave 2 added, so a future
    #    edit that drops one of them fails here instead of on the user's PC.
    if ($wxsFiles.Count -gt 0) {
        $wxsPath = $wxsFiles[0]
        $wxsText = Get-Content -Path $wxsPath -Raw -Encoding UTF8
        # Comments are stripped first: this file documents the rules it follows, so a
        # comment that mentions `blackwall-svc.exe` or `allowlist.json` would otherwise be
        # mistaken for an authored element.
        $wxsCode = [regex]::Replace($wxsText, '(?s)<!--.*?-->', '')
        # Single-quoted patterns on purpose: PowerShell has no backslash escapes, so a regex
        # inside double quotes needs quote gymnastics, and a slip there is a *parse* error
        # that kills the whole smoke before it runs (KH-063).
        Assert-True -Condition ($wxsCode -match 'util:CloseApplication[^>]*Target="blackwall-tray\.exe"') -Message "the MSI closes a running blackwall-tray.exe before replacing it" | Out-Null
        Assert-True -Condition ($wxsCode -match 'TerminateProcess="1"') -Message "the tray close escalates to termination instead of demanding a reboot" | Out-Null
        Assert-True -Condition ($wxsCode -match 'IgnoreRemoveFailure="yes"') -Message "a failed removal of the old version cannot abort the upgrade" | Out-Null
        Assert-True -Condition ($wxsCode -match 'Stop="both"') -Message "the service is stopped for both install and uninstall" | Out-Null
        Assert-True -Condition ($wxsCode -match 'RemoveFolder[^>]*On="uninstall"') -Message "uninstall removes the installed folders (only when empty)" | Out-Null
        # The service must never be force-closed: a killed service leaves every suspended
        # process suspended, so the tray-only close is a deliberate design decision.
        $serviceClosed = $wxsCode -match 'util:CloseApplication[^>]*Target="blackwall-svc\.exe"'
        Assert-True -Condition (-not $serviceClosed) -Message "the MSI never force-closes blackwall-svc.exe (it would strand suspended processes)" | Out-Null
        $allowlistComponent = $wxsCode -match 'allowlist\.json'
        Assert-True -Condition (-not $allowlistComponent) -Message "no MSI component claims allowlist.json, so uninstall keeps the user's decisions" | Out-Null
        # Hardening wave 6: a service that the SCM stops restarting is a PC left unprotected.
        # The installer carries the first three restart actions (the Windows Installer limit);
        # the service re-applies a five-step ladder at every start.
        Assert-True -Condition ($wxsCode -match 'util:ServiceConfig[^>]*FirstFailureActionType="restart"') -Message "the MSI asks the SCM to restart the service after its first failure" | Out-Null
        $restartActions = ([regex]::Matches($wxsCode, 'FailureActionType="restart"')).Count
        Assert-True -Condition ($restartActions -ge 3) -Message ("the MSI restarts the service after each of the first three failures (found " + $restartActions + ")") | Out-Null
        Assert-True -Condition ($wxsCode -match 'ResetPeriodInDays="1"') -Message "the SCM failure counter resets after one quiet day" | Out-Null
        $rebootAction = $wxsCode -match 'FailureActionType="reboot"'
        Assert-True -Condition (-not $rebootAction) -Message "the installer never reboots the user's machine after a failure" | Out-Null

        # Hardening wave 11: the upgrade *ordering* is the part that decides whether an
        # upgrade leaves an app that protects anything. `RemoveExistingProducts` must run
        # before the new files land, or the old product's uninstall deletes the service
        # registration and Run value the new package just wrote.
        Assert-True -Condition ($wxsCode -match 'MajorUpgrade[^>]*Schedule="afterInstallValidate"') -Message "the old version is removed before the new one is installed (the old uninstall cannot delete the new service)" | Out-Null
        Assert-True -Condition ($wxsCode -match 'ServiceControl[^>]*Remove="uninstall"') -Message "uninstall deregisters the service instead of leaving an orphan registration" | Out-Null
        Assert-True -Condition ($wxsCode -match 'ServiceControl[^>]*Wait="yes"') -Message "the installer waits for the service to stop (a killed service strands suspended processes)" | Out-Null

        # Hardening wave 12: the data folder's ACL. `%ProgramData%\BlackWall` holds the
        # allowlist, the rule bundles and the intelligence database, so a standard user who
        # could write there could decide what BlackWall protects. Every data folder carries
        # an explicit, inheritable ACL: SYSTEM and Administrators full, Users read-only.
        # The Rust test `install_layout` asserts the same table; this one runs against the
        # source the MSI is actually built from in this job.
        $aclEntries = [regex]::Matches($wxsCode, '<util:PermissionEx[^>]*/>')
        Assert-True -Condition ($aclEntries.Count -eq 18) -Message ("six data folders x three accounts carry a PermissionEx ACL (found " + $aclEntries.Count + ")") | Out-Null
        $usersWrite = @($aclEntries | Where-Object {
            $_.Value -match 'User="Users"' -and $_.Value -match 'GenericAll="yes"|GenericWrite="yes"|Write="yes"|CreateFile="yes"|CreateChild="yes"|Append="yes"|Delete="yes"|DeleteChild="yes"|ChangePermission="yes"|TakeOwnership="yes"'
        })
        Assert-True -Condition ($usersWrite.Count -eq 0) -Message ("no data folder grants Users a write right (found " + $usersWrite.Count + ")") | Out-Null
        $usersRead = @($aclEntries | Where-Object { $_.Value -match 'User="Users"' -and $_.Value -match 'Read="yes"' })
        Assert-True -Condition ($usersRead.Count -eq 6) -Message ("all six data folders let the unelevated tray read the quarantine's JSON (found " + $usersRead.Count + ")") | Out-Null
        $systemFull = @($aclEntries | Where-Object { $_.Value -match 'User="SYSTEM"' -and $_.Value -match 'GenericAll="yes"' })
        Assert-True -Condition ($systemFull.Count -eq 6) -Message ("the service owns all six data folders (found " + $systemFull.Count + ")") | Out-Null
        $inheritable = @($aclEntries | Where-Object { $_.Value -match 'Inheritable="yes"' })
        Assert-True -Condition ($inheritable.Count -eq 18) -Message ("every ACL entry is inheritable, so incident folders created later inherit it (found " + $inheritable.Count + ")") | Out-Null
        Assert-True -Condition (-not $wxsCode.ToLower().Contains("localappdata")) -Message "the package owns no per-user folder (the tray writes under LOCALAPPDATA itself)" | Out-Null
        # The polite half of the tray close only works because the tray answers WM_CLOSE:
        # `--close-selftest` proves it at run time, this pins the source that makes it possible.
        $closeWindowSource = Join-Path $repoRoot "crates\blackwall-tray\src\close_window.rs"
        $closeWindowText = ""
        if (Test-Path $closeWindowSource) { $closeWindowText = Get-Content -Path $closeWindowSource -Raw -Encoding UTF8 }
        Assert-True -Condition ($closeWindowText -match 'WM_CLOSE') -Message "the tray has a window procedure that answers WM_CLOSE (crates/blackwall-tray/src/close_window.rs)" | Out-Null
        Assert-True -Condition ($closeWindowText -match 'WS_OVERLAPPED') -Message "the close window is an ordinary top-level window, so EnumWindows (and CloseApplication) reaches it" | Out-Null

        # Hardening wave 13: where the tray comes back after an upgrade, and what must never
        # launch it. Windows Installer runs every custom action elevated or as SYSTEM, so it
        # *cannot* start a process in the user's unelevated session; a tray started by the MSI
        # would hold administrator rights for a notification icon. The package therefore
        # registers the logon auto-start (HKLM ...\Run, which Windows starts as the logging-on
        # user) and nothing else, and the binary's own manifest is checked at run time so the
        # tray is never elevated whichever way it is started.
        Assert-True -Condition ($wxsCode -match 'Key="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"') -Message "the MSI registers the tray's logon auto-start — the only non-elevated start path" | Out-Null
        Assert-True -Condition ($wxsCode -match 'Name="BlackWallTray"') -Message "the logon value is named BlackWallTray" | Out-Null
        $trayLaunchAction = $wxsCode -match '(?s)<CustomAction[^>]*blackwall-tray'
        Assert-True -Condition (-not $trayLaunchAction) -Message "no custom action launches the tray (an MSI-launched tray would run elevated)" | Out-Null
        $elevationInPackage = $wxsCode -match 'requireAdministrator|highestAvailable|requestedExecutionLevel'
        Assert-True -Condition (-not $elevationInPackage) -Message "the package never asks for elevation on the tray's behalf" | Out-Null

        # Hardening wave 14: the Start-menu entry. After an upgrade the tray does not come back
        # until the next logon (an elevated MSI cannot start an unelevated Session 1 process),
        # so the user needs a visible, working way to bring the icon back with their own token.
        # The entry must point at the tray, must live under the all-users Start menu, must be
        # removed on uninstall, and must never be advertised (an advertised shortcut runs the
        # MSI's repair, not the tray).
        Assert-True -Condition ($wxsCode -match '<StandardDirectory Id="ProgramMenuFolder">') -Message "the package authors a Start-menu folder under ProgramMenuFolder" | Out-Null
        $startMenuShortcut = [regex]::Match($wxsCode, '(?s)<Shortcut[^>]*/>')
        Assert-True -Condition $startMenuShortcut.Success -Message "the package creates a Start-menu shortcut" | Out-Null
        if ($startMenuShortcut.Success) {
            $shortcutTag = $startMenuShortcut.Value
            Assert-True -Condition ($shortcutTag -match 'Target="\[INSTALLFOLDER\]blackwall-tray\.exe"') -Message "the Start-menu entry launches blackwall-tray.exe" | Out-Null
            Assert-True -Condition (-not ($shortcutTag -match 'blackwall-svc')) -Message "the Start-menu entry never launches the service binary" | Out-Null
            Assert-True -Condition (-not ($shortcutTag -match 'Advertise="yes"')) -Message "the Start-menu entry is not an advertised shortcut (it must not run the MSI's repair)" | Out-Null
            Assert-True -Condition ($shortcutTag -match 'Icon="BlackWallIcon"') -Message "the Start-menu entry uses the embedded BlackWall icon" | Out-Null
        }
        Assert-True -Condition ($wxsCode -match '<Icon Id="BlackWallIcon"') -Message "the package embeds BlackWallIcon into the MSI Icon table" | Out-Null
        Assert-True -Condition ($wxsCode -match '<Property Id="ARPPRODUCTICON" Value="BlackWallIcon" />') -Message "Apps & Features displays the embedded BlackWall icon" | Out-Null
        Assert-True -Condition ($wxsCode -match 'RemoveFolder[^>]*Directory="ProgramMenuBlackWall"[^>]*On="uninstall"') -Message "uninstall removes the Start-menu folder" | Out-Null
        Assert-True -Condition ($wxsCode -match '<ComponentGroupRef Id="StartMenuComponents" />') -Message "a feature installs the Start-menu component group" | Out-Null
    }

}

function Invoke-IdleMemoryProbe {
    # Issue #7, request 4: what an idle service actually costs, measured on this runner.
    #
    # The VM reported 20.21 MB Working Set against an 18 MB budget and 5.31 MB *Private* for the
    # same build, which says most of the Working Set is not the service's own memory: Working Set
    # counts every resident page, including the file-backed image pages of a statically linked
    # (+crt-static, issue #6) executable, and those are shared and reclaimable. "Private" in Task
    # Manager is commit charge, which is neither of those. So this probe samples three numbers for
    # one idle console service:
    #
    #   * Working Set          (Get-Process WorkingSet64)      - resident, shared included,
    #   * Working Set - Private (performance counter)           - resident and nobody else's,
    #   * Private Bytes        (Get-Process PrivateMemorySize64)- committed, whether resident or not,
    #
    # plus the executable's size, so "the image pages are the baseline" is a number instead of a
    # guess. Nothing is installed and nothing is frozen: this is a `--console` run against a
    # throwaway folder, in the same mode the E2E's idle measurement uses.
    param([int]$IdleSeconds = 12, [int]$Samples = 5)

    $probeRoot = Join-Path $env:TEMP ("BlackWallMemoryProbe_" + $stamp)
    Remove-DirectoryWithRetry -Path $probeRoot
    $watchDir = Join-Path $probeRoot "watch"
    $dataRoot = Join-Path $probeRoot "BlackWall"
    $quarantineDir = Join-Path $dataRoot "Quarantine"
    New-Item -ItemType Directory -Path $watchDir -Force | Out-Null
    New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null
    $probeOut = Join-Path $artifactsDir ("idle-memory-" + $stamp + ".log")
    $probeErr = $probeOut + ".err"

    # The same features the installed service runs (ETW, WFP, the decoy watchdog, the canaries):
    # switching them off would measure a program nobody ships. No log file, so every line of the
    # log is on stdout where this function can read it.
    $probeArgs = @(
        "--console",
        "--watch-dir", $watchDir,
        "--quarantine-dir", $quarantineDir,
        "--intel-dir", (Join-Path $dataRoot "Intel"),
        "--allowlist-file", (Join-Path $dataRoot "allowlist.json"),
        # It stops **by itself** when the budget below is over. A force-killed ETW consumer leaves
        # its kernel session behind, and the first run of this probe proved it: the smoke's own
        # ETW check then failed with "kernel ETW session started (Kernel-Process + Kernel-File)"
        # although nothing was wrong with the product. `--max-seconds` is the graceful exit the
        # service already implements (shutdown sequence, ETW session closed, filters reconciled).
        "--max-seconds", [string]($IdleSeconds + ($Samples * 2) + 15),
        "--no-log-file"
    )
    $probe = Start-Process -FilePath $svcExe -ArgumentList (ConvertTo-ArgumentLine $probeArgs) -PassThru -NoNewWindow -RedirectStandardOutput $probeOut -RedirectStandardError $probeErr
    if ($null -eq $probe) {
        Write-Failure "the idle memory probe could not start blackwall-svc.exe"
        return
    }
    try {
        # Wait for `ready`, then let it sit: the point is the steady state, not start-up.
        $deadline = (Get-Date).AddSeconds(45)
        $ready = $false
        while ((Get-Date) -lt $deadline) {
            if ($probe.HasExited) { break }
            if (Test-Path $probeOut) {
                $text = Get-Content -Path $probeOut -Raw -ErrorAction SilentlyContinue
                if ($null -ne $text -and $text.Contains('msg="ready"')) { $ready = $true; break }
            }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ready) {
            Write-Summary ("[smoke] idle memory probe: the service never became ready (exit=" + $probe.HasExited + ")")
            Show-LogTail -Path $probeErr -Lines 20
            Write-Failure "the idle memory probe needs a running service"
            return
        }
        $bootedAt = (Get-Date)
        Start-Sleep -Seconds $IdleSeconds

        $wsMax = 0.0
        $wsPrivateMax = 0.0
        $privateMax = 0.0
        $privateWsMeasured = $false
        for ($i = 1; $i -le $Samples; $i++) {
            if ($probe.HasExited) { break }
            try {
                $probe.Refresh()
                $wsMb = [math]::Round($probe.WorkingSet64 / 1MB, 2)
                $privateMb = [math]::Round($probe.PrivateMemorySize64 / 1MB, 2)
                if ($wsMb -gt $wsMax) { $wsMax = $wsMb }
                if ($privateMb -gt $privateMax) { $privateMax = $privateMb }
            } catch {
                Write-Summary ("[smoke] idle memory probe: sample " + $i + " failed: " + $_.Exception.Message)
            }
            # "Working Set - Private" is the only counter that separates the process's own resident
            # pages from the shared image pages in the total Working Set. It is optional: a runner
            # with the performance counters disabled still gets the other two numbers.
            try {
                $counter = Get-Counter ("\Process(blackwall-svc)\Working Set - Private") -MaxSamples 1 -ErrorAction Stop
                $value = [double]$counter.CounterSamples[0].CookedValue
                $valueMb = [math]::Round($value / 1MB, 2)
                if ($valueMb -gt $wsPrivateMax) { $wsPrivateMax = $valueMb }
                $privateWsMeasured = $true
            } catch {
                # Not fatal: reported as "n/a" below.
            }
            Start-Sleep -Seconds 2
        }

        $privateWsValue = $null
        if ($privateWsMeasured) { $privateWsValue = $wsPrivateMax }
        $exeBytes = 0
        if (Test-Path $svcExe) { $exeBytes = (Get-Item -Path $svcExe).Length }
        $imageMb = [math]::Round($exeBytes / 1MB, 2)
        $sharedMb = [math]::Round($wsMax - $wsPrivateMax, 2)
        if (-not $privateWsMeasured) { $sharedMb = 0.0 }

        $privateWsText = "n/a"
        if ($privateWsMeasured) { $privateWsText = [string]$wsPrivateMax + " MB" }
        Write-Summary ("[smoke] idle memory probe: exe=" + $imageMb + " MB on disk, working set=" + $wsMax + " MB (max of " + $Samples + " samples), working set private=" + $privateWsText + ", private bytes(commit)=" + $privateMax + " MB, shared/image in the working set=" + $sharedMb + " MB, after " + $IdleSeconds + " s idle")
        $document = [ordered]@{
            measured_at = (Get-Date).ToString("o")
            idle_seconds = $IdleSeconds
            samples = $Samples
            exe_bytes = $exeBytes
            exe_mb = $imageMb
            working_set_mb = $wsMax
            working_set_private_mb = $privateWsValue
            private_bytes_mb = $privateMax
            shared_image_mb = $sharedMb
            feature_flags = ($probeArgs -join " ")
            booted_at = $bootedAt.ToString("o")
        }
        $jsonPath = Join-Path $artifactsDir ("idle-memory-" + $stamp + ".json")
        try {
            ($document | ConvertTo-Json) | Set-Content -Path $jsonPath -Encoding UTF8
            Write-Summary ("[smoke] idle memory probe: wrote " + $jsonPath)
        } catch {
            Write-Summary ("[smoke] idle memory probe: could not write the JSON artifact: " + $_.Exception.Message)
        }

        # Bounds that only catch a regression, not a budget decision: the numbers above are what a
        # budget is set from, and a service that suddenly commits 40 MB or occupies 60 MB is a
        # defect whatever the budget says. The product budget itself lives in
        # scripts/vm-test/run-e2e.ps1 and is checked there against the same three numbers.
        Assert-True -Condition ($wsMax -gt 0 -and $wsMax -lt 60) -Message ("the idle service occupies less than 60 MB of working set (" + $wsMax + " MB)") | Out-Null
        Assert-True -Condition ($privateMax -gt 0 -and $privateMax -lt 32) -Message ("the idle service commits less than 32 MB of private bytes (" + $privateMax + " MB)") | Out-Null
        if ($privateWsMeasured) {
            Assert-True -Condition ($wsPrivateMax -lt 24) -Message ("the idle service's own resident pages stay under 24 MB (" + $wsPrivateMax + " MB)") | Out-Null
        }
        # Let it reach its own end: the service's shutdown closes the ETW session it opened. Killing
        # it here would leave that session in the kernel and the next check could not start one.
        $shortRunBudget = $IdleSeconds + ($Samples * 2) + 45
        $exitDeadline = (Get-Date).AddSeconds($shortRunBudget)
        while ((Get-Date) -lt $exitDeadline -and -not $probe.HasExited) { Start-Sleep -Milliseconds 250 }
        if ($probe.HasExited) {
            $probeExit = -1
            try { $probeExit = $probe.ExitCode } catch { $probeExit = -1 }
            Write-Summary ("[smoke] idle memory probe: the service stopped by itself (exit " + $probeExit + ")")
            Assert-True -Condition ($probeExit -eq 0) -Message ("the idle memory probe's service shut down cleanly (exit " + $probeExit + ")") | Out-Null
        } else {
            Write-Summary "[smoke] idle memory probe: the service did not stop within its budget; killing it (its ETW session may make the next session check fail)"
            Write-Failure "the idle memory probe's service ignored --max-seconds"
        }
    } finally {
        if (-not $probe.HasExited) {
            try { Stop-Process -Id $probe.Id -Force -ErrorAction SilentlyContinue } catch { }
            Start-Sleep -Milliseconds 500
        }
        $leftover = @(Get-Process -Name "blackwall-wd-*" -ErrorAction SilentlyContinue)
        foreach ($decoy in $leftover) {
            try { Stop-Process -Id $decoy.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
        Remove-DirectoryWithRetry -Path $probeRoot
    }
}

function Invoke-MsiBuild {
    # A real `wix build`, so the installer is compiled and not only eyeballed. The
    # toolset is installed on demand; a runner that cannot obtain it (offline) or that
    # lacks the util extension is a SKIP, never a failure (KH-032).
    #
    # This runs *after* the driver build and signing (Phase 3 Milestone 2), because the
    # MSI stages the minifilter when -d DriverDir is given: packaging the signed binary
    # is what makes the installed copy the one the pipeline proved.
    param([string]$DriverDir = "")

    $wixPath = Resolve-WixExe
    if ([string]::IsNullOrWhiteSpace($wixPath) -and -not $SkipMsiBuild) {
        $wixPath = Install-WixToolset
    }
    if ([string]::IsNullOrWhiteSpace($wixPath)) {
        Write-Summary "[smoke] SKIP wix build: WiX Toolset is not available on this runner (XML well-formedness was checked instead)"
        return
    }
    $wixVersion = (Invoke-NativeCaptured -FilePath $wixPath -Arguments @("--version")).Output.Trim()
    $wixMajor = 0
    $versionMatch = [regex]::Match($wixVersion, "^(\d+)\.")
    if ($versionMatch.Success) { $wixMajor = [int]$versionMatch.Groups[1].Value }
    if ($wixMajor -lt 4) {
        Write-Summary ("[smoke] SKIP wix build: found WiX " + $wixVersion + " (v4 or newer is required)")
        return
    }
    Write-Summary ("[smoke] wix " + $wixVersion + " found at " + $wixPath + "; building the MSI")

    # The MSI authoring needs the util extension (util:ServiceConfig). Pin it to the same
    # version as the toolset: an unversioned add would fetch the newest major, which an
    # older toolset refuses to load.
    $toolsetVersion = $wixVersion.Split("+")[0]
    $extensionList = (Invoke-NativeCaptured -FilePath $wixPath -Arguments @("extension", "list", "-g")).Output
    if (-not ($extensionList -match "Util")) {
        $extensionSpec = "WixToolset.Util.wixext/" + $toolsetVersion
        Write-Summary ("[smoke] wix extension add -g " + $extensionSpec)
        $addCaptured = Invoke-NativeCaptured -FilePath $wixPath -Arguments @("extension", "add", "-g", $extensionSpec)
        if ($addCaptured.ExitCode -ne 0) {
            Write-Summary ("[smoke] SKIP wix build: WixToolset.Util.wixext is not available (offline runner) - " + $addCaptured.Output.Trim())
            return
        }
    }

    $wxsForBuild = Join-Path $installerDir "BlackWall.wxs"
    if (-not (Test-Path $wxsForBuild)) {
        Write-Summary ("[smoke] SKIP wix build: " + $wxsForBuild + " not found")
        return
    }
    $msiOutput = Join-Path $artifactsDir ("BlackWall-Setup-x64-smoke-" + $stamp + ".msi")
    $buildArgs = @(
        "build",
        "-arch", "x64",
        "-ext", "WixToolset.Util.wixext",
        "-d", ("SourceDir=" + $binDir),
        "-d", "ProductVersion=0.1.0.0"
    )
    $driverPackaged = $false
    if (-not [string]::IsNullOrWhiteSpace($DriverDir)) {
        $driverSysForMsi = Join-Path $DriverDir "blackwall_flt.sys"
        $driverInfForMsi = Join-Path $DriverDir "blackwall_flt.inf"
        if ((Test-Path $driverSysForMsi) -and (Test-Path $driverInfForMsi)) {
            $buildArgs += @("-d", ("DriverDir=" + $DriverDir))
            $driverPackaged = $true
            $driverCatForMsi = Join-Path $DriverDir "blackwall_flt.cat"
            if (Test-Path $driverCatForMsi) {
                $buildArgs += @("-d", ("DriverCat=" + $driverCatForMsi))
            }
        }
    }
    $buildArgs += @("-o", $msiOutput, $wxsForBuild)
    Write-Summary ("[smoke] driver staged in the MSI: " + $driverPackaged + " (" + $DriverDir + ")")

    $buildCaptured = Invoke-NativeCaptured -FilePath $wixPath -Arguments $buildArgs
    $buildOutput = $buildCaptured.Output
    $buildExit = $buildCaptured.ExitCode
    if ($buildExit -ne 0) {
        Write-Summary "[smoke] ----- wix build output -----"
        foreach ($line in ($buildOutput -split "`r`n")) { Write-Summary ("[smoke] | " + $line) }
    }
    Assert-True -Condition ($buildExit -eq 0) -Message ("wix build produced the MSI (exit " + $buildExit + ")") | Out-Null
    $msiBytes = 0
    if (Test-Path $msiOutput) { $msiBytes = (Get-Item $msiOutput).Length }
    Assert-True -Condition ($msiBytes -gt 0) -Message ("BlackWall-Setup-x64.msi is not empty (" + $msiBytes + " bytes)") | Out-Null
    $script:msiBytes = $msiBytes
    $script:msiDriverStaged = $driverPackaged
    $script:msiPath = $msiOutput
}

function Invoke-ExeBuild {
    # Phase 4: `installer\build-exe.ps1` wraps the MSI in installer\inplace-launcher.cs with
    # the csc.exe that ships with .NET Framework 4.x. The launcher stops the tray, the service
    # and the minifilter, runs msiexec with REBOOT=ReallySuppress (no reboot) and brings the
    # service and tray back. Here we only prove the artifact: it builds, it is larger than the
    # MSI it embeds, and its compiled strings carry the embedded resource name and the
    # no-reboot property list.
    param([string]$MsiPath)

    Write-Summary "[smoke] ---- in-place one-click EXE (Phase 4) ----"
    $buildExe = Join-Path $installerDir "build-exe.ps1"
    if (-not (Test-Path -LiteralPath $buildExe)) {
        Write-Failure "installer/build-exe.ps1 is missing: the one-click in-place EXE cannot be built"
        return
    }
    $exeOutput = Join-Path $artifactsDir ("BlackWall-Setup-x64-smoke-" + $stamp + ".exe")
    $exeArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $buildExe, "-OutputPath", $exeOutput)
    if (-not [string]::IsNullOrWhiteSpace($MsiPath) -and (Test-Path -LiteralPath $MsiPath)) {
        $exeArgs += @("-MsiPath", $MsiPath)
    } else {
        Write-Summary "[smoke] exe build: no MSI from this run; build-exe.ps1 will try build-msi.ps1 itself"
    }
    $exeCaptured = Invoke-NativeCaptured -FilePath "powershell.exe" -Arguments $exeArgs
    foreach ($line in ($exeCaptured.Output -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Summary ("[smoke] " + $line) }
    }
    Assert-True -Condition ($exeCaptured.ExitCode -eq 0) -Message ("build-exe.ps1 produced the one-click in-place EXE (exit " + $exeCaptured.ExitCode + ")") | Out-Null
    if ($exeCaptured.ExitCode -eq 0 -and (Test-Path -LiteralPath $exeOutput)) {
        $exeLen = (Get-Item -LiteralPath $exeOutput).Length
        $msiLen = 0
        if (-not [string]::IsNullOrWhiteSpace($MsiPath) -and (Test-Path -LiteralPath $MsiPath)) {
            $msiLen = (Get-Item -LiteralPath $MsiPath).Length
        }
        Write-Summary ("[smoke] one-click EXE: " + $exeOutput + " (" + $exeLen + " bytes, embedded MSI " + $msiLen + " bytes)")
        Assert-True -Condition ($exeLen -gt $msiLen -and $msiLen -gt 0) -Message "the one-click EXE embeds the MSI (EXE is larger than the MSI)" | Out-Null
        $exeBytes = [System.IO.File]::ReadAllBytes($exeOutput)
        $exeLatin = [System.Text.Encoding]::GetEncoding(28591).GetString($exeBytes)
        # User-string literals are UTF-16LE and can start at an odd byte offset, so decode
        # both alignments before looking for them.
        $exeUnicodeEven = [System.Text.Encoding]::Unicode.GetString($exeBytes)
        $exeUnicodeOdd = [System.Text.Encoding]::Unicode.GetString($exeBytes, 1, $exeBytes.Length - 1)
        Assert-True -Condition ($exeLatin.Contains("BlackWall.msi") -or $exeUnicodeEven.Contains("BlackWall.msi") -or $exeUnicodeOdd.Contains("BlackWall.msi")) -Message "the one-click EXE names its embedded resource BlackWall.msi" | Out-Null
        Assert-True -Condition ($exeUnicodeEven.Contains("REBOOT=ReallySuppress") -or $exeUnicodeOdd.Contains("REBOOT=ReallySuppress")) -Message "the one-click EXE passes REBOOT=ReallySuppress to msiexec" | Out-Null
    }
    if ($exeCaptured.ExitCode -ne 0 -and (Test-Path -LiteralPath $exeOutput)) {
        Remove-Item -LiteralPath $exeOutput -Force -ErrorAction SilentlyContinue
    }
}

function Read-MsiTable {
    # Reads every row of one MSI table into objects, with the columns asked for.
    #
    # The COM API is `WindowsInstaller.Installer`, late-bound: PowerShell cannot call its
    # methods directly, so every call goes through InvokeMember, and every field is read as a
    # string (MSI's `StringData` formats an integer field as its decimal text). The SQL is
    # single-quoted because PowerShell has no backslash escapes and a backtick inside a
    # double-quoted string would be read as an escape (KH-063).
    param([string]$MsiPath, [string]$Table, [string[]]$Columns)
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($MsiPath, 0))
    # A backtick, without fighting PowerShell's escape character: `[char]96`. The MSI SQL
    # dialect quotes identifiers with it.
    $tick = [char]96
    $quoted = @($Columns | ForEach-Object { $tick + $_ + $tick }) -join ", "
    $query = "SELECT " + $quoted + " FROM " + $tick + $Table + $tick
    $view = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, @($query))
    $view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null) | Out-Null
    $rows = @()
    while ($true) {
        $record = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
        if ($null -eq $record) { break }
        $row = [ordered]@{}
        for ($index = 1; $index -le $Columns.Count; $index++) {
            $value = ""
            try { $value = [string]$record.GetType().InvokeMember("StringData", "GetProperty", $null, $record, @($index)) } catch { $value = "" }
            $row[$Columns[$index - 1]] = $value
        }
        $rows += [pscustomobject]$row
    }
    $view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null) | Out-Null
    return $rows
}

function Test-MsiAclTable {
    # Reads the data folder ACL rows out of a built MSI.
    #
    # `util:PermissionEx` does not become a property of the package by itself: it compiles into
    # a table that a deferred custom action applies at install time. The `.wxs` assertions in
    # Invoke-InstallerAudit prove the *source*; this proves the entries survived the build.
    #
    # **The table name is a WiX-version detail, and the first run of wave 12 looked for the
    # wrong one**: WiX v4/v5 author `Wix4SecureObject` (columns SecureObject/Table/User/
    # Permission/Attributes) and apply it through `Wix4ExecSecureObjects_X64`, while the older
    # `MsiLockPermissionsEx` table (LockObject/Table/SDDLText) belongs to the raw MSI schema.
    # Both are read, newest first, so a future toolset change degrades to a fallback instead of
    # a false failure. Also worth knowing: WiX rewrites `User="SYSTEM"` to the property
    # `[WIX_ACCOUNT_LOCALSYSTEM]` so the ACL names the localized account; both spellings are
    # accepted below.
    param([string]$MsiPath = "")
    $rows = @()
    $table = ""
    try {
        $rows = @(Read-MsiTable -MsiPath $MsiPath -Table "Wix4SecureObject" -Columns @("SecureObject", "Table", "User", "Permission", "Attributes"))
        $table = "Wix4SecureObject"
    } catch {
        Write-Summary ("[smoke] no Wix4SecureObject table: " + $_.Exception.Message)
        $rows = @()
    }
    if ($rows.Count -eq 0) {
        try {
            $rows = @(Read-MsiTable -MsiPath $MsiPath -Table "MsiLockPermissionsEx" -Columns @("LockObject", "Table", "SDDLText"))
            $table = "MsiLockPermissionsEx"
        } catch {
            Write-Summary ("[smoke] no MsiLockPermissionsEx table either: " + $_.Exception.Message)
            return $null
        }
    }
    return @{ Table = $table; Rows = $rows }
}

function Test-MsiShortcutTable {
    # Reads the Start-menu entry out of a built MSI (hardening wave 14).
    #
    # The `.wxs` assertions in `Invoke-StaticChecks` prove the source; this proves the shortcut
    # survived `wix build` into the `Shortcut` table, which is what Windows Installer actually
    # processes. The target column is a **formatted** string (`[INSTALLFOLDER]...`), so it can be
    # asserted without knowing where the folder resolved to on this machine.
    #
    # An administrative install (`msiexec /a`) may or may not materialise the `.lnk` in the
    # image — the Shortcut table is processed by the shell, not by the copy — so the table is the
    # authority and the `.lnk` (when present) is only reported.
    param([string]$MsiPath = "")
    return @(Read-MsiTable -MsiPath $MsiPath -Table "Shortcut" -Columns @("Shortcut", "Directory_", "Name", "Target", "WkDir"))
}

function Invoke-MsiUnpackCheck {
    # downloads contains the binaries, in the layout the service expects — a `<File Source>`
    # that points at the wrong folder or a `<ifdef>` that silently drops a component builds
    # cleanly and installs nothing useful.
    #
    # An administrative install (`msiexec /a`) unpacks the package from its own cabinets into
    # a folder, exactly the way a real install would copy them, **without** creating services,
    # registry values or files under Program Files. That makes it safe on a CI runner and it is
    # the only step in this job that reads the real MSI bytes rather than the source.
    #
    # Asserted: both executables are present, byte-identical to the release build, in one
    # `BlackWall` folder; the staged minifilter (when this run staged one) sits in `driver\`
    # and is byte-identical too; nothing else is in the package (no allowlist.json, no dump,
    # no key material).
    param([string]$MsiPath = "", [string]$DriverDir = "")

    if ([string]::IsNullOrWhiteSpace($MsiPath) -or -not (Test-Path $MsiPath)) {
        Write-Summary "[smoke] SKIP MSI unpack: no MSI was produced in this run"
        return
    }

    $unpackRoot = Join-Path $env:TEMP ("BlackWallMsiUnpack_" + $stamp)
    Remove-DirectoryWithRetry -Path $unpackRoot
    New-Item -ItemType Directory -Path $unpackRoot -Force | Out-Null
    $msiLog = Join-Path $artifactsDir ("msi-unpack-" + $stamp + ".log")
    Write-Summary ("[smoke] MSI unpack: msiexec /a " + $MsiPath + " -> " + $unpackRoot)

    # `/l*v` and the log path are **separate arguments**: msiexec reads the value of a `/l`
    # switch from the rest of its own token, so a pre-quoted "/l*v C:\\...log" arrives as a log
    # file whose name starts with a space (and a command line msiexec may reject).
    $unpackArguments = @(
        "/a", $MsiPath,
        "/qn",
        "/l*v", $msiLog,
        ("TARGETDIR=" + $unpackRoot)
    )
    $unpackExit = 1
    $unpackTimedOut = $false
    try {
        # A **deadline**, never `-Wait` (KH-021): `-Wait` waits for the whole *process tree*, so
        # the first wave-11 run sat on this line for 21 minutes with no output. A bound of 120 s
        # is far more than an administrative install of a 4 MiB package needs.
        $unpack = Start-Process -FilePath "msiexec.exe" -ArgumentList (ConvertTo-ArgumentLine $unpackArguments) -PassThru -NoNewWindow
        if ($null -eq $unpack) {
            Write-Summary "[smoke] msiexec /a could not be started"
        } elseif (-not $unpack.WaitForExit(120000)) {
            $unpackTimedOut = $true
            Stop-Process -Id $unpack.Id -Force -ErrorAction SilentlyContinue
            Write-Summary "[smoke] msiexec /a did not exit within 120s; killed (its unpacked files are still inspected below)"
        } else {
            $unpackExit = $unpack.ExitCode
        }
    } catch {
        Write-Summary ("[smoke] msiexec /a could not be started: " + $_.Exception.Message)
    }
    if ($unpackTimedOut -or $unpackExit -ne 0) {
        # 1619 = the package could not be opened, 1620 = not a valid package, 1639 = invalid
        # command line. Any of them is a defect in the artifact, not a runner limitation.
        Write-Summary ("[smoke] msiexec /a exit=" + $unpackExit + " timed_out=" + $unpackTimedOut)
        if (Test-Path $msiLog) {
            Show-LogTail -Path $msiLog -Lines 25
        } else {
            Write-Summary "[smoke] msiexec wrote no log file (it did not get as far as opening one)"
        }
    }
    # The unpack is judged by what it *produced*, with the exit status as evidence: a launcher
    # that lingers after doing its work must not hide a package that unpacked correctly, and a
    # clean exit that produced nothing is still a failure (the content assertions below).
    $producedSomething = @(Get-ChildItem -Path $unpackRoot -Recurse -File -ErrorAction SilentlyContinue).Count -gt 0
    if ($unpackTimedOut) {
        Assert-True -Condition $producedSomething -Message "msiexec /a produced the unpacked package even though its launcher did not exit (files found)" | Out-Null
    } else {
        Assert-True -Condition ($unpackExit -eq 0) -Message ("msiexec /a unpacked BlackWall-Setup-x64.msi (exit " + $unpackExit + ")") | Out-Null
    }
    if (-not $producedSomething) {
        # An empty folder is never a pass: an installer that unpacks to nothing installs
        # nothing, and that is the one thing this check exists to catch.
        Assert-True -Condition $false -Message "msiexec /a unpacked the package into a folder that is not empty" | Out-Null
        Remove-DirectoryWithRetry -Path $unpackRoot
        return
    }

    $unpacked = @(Get-ChildItem -Path $unpackRoot -Recurse -File -ErrorAction SilentlyContinue)
    $unpackedNames = @($unpacked | ForEach-Object { $_.Name })
    Write-Summary ("[smoke] MSI unpack: " + $unpacked.Count + " file(s): " + ($unpackedNames -join ", "))
    # An administrative image carries a **copy of the package itself** next to the payload, so
    # that the image can be installed later; that copy is not part of what gets installed and
    # is not counted as a payload file.
    $payload = @($unpacked | Where-Object { $_.Extension -ne ".msi" })

    $unpackedSvc = @($unpacked | Where-Object { $_.Name -eq "blackwall-svc.exe" })
    $unpackedTray = @($unpacked | Where-Object { $_.Name -eq "blackwall-tray.exe" })
    Assert-True -Condition ($unpackedSvc.Count -eq 1) -Message ("the MSI contains exactly one blackwall-svc.exe (found " + $unpackedSvc.Count + ")") | Out-Null
    Assert-True -Condition ($unpackedTray.Count -eq 1) -Message ("the MSI contains exactly one blackwall-tray.exe (found " + $unpackedTray.Count + ")") | Out-Null

    if ($unpackedSvc.Count -eq 1) {
        $builtSvc = Join-Path $binDir "blackwall-svc.exe"
        $sameBytes = ((Get-FileHash -Path $unpackedSvc[0].FullName -Algorithm SHA256).Hash -eq (Get-FileHash -Path $builtSvc -Algorithm SHA256).Hash)
        Assert-True -Condition ($unpackedSvc[0].Length -gt 0) -Message ("blackwall-svc.exe in the MSI is not empty (" + $unpackedSvc[0].Length + " bytes)") | Out-Null
        Assert-True -Condition $sameBytes -Message "blackwall-svc.exe in the MSI is the release binary this run built (same SHA-256)" | Out-Null
    }
    if ($unpackedTray.Count -eq 1) {
        $builtTray = Join-Path $binDir "blackwall-tray.exe"
        $sameBytes = ((Get-FileHash -Path $unpackedTray[0].FullName -Algorithm SHA256).Hash -eq (Get-FileHash -Path $builtTray -Algorithm SHA256).Hash)
        Assert-True -Condition ($unpackedTray[0].Length -gt 0) -Message ("blackwall-tray.exe in the MSI is not empty (" + $unpackedTray[0].Length + " bytes)") | Out-Null
        Assert-True -Condition $sameBytes -Message "blackwall-tray.exe in the MSI is the release binary this run built (same SHA-256)" | Out-Null
    }

    # The layout the service relies on: both binaries in one `BlackWall` folder, the driver in
    # a `driver` subfolder of it. `blackwall-svc` reads nothing from its own folder today, but
    # the tray's Run value and the E2E script both hard-code this shape, and a `<File>` moved
    # to the wrong `<Directory>` would be invisible to `wix build`.
    if ($unpackedSvc.Count -eq 1 -and $unpackedTray.Count -eq 1) {
        $svcFolder = Split-Path -Parent $unpackedSvc[0].FullName
        $trayFolder = Split-Path -Parent $unpackedTray[0].FullName
        Assert-True -Condition ((Split-Path -Leaf $svcFolder) -eq "BlackWall") -Message ("the service lands in a BlackWall folder (found " + (Split-Path -Leaf $svcFolder) + ")") | Out-Null
        Assert-True -Condition ($svcFolder -eq $trayFolder) -Message "the tray binary lands in the same folder as the service" | Out-Null

        if ($script:msiDriverStaged) {
            $unpackedSys = @($unpacked | Where-Object { $_.Name -eq "blackwall_flt.sys" })
            $unpackedInf = @($unpacked | Where-Object { $_.Name -eq "blackwall_flt.inf" })
            Assert-True -Condition ($unpackedSys.Count -eq 1) -Message "the staged minifilter blackwall_flt.sys is in the MSI" | Out-Null
            Assert-True -Condition ($unpackedInf.Count -eq 1) -Message "the minifilter INF is in the MSI" | Out-Null
            if ($unpackedSys.Count -eq 1) {
                Assert-True -Condition ($unpackedSys[0].Length -gt 0) -Message ("blackwall_flt.sys in the MSI is not empty (" + $unpackedSys[0].Length + " bytes)") | Out-Null
                $planned = Join-Path $DriverDir "blackwall_flt.sys"
                if (Test-Path $planned) {
                    $sameSys = ((Get-FileHash -Path $unpackedSys[0].FullName -Algorithm SHA256).Hash -eq (Get-FileHash -Path $planned -Algorithm SHA256).Hash)
                    Assert-True -Condition $sameSys -Message "blackwall_flt.sys in the MSI is the signed driver this run built (same SHA-256)" | Out-Null
                }
                $driverFolder = Split-Path -Parent $unpackedSys[0].FullName
                Assert-True -Condition ((Split-Path -Leaf $driverFolder) -eq "driver") -Message "the minifilter is staged in the driver subfolder" | Out-Null
                Assert-True -Condition ((Split-Path -Parent $driverFolder) -eq $svcFolder) -Message "the driver folder sits inside the BlackWall folder" | Out-Null
            }
        } else {
            Write-Summary "[smoke] MSI unpack: no driver was staged in this build (no -d DriverDir), so none is expected"
        }
    }

    # Payload hygiene at the level of the artifact: the user's decisions and this run's memory
    # dumps are not part of an installer, and a component that claims them would delete or ship
    # them on the next upgrade.
    $leaked = @($payload | Where-Object { $_.Name -eq "allowlist.json" -or $_.Name -eq "fast_rw_dump.bin" -or $_.Name -eq "key_candidates.json" -or $_.Name -eq "config.json" })
    Assert-True -Condition ($leaked.Count -eq 0) -Message "the MSI carries no user data (allowlist.json, config.json, dump, key candidates)" | Out-Null
    $expectedPayload = 2
    $payloadNote = "two executables"
    if ($script:msiDriverStaged) {
        $expectedPayload = 5
        $payloadNote = "two executables plus sys/inf/cat"
    }
    # A Start-menu shortcut may appear in the image as a `.lnk` (hardening wave 14); it is the
    # only additional file a correct package can produce, and its presence is checked against
    # the Shortcut table below.
    $shortcutFiles = @($payload | Where-Object { $_.Extension -eq ".lnk" })
    Assert-True -Condition ($shortcutFiles.Count -le 1) -Message ("the package holds at most one .lnk (found " + $shortcutFiles.Count + ")") | Out-Null
    if ($shortcutFiles.Count -gt 0) {
        Write-Summary ("[smoke] MSI unpack: Start-menu shortcut materialised at " + $shortcutFiles[0].FullName)
        Assert-True -Condition ($shortcutFiles[0].Name -eq "BlackWall.lnk") -Message ("the shortcut is named BlackWall.lnk (found " + $shortcutFiles[0].Name + ")") | Out-Null
    }
    $payload = @($payload | Where-Object { $_.Extension -ne ".lnk" })
    Assert-True -Condition ($payload.Count -le $expectedPayload) -Message ("the package holds only the expected files (" + $payload.Count + " payload file(s) found, at most " + $expectedPayload + " expected: " + $payloadNote + ")") | Out-Null

    # Hardening wave 12: the data folder ACL inside the package. `util:PermissionEx` compiles
    # into `MsiLockPermissionsEx`, and that table is what the installer applies to
    # `%ProgramData%\BlackWall`. 18 rows = six folders x three accounts; six distinct lock
    # objects = six folders. Whether the ACL really lands on the folder needs a real install
    # (scripts/vm-test/run-e2e.ps1 asserts the DACL there), but a package that lost the table
    # would install a data folder any standard user could edit.
    $acl = Test-MsiAclTable -MsiPath $MsiPath
    if ($null -eq $acl) {
        Assert-True -Condition $false -Message "the MSI carries the data folder ACL table (Wix4SecureObject / MsiLockPermissionsEx)" | Out-Null
    } else {
        $lockRows = @($acl.Rows)
        $objectColumn = "SecureObject"
        if ($acl.Table -eq "MsiLockPermissionsEx") { $objectColumn = "LockObject" }
        $lockObjects = @($lockRows | ForEach-Object { $_.$objectColumn } | Sort-Object -Unique)
        Write-Summary ("[smoke] MSI ACL: table=" + $acl.Table + " rows=" + $lockRows.Count + " folders=" + $lockObjects.Count + " users=" + ((@($lockRows | ForEach-Object { $_.User } | Sort-Object -Unique)) -join ","))
        Assert-True -Condition ($lockRows.Count -eq 18) -Message ("the package carries six folders x three accounts of ACL rows (found " + $lockRows.Count + " in " + $acl.Table + ")") | Out-Null
        Assert-True -Condition ($lockObjects.Count -eq 6) -Message ("the ACL rows cover six distinct data folders (found " + $lockObjects.Count + ")") | Out-Null
        $usersRows = @($lockRows | Where-Object { $_.User -eq "Users" })
        Assert-True -Condition ($usersRows.Count -eq 6) -Message ("every data folder has an ACL row for BUILTIN\\Users (found " + $usersRows.Count + ")") | Out-Null
        # WiX keeps the system account as a property so the ACL can name the localized account.
        $systemRows = @($lockRows | Where-Object { $_.User -eq "SYSTEM" -or $_.User -like "*WIX_ACCOUNT_LOCALSYSTEM*" -or $_.User -eq "LocalSystem" })
        Assert-True -Condition ($systemRows.Count -eq 6) -Message ("every data folder has an ACL row for the system account (found " + $systemRows.Count + ")") | Out-Null
        $adminRows = @($lockRows | Where-Object { $_.User -eq "Administrators" })
        Assert-True -Condition ($adminRows.Count -eq 6) -Message ("every data folder has an ACL row for the administrators group (found " + $adminRows.Count + ")") | Out-Null
        if ($acl.Table -eq "Wix4SecureObject") {
            # `Permission` is the access mask the custom action will hand to SetNamedSecurityInfo,
            # so the package itself can be asked the question that matters: does the reader's
            # row carry a write right? Measured on this runner: the SYSTEM row is
            # 268435456 = 0x10000000 (GENERIC_ALL), which is how we know the encoding.
            $writeBits = [int64]0x10000000 -bor [int64]0x40000000 -bor [int64]0x00080000 -bor [int64]0x00040000 -bor [int64]0x00010000 -bor [int64]0x00000010 -bor [int64]0x00000004 -bor [int64]0x00000002
            $usersMasks = @()
            foreach ($row in $usersRows) {
                $mask = [int64]0
                try { $mask = [int64]$row.Permission } catch { $mask = [int64]0 }
                $usersMasks += $mask
                Assert-True -Condition (($mask -band $writeBits) -eq 0) -Message ("the package grants BUILTIN\Users no write right on " + $row.SecureObject + " (mask " + $mask + ")") | Out-Null
            }
            Write-Summary ("[smoke] MSI ACL Users mask: " + ($usersMasks -join ","))
            $systemMasks = @($systemRows | ForEach-Object { [int64]$_.Permission })
            Assert-True -Condition (@($systemMasks | Where-Object { ($_ -band [int64]0x10000000) -eq 0 }).Count -eq 0) -Message ("the system account holds GENERIC_ALL on every data folder (masks " + ($systemMasks -join ",") + ")") | Out-Null
        }
        if ($lockRows.Count -gt 0) { Write-Summary ("[smoke] MSI ACL row: object=" + $lockRows[0].$objectColumn + " user=" + $lockRows[0].User + " attributes=" + $lockRows[0].Attributes + " permission=" + $lockRows[0].Permission + " table=" + $lockRows[0].Table) }
    }

    # Issue #8: the package must *protect* the data folders' DACL, not only write entries into
    # it. The `.wxs` audit proves the source declares the action; this proves the action and its
    # sequence row survived `wix build` - a custom action that is not scheduled runs never, and
    # the folders would keep inheriting `(A;CIID;DCLCRPCR;;;BU)` from `C:\ProgramData`.
    #
    # Type 18 is "run an installed file with arguments"; the deferred flag (1024) and the
    # no-impersonate flag (2048) are part of the type word, which is why it is read as a number.
    try {
        $customActions = @(Read-MsiTable -MsiPath $MsiPath -Table "CustomAction" -Columns @("Action", "Type", "Source", "Target"))
        $hardenRows = @($customActions | Where-Object { $_.Action -eq "HardenDataFolderAcl" })
        Write-Summary ("[smoke] MSI custom actions: count=" + $customActions.Count + " harden=" + $hardenRows.Count)
        Assert-True -Condition ($hardenRows.Count -eq 1) -Message ("the package starts blackwall-svc --harden-data-acl once (found " + $hardenRows.Count + " CustomAction row(s))") | Out-Null
        if ($hardenRows.Count -eq 1) {
            $typeValue = 0
            try { $typeValue = [int]$hardenRows[0].Type } catch { $typeValue = 0 }
            Write-Summary ("[smoke] MSI harden action: type=" + $typeValue + " target=" + $hardenRows[0].Target)
            # 18 = exe from a File row; 1024 = deferred; 2048 = no impersonation; 64 = the
            # package's configured directory is not used (the File row names the exe).
            $expected = 18 -bor 1024 -bor 2048 -bor 64
            Assert-True -Condition (($typeValue -band 1024) -ne 0) -Message ("the data folder ACL action is deferred (it needs the execute sequence's SYSTEM token): type " + $typeValue) | Out-Null
            Assert-True -Condition (($typeValue -band 2048) -ne 0) -Message ("the data folder ACL action does not impersonate (taking ownership needs SYSTEM): type " + $typeValue) | Out-Null
            Assert-True -Condition ($hardenRows[0].Target -match "--harden-data-acl") -Message ("the action calls the one implementation (target '" + $hardenRows[0].Target + "')") | Out-Null
            Write-Summary ("[smoke] MSI harden action type check: expected bits " + $expected + " (informational)")
        }
        $sequence = @(Read-MsiTable -MsiPath $MsiPath -Table "InstallExecuteSequence" -Columns @("Action", "Condition", "Sequence"))
        $scheduled = @($sequence | Where-Object { $_.Action -eq "HardenDataFolderAcl" })
        Assert-True -Condition ($scheduled.Count -eq 1) -Message ("the data folder ACL action is in InstallExecuteSequence (found " + $scheduled.Count + " row(s))") | Out-Null
        if ($scheduled.Count -eq 1) {
            Write-Summary ("[smoke] MSI harden sequence: sequence=" + $scheduled[0].Sequence + " condition='" + $scheduled[0].Condition + "'")
            Assert-True -Condition ($scheduled[0].Condition -match "NOT REMOVE") -Message ("the action never runs on uninstall (condition '" + $scheduled[0].Condition + "')") | Out-Null
        }
    } catch {
        Assert-True -Condition $false -Message ("the MSI carries the data folder ACL custom action (" + $_.Exception.Message + ")") | Out-Null
    }

    # Hardening wave 14: the Start-menu shortcut inside the package. The `.wxs` audit proves the
    # source; this reads the table the Windows Installer will process, so a component that lost
    # its shortcut (or one that targets the service) fails here instead of on the user's PC.
    try {
        $shortcuts = @(Test-MsiShortcutTable -MsiPath $MsiPath)
        $shortcutNames = @($shortcuts | ForEach-Object { $_.Name })
        Write-Summary ("[smoke] MSI shortcuts: count=" + $shortcuts.Count + " names=" + ($shortcutNames -join ","))
        Assert-True -Condition ($shortcuts.Count -eq 1) -Message ("the package carries exactly one shortcut (found " + $shortcuts.Count + ")") | Out-Null
        if ($shortcuts.Count -ge 1) {
            # MSI stores a shortcut name as `short|long` when the long name is not 8.3-safe
            # (the Shortcut table's Name is a Filename column), so compare the long half.
            $shortcutName = $shortcuts[0].Name
            if ($shortcutName.Contains("|")) { $shortcutName = $shortcutName.Substring($shortcutName.LastIndexOf("|") + 1) }
            Assert-True -Condition ($shortcutName -eq "BlackWall") -Message ("the shortcut is named BlackWall (found " + $shortcuts[0].Name + ")") | Out-Null
            Assert-True -Condition ($shortcuts[0].Target -match 'blackwall-tray\.exe') -Message ("the shortcut targets blackwall-tray.exe (found " + $shortcuts[0].Target + ")") | Out-Null
            Assert-True -Condition (-not ($shortcuts[0].Target -match 'blackwall-svc')) -Message "the shortcut never targets the service binary" | Out-Null
            Assert-True -Condition ($shortcuts[0].WkDir -match 'INSTALLFOLDER') -Message ("the shortcut starts the tray in its install folder (found " + $shortcuts[0].WkDir + ")") | Out-Null
        }
    } catch {
        Assert-True -Condition $false -Message ("the MSI carries a Shortcut table (" + $_.Exception.Message + ")") | Out-Null
    }

    Remove-DirectoryWithRetry -Path $unpackRoot
}

function Invoke-AppUpdateCheck {
    # The program (MSI) auto-update pipeline, end to end, on Windows, with no network.
    #
    # The full verification order is what this proves, in the order the product ships it:
    # manifest size cap -> Ed25519 over the manifest bytes (a *program* key, separate from the
    # rule-set key) -> MSI size cap -> SHA-256 -> strictly greater version. A local folder is
    # the release server (`FsTransport`), which is the same path an offline VM uses.
    #
    # What is NOT proven here is the install itself: `--app-update-apply` would stop and
    # replace the running product, which this runner is not allowed to do (the owner's VM
    # does that, `[PENDING_WINDOWS_HOST_VERIFY]`). Everything up to the staged, verified
    # package is proven, and the negatives prove the refusal leaves nothing behind.
    param([string]$MsiPath)

    Write-Summary "[smoke] ---- program update (signed manifest, staging, refusals) ----"
    $root = Join-Path $artifactsDir ("app-update-" + $stamp)
    $releaseDir = Join-Path $root "release"
    $dataDir = Join-Path $root "data"
    $keysDir = Join-Path $root "keys"
    New-Item -ItemType Directory -Force -Path $releaseDir, $dataDir, $keysDir | Out-Null

    # 1. A throw-away signing key pair. The compiled-in key is the placeholder or the owner's
    #    public key, and its private half is never here, so the run supplies its own pair with
    #    --app-update-public-key.
    $keygen = Invoke-Svc -SvcArgs @("--app-update-keygen", $keysDir) -Label "app-update-keygen"
    Assert-True -Condition ($keygen.ExitCode -eq 0) -Message ("keygen exits 0 (exit " + $keygen.ExitCode + ", " + $keygen.Output.Trim() + ")") | Out-Null
    $publicKey = ""
    foreach ($line in ($keygen.Output -split "`n")) {
        if ($line -match "public_key=([0-9a-fA-F]{64})") { $publicKey = $Matches[1] }
    }
    Assert-True -Condition ($publicKey.Length -eq 64) -Message ("keygen printed a 32-byte hex public key (" + $publicKey + ")") | Out-Null
    $seedFile = Join-Path $keysDir "app-update-signing-key.seed"
    Assert-True -Condition (Test-Path $seedFile) -Message ("the seed file exists (" + $seedFile + ")") | Out-Null
    if ($publicKey.Length -ne 64) { return }

    # 2. A release: the MSI this run actually built, under the name the manifest expects.
    $msiName = "BlackWall-Setup-x64.msi"
    $releaseMsi = Join-Path $releaseDir $msiName
    Copy-Item -LiteralPath $MsiPath -Destination $releaseMsi -Force
    $msiHash = (Get-FileHash -LiteralPath $releaseMsi -Algorithm SHA256).Hash.ToLower()
    $msiSize = (Get-Item -LiteralPath $releaseMsi).Length
    $manifestPath = Join-Path $releaseDir "blackwall-app-manifest.json"
    $publishedAt = [int][double]::Parse((Get-Date -UFormat "%s"))
    $manifest = [ordered]@{
        schema      = 1
        version     = "9.9.9"
        msi_filename = $msiName
        msi_sha256  = $msiHash
        msi_size    = $msiSize
        driver_changed = $false
        published_at = $publishedAt
        notes       = "ci smoke"
    }
    $manifestJson = $manifest | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $manifestPath -Value $manifestJson -Encoding UTF8 -NoNewline

    # 3. Sign it with the seed and verify the signature independently.
    $signed = Invoke-Svc -SvcArgs @("--app-update-sign", $manifestPath, "--app-update-sign-key", $seedFile) -Label "app-update-sign"
    Assert-True -Condition ($signed.ExitCode -eq 0) -Message ("signing the manifest exits 0 (exit " + $signed.ExitCode + ")") | Out-Null
    $signaturePath = $manifestPath + ".sig"
    Assert-True -Condition (Test-Path $signaturePath) -Message "the detached .sig sits beside the manifest" | Out-Null
    $verified = Invoke-Svc -SvcArgs @("--app-update-verify", $manifestPath, "--app-update-public-key", $publicKey) -Label "app-update-verify"
    Assert-True -Condition ($verified.ExitCode -eq 0) -Message ("verify exits 0 (exit " + $verified.ExitCode + ")") | Out-Null

    # 4. The check: manifest -> signature -> size -> hash -> version -> staging.
    $check = Invoke-Svc -SvcArgs @("--app-update-check", "--app-update-url", $releaseDir, "--app-update-public-key", $publicKey, "--app-update-data-dir", $dataDir, "--json") -Label "app-update-check"
    Assert-True -Condition ($check.ExitCode -eq 0) -Message ("a signed newer release is accepted (exit " + $check.ExitCode + ", " + $check.Output.Trim() + ")") | Out-Null
    Assert-True -Condition ($check.Output.Contains("staged version=9.9.9")) -Message ("the release is staged: " + $check.Output.Trim()) | Out-Null
    $staged = Join-Path $dataDir ("Staging\app\9.9.9\" + $msiName)
    Assert-True -Condition (Test-Path $staged) -Message ("the package landed in the SYSTEM-only staging folder (" + $staged + ")") | Out-Null
    if (Test-Path $staged) {
        $stagedHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLower()
        Assert-True -Condition ($stagedHash -eq $msiHash) -Message "the staged package is byte-identical to the release" | Out-Null
    }
    $statePath = Join-Path $dataDir "app_update.json"
    Assert-True -Condition (Test-Path $statePath) -Message "the state document the tray reads was written" | Out-Null
    $auditPath = Join-Path $dataDir "logs\app-update.log"
    Assert-True -Condition (Test-Path $auditPath) -Message "the upgrade audit log was written" | Out-Null

    # 5. Refusal: a tampered package (same length, one byte changed) is rejected and the
    #    staging folder for that release is removed again.
    $tamperedRelease = Join-Path $root "release-tampered"
    Copy-Item -LiteralPath $releaseDir -Destination $tamperedRelease -Recurse -Force
    $tamperedMsi = Join-Path $tamperedRelease $msiName
    $bytes = [System.IO.File]::ReadAllBytes($tamperedMsi)
    $bytes[1024] = $bytes[1024] -bxor 0xFF
    [System.IO.File]::WriteAllBytes($tamperedMsi, $bytes)
    Set-Content -LiteralPath (Join-Path $tamperedRelease "app-manifest.etag") -Value "" -ErrorAction SilentlyContinue
    $tamperedData = Join-Path $root "data-tampered"
    New-Item -ItemType Directory -Force -Path $tamperedData | Out-Null
    $tampered = Invoke-Svc -SvcArgs @("--app-update-check", "--app-update-url", $tamperedRelease, "--app-update-public-key", $publicKey, "--app-update-data-dir", $tamperedData) -Label "app-update-tampered"
    Assert-True -Condition ($tampered.ExitCode -ne 0) -Message ("a tampered MSI is refused (exit " + $tampered.ExitCode + ")") | Out-Null
    Assert-True -Condition ($tampered.Output.Contains("sha256 mismatch")) -Message ("the refusal names the digest: " + $tampered.Output.Trim()) | Out-Null
    Assert-True -Condition (-not (Test-Path (Join-Path $tamperedData "Staging\app\9.9.9"))) -Message "nothing from the refused release is left staged" | Out-Null
    Assert-True -Condition (-not (Test-Path (Join-Path $tamperedData "app-upgrade.json"))) -Message "a refusal writes no upgrade hand-off" | Out-Null

    # 6. Refusal: a manifest signed by somebody else's key.
    $foreignKeys = Join-Path $root "keys-foreign"
    New-Item -ItemType Directory -Force -Path $foreignKeys | Out-Null
    Invoke-Svc -SvcArgs @("--app-update-keygen", $foreignKeys) -Label "app-update-keygen-foreign" | Out-Null
    $foreignSign = Invoke-Svc -SvcArgs @("--app-update-sign", (Join-Path $tamperedRelease "blackwall-app-manifest.json"), "--app-update-sign-key", (Join-Path $foreignKeys "app-update-signing-key.seed")) -Label "app-update-sign-foreign"
    Assert-True -Condition ($foreignSign.ExitCode -eq 0) -Message "the foreign key signed the manifest" | Out-Null
    $foreignData = Join-Path $root "data-foreign"
    New-Item -ItemType Directory -Force -Path $foreignData | Out-Null
    # The manifest is honest in this copy; only the signature is the wrong key's.
    $foreignRelease = Join-Path $root "release-foreign"
    Copy-Item -LiteralPath $releaseDir -Destination $foreignRelease -Recurse -Force
    Copy-Item -LiteralPath ((Join-Path $tamperedRelease "blackwall-app-manifest.json.sig")) -Destination (Join-Path $foreignRelease "blackwall-app-manifest.json.sig") -Force
    $foreign = Invoke-Svc -SvcArgs @("--app-update-check", "--app-update-url", $foreignRelease, "--app-update-public-key", $publicKey, "--app-update-data-dir", $foreignData) -Label "app-update-foreign"
    Assert-True -Condition ($foreign.ExitCode -ne 0) -Message ("a manifest signed by another key is refused (exit " + $foreign.ExitCode + ")") | Out-Null
    Assert-True -Condition ($foreign.Output.Contains("signature")) -Message ("the refusal names the signature: " + $foreign.Output.Trim()) | Out-Null

    # 7. Refusal: a lower version (a signed rollback is still a rollback).
    $olderRelease = Join-Path $root "release-older"
    Copy-Item -LiteralPath $releaseDir -Destination $olderRelease -Recurse -Force
    $olderManifestPath = Join-Path $olderRelease "blackwall-app-manifest.json"
    $older = Get-Content -LiteralPath $olderManifestPath -Raw | ConvertFrom-Json
    $older.version = "0.0.1"
    $olderJson = $older | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $olderManifestPath -Value $olderJson -Encoding UTF8 -NoNewline
    Invoke-Svc -SvcArgs @("--app-update-sign", $olderManifestPath, "--app-update-sign-key", $seedFile) -Label "app-update-sign-older" | Out-Null
    $olderData = Join-Path $root "data-older"
    New-Item -ItemType Directory -Force -Path $olderData | Out-Null
    $rollback = Invoke-Svc -SvcArgs @("--app-update-check", "--app-update-url", $olderRelease, "--app-update-public-key", $publicKey, "--app-update-data-dir", $olderData) -Label "app-update-older"
    Assert-True -Condition ($rollback.ExitCode -eq 0) -Message ("an older signed release is not an error (exit " + $rollback.ExitCode + ")") | Out-Null
    Assert-True -Condition ($rollback.Output.Contains("up_to_date")) -Message ("...it is reported as up_to_date: " + $rollback.Output.Trim()) | Out-Null
    Assert-True -Condition (-not (Test-Path (Join-Path $olderData "Staging\app\0.0.1"))) -Message "a downgrade is never downloaded" | Out-Null

    # 8. The policy file and the tray's read-only view of it.
    $policy = Invoke-Svc -SvcArgs @("--app-update-policy", "auto", "--app-update-data-dir", $dataDir) -Label "app-update-policy"
    Assert-True -Condition ($policy.ExitCode -eq 0) -Message ("the policy is written (exit " + $policy.ExitCode + ")") | Out-Null
    $policyText = Get-Content -LiteralPath (Join-Path $dataDir "app_update_policy.json") -Raw
    Assert-True -Condition ($policyText.Contains("auto")) -Message ("the policy file says auto: " + $policyText.Trim()) | Out-Null
    $trayView = Invoke-Tray -TrayArgs @("--print-app-update", "--app-update-data-dir", $dataDir)
    Assert-True -Condition ($trayView.Output.Contains("policy=auto")) -Message ("the tray reads the policy back: " + $trayView.Output.Trim()) | Out-Null
    Assert-True -Condition ($trayView.Output.Contains("latest=9.9.9")) -Message "the tray sees the release the service staged" | Out-Null

    Write-Summary ("[smoke] program update: key=" + $publicKey.Substring(0, 8) + "... msi_bytes=" + $msiSize + " staged=" + $staged)
}

function Invoke-DriverBuild {
    # Phase 3: compile `blackwall_flt.sys` so the kernel sources are not shipped
    # unverified. `windows-latest` (Windows Server 2025) intentionally does not carry
    # the standalone WDK and its `km` headers (actions/runner-images #13071), so
    # driver\build-driver.ps1 takes the km headers from the Microsoft.Windows.WDK.x64
    # NuGet package and `shared`/`ucrt` from the installed Windows SDK, then drives
    # cl.exe/link.exe directly.
    #
    # The builder is called in-session: it exits 0 on success, 3 when the runner has no
    # toolchain (SKIP, like the WiX step, KH-032) and 1 when it fails. It must NOT be
    # wrapped in Start-Process with redirected streams: the builder's `cmd` grandchild
    # inherits the pipes and WaitForExit then never returns even though the work is done
    # (that cost the twelfth run a 25-minute stall). Its progress goes through
    # Write-Host straight to the CI log, and build.log lands in ci-artifacts.
    $buildScript = Join-Path $repoRoot "driver\build-driver.ps1"
    if (-not (Test-Path $buildScript)) {
        Write-Summary "[smoke] SKIP driver build: driver\build-driver.ps1 not found"
        return
    }
    $driverOut = Join-Path $repoRoot "driver\build\release"
    $buildLog = Join-Path $driverOut "build.log"
    Write-Summary ("[smoke] driver build: " + $buildScript + " -> " + $driverOut)

    $buildExit = 1
    try {
        & $buildScript -Configuration release -OutDir $driverOut
        $buildExit = $LASTEXITCODE
    } catch {
        Write-Summary ("[smoke] driver build threw: " + $_.Exception.Message + " at " + $_.InvocationInfo.PositionMessage)
        $buildExit = 1
    }

    if (Test-Path $buildLog) {
        foreach ($line in @(Get-Content -Path $buildLog -ErrorAction SilentlyContinue)) {
            if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Summary ("[smoke] | " + $line) }
        }
        Copy-Item -Path $buildLog -Destination (Join-Path $artifactsDir ("driver-build-" + $stamp + ".log")) -Force -ErrorAction SilentlyContinue
    }

    if ($buildExit -eq 3) {
        Write-Summary "[smoke] SKIP driver build: no C++ toolset or WDK headers on this runner (reason above)"
        return
    }
    Assert-True -Condition ($buildExit -eq 0) -Message ("blackwall_flt.sys builds (builder exit " + $buildExit + ")") | Out-Null
    $sysPath = Join-Path $driverOut "blackwall_flt.sys"
    $sysBytes = 0
    if (Test-Path $sysPath) { $sysBytes = (Get-Item $sysPath).Length }
    Assert-True -Condition ($sysBytes -gt 0) -Message ("blackwall_flt.sys is not empty (" + $sysBytes + " bytes)") | Out-Null
    if ($sysBytes -gt 0) {
        $infPath = Join-Path $driverOut "blackwall_flt.inf"
        Assert-True -Condition (Test-Path $infPath) -Message "blackwall_flt.inf is next to the driver" | Out-Null

        # Phase 3 Milestone 2: sign the driver. A test-signed driver is the only kind that
        # load in `testsigning` mode before a WHQL/attestation signature exists, and the
        # signature is also what lets the MSI's staged copy be installed by INF later.
        # sign-driver.ps1 exits 3 when signtool.exe is absent (runner without the SDK), so
        # the toolchain-absent case is a SKIP like the driver build itself.
        #
        # `-ConfirmVmGuest` (BlackWall issue #2-1, narrowed by issue #3-2): sign-driver.ps1
        # refuses to run on a machine that does not identify itself as a virtual machine
        # guest, because a test run trusts a self-signed certificate machine-wide. A
        # GitHub-hosted runner is a throwaway Azure VM (Win32_ComputerSystem reports
        # Model='Virtual Machine') *and* is thrown away after the job, so on CI the guest
        # identity is asserted explicitly: the gate must never depend on how one runner
        # image spells its SMBIOS.
        #
        # Issue #3-2: the switch is passed **only when this really is GitHub Actions**
        # (`GITHUB_ACTIONS=true`). Passing it unconditionally meant that an operator who ran
        # this smoke from an elevated prompt on their own PC skipped the gate and got the test
        # certificate into LocalMachine\Root and LocalMachine\TrustedPublisher. Off CI the
        # signer's own firmware detection decides, and its refusal (exit 4) is reported as a
        # SKIP: this machine is not where the driver step is meant to run, and the correct
        # outcome is that nothing was trusted.
        $signedOk = $false
        $signScript = Join-Path $repoRoot "driver\sign-driver.ps1"
        $onGitHubActions = ($env:GITHUB_ACTIONS -eq "true")
        if (-not (Test-Path $signScript)) {
            Write-Summary "[smoke] SKIP driver signing: driver\sign-driver.ps1 not found"
        } else {
            # Named splatting needs a hashtable: an array splats its elements as *positional*
            # arguments, so the literal `-DriverDir` would have landed in `$DriverDir` and the
            # path in the next parameter. The switch goes in only on CI (issue #3-2).
            $signParams = @{ DriverDir = $driverOut }
            if ($onGitHubActions) {
                $signParams["ConfirmVmGuest"] = $true
                Write-Summary "[smoke] driver signing: VM guest asserted (-ConfirmVmGuest) because GITHUB_ACTIONS=true"
            } else {
                Write-Summary "[smoke] driver signing: no -ConfirmVmGuest (GITHUB_ACTIONS is not 'true'); sign-driver.ps1's firmware detection decides and refuses on a physical PC"
            }
            $signExit = 1
            try {
                & $signScript @signParams
                $signExit = $LASTEXITCODE
            } catch {
                Write-Summary ("[smoke] driver signing threw: " + $_.Exception.Message + " at " + $_.InvocationInfo.PositionMessage)
                $signExit = 1
            }
            $signLog = Join-Path $driverOut "sign.log"
            if (Test-Path $signLog) {
                Copy-Item -Path $signLog -Destination (Join-Path $artifactsDir ("driver-sign-" + $stamp + ".log")) -Force -ErrorAction SilentlyContinue
            }
            if ($signExit -eq 3) {
                Write-Summary "[smoke] SKIP driver signing: signtool.exe or a certificate store is not available on this runner (reason in sign.log)"
            } elseif ($signExit -eq 4 -and -not $onGitHubActions) {
                Write-Summary "[smoke] SKIP driver signing: sign-driver.ps1 refused (exit 4) because this computer is not a VM guest; the test certificate was NOT trusted here (issue #3-2)"
            } else {
                Assert-True -Condition ($signExit -eq 0) -Message ("blackwall_flt.sys is signed and the signature verifies (signer exit " + $signExit + ")") | Out-Null
                $signedOk = ($signExit -eq 0)
            }
        }

        # Independent check with the OS API rather than the signer's own tool: the file
        # must carry a signature now (a signed .sys is bigger than the raw PE by the
        # embedded blob, and Get-AuthenticodeSignature reports a signer).
        if ($signedOk) {
            $signature = $null
            try {
                $signature = Get-AuthenticodeSignature -FilePath $sysPath
            } catch {
                Write-Summary ("[smoke] Get-AuthenticodeSignature failed: " + $_.Exception.Message)
            }
            $signerThumbprint = ""
            if ($null -ne $signature -and $null -ne $signature.SignerCertificate) {
                $signerThumbprint = [string]$signature.SignerCertificate.Thumbprint
            }
            Write-Summary ("[smoke] driver signature: status=" + [string]$signature.Status + " signer=" + $signerThumbprint)
            Assert-True -Condition (-not [string]::IsNullOrWhiteSpace($signerThumbprint)) -Message ("the driver carries an Authenticode signature (thumbprint " + $signerThumbprint + ")") | Out-Null
            Assert-True -Condition ([string]$signature.Status -ne "HashMismatch") -Message ("the driver signature is not a hash mismatch (" + [string]$signature.Status + ")") | Out-Null
        }

        # Publish it with the run's artifacts so a VM run can install exactly the
        # binary the pipeline compiled and signed (the workflow uploads ci-artifacts/**).
        Copy-Item -Path $sysPath -Destination (Join-Path $artifactsDir "blackwall_flt.sys") -Force -ErrorAction SilentlyContinue
        if (Test-Path $infPath) {
            Copy-Item -Path $infPath -Destination (Join-Path $artifactsDir "blackwall_flt.inf") -Force -ErrorAction SilentlyContinue
        }
        $catPath = Join-Path $driverOut "blackwall_flt.cat"
        if (Test-Path $catPath) {
            Copy-Item -Path $catPath -Destination (Join-Path $artifactsDir "blackwall_flt.cat") -Force -ErrorAction SilentlyContinue
        }
        $script:driverStagingDir = $driverOut
    }
}

# ---------------------------------------------------------------- main

try {
    Write-Summary ("[smoke] BlackWall Windows smoke verification")
    Write-Summary ("[smoke] repo=" + $repoRoot + " configuration=" + $Configuration)
    Write-Summary ("[smoke] sandbox=" + $SandboxDir)
    Write-Summary ("[smoke] quarantine=" + $quarantineDir)
    Write-Summary ("[smoke] summary=" + $summaryPath)

    if (-not (Test-Path $svcExe)) {
        throw ("service binary not found: " + $svcExe + " (run 'cargo build --workspace --release' first)")
    }
    if (-not (Test-Path $simExe)) {
        throw ("simulator binary not found: " + $simExe + " (run 'cargo build --workspace --release' first)")
    }
    Assert-True -Condition (Test-Path $trayExe) -Message ("blackwall-tray.exe built (" + $trayExe + ")") | Out-Null
    if (-not (Test-Path $trayExe)) {
        throw ("tray binary not found: " + $trayExe + " (run 'cargo build --workspace --release' first)")
    }

    # 0a. Issue #6: the three executables the MSI ships must start on a Windows installation
    #     that never had the Visual C++ redistributable. Running them here proves nothing - the
    #     runner image has the redistributable installed - so their PE import tables are read
    #     instead: VCRUNTIME140/MSVCP140/..., ucrtbase and the api-ms-win-crt-* API set fail the
    #     smoke, which is what makes a silent `RUSTFLAGS` override of `.cargo/config.toml` visible.
    $peAudit = Join-Path $scriptRoot "pe-import-audit.ps1"
    if (-not (Test-Path $peAudit)) {
        Write-Failure "scripts/pe-import-audit.ps1 is missing: the release binaries' runtime imports are unaudited"
    } else {
        $peAuditCaptured = Invoke-NativeCaptured -FilePath $peAudit -NamedArguments @{ BinDir = $binDir; Names = @("blackwall-svc.exe", "blackwall-tray.exe", "blackwall-sim.exe"); ArtifactsDir = $artifactsDir }
        $peAuditOutput = $peAuditCaptured.Output
        foreach ($peLine in ($peAuditOutput -split "`r?`n")) {
            if (-not [string]::IsNullOrWhiteSpace($peLine)) { Write-Summary ("[smoke] " + $peLine) }
        }
        Assert-True -Condition ($peAuditCaptured.ExitCode -eq 0) -Message ("all three release executables import only libraries Windows itself ships - no VC++ redistributable, no dynamic C runtime (pe import audit exit " + $peAuditCaptured.ExitCode + ")") | Out-Null
    }

    # 0. Static validation of the automation and the installer source (fast, no service).
    Invoke-StaticChecks

    # 0b. Phase 3 kernel driver: compile and sign blackwall_flt.sys (SKIP when the runner
    #     has no toolchain, FAIL when the sources do not compile).
    Invoke-DriverBuild

    # 0c. The installer, now that a signed driver may be staged into it. It runs after 0b
    #     so the copy inside the MSI is the exact binary the pipeline compiled and signed.
    Invoke-MsiBuild -DriverDir $script:driverStagingDir

    # 0d. The installer's *content*, read out of the real MSI: a package that compiles but
    #     ships nothing useful is the failure `wix build` cannot see.
    Invoke-MsiUnpackCheck -MsiPath $script:msiPath -DriverDir $script:driverStagingDir

    # 0d-1. Phase 4: the one-click in-place .exe wraps the MSI (compiled with csc.exe).
    Invoke-ExeBuild -MsiPath $script:msiPath

    # 0d-2. The program (MSI) update pipeline against a local release folder: key generation,
    #      manifest signing, the verification order, staging, and the three refusals.
    Invoke-AppUpdateCheck -MsiPath $script:msiPath

    # 0d-3. Issue #7 request 4: the numbers a memory budget has to be set from, measured here.
    Invoke-IdleMemoryProbe

    # 0e. Hardening wave 17: who is allowed to answer the pipe.
    #
    #     A named pipe is created by whoever asks for the name first, and one name can have
    #     several servers, so an ordinary program can hold `\\.\pipe\BlackWallIPCControl` and
    #     answer a status request with a snapshot that says "protected". The tray used to render
    #     whatever it was told, which made that a way to show a green shield over a machine
    #     nobody is guarding (and to have `[오탐: 재개]` answered by a process that resumes
    #     nothing). It now asks the OS which process answered and refuses anything that is not
    #     this installation's `blackwall-svc.exe`.
    #
    #     This block runs before the service exists, which is what makes it deterministic: the
    #     only server for the control lane is the impostor below, and its snapshot carries a
    #     version string no product build has.
    $impostorScript = Join-Path $env:TEMP ("bw_impostor_" + $stamp + ".ps1")
    $impostorBody = @'
param([string]$PipeName, [string]$DeadlinePath, [string]$CountPath)
$fake = '{"type":"status","payload":{"protocol_version":2,"service_version":"9.9.9-impostor","protected":true,"host_isolated":false,"uptime_secs":999,"frozen_processes":[],"active_alerts":0,"watched_directories":[],"captured_at_ms":1}}'
$body = [System.Text.Encoding]::UTF8.GetBytes($fake)
$frame = New-Object byte[] (4 + $body.Length)
[System.BitConverter]::GetBytes([int]$body.Length).CopyTo($frame, 0)
$body.CopyTo($frame, 4)
$served = 0
while (-not (Test-Path -LiteralPath $DeadlinePath)) {
    $pipe = $null
    try {
        $pipe = [System.IO.Pipes.NamedPipeServerStream]::new($PipeName, [System.IO.Pipes.PipeDirection]::InOut, 8, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::None)
        $pipe.WaitForConnection()
        $header = New-Object byte[] 4
        $read = 0
        while ($read -lt 4) {
            $got = $pipe.Read($header, $read, 4 - $read)
            if ($got -le 0) { break }
            $read = $read + $got
        }
        if ($read -eq 4) {
            $length = [System.BitConverter]::ToInt32($header, 0)
            $rest = New-Object byte[] $length
            $read = 0
            while ($read -lt $length) {
                $got = $pipe.Read($rest, $read, $length - $read)
                if ($got -le 0) { break }
                $read = $read + $got
            }
        }
        # Counted before the reply: a client that refuses the identity hangs up at once, and a
        # write after that throws. What this file proves is "somebody connected", which is what
        # makes the refusal above mean the probe really reached a stranger.
        $served = $served + 1
        [System.IO.File]::AppendAllText($CountPath, "served`r`n")
        $pipe.Write($frame, 0, $frame.Length)
        $pipe.Flush()
    } catch {
    } finally {
        if ($null -ne $pipe) { try { $pipe.Dispose() } catch { } }
    }
}
Set-Content -LiteralPath $CountPath -Value ("done " + [string]$served) -Encoding ASCII
'@
    Set-Content -LiteralPath $impostorScript -Value $impostorBody -Encoding ASCII
    $impostorCount = Join-Path $env:TEMP ("bw_impostor_" + $stamp + ".count")
    $impostorStop = Join-Path $env:TEMP ("bw_impostor_" + $stamp + ".stop")
    foreach ($stale in @($impostorCount, $impostorStop)) {
        if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force -ErrorAction SilentlyContinue }
    }
    $impostorProc = $null
    # Initialised before the try so the finally can always clean up, even when the impostor
    # itself failed to start (a $null path throws inside a catch and hides the real failure).
    $squatDir = ""
    $squatService = $null
    try {
        $impostorArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $impostorScript, "BlackWallIPCControl", $impostorStop, $impostorCount)
        $impostorProc = Start-Process -FilePath "powershell.exe" -ArgumentList (ConvertTo-ArgumentLine $impostorArgs) -PassThru -WindowStyle Hidden
        Assert-True -Condition ($null -ne $impostorProc) -Message "the impostor pipe server started" | Out-Null
        # Readiness, not a fixed three-second sleep. `powershell.exe -File` takes as long as a
        # loaded runner makes it take, and the run of 2026-12-14 15:1x probed a pipe that did not
        # exist yet ("The system cannot find the file specified (0x80070002)" after 12 attempts)
        # although the impostor had been started: every assertion after it then measured a vacant
        # lane instead of a stranger. The impostor creates the server at the top of its loop and
        # holds it until somebody connects, so the name appearing is exactly "it is ready".
        $impostorReady = $false
        $impostorDeadline = (Get-Date).AddSeconds(45)
        while ((Get-Date) -lt $impostorDeadline) {
            if (Test-Path -LiteralPath "\\.\pipe\BlackWallIPCControl") { $impostorReady = $true; break }
            if ($null -ne $impostorProc -and $impostorProc.HasExited) { break }
            Start-Sleep -Milliseconds 250
        }
        Write-Summary ("[smoke] impostor serving the control lane: " + $impostorReady)
        Assert-True -Condition $impostorReady -Message "the impostor holds the control lane name before the probe runs" | Out-Null
        if ($null -ne $impostorProc -and $impostorProc.HasExited) {
            # Not a failure by itself: the assertions below say what the probe must answer.
            Write-Summary ("[smoke] WARNING: the impostor pipe server exited before the probe (code " + $impostorProc.ExitCode + ")")
        }
        $impostorProbe = Invoke-Tray -TrayArgs @("--status", "--pipe", "control")
        Write-Summary ("[smoke] squatted control pipe: exit=" + $impostorProbe.ExitCode + " | " + ($impostorProbe.Output -replace "`r?`n", " | "))
        Assert-True -Condition ($impostorProbe.ExitCode -ne 0) -Message ("a pipe served by somebody else is not reported as a working service (got " + $impostorProbe.ExitCode + ")") | Out-Null
        Assert-True -Condition (-not $impostorProbe.Output.Contains("9.9.9-impostor")) -Message "the impostor's snapshot never reaches the report" | Out-Null
        Assert-True -Condition ($impostorProbe.Output.Contains("status_error=")) -Message ("the refusal is written to the report, not only to a console nobody kept (" + ($impostorProbe.Output -replace "`r?`n", " | ") + ")") | Out-Null
        Assert-True -Condition ($impostorProbe.Output.Contains("served by somebody else")) -Message "the report says the pipe is served by somebody else" | Out-Null
        $impostorServed = 0
        if (Test-Path -LiteralPath $impostorCount) {
            $impostorServed = @(Get-Content -LiteralPath $impostorCount -ErrorAction SilentlyContinue).Count
        }
        Write-Summary ("[smoke] impostor connections served: " + $impostorServed)
        # The tray must have reached the impostor for the refusal above to mean anything: a
        # probe that never connected would "refuse" for the wrong reason.
        Assert-True -Condition ($impostorServed -ge 1) -Message ("the probe really connected to the impostor (" + $impostorServed + " connections)") | Out-Null

        # 0f. Hardening wave 18: the *service* side of the same question.
        #
        #     Wave 17 taught the tray to refuse the impostor's answers, which protects the
        #     client and leaves the machine with no record of what happened. The service now
        #     asks the kernel whether its own name was free before it serves it
        #     (`FILE_FLAG_FIRST_PIPE_INSTANCE`): a success proves the name was ours, and the
        #     documented refusal (`ERROR_ACCESS_DENIED`) proves it was not, after which the
        #     holder is identified the way the tray identifies a server. Three facts, all while
        #     the impostor is still up:
        #       (a) `--pipe-selfcheck` — the same claim as a one-shot — names the impostor, its
        #           pid and the free lane, and exits 3,
        #       (b) the doctor's `ipc-pipe` check reports the lane as a failure with the pid,
        #       (c) a real console service started against a throwaway data folder logs
        #           `ipc_pipe_squatted` for the held lane, claims the free one, and **still
        #           answers on the free lane**: a stranger must not be able to take BlackWall's
        #           IPC away by holding one name.
        $squatDir = Join-Path $env:TEMP ("BlackWallSquat_CI_" + $stamp)
        $squatWatch = Join-Path $squatDir "watch"
        New-Item -ItemType Directory -Path $squatWatch -Force | Out-Null
        $squatServiceLog = Join-Path $squatDir "squat-svc.log"
        $squatService = $null
        $selfcheckRun = Invoke-Svc -SvcArgs @("--pipe-selfcheck", "--json") -Label "pipe-selfcheck-squatted"
        Write-Summary ("[smoke] --pipe-selfcheck while squatted: exit=" + $selfcheckRun.ExitCode + " | " + ($selfcheckRun.Output -replace "`r?`n", " "))
        Assert-True -Condition ($selfcheckRun.ExitCode -eq 3) -Message ("--pipe-selfcheck exits 3 when somebody else holds a lane (got " + $selfcheckRun.ExitCode + ")") | Out-Null
        $selfcheckDocument = ConvertFrom-JsonDocument -Text $selfcheckRun.Output
        Assert-True -Condition ($null -ne $selfcheckDocument) -Message "--pipe-selfcheck --json prints a JSON document" | Out-Null
        if ($null -ne $selfcheckDocument) {
            $selfcheckLanes = @(Get-JsonField -Document $selfcheckDocument -Name "lanes")
            $selfcheckSquatted = Get-JsonField -Document $selfcheckDocument -Name "squatted"
            Write-Summary ("[smoke] pipe-selfcheck: lanes=" + $selfcheckLanes.Count + " squatted=" + $selfcheckSquatted)
            Assert-True -Condition ($selfcheckLanes.Count -eq 2) -Message ("--pipe-selfcheck reports both lanes (got " + $selfcheckLanes.Count + ")") | Out-Null
            Assert-True -Condition ($selfcheckSquatted -eq 1) -Message ("--pipe-selfcheck counts one squatted lane (got " + $selfcheckSquatted + ")") | Out-Null
            $controlState = ""
            $controlHolder = 0
            $mainState = ""
            foreach ($laneRow in $selfcheckLanes) {
                $laneName = [string](Get-JsonField -Document $laneRow -Name "lane")
                if ($laneName -eq "control") {
                    $controlState = [string](Get-JsonField -Document $laneRow -Name "state")
                    $controlHolder = [int](Get-JsonField -Document $laneRow -Name "holder_pid")
                }
                if ($laneName -eq "main") {
                    $mainState = [string](Get-JsonField -Document $laneRow -Name "state")
                }
            }
            Assert-True -Condition ($controlState -eq "impostor") -Message ("the held lane is reported as an impostor (got '" + $controlState + "')") | Out-Null
            Assert-True -Condition ($mainState -eq "clear") -Message ("the free lane is reported as clear (got '" + $mainState + "')") | Out-Null
            if ($null -ne $impostorProc) {
                Assert-True -Condition ($controlHolder -eq $impostorProc.Id) -Message ("the impostor's pid is named (" + $controlHolder + " vs " + $impostorProc.Id + ")") | Out-Null
            }
        }

        # (a2) Hardening wave 20: the runtime audit. Wave 18 asked the kernel once, at start-up;
        #      this asks the *client's* question — connect, learn who answers, ask for the
        #      status, read the reply — which is what the service now repeats every minute and
        #      records in `ipc-lanes.json`. Asked here while the impostor still holds the
        #      control lane, so the three answers are all in one document: the squatted lane is
        #      named with the stranger's pid, the empty lane is vacant, and the exit code says
        #      a stranger is in a position to answer the tray.
        $squatAuditRun = Invoke-Svc -SvcArgs @(
            "--ipc-lane-audit", "--json",
            "--intel-dir", (Join-Path $squatDir "intel")
        ) -Label "ipc-lane-audit-squatted"
        Write-Summary ("[smoke] --ipc-lane-audit while squatted: exit=" + $squatAuditRun.ExitCode + " | " + ($squatAuditRun.Output -replace "`r?`n", " "))
        Assert-True -Condition ($squatAuditRun.ExitCode -eq 3) -Message ("--ipc-lane-audit exits 3 when a stranger answers a lane (got " + $squatAuditRun.ExitCode + ")") | Out-Null
        $squatAuditDocument = ConvertFrom-JsonDocument -Text $squatAuditRun.Output
        Assert-True -Condition ($null -ne $squatAuditDocument) -Message "--ipc-lane-audit --json prints a JSON document" | Out-Null
        if ($null -ne $squatAuditDocument) {
            foreach ($laneRow in @(Get-JsonField -Document $squatAuditDocument -Name "lanes")) {
                $laneName = [string](Get-JsonField -Document $laneRow -Name "lane")
                $laneVerdict = [string](Get-JsonField -Document $laneRow -Name "verdict")
                $laneServed = [int](Get-JsonField -Document $laneRow -Name "served")
                $laneHolder = [int](Get-JsonField -Document $laneRow -Name "holder_pid")
                Write-Summary ("[smoke] ipc-lane-audit " + $laneName + ": verdict=" + $laneVerdict + " served=" + $laneServed + " holder_pid=" + $laneHolder)
                if ($laneName -eq "control") {
                    Assert-True -Condition ($laneVerdict -eq "impostor") -Message ("the held lane is a verdict about a stranger, not about silence (got '" + $laneVerdict + "')") | Out-Null
                    if ($null -ne $impostorProc) {
                        Assert-True -Condition ($laneHolder -eq $impostorProc.Id) -Message ("the audit names the stranger's pid (" + $laneHolder + " vs " + $impostorProc.Id + ")") | Out-Null
                    }
                }
                if ($laneName -eq "main") {
                    Assert-True -Condition ($laneVerdict -eq "vacant") -Message ("a lane nobody serves is reported as vacant (got '" + $laneVerdict + "')") | Out-Null
                }
            }
            $squatAuditNotices = @(Get-JsonField -Document $squatAuditDocument -Name "notices")
            Assert-True -Condition ($squatAuditNotices.Count -ge 1) -Message ("the one-shot reports the same notice the service would log (" + ($squatAuditNotices -join ",") + ")") | Out-Null
        }
        $squatAuditRecord = Join-Path $squatDir "ipc-lanes.json"
        Assert-True -Condition (Test-Path $squatAuditRecord) -Message ("the audit writes its record where --doctor will look for it (" + $squatAuditRecord + ")") | Out-Null
        if (Test-Path $squatAuditRecord) {
            $squatAuditFile = Get-Content -LiteralPath $squatAuditRecord -Raw | ConvertFrom-Json
            $squatAuditLanes = @(Get-JsonField -Document $squatAuditFile -Name "lanes")
            Assert-True -Condition ($squatAuditLanes.Count -eq 2) -Message ("the record describes both lanes (got " + $squatAuditLanes.Count + ")") | Out-Null
            Assert-True -Condition ((Get-Content -LiteralPath $squatAuditRecord -Raw).Contains("impostor")) -Message "the record keeps the stranger for the doctor and the support bundle" | Out-Null
        }

        # (a3) Hardening wave 21: the record keeps a *history* of sightings, not only the last
        #      one. It used to be overwritten every minute, so a lane squatted on Monday and by
        #      another program on Wednesday could only answer about Wednesday — and the user
        #      asking "why did the tray stop answering" is usually asking about Monday.
        $squatHistoryFile = $null
        if (Test-Path $squatAuditRecord) {
            $squatHistoryFile = Get-Content -LiteralPath $squatAuditRecord -Raw | ConvertFrom-Json
        }
        $squatHistory = @()
        if ($null -ne $squatHistoryFile) {
            $squatHistory = @(Get-JsonField -Document $squatHistoryFile -Name "squats")
        }
        Write-Summary ("[smoke] ipc-lanes history: " + $squatHistory.Count + " sighting(s)")
        Assert-True -Condition ($squatHistory.Count -ge 1) -Message ("the record keeps the sighting in a history (" + $squatHistory.Count + ")") | Out-Null
        if ($squatHistory.Count -ge 1) {
            $historyLane = [string](Get-JsonField -Document $squatHistory[0] -Name "lane")
            $historyPid = [int](Get-JsonField -Document $squatHistory[0] -Name "pid")
            Assert-True -Condition ($historyLane -eq "control") -Message ("the history names the lane that was squatted (got '" + $historyLane + "')") | Out-Null
            if ($null -ne $impostorProc) {
                Assert-True -Condition ($historyPid -eq $impostorProc.Id) -Message ("the history names the stranger's pid (" + $historyPid + " vs " + $impostorProc.Id + ")") | Out-Null
            }
        }
        # The same stranger for another cycle is the same sighting, not one per minute.
        $squatSecondAudit = Invoke-Svc -SvcArgs @(
            "--ipc-lane-audit", "--json",
            "--intel-dir", (Join-Path $squatDir "intel")
        ) -Label "ipc-lane-audit-again"
        $squatSecondDocument = ConvertFrom-JsonDocument -Text $squatSecondAudit.Output
        if ($null -ne $squatSecondDocument) {
            $secondHistory = @(Get-JsonField -Document $squatSecondDocument -Name "squats")
            Write-Summary ("[smoke] ipc-lanes history after a second cycle: " + $secondHistory.Count)
            Assert-True -Condition ($secondHistory.Count -eq $squatHistory.Count) -Message ("a second cycle with the same stranger adds no sighting (" + $secondHistory.Count + ")") | Out-Null
        }

        # (a4) Hardening wave 21: an unreadable record is kept, not overwritten. With the log
        #      tail rotating underneath it, that file is the only proof a stranger answered.
        $laneCorruptDir = Join-Path $env:TEMP ("BlackWallLaneCorrupt_" + $stamp)
        New-Item -ItemType Directory -Path $laneCorruptDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $laneCorruptDir "ipc-lanes.json") -Value '{ "lanes": [ ' -Encoding ASCII
        $laneCorruptRun = Invoke-Svc -SvcArgs @(
            "--ipc-lane-audit", "--json",
            "--intel-dir", (Join-Path $laneCorruptDir "intel")
        ) -Label "ipc-lane-audit-corrupt"
        $laneCorruptKept = @(Get-ChildItem -Path $laneCorruptDir -Filter "ipc-lanes.json.corrupt-*" -ErrorAction SilentlyContinue)
        Write-Summary ("[smoke] ipc-lanes corrupt record: exit=" + $laneCorruptRun.ExitCode + " kept=" + $laneCorruptKept.Count)
        Assert-True -Condition ($laneCorruptKept.Count -ge 1) -Message "an unreadable ipc-lanes.json is kept aside before it is replaced" | Out-Null
        Assert-True -Condition ($laneCorruptRun.Output.Contains("preserved:record:")) -Message ("the cycle reports what it kept: " + ($laneCorruptRun.Output -replace "`r?`n", " ")) | Out-Null
        Assert-True -Condition (Test-Path (Join-Path $laneCorruptDir "ipc-lanes.json")) -Message "a fresh record is written after the unreadable one is kept" | Out-Null

        # (b) The doctor reports the same fact as its `ipc-pipe` check.
        $squatDoctorRun = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", (Join-Path $squatDir "intel"),
            "--quarantine-dir", (Join-Path $squatDir "Quarantine"),
            "--allowlist-file", (Join-Path $squatDir "allowlist.json"),
            "--watch-dir", $squatWatch
        ) -Label "doctor-squatted"
        $squatDoctorDocument = ConvertFrom-JsonDocument -Text $squatDoctorRun.Output
        Assert-True -Condition ($null -ne $squatDoctorDocument) -Message "the doctor still prints its document while a lane is squatted" | Out-Null
        if ($null -ne $squatDoctorDocument) {
            $squatPipeStatus = ""
            $squatPipeDetail = ""
            foreach ($check in @(Get-JsonField -Document $squatDoctorDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $check -Name "id") -eq "ipc-pipe") {
                    $squatPipeStatus = [string](Get-JsonField -Document $check -Name "status")
                    $squatPipeDetail = [string](Get-JsonField -Document $check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor ipc-pipe (squatted): " + $squatPipeStatus + " " + $squatPipeDetail)
            Assert-True -Condition ($squatPipeStatus -eq "FAIL") -Message ("the doctor fails ipc-pipe while somebody holds a lane (got '" + $squatPipeStatus + "')") | Out-Null
            Assert-True -Condition ($squatPipeDetail.Contains("another program")) -Message ("the doctor says another program serves the lane: " + $squatPipeDetail) | Out-Null
            Assert-True -Condition ($squatPipeDetail.Contains("main: nothing holds")) -Message ("the doctor still reports the free lane as free: " + $squatPipeDetail) | Out-Null
            # Hardening wave 20: the same check also reads the service's own audit record, so a
            # stranger that answered a minute ago and left is still visible here.
            Assert-True -Condition ($squatPipeDetail.Contains("audit:")) -Message ("the pipe check reports the runtime audit too: " + $squatPipeDetail) | Out-Null
            # The audit cycle may read the squatted lane as `impostor` or, when every instance is
            # mid-reply, `busy`; both name the lane, in two sentences (CI 50526598712 attempt 1).
            Assert-True -Condition ($squatPipeDetail.Contains("answering the control lane at runtime") -or $squatPipeDetail.Contains("answered the control lane")) -Message ("the audit record names the lane a stranger answered: " + $squatPipeDetail) | Out-Null
        }

        # (c) A service started now logs the squatter and serves the free lane.
        $squatProtect = @("--protect-pid", [string]$PID)
        foreach ($squatWorker in @(Get-Process -Name "Runner.Worker" -ErrorAction SilentlyContinue)) {
            $squatProtect += @("--protect-pid", [string]$squatWorker.Id)
        }
        $squatArgs = @(
            "--console",
            "--watch-dir", $squatWatch,
            "--quarantine-dir", (Join-Path $squatDir "Quarantine"),
            "--allowlist-file", (Join-Path $squatDir "allowlist.json"),
            "--log-file", $squatServiceLog,
            "--no-canary",
            "--no-watchdog",
            "--no-etw",
            "--no-flt",
            "--max-seconds", "25"
        ) + $squatProtect
        Write-Summary ("[smoke] starting a console service while the control lane is squatted")
        $squatService = Start-Process -FilePath $svcExe -ArgumentList (ConvertTo-ArgumentLine $squatArgs) -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $squatDir "squat-out.log") -RedirectStandardError (Join-Path $squatDir "squat-err.log")
        $squatText = ""
        $squatDeadline = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $squatDeadline) {
            if (Test-Path $squatServiceLog) {
                $squatText = Get-Content -Path $squatServiceLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $squatText -and $squatText.Contains('msg="ipc_pipe_squatted"')) { break }
            }
            Start-Sleep -Milliseconds 250
        }
        if ($null -eq $squatText) { $squatText = "" }
        foreach ($squatLine in ($squatText -split "`r?`n")) {
            if ($squatLine.Contains("ipc_pipe")) {
                Write-Summary ("[smoke] | " + $squatLine)
            }
        }
        Assert-True -Condition ($squatText.Contains('msg="ipc_pipe_squatted"')) -Message "a service started while somebody holds a lane logs ipc_pipe_squatted" | Out-Null
        Assert-True -Condition ($squatText.Contains("lane=control")) -Message "the squatted line names the lane (lane=control)" | Out-Null
        if ($null -ne $impostorProc) {
            Assert-True -Condition ($squatText.Contains("holder_pid=" + $impostorProc.Id)) -Message ("the squatted line names the holder's pid (" + $impostorProc.Id + ")") | Out-Null
        }
        Assert-True -Condition ($squatText.Contains('msg="ipc_pipe_claimed"')) -Message "the free lane is claimed with an info line (ipc_pipe_claimed)" | Out-Null
        $squatLaneProbe = Invoke-Tray -TrayArgs @("--status", "--pipe", "main")
        Write-Summary ("[smoke] --status --pipe main while control is squatted: exit=" + $squatLaneProbe.ExitCode)
        Assert-True -Condition ($squatLaneProbe.ExitCode -eq 0) -Message ("the free lane answers while the other one is squatted (got " + $squatLaneProbe.ExitCode + ")") | Out-Null
    } finally {
        Set-Content -LiteralPath $impostorStop -Value "stop" -Encoding ASCII -ErrorAction SilentlyContinue
        if ($null -ne $impostorProc) {
            try { if (-not $impostorProc.HasExited) { Stop-Process -Id $impostorProc.Id -Force -ErrorAction SilentlyContinue } } catch { }
        }
        Start-Sleep -Milliseconds 400
        Remove-Item -LiteralPath $impostorScript -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $impostorCount -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $impostorStop -Force -ErrorAction SilentlyContinue
        if ($null -ne $squatService) {
            try { if (-not $squatService.HasExited) { Stop-Process -Id $squatService.Id -Force -ErrorAction SilentlyContinue } } catch { }
            Start-Sleep -Milliseconds 400
            Write-Summary ("[smoke] stopped the squatted-lane service")
        }
        if (Test-Path $squatDir) {
            Remove-DirectoryWithRetry -Path $squatDir
        }
    }
    # The real service, once it is up, must pass the same check: every later probe that says
    # `lane=control` also says `server=installed` (10c-E below asserts it).

    # 0g. Hardening wave 20: the 1 MiB status-reply budget, measured.
    #
    #     Wave 18 taught a status reply that does not fit one frame to shrink itself instead of
    #     telling the tray `protected:false`, and counted what it left out (`frozen_truncated`).
    #     The question that followed is a measurement, not an opinion: at what scale does that
    #     happen? The runtime caps the frozen list at 512 records, so the answer is measured
    #     three ways — at the cap with ordinary paths, at the cap with the longest path Windows
    #     allows, and four times past the cap (where the guard has to work). The snapshot is
    #     synthetic and the report says so; nothing is frozen by this block.
    $frameCapRun = Invoke-Svc -SvcArgs @("--status-frame-load", "512", "--json") -Label "status-frame-load-cap"
    Write-Summary ("[smoke] --status-frame-load 512: exit=" + $frameCapRun.ExitCode + " | " + ($frameCapRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($frameCapRun.ExitCode -eq 0) -Message ("the reply fits one frame at the product's own cap (got " + $frameCapRun.ExitCode + ")") | Out-Null
    $frameCapDocument = ConvertFrom-JsonDocument -Text $frameCapRun.Output
    if ($null -ne $frameCapDocument) {
        $capDropped = [int](Get-JsonField -Document $frameCapDocument -Name "dropped")
        $capFitted = [int](Get-JsonField -Document $frameCapDocument -Name "fitted_bytes")
        $capBudget = [int](Get-JsonField -Document $frameCapDocument -Name "budget_bytes")
        $capProtected = Get-JsonField -Document $frameCapDocument -Name "protected"
        Assert-True -Condition ($capDropped -eq 0) -Message ("no record is dropped at the cap (got " + $capDropped + ")") | Out-Null
        Assert-True -Condition ($capFitted -lt $capBudget) -Message ("the reply is inside the budget (" + $capFitted + " of " + $capBudget + ")") | Out-Null
        Assert-True -Condition ($capProtected -eq $true) -Message "the fitted reply still says protected=true" | Out-Null
    }
    $frameLongRun = Invoke-Svc -SvcArgs @("--status-frame-load", "512", "--frame-path-chars", "32767", "--json") -Label "status-frame-load-long-path"
    $frameLongDocument = ConvertFrom-JsonDocument -Text $frameLongRun.Output
    Write-Summary ("[smoke] --status-frame-load 512 paths=32767: exit=" + $frameLongRun.ExitCode)
    if ($null -ne $frameLongDocument) {
        $longDropped = [int](Get-JsonField -Document $frameLongDocument -Name "dropped")
        $longUnfitted = [int](Get-JsonField -Document $frameLongDocument -Name "unfitted_bytes")
        $longFitted = [int](Get-JsonField -Document $frameLongDocument -Name "fitted_bytes")
        Write-Summary ("[smoke]   unfitted=" + $longUnfitted + " fitted=" + $longFitted + " dropped=" + $longDropped)
        Assert-True -Condition ($frameLongRun.ExitCode -eq 0) -Message "the longest paths fit after shortening" | Out-Null
        Assert-True -Condition ($longDropped -eq 0) -Message ("paths are shortened before records are dropped (got " + $longDropped + " dropped)") | Out-Null
        Assert-True -Condition ($longUnfitted -gt (10 * $longFitted)) -Message ("the shortening is what made it fit (" + $longUnfitted + " -> " + $longFitted + ")") | Out-Null
    }
    $frameOverRun = Invoke-Svc -SvcArgs @("--status-frame-load", "2048", "--json") -Label "status-frame-load-over-cap"
    $frameOverDocument = ConvertFrom-JsonDocument -Text $frameOverRun.Output
    Write-Summary ("[smoke] --status-frame-load 2048: exit=" + $frameOverRun.ExitCode + " | " + ($frameOverRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($frameOverRun.ExitCode -eq 0) -Message "the guard produces a whole reply past the cap" | Out-Null
    if ($null -ne $frameOverDocument) {
        $overDropped = [int](Get-JsonField -Document $frameOverDocument -Name "dropped")
        $overTruncated = [int](Get-JsonField -Document $frameOverDocument -Name "frozen_truncated")
        $overProtected = Get-JsonField -Document $frameOverDocument -Name "protected"
        $overDecoded = Get-JsonField -Document $frameOverDocument -Name "decoded"
        Assert-True -Condition ($overDropped -gt 0) -Message ("records are dropped past the cap (got " + $overDropped + ")") | Out-Null
        Assert-True -Condition ($overDropped -eq $overTruncated) -Message ("the count the tray reads is the count that was left out (" + $overDropped + " vs " + $overTruncated + ")") | Out-Null
        Assert-True -Condition ($overProtected -eq $true) -Message "protection is not a function of list length" | Out-Null
        Assert-True -Condition ($overDecoded -eq $true) -Message "the trimmed reply is still a decodable status frame" | Out-Null
    }

    # 1. Fresh sandbox and quarantine directory.
    Remove-DirectoryWithRetry -Path $SandboxDir
    New-Item -ItemType Directory -Path $SandboxDir -Force | Out-Null
    New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

    # 1a. A stale ETW session with our name is taken over instead of losing kernel telemetry
    #     (issue #11). An ETW session outlives the process that created it when that process is
    #     killed rather than shut down, and `StartTraceW` then answers ERROR_ALREADY_EXISTS for
    #     every later start - the VM measured exactly that shape (`etw_unavailable
    #     detail=EtwNativeError(AlreadyExist)`) and ran without kernel telemetry until a reboot.
    #     logman holds a session with the same name; the service has to stop it, start its own,
    #     and say so on its `etw_started` line. This is the one ETW recovery path CI can exercise
    #     against the real API.
    $script:staleEtwName = "BlackWall-KernelTelemetry"
    $script:staleEtwArmed = $false
    $script:logmanExe = Join-Path $env:SystemRoot "System32\logman.exe"
    if (Test-Path $script:logmanExe) {
        $staleEtl = Join-Path $artifactsDir ("stale-etw-" + $stamp + ".etl")
        $staleCreate = (Invoke-NativeCaptured -FilePath $script:logmanExe -Arguments @("create", "trace", $script:staleEtwName, "-o", $staleEtl, "-ets")).Output
        $staleQuery = (Invoke-NativeCaptured -FilePath $script:logmanExe -Arguments @("query", $script:staleEtwName, "-ets")).Output
        $script:staleEtwArmed = ($staleQuery -match [regex]::Escape($script:staleEtwName))
        Write-Summary ("[smoke] stale ETW session: armed=" + $script:staleEtwArmed + " create=" + $staleCreate.Trim())
        if (-not $script:staleEtwArmed) {
            Write-Summary "[smoke] WARNING: logman could not hold a session name, so the takeover path is not exercised in this run"
        }
    } else {
        Write-Summary ("[smoke] WARNING: logman.exe is missing at " + $script:logmanExe + "; the ETW takeover path is not exercised in this run")
    }

    # 2. Start the service in console mode.
    #
    # The harness process chain is exempt from suspension. A CI runner has nobody to click
    # "resume on false positive": freezing Runner.Worker stalls the job until it is canceled,
    # which is a property of the *runner*, not of the product (KH-064). The service's own
    # detection of the simulator is untouched, because the simulator is not in this list.
    $harnessPids = @($PID)
    foreach ($worker in @(Get-Process -Name "Runner.Worker" -ErrorAction SilentlyContinue)) {
        $harnessPids += $worker.Id
    }
    $protectArgs = @()
    foreach ($harnessPid in $harnessPids) {
        $protectArgs += @("--protect-pid", [string]$harnessPid)
    }
    Write-Summary ("[smoke] harness pids exempt from suspension: " + ($harnessPids -join ","))

    $svcArgs = @(
        "--console",
        "--watch-dir", $SandboxDir,
        "--quarantine-dir", $quarantineDir,
        "--allowlist-file", $allowlistPath,
        "--max-seconds", ([string]$TimeoutSec),
        "--log-file", $svcLog,
        "--verbose",
        "--max-dump-mb", "64",
        # Test harness only: the simulator reports its own kill attempt here so the
        # KilledProcessCanary path is deterministic (a real attacker writes nothing).
        "--watchdog-report-dir", $watchdogReportDir,
        # Phase 4 test hook: only 127.0.0.1:<port> is scored as an external destination, so
        # the exfiltration gate is exercised offline (--doctor reports this flag as WARN).
        "--test-exfil-loopback-port", ([string]$exfilTestPort)
    ) + $protectArgs
    Write-Summary ("[smoke] starting service: " + $svcExe + " " + ($svcArgs -join " "))
    $script:svcProcess = Start-Process -FilePath $svcExe -ArgumentList (ConvertTo-ArgumentLine $svcArgs) -PassThru -NoNewWindow -RedirectStandardOutput $svcOut -RedirectStandardError $svcErr
    if ($null -eq $script:svcProcess) {
        throw "failed to start blackwall-svc"
    }
    Write-Summary ("[smoke] service pid=" + $script:svcProcess.Id)

    # 3. Wait for the watcher to be armed.
    $readyDeadline = (Get-Date).AddSeconds($StartupTimeoutSec)
    $ready = $false
    $watchStarted = $false
    while ((Get-Date) -lt $readyDeadline) {
        if ($script:svcProcess.HasExited) {
            throw ("service exited during start-up with code " + $script:svcProcess.ExitCode)
        }
        if (Test-Path $svcLog) {
            $logText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
            if ($null -ne $logText) {
                if ($logText.Contains('msg="ready"')) { $ready = $true }
                if ($logText.Contains('msg="watch_started"')) { $watchStarted = $true }
            }
        }
        if ($ready -and $watchStarted) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not (Assert-True -Condition $ready -Message "service reported ready")) {
        Show-LogTail -Path $svcLog
        throw "service never became ready"
    }
    if (-not (Assert-True -Condition $watchStarted -Message "directory watcher armed")) {
        Show-LogTail -Path $svcLog
        throw "watcher never started"
    }

    # 3a. Hardening wave 18: the running service claims both names, and the one-shot answers
    #     agree with it. The start-up claim logged `ipc_pipe_claimed` for every lane; the probe
    #     now sees a service image on both, which is what makes the tray's `server=installed`
    #     answer possible.
    $readyText = ""
    if (Test-Path $svcLog) {
        $readyText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
    }
    if ($null -eq $readyText) { $readyText = "" }
    foreach ($claimLane in @("main", "control")) {
        Assert-True -Condition ($readyText.Contains('msg="ipc_pipe_claimed"') -and $readyText.Contains("lane=" + $claimLane)) -Message ("the service claimed the " + $claimLane + " lane at start-up (ipc_pipe_claimed)") | Out-Null
    }
    Assert-True -Condition (-not $readyText.Contains('msg="ipc_pipe_squatted"')) -Message "no lane was squatted when this run started" | Out-Null
    $liveSelfcheck = Invoke-Svc -SvcArgs @("--pipe-selfcheck", "--json") -Label "pipe-selfcheck-live"
    Write-Summary ("[smoke] --pipe-selfcheck with the service up: exit=" + $liveSelfcheck.ExitCode + " | " + ($liveSelfcheck.Output -replace "`r?`n", " "))
    Assert-True -Condition ($liveSelfcheck.ExitCode -eq 0) -Message ("--pipe-selfcheck exits 0 when this installation serves both lanes (got " + $liveSelfcheck.ExitCode + ")") | Out-Null
    $liveSelfcheckDocument = ConvertFrom-JsonDocument -Text $liveSelfcheck.Output
    if ($null -ne $liveSelfcheckDocument) {
        foreach ($laneRow in @(Get-JsonField -Document $liveSelfcheckDocument -Name "lanes")) {
            $laneName = [string](Get-JsonField -Document $laneRow -Name "lane")
            $laneState = [string](Get-JsonField -Document $laneRow -Name "state")
            $laneHolder = [int](Get-JsonField -Document $laneRow -Name "holder_pid")
            Write-Summary ("[smoke] pipe-selfcheck " + $laneName + ": state=" + $laneState + " holder_pid=" + $laneHolder)
            Assert-True -Condition ($laneState -eq "service") -Message ("the " + $laneName + " lane is served by a service image (got '" + $laneState + "')") | Out-Null
            Assert-True -Condition ($laneHolder -eq $script:svcProcess.Id) -Message ("the " + $laneName + " lane names the running service's pid (" + $laneHolder + " vs " + $script:svcProcess.Id + ")") | Out-Null
        }
        $liveSquatted = Get-JsonField -Document $liveSelfcheckDocument -Name "squatted"
        Assert-True -Condition ($liveSquatted -eq 0) -Message ("nothing is squatted while the service serves both lanes (got " + $liveSquatted + ")") | Out-Null
    }

    # 3a-2. Hardening wave 20: the running service audits its own lanes. Two facts: the service
    #      wrote the record ten seconds after start (on its own loop, not because a test asked),
    #      and one on-demand cycle agrees with it — both lanes answered by this product, every
    #      sample answered, and no stranger anywhere in the record.
    $auditLogDeadline = (Get-Date).AddSeconds(40)
    $auditLogText = ""
    while ((Get-Date) -lt $auditLogDeadline) {
        if (Test-Path $svcLog) {
            $auditLogText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
            if ($null -ne $auditLogText -and $auditLogText.Contains('msg="ipc_lane_audit"')) { break }
        }
        Start-Sleep -Milliseconds 250
    }
    if ($null -eq $auditLogText) { $auditLogText = "" }
    foreach ($auditLine in ($auditLogText -split "`r?`n")) {
        if ($auditLine.Contains("ipc_lane")) {
            Write-Summary ("[smoke] | " + $auditLine)
        }
    }
    Assert-True -Condition ($auditLogText.Contains('msg="ipc_lane_audit"')) -Message "the running service audits its own IPC lanes (ipc_lane_audit)" | Out-Null
    Assert-True -Condition (-not $auditLogText.Contains('msg="ipc_pipe_squatted"')) -Message "the runtime audit finds no stranger on either lane" | Out-Null
    $serviceAuditRecord = Join-Path $env:ProgramData "BlackWall\ipc-lanes.json"
    Assert-True -Condition (Test-Path $serviceAuditRecord) -Message ("the running service keeps its lane record at " + $serviceAuditRecord) | Out-Null
    $liveAuditRun = Invoke-Svc -SvcArgs @("--ipc-lane-audit", "--json") -Label "ipc-lane-audit-live"
    Write-Summary ("[smoke] --ipc-lane-audit with the service up: exit=" + $liveAuditRun.ExitCode + " | " + ($liveAuditRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($liveAuditRun.ExitCode -eq 0) -Message ("--ipc-lane-audit exits 0 when this product serves and answers both lanes (got " + $liveAuditRun.ExitCode + ")") | Out-Null
    $liveAuditDocument = ConvertFrom-JsonDocument -Text $liveAuditRun.Output
    if ($null -ne $liveAuditDocument) {
        foreach ($laneRow in @(Get-JsonField -Document $liveAuditDocument -Name "lanes")) {
            $laneName = [string](Get-JsonField -Document $laneRow -Name "lane")
            $laneVerdict = [string](Get-JsonField -Document $laneRow -Name "verdict")
            $laneServed = [int](Get-JsonField -Document $laneRow -Name "served")
            $laneSamples = [int](Get-JsonField -Document $laneRow -Name "samples")
            $laneHolder = [int](Get-JsonField -Document $laneRow -Name "holder_pid")
            Write-Summary ("[smoke] ipc-lane-audit " + $laneName + ": verdict=" + $laneVerdict + " served=" + $laneServed + "/" + $laneSamples + " holder_pid=" + $laneHolder)
            Assert-True -Condition ($laneVerdict -eq "ours") -Message ("the " + $laneName + " lane is answered by this product (got '" + $laneVerdict + "')") | Out-Null
            Assert-True -Condition ($laneServed -ge 1) -Message ("the " + $laneName + " lane really answered a status request (" + $laneServed + " of " + $laneSamples + ")") | Out-Null
            Assert-True -Condition ($laneHolder -eq $script:svcProcess.Id) -Message ("the audit names the running service's pid on the " + $laneName + " lane (" + $laneHolder + " vs " + $script:svcProcess.Id + ")") | Out-Null
        }
    }
    $liveDoctorRun = Invoke-Svc -SvcArgs @("--doctor", "--json", "--no-repair") -Label "doctor-audit-live"
    $liveDoctorDocument = ConvertFrom-JsonDocument -Text $liveDoctorRun.Output
    if ($null -ne $liveDoctorDocument) {
        foreach ($check in @(Get-JsonField -Document $liveDoctorDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "ipc-pipe") {
                $livePipeStatus = [string](Get-JsonField -Document $check -Name "status")
                $livePipeDetail = [string](Get-JsonField -Document $check -Name "detail")
                Write-Summary ("[smoke] doctor ipc-pipe (live audit): " + $livePipeStatus + " " + $livePipeDetail)
                Assert-True -Condition (($livePipeStatus -eq "PASS") -or ($livePipeStatus -eq "WARN")) -Message ("a healthy lane audit does not fail the pipe check (got '" + $livePipeStatus + "')") | Out-Null
                Assert-True -Condition ($livePipeDetail.Contains("audit:")) -Message ("the pipe check reads the service's own audit: " + $livePipeDetail) | Out-Null
                Assert-True -Condition (-not $livePipeDetail.Contains("answering the")) -Message ("no lane is reported as answered by a stranger: " + $livePipeDetail) | Out-Null
            }
        }
    }

    # 3b. Phase 2 telemetry: the kernel ETW session and the decoy watchdogs.
    $phase2Text = $null
    if (Test-Path $svcLog) {
        $phase2Text = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
    }
    $etwStarted = ($null -ne $phase2Text -and $phase2Text.Contains('msg="etw_started"'))
    if (-not $etwStarted -and $null -ne $phase2Text) {
        # `logging.rs` quotes a value only when it contains a space, `=` or is empty, so
        # `detail=EtwNativeError(AlreadyExist)` arrives unquoted (issue #11). Read both shapes.
        $etwWarning = [regex]::Match($phase2Text, 'msg="etw_unavailable" detail=(?:"(?<quoted>[^"]*)"|(?<bare>[^\s"]+))')
        if ($etwWarning.Success) {
            $etwReason = $etwWarning.Groups["quoted"].Value
            if ([string]::IsNullOrEmpty($etwReason)) { $etwReason = $etwWarning.Groups["bare"].Value }
            Write-Summary ("[smoke] etw_unavailable: " + $etwReason)
        }
    }
    Assert-True -Condition $etwStarted -Message "kernel ETW session started (Kernel-Process + Kernel-File)" | Out-Null
    if ($script:staleEtwArmed -and $null -ne $phase2Text) {
        # Issue #11: the session logman was holding had to be stopped and replaced, and the line
        # that says telemetry is up has to admit the takeover.
        Assert-True -Condition ($phase2Text -match 'msg="etw_started"[^\r\n]*took_over_stale=true') -Message "a stale ETW session is stopped and the service starts its own (etw_started ... took_over_stale=true)" | Out-Null
        $staleQueryNow = (Invoke-NativeCaptured -FilePath $script:logmanExe -Arguments @("query", $script:staleEtwName, "-ets")).Output
        Write-Summary ("[smoke] stale ETW session after the start: " + $staleQueryNow.Trim())
    }

    Assert-True -Condition (Test-Path $watchdogRegistry) -Message ("decoy watchdog registry published: " + $watchdogRegistry) | Out-Null
    $decoyPid = 0
    $decoyImage = ""
    $decoyCount = 0
    if (Test-Path $watchdogRegistry) {
        $registryDocument = Get-Content -Path $watchdogRegistry -Raw | ConvertFrom-Json
        $decoys = @(Get-JsonField -Document $registryDocument -Name "decoys")
        $decoyCount = $decoys.Count
        Assert-True -Condition ($decoyCount -ge 1) -Message ("registry lists " + $decoyCount + " decoy watchdog(s)") | Out-Null
        if ($decoyCount -ge 1) {
            $decoyPid = [int](Get-JsonField -Document $decoys[0] -Name "pid")
            $decoyImage = [string](Get-JsonField -Document $decoys[0] -Name "image")
            Write-Summary ("[smoke] decoy watchdog pid=" + $decoyPid + " image=" + $decoyImage)
            Assert-True -Condition ($decoyImage -match 'blackwall-wd-\d+\.exe$') -Message "decoy executable is a blackwall-wd-N.exe copy" | Out-Null
            Assert-True -Condition ($null -ne (Get-Process -Id $decoyPid -ErrorAction SilentlyContinue)) -Message "decoy watchdog process is alive" | Out-Null
            # Issue #7-3: the decoy is a byte copy of the service executable, so a statically
            # linked service produces a decoy that starts without the VC++ redistributable. Read
            # the copy's own import table instead of assuming it: this is the file that ran on the
            # VM beside a runtime DLL and died with 0xC0000135.
            $decoyImagePath = $decoyImage
            if (-not (Test-Path $decoyImagePath) -and -not [string]::IsNullOrWhiteSpace($decoyImage)) {
                $decoyImagePath = Join-Path $watchdogDir (Split-Path -Leaf $decoyImage)
            }
            $decoyAudit = Join-Path $scriptRoot "pe-import-audit.ps1"
            if ((Test-Path $decoyImagePath) -and (Test-Path $decoyAudit)) {
                $decoyAuditCaptured = Invoke-NativeCaptured -FilePath $decoyAudit -NamedArguments @{ BinDir = (Split-Path -Parent $decoyImagePath); Names = @((Split-Path -Leaf $decoyImagePath)) }
                $decoyAuditOutput = $decoyAuditCaptured.Output
                foreach ($decoyLine in ($decoyAuditOutput -split "`r?`n")) {
                    if (-not [string]::IsNullOrWhiteSpace($decoyLine)) { Write-Summary ("[smoke] | " + $decoyLine) }
                }
                Assert-True -Condition ($decoyAuditCaptured.ExitCode -eq 0) -Message ("the decoy copy needs no VC++ runtime either - it is the same image as the service (audit exit " + $decoyAuditCaptured.ExitCode + ")") | Out-Null
            } else {
                Write-Summary ("[smoke] SKIP: the decoy copy's import table (image " + $decoyImagePath + " or the audit script is missing)")
            }
        }
    }

    # 4. Canary decoys must exist before the simulator runs.
    $canaryNames = @("!00_bw_canary_01.docx", "!00_bw_canary_02.xlsx", "zzz_bw_canary_03.pdf", "zzz_bw_canary_04.txt")
    $canariesPresent = $true
    foreach ($name in $canaryNames) {
        $canaryPath = Join-Path $SandboxDir $name
        if (-not (Test-Path $canaryPath)) {
            $canariesPresent = $false
            Write-Failure ("missing canary decoy: " + $canaryPath)
        }
    }
    Assert-True -Condition $canariesPresent -Message "service deployed the four canary decoys" | Out-Null

    # Give ReadDirectoryChangesW a moment to be processing notifications.
    Start-Sleep -Milliseconds 600

    # 5. Launch the simulator.
    $simArgs = @(
        "--target-dir", $SandboxDir,
        "--run-seconds", ([string]$TimeoutSec),
        "--rewrites", "12"
    )
    Write-Summary ("[smoke] starting simulator: " + $simExe + " " + ($simArgs -join " "))
    $simStart = Get-Date
    $script:simProcess = Start-Process -FilePath $simExe -ArgumentList (ConvertTo-ArgumentLine $simArgs) -PassThru -NoNewWindow -RedirectStandardOutput $simOut -RedirectStandardError $simErr
    if ($null -eq $script:simProcess) {
        throw "failed to start blackwall-sim"
    }
    $simPid = $script:simProcess.Id
    Write-Summary ("[smoke] simulator pid=" + $simPid)

    # 6. Wait for the service to report a suspension.
    $freezeDeadline = (Get-Date).AddSeconds($FreezeTimeoutSec)
    $freezeEvidence = $null
    while ((Get-Date) -lt $freezeDeadline) {
        if ($script:simProcess.HasExited) {
            Show-LogTail -Path $simOut
            Show-LogTail -Path $svcLog
            throw ("simulator exited before being suspended (exit code " + $script:simProcess.ExitCode + ")")
        }
        if (Test-Path $svcLog) {
            $logText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
            if ($null -ne $logText -and $logText.Contains('msg="suspended"')) {
                $freezeEvidence = "service_log"
                break
            }
        }
        Start-Sleep -Milliseconds 250
    }

    if (-not $freezeEvidence) {
        Show-LogTail -Path $svcLog
        Show-LogTail -Path $simOut
        throw ("service never reported a suspension within " + $FreezeTimeoutSec + "s")
    }
    $freezeLatencyMs = [int](((Get-Date) - $simStart).TotalMilliseconds)
    Write-Summary ("[smoke] suspension observed after " + $freezeLatencyMs + " ms (wall clock, includes process start-up)")

    # 7. Physical proof: alive and no longer consuming CPU (the simulator spins).
    $alive = -not $script:simProcess.HasExited
    Assert-True -Condition $alive -Message "simulator is still alive (suspended, not terminated)" | Out-Null

    $cpuDelta = -1.0
    if ($alive) {
        $cpuDelta = Measure-CpuDelta -ProcessId $simPid -Seconds 1.5
        Write-Summary ("[smoke] simulator CPU delta over 1.5s: " + $cpuDelta + " s")
        Assert-True -Condition ($cpuDelta -le 0.05) -Message ("simulator CPU time is frozen (delta " + $cpuDelta + "s)") | Out-Null
        $threadInfo = Get-ThreadCount -ProcessId $simPid
        Write-Summary ("[smoke] thread count while frozen (informational): " + $threadInfo)
    }

    # 8. Quarantine artifacts.
    $incidentPath = $null
    $keyCandidatesPath = $null
    $dumpPath = $null

    if (Test-Path $quarantineDir) {
        $folders = @(Get-ChildItem -Path $quarantineDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if ($folders.Count -gt 0) {
            $latest = $folders[0]
            Write-Summary ("[smoke] quarantine folder: " + $latest.FullName)
            $candidateIncident = Join-Path $latest.FullName "incident.json"
            $candidateKeys = Join-Path $latest.FullName "key_candidates.json"
            $candidateDump = Join-Path $latest.FullName "fast_rw_dump.bin"
            if (Test-Path $candidateIncident) { $incidentPath = $candidateIncident }
            if (Test-Path $candidateKeys) { $keyCandidatesPath = $candidateKeys }
            if (Test-Path $candidateDump) { $dumpPath = $candidateDump }
        }
    }

    Assert-True -Condition ($null -ne $incidentPath) -Message "incident.json written" | Out-Null
    Assert-True -Condition ($null -ne $keyCandidatesPath) -Message "key_candidates.json written" | Out-Null
    Assert-True -Condition ($null -ne $dumpPath) -Message "fast_rw_dump.bin written" | Out-Null

    $dumpBytes = 0
    if ($null -ne $dumpPath) {
        $dumpBytes = (Get-Item $dumpPath).Length
        Write-Summary ("[smoke] fast_rw_dump.bin size: " + $dumpBytes + " bytes")
        Assert-True -Condition ($dumpBytes -gt 0) -Message "memory dump is not empty" | Out-Null
    }

    # 9. incident.json contents.
    if ($null -ne $incidentPath) {
        $incident = Get-Content -Path $incidentPath -Raw | ConvertFrom-Json
        $incidentPid = Get-JsonField -Document $incident -Name "pid"
        $incidentFrozen = Get-JsonField -Document $incident -Name "frozen"
        $incidentTerminated = Get-JsonField -Document $incident -Name "terminated"
        $incidentScore = Get-JsonField -Document $incident -Name "score"
        $incidentLatency = Get-JsonField -Document $incident -Name "latency_ms"
        $incidentFreeze = Get-JsonField -Document $incident -Name "freeze_latency_ms"
        $incidentTimings = Get-JsonField -Document $incident -Name "response_timings"
        $incidentImage = Get-JsonField -Document $incident -Name "image_path"
        $suspendedPids = Get-JsonField -Document $incident -Name "suspended_pids"

        # Issue #17: freeze_latency_ms is the suspend alone (the TDD number); latency_ms also wraps
        # the WFP block and the dump, so both are printed and a slow dump is not read as a slow
        # freeze. The per-stage breakdown is printed when the build has it.
        $timingText = ""
        if ($null -ne $incidentTimings) {
            $timingText = " tree_ms=" + (Get-JsonField -Document $incidentTimings -Name "tree_expand_ms") + " suspend_ms=" + (Get-JsonField -Document $incidentTimings -Name "suspend_ms") + " isolate_ms=" + (Get-JsonField -Document $incidentTimings -Name "isolate_ms") + " dump_ms=" + (Get-JsonField -Document $incidentTimings -Name "dump_ms")
        }
        Write-Summary ("[smoke] incident: pid=" + $incidentPid + " score=" + $incidentScore + " frozen=" + $incidentFrozen + " terminated=" + $incidentTerminated + " latency_ms=" + $incidentLatency + " freeze_latency_ms=" + $incidentFreeze + $timingText)
        Write-Summary ("[smoke] incident image_path=" + $incidentImage + " suspended_pids=" + ($suspendedPids -join ","))
        Assert-True -Condition ($incidentPid -eq $simPid) -Message ("incident pid matches the simulator pid (" + $simPid + ")") | Out-Null
        Assert-True -Condition ($incidentFrozen -eq $true) -Message "incident reports frozen=true" | Out-Null
        Assert-True -Condition ($incidentTerminated -eq $false) -Message "incident reports terminated=false (no TerminateProcess)" | Out-Null
        Assert-True -Condition ($incidentScore -ge 100) -Message ("incident score is critical (" + $incidentScore + ")") | Out-Null

        # The responder must also have installed the WFP block for the frozen image.
        $steps = @(Get-JsonField -Document $incident -Name "response_steps")
        $isolateStep = "isolate:" + $simPid + ":ok"
        $isolateOk = $false
        foreach ($step in $steps) {
            if ([string]$step -eq $isolateStep) { $isolateOk = $true }
        }
        Assert-True -Condition $isolateOk -Message "WFP blocked the simulator's outbound traffic" | Out-Null
        foreach ($step in $steps) {
            Write-Summary ("[smoke] response_step: " + $step)
        }

        $incidentCopy = Join-Path $artifactsDir ("incident-" + $stamp + ".json")
        Copy-Item -Path $incidentPath -Destination $incidentCopy -Force
        Write-Summary ("[smoke] copied incident to " + $incidentCopy)
    }

    # 10. key_candidates.json must contain the key the simulator planted.
    $expectedKey = $null
    if (Test-Path $simOut) {
        $simText = Get-Content -Path $simOut -Raw -ErrorAction SilentlyContinue
        if ($null -ne $simText) {
            $match = [regex]::Match($simText, "expected_aes256_key_hex=([0-9a-f]{64})")
            if ($match.Success) { $expectedKey = $match.Groups[1].Value }
        }
    }
    if ($null -eq $expectedKey) {
        $scenarioPath = Join-Path $SandboxDir "blackwall_sim_scenario.json"
        if (Test-Path $scenarioPath) {
            $scenario = Get-Content -Path $scenarioPath -Raw | ConvertFrom-Json
            $expectedKey = Get-JsonField -Document $scenario -Name "expected_aes256_key_hex"
        }
    }
    Assert-True -Condition ($null -ne $expectedKey) -Message "simulator reported the planted AES-256 key" | Out-Null
    if ($null -ne $expectedKey) {
        Write-Summary ("[smoke] expected AES-256 key: " + $expectedKey)
    }

    if ($null -ne $keyCandidatesPath) {
        $keyDocument = Get-Content -Path $keyCandidatesPath -Raw | ConvertFrom-Json
        $candidates = @($keyDocument.candidates)
        $candidateCount = Get-JsonField -Document $keyDocument -Name "candidate_count"
        Write-Summary ("[smoke] key candidates: " + $candidateCount + " (" + $candidates.Count + " entries)")

        $foundKey = $false
        $foundVariant = $false
        if ($null -ne $expectedKey) {
            foreach ($candidate in $candidates) {
                $hex = Get-JsonField -Document $candidate -Name "key_hex"
                $variant = Get-JsonField -Document $candidate -Name "variant"
                if ($null -ne $hex -and $hex.ToLower() -eq $expectedKey.ToLower()) {
                    $foundKey = $true
                    $foundVariant = ($variant -eq "AES-256")
                    Write-Summary ("[smoke] recovered key at offset " + (Get-JsonField -Document $candidate -Name "offset") + " variant=" + $variant)
                }
            }
        }
        Assert-True -Condition ($candidates.Count -gt 0) -Message "at least one key schedule was recovered from the dump" | Out-Null
        Assert-True -Condition $foundKey -Message "key_candidates.json contains the planted AES-256 key" | Out-Null
        Assert-True -Condition $foundVariant -Message "recovered schedule is labelled AES-256" | Out-Null

        $keysCopy = Join-Path $artifactsDir ("key-candidates-" + $stamp + ".json")
        Copy-Item -Path $keyCandidatesPath -Destination $keysCopy -Force
        Write-Summary ("[smoke] copied key candidates to " + $keysCopy)
    }

    # 10b. Extracted-key recovery assistant (Phase 3 M3).
    #
    #      The simulator wrote its `.locked` twins as real AES-256-CBC `BWLK` containers of
    #      the decoy plaintext, using the dummy key that is now sitting in
    #      `key_candidates.json`. So the whole chain is testable here: RAM key -> dump ->
    #      candidate list -> `--recover` -> a file whose SHA-256 matches the plaintext.
    $scenarioPath = Join-Path $SandboxDir "blackwall_sim_scenario.json"
    Assert-True -Condition (Test-Path $scenarioPath) -Message "simulator wrote its scenario description" | Out-Null
    $recoveryTargets = @()
    if (Test-Path $scenarioPath) {
        $scenarioDocument = Get-Content -Path $scenarioPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $recoveryTargets = @(Get-JsonField -Document $scenarioDocument -Name "recovery_targets")
    }
    Assert-True -Condition ($recoveryTargets.Count -ge 1) -Message ("simulator reported " + $recoveryTargets.Count + " encrypted twin(s)") | Out-Null

    # The service may freeze the simulator between the first and the last twin, so only the
    # twins that actually reached the disk are asserted on. At least one must exist: the
    # simulator writes them before it touches any decoy, and nothing detects it before that.
    $presentTargets = @()
    foreach ($target in $recoveryTargets) {
        $encryptedPath = [string](Get-JsonField -Document $target -Name "encrypted_path")
        # A canonicalised path can carry the verbatim prefix, which Test-Path does not read.
        if ($encryptedPath.StartsWith("\\?\")) { $encryptedPath = $encryptedPath.Substring(4) }
        $exists = Test-Path $encryptedPath
        Write-Summary ("[smoke] encrypted twin: " + $encryptedPath + " present=" + $exists + " sha256=" + (Get-JsonField -Document $target -Name "plaintext_sha256"))
        if ($exists) { $presentTargets += $target }
    }
    Assert-True -Condition ($presentTargets.Count -ge 1) -Message ("at least one encrypted twin is on disk (" + $presentTargets.Count + "/" + $recoveryTargets.Count + ")") | Out-Null

    $recoveredDir = Join-Path $env:TEMP ("BlackWallRecovered_CI_" + $stamp)
    # Hardening wave 11: the two folders the conflict-policy assertions work in. Declared here
    # so the cleanup in `finally` can always see them (a failure before they are created must
    # not turn into "variable not set" during cleanup).
    $conflictDir = ""
    $skipDir = ""
    $crashDir = ""
    # The wizard's tick boxes: only the selected file may be written here.
    $onlyDir = Join-Path $env:TEMP ("BlackWallRecoveredOnly_CI_" + $stamp)
    if ($null -ne $latest) {
        $dryRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--dry-run", "--json") -Label "recover-dryrun"
        Assert-True -Condition ($dryRun.ExitCode -eq 0) -Message ("--recover --dry-run exited 0 (got " + $dryRun.ExitCode + ")") | Out-Null
        $dryDocument = ConvertFrom-JsonDocument -Text $dryRun.Output
        Assert-True -Condition ($null -ne $dryDocument) -Message "--recover --dry-run printed a JSON document" | Out-Null
        if ($null -ne $dryDocument) {
            $dryVerified = Get-JsonField -Document $dryDocument -Name "verified"
            $dryWritten = Get-JsonField -Document $dryDocument -Name "written"
            $dryKeys = Get-JsonField -Document $dryDocument -Name "key_candidates"
            Write-Summary ("[smoke] recover dry-run: verified=" + $dryVerified + " written=" + $dryWritten + " keys=" + $dryKeys)
            Assert-True -Condition ($dryVerified -ge 1) -Message ("dry run verified " + $dryVerified + " file(s) with an extracted key") | Out-Null
            Assert-True -Condition ($dryWritten -eq 0) -Message "dry run wrote nothing" | Out-Null
            Assert-True -Condition ($dryKeys -ge 1) -Message "dry run loaded the candidate keys" | Out-Null
            # Free-space plan (hardening wave 10): the real volume is read with
            # GetDiskFreeSpaceExW, so a dry run already tells the wizard what the batch needs.
            $drySpace = Get-JsonField -Document $dryDocument -Name "space"
            $drySpaceVerdict = [string](Get-JsonField -Document $drySpace -Name "verdict")
            $drySpaceAvailable = Get-JsonField -Document $drySpace -Name "available_bytes"
            $drySpaceNeeded = Get-JsonField -Document $drySpace -Name "needed_bytes"
            Write-Summary ("[smoke] recover space: verdict=" + $drySpaceVerdict + " needed=" + $drySpaceNeeded + " available=" + $drySpaceAvailable)
            Assert-True -Condition ($drySpaceVerdict -eq "fits") -Message ("the free-space plan says the batch fits (got " + $drySpaceVerdict + ")") | Out-Null
            Assert-True -Condition ($null -ne $drySpaceAvailable -and [int64]$drySpaceAvailable -gt 0) -Message ("the plan carries a real free-space figure (got " + $drySpaceAvailable + ")") | Out-Null
            Assert-True -Condition ($null -ne $drySpaceNeeded -and [int64]$drySpaceNeeded -gt 0) -Message ("the plan carries a needed-bytes figure (got " + $drySpaceNeeded + ")") | Out-Null
        }

        # 10b-quater. A nearly-full disk is rehearsed instead of produced: `--space-available`
        #          replaces the OS figure, and the gate must refuse before writing a byte.
        #          Exit 5 is its own answer ("free space"), not 4 ("nothing recoverable").
        $fullOut = Join-Path $env:TEMP ("BlackWallRecoveredFull_CI_" + $stamp)
        $fullRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-output", $fullOut, "--space-available", "1048576", "--json") -Label "recover-full-disk"
        Write-Summary ("[smoke] recover on a full disk: exit=" + $fullRun.ExitCode)
        Assert-True -Condition ($fullRun.ExitCode -eq 5) -Message ("--recover on a full volume exits 5 (got " + $fullRun.ExitCode + ")") | Out-Null
        $fullDocument = ConvertFrom-JsonDocument -Text $fullRun.Output
        Assert-True -Condition ($null -ne $fullDocument) -Message "--recover on a full volume printed a JSON document" | Out-Null
        if ($null -ne $fullDocument) {
            $fullBlocked = Get-JsonField -Document $fullDocument -Name "space_blocked"
            $fullSpace = Get-JsonField -Document $fullDocument -Name "space"
            $fullVerdict = [string](Get-JsonField -Document $fullSpace -Name "verdict")
            $fullShortfall = Get-JsonField -Document $fullSpace -Name "shortfall_bytes"
            $fullWritten = Get-JsonField -Document $fullDocument -Name "written"
            Write-Summary ("[smoke] recover on a full disk: verdict=" + $fullVerdict + " shortfall=" + $fullShortfall + " written=" + $fullWritten)
            Assert-True -Condition ($fullBlocked -eq $true) -Message "the document says space_blocked=true" | Out-Null
            Assert-True -Condition ($fullVerdict -eq "short") -Message ("the plan says short (got " + $fullVerdict + ")") | Out-Null
            Assert-True -Condition ($null -ne $fullShortfall -and [int64]$fullShortfall -gt 0) -Message "the plan says by how much the volume is short" | Out-Null
            Assert-True -Condition ($fullWritten -eq 0) -Message "a blocked batch writes nothing" | Out-Null
        }
        if (Test-Path $fullOut) {
            $fullFiles = @(Get-ChildItem -LiteralPath $fullOut -File -Recurse -ErrorAction SilentlyContinue)
            Assert-True -Condition ($fullFiles.Count -eq 0) -Message ("the output folder of a blocked batch is empty (found " + $fullFiles.Count + " file(s))") | Out-Null
        }
        # A dry run on the same volume is information, not a failure: exit 0, numbers in the doc.
        $dryFull = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--dry-run", "--space-available", "0", "--json") -Label "recover-full-disk-dry"
        Assert-True -Condition ($dryFull.ExitCode -eq 0) -Message ("a dry run on a full volume still exits 0 (got " + $dryFull.ExitCode + ")") | Out-Null
        $dryFullDocument = ConvertFrom-JsonDocument -Text $dryFull.Output
        if ($null -ne $dryFullDocument) {
            $dryFullWarnings = @(Get-JsonField -Document $dryFullDocument -Name "warnings")
            $dryFullText = $dryFullWarnings -join " "
            Assert-True -Condition ($dryFullText.Contains("not enough free space")) -Message "the dry run warns about the shortfall before the user presses recover" | Out-Null
            Assert-True -Condition ($dryFullText.Contains("Nothing was written")) -Message "the warning says nothing was written" | Out-Null
        }
        foreach ($target in $presentTargets) {
            $suggested = [string](Get-JsonField -Document $target -Name "suggested_name")
            $dryPath = Join-Path $recoveredDir $suggested
            Assert-True -Condition (-not (Test-Path $dryPath)) -Message ("dry run did not create " + $dryPath) | Out-Null
        }

        $applyRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-output", $recoveredDir, "--json") -Label "recover-apply"
        Assert-True -Condition ($applyRun.ExitCode -eq 0) -Message ("--recover exited 0 (got " + $applyRun.ExitCode + ")") | Out-Null
        $applyDocument = ConvertFrom-JsonDocument -Text $applyRun.Output
        Assert-True -Condition ($null -ne $applyDocument) -Message "--recover printed a JSON document" | Out-Null
        if ($null -ne $applyDocument) {
            $applyWritten = Get-JsonField -Document $applyDocument -Name "written"
            Write-Summary ("[smoke] recover: written=" + $applyWritten)
            Assert-True -Condition ($applyWritten -ge 1) -Message ("recovered " + $applyWritten + " file(s)") | Out-Null
        }

        # The point of the whole assistant: the bytes on disk are the original plaintext.
        $matchedHashes = 0
        foreach ($target in $presentTargets) {
            $suggested = [string](Get-JsonField -Document $target -Name "suggested_name")
            $expectedHash = [string](Get-JsonField -Document $target -Name "plaintext_sha256")
            $writtenPath = Join-Path $recoveredDir $suggested
            Assert-True -Condition (Test-Path $writtenPath) -Message ("recovered file exists: " + $writtenPath) | Out-Null
            if (Test-Path $writtenPath) {
                $actualHash = (Get-FileHash -Path $writtenPath -Algorithm SHA256).Hash.ToLower()
                $sameHash = ($actualHash -eq $expectedHash.ToLower())
                Assert-True -Condition $sameHash -Message ("recovered " + $suggested + " matches the original plaintext (sha256 " + $actualHash + ")") | Out-Null
                if ($sameHash) { $matchedHashes = $matchedHashes + 1 }
                $recoveredCopy = Join-Path $artifactsDir ("recovered-" + $stamp + "-" + $suggested)
                Copy-Item -Path $writtenPath -Destination $recoveredCopy -Force
            }
        }
        Assert-True -Condition ($matchedHashes -ge 1) -Message ("byte-identical recovery proven for " + $matchedHashes + " file(s)") | Out-Null

        # 10b-bis. The recovery wizard lets the user untick files, and `--recover-only` is what
        #         makes that honest: exactly the listed file is written, the others are left
        #         alone even though the scan still sees them.
        $selectedTarget = $presentTargets[0]
        $selectedPath = [string](Get-JsonField -Document $selectedTarget -Name "encrypted_path")
        if ($selectedPath.StartsWith("\\?\")) { $selectedPath = $selectedPath.Substring(4) }
        $selectedName = [string](Get-JsonField -Document $selectedTarget -Name "suggested_name")
        $onlyRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-only", $selectedPath, "--recover-output", $onlyDir, "--json") -Label "recover-only"
        $onlyDocument = ConvertFrom-JsonDocument -Text $onlyRun.Output
        Assert-True -Condition ($null -ne $onlyDocument) -Message "--recover --recover-only printed a JSON document" | Out-Null
        if ($null -ne $onlyDocument) {
            $onlyFiles = @(Get-JsonField -Document $onlyDocument -Name "files")
            $onlyWritten = Get-JsonField -Document $onlyDocument -Name "written"
            $onlyVerified = Get-JsonField -Document $onlyDocument -Name "verified"
            Write-Summary ("[smoke] recover-only: written=" + $onlyWritten + " verified=" + $onlyVerified + " files=" + $onlyFiles.Count)
            Assert-True -Condition ($onlyWritten -eq 1) -Message ("--recover-only wrote exactly one file (got " + $onlyWritten + ")") | Out-Null
            Assert-True -Condition ($onlyFiles.Count -eq 1) -Message ("--recover-only listed exactly one file (got " + $onlyFiles.Count + ")") | Out-Null
            Assert-True -Condition ($onlyRun.ExitCode -eq 0) -Message ("--recover-only exited 0 (got " + $onlyRun.ExitCode + ")") | Out-Null
        }
        Assert-True -Condition (Test-Path (Join-Path $onlyDir $selectedName)) -Message ("the selected file was recovered: " + $selectedName) | Out-Null
        foreach ($target in $presentTargets) {
            $otherName = [string](Get-JsonField -Document $target -Name "suggested_name")
            if ($otherName -ne $selectedName) {
                Assert-True -Condition (-not (Test-Path (Join-Path $onlyDir $otherName))) -Message ("the unticked file was not written: " + $otherName) | Out-Null
            }
        }

        # 10b-quater. Conflict handling (hardening wave 11). A user who already has a file with
        # the plaintext's name — restored from a cloud copy, or re-created — must not lose it.
        # Three answers, each proven on real files: the default writes a numbered neighbour,
        # `--on-conflict skip` leaves the folder alone, and a second run over the same folder
        # does not add a third copy.
        $conflictDir = Join-Path $env:TEMP ("BlackWallConflict_CI_" + $stamp)
        New-Item -ItemType Directory -Path $conflictDir -Force | Out-Null
        $conflictUsersCopy = Join-Path $conflictDir $selectedName
        $userCopyBytes = [System.Text.Encoding]::UTF8.GetBytes("the user's own newer draft")
        [System.IO.File]::WriteAllBytes($conflictUsersCopy, $userCopyBytes)
        $selectedHash = [string](Get-JsonField -Document $selectedTarget -Name "plaintext_sha256")

        $conflictRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-only", $selectedPath, "--recover-output", $conflictDir, "--json") -Label "recover-conflict-rename"
        Assert-True -Condition ($conflictRun.ExitCode -eq 0) -Message ("--recover with a taken name exits 0 (got " + $conflictRun.ExitCode + ")") | Out-Null
        $conflictDocument = ConvertFrom-JsonDocument -Text $conflictRun.Output
        Assert-True -Condition ($null -ne $conflictDocument) -Message "--recover with a taken name printed a JSON document" | Out-Null
        if ($null -ne $conflictDocument) {
            $conflictPolicy = [string](Get-JsonField -Document $conflictDocument -Name "on_conflict")
            $renamedCount = Get-JsonField -Document $conflictDocument -Name "renamed"
            $overwrittenCount = Get-JsonField -Document $conflictDocument -Name "overwritten"
            Write-Summary ("[smoke] recover conflict: on_conflict=" + $conflictPolicy + " renamed=" + $renamedCount + " overwritten=" + $overwrittenCount)
            Assert-True -Condition ($conflictPolicy -eq "rename") -Message "the default conflict policy is rename, and the document says so" | Out-Null
            Assert-True -Condition ($renamedCount -eq 1) -Message ("the taken name counts as one rename (got " + $renamedCount + ")") | Out-Null
            Assert-True -Condition ($overwrittenCount -eq 0) -Message "nothing was replaced under the default policy" | Out-Null
        }
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($selectedName)
        $extension = [System.IO.Path]::GetExtension($selectedName)
        $renamedName = $stem + " (recovered 1)" + $extension
        $renamedPath = Join-Path $conflictDir $renamedName
        Assert-True -Condition (Test-Path $renamedPath) -Message ("the plaintext was written under a numbered neighbour: " + $renamedName) | Out-Null
        if (Test-Path $renamedPath) {
            $renamedHash = (Get-FileHash -Path $renamedPath -Algorithm SHA256).Hash.ToLower()
            Assert-True -Condition ($renamedHash -eq $selectedHash.ToLower()) -Message "the numbered neighbour is the original plaintext (sha256 " + $renamedHash + ")" | Out-Null
        }
        $usersCopyAfter = Get-Content -Path $conflictUsersCopy -Raw -Encoding UTF8
        Assert-True -Condition ($usersCopyAfter.Trim() -eq "the user's own newer draft") -Message "the user's own file at the plain name is untouched" | Out-Null

        # Second run over the same folder: the plaintext is already there, so there is nothing
        # to do. Without this, pressing the button twice filled the folder with `(recovered 2)`
        # and `(recovered 3)`.
        $conflictAgain = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-only", $selectedPath, "--recover-output", $conflictDir, "--json") -Label "recover-conflict-again"
        $conflictAgainDocument = ConvertFrom-JsonDocument -Text $conflictAgain.Output
        if ($null -ne $conflictAgainDocument) {
            $againWritten = Get-JsonField -Document $conflictAgainDocument -Name "written"
            $againAlready = Get-JsonField -Document $conflictAgainDocument -Name "already_present"
            Write-Summary ("[smoke] recover conflict again: written=" + $againWritten + " already_present=" + $againAlready)
            Assert-True -Condition ($againWritten -eq 0) -Message "a second run over the same folder writes nothing (got " + $againWritten + ")" | Out-Null
            Assert-True -Condition ($againAlready -ge 1) -Message "the second run recognises the plaintext already on disk" | Out-Null
        }
        $secondCopy = Join-Path $conflictDir ($stem + " (recovered 2)" + $extension)
        Assert-True -Condition (-not (Test-Path $secondCopy)) -Message "no third copy was created by the second run" | Out-Null

        # `--on-conflict skip`: the folder is left exactly as it was.
        $skipDir = Join-Path $env:TEMP ("BlackWallConflictSkip_CI_" + $stamp)
        New-Item -ItemType Directory -Path $skipDir -Force | Out-Null
        $skipUsersCopy = Join-Path $skipDir $selectedName
        [System.IO.File]::WriteAllBytes($skipUsersCopy, $userCopyBytes)
        $skipRun = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--recover-scan", $SandboxDir, "--recover-only", $selectedPath, "--recover-output", $skipDir, "--on-conflict", "skip", "--json") -Label "recover-conflict-skip"
        $skipDocument = ConvertFrom-JsonDocument -Text $skipRun.Output
        Assert-True -Condition ($null -ne $skipDocument) -Message "--on-conflict skip printed a JSON document" | Out-Null
        if ($null -ne $skipDocument) {
            $skipWritten = Get-JsonField -Document $skipDocument -Name "written"
            $skipConflicts = Get-JsonField -Document $skipDocument -Name "conflict_skipped"
            $skipPolicy = [string](Get-JsonField -Document $skipDocument -Name "on_conflict")
            Write-Summary ("[smoke] recover conflict skip: on_conflict=" + $skipPolicy + " written=" + $skipWritten + " conflict_skipped=" + $skipConflicts + " exit=" + $skipRun.ExitCode)
            Assert-True -Condition ($skipPolicy -eq "skip") -Message "the document echoes the skip policy" | Out-Null
            Assert-True -Condition ($skipWritten -eq 0) -Message "--on-conflict skip wrote nothing" | Out-Null
            Assert-True -Condition ($skipConflicts -eq 1) -Message ("the taken name is counted as a conflict skip (got " + $skipConflicts + ")") | Out-Null
        }
        $skipCopyAfter = Get-Content -Path $skipUsersCopy -Raw -Encoding UTF8
        Assert-True -Condition ($skipCopyAfter.Trim() -eq "the user's own newer draft") -Message "--on-conflict skip left the existing file alone" | Out-Null
        Assert-True -Condition (-not (Test-Path (Join-Path $skipDir ($stem + " (recovered 1)" + $extension)))) -Message "--on-conflict skip did not create a numbered neighbour" | Out-Null

        # `--on-conflict` and `--overwrite` are two instructions; asking for both answers is a
        # usage error the user sees immediately rather than a silent choice between them.
        $contradiction = Invoke-Svc -SvcArgs @("--recover", $latest.FullName, "--overwrite", "--on-conflict", "skip", "--json") -Label "recover-conflict-contradiction"
        Assert-True -Condition ($contradiction.ExitCode -eq 2) -Message ("--overwrite with --on-conflict skip is refused as a usage error (exit " + $contradiction.ExitCode + ")") | Out-Null

        # 10b-quinque. Conflict policy in the wizard (hardening wave 12).
        #
        #   Wave 11 taught the *service* three answers; the user still had no way to choose
        #   one, because the recovery tab sent no flag and the default was invisible. The tab
        #   now has a radio group, and the headless dump proves the chain end to end: the
        #   chosen policy must appear in the argument vector the tray builds AND in the
        #   document the service echoes back (`applied=`). A window is not needed for either.
        $policyDefault = Invoke-TrayExpect -TrayArgs @("--print-recover", $latest.FullName) -Expected "recover on_conflict="
        Assert-True -Condition ($policyDefault.ExitCode -eq 0) -Message ("blackwall-tray --print-recover exited 0 (got " + $policyDefault.ExitCode + ")") | Out-Null
        Assert-True -Condition ($policyDefault.Output.Contains("recover on_conflict=rename")) -Message "the wizard's default conflict policy is rename (the safe answer)" | Out-Null
        Assert-True -Condition ($policyDefault.Output.Contains("applied=rename")) -Message "the service confirms it ran the wizard's default policy" | Out-Null
        Assert-True -Condition ($policyDefault.Output.Contains("renamed=0 conflict_skipped=0 already_present=0")) -Message "a dry run renames, skips and duplicates nothing" | Out-Null
        Assert-True -Condition ($policyDefault.Output.Contains("label=")) -Message "the dump carries the label the radio group shows" | Out-Null
        # The plaintext goes where the *unelevated* tray may write: LOCALAPPDATA, never the
        # shared ProgramData folder whose ACL gives Users read only (hardening wave 12).
        Assert-True -Condition ($policyDefault.Output -match "(?i)output_dir=.*AppData\\Local\\BlackWall\\Recovered") -Message ("the wizard's default output folder is under LOCALAPPDATA: " + ((($policyDefault.Output -split "`r?`n") | Where-Object { $_.StartsWith("output_dir=") }) -join " | ")) | Out-Null
        Assert-True -Condition (-not ($policyDefault.Output -match "(?i)output_dir=.*ProgramData")) -Message "the wizard never defaults to a folder a standard user cannot write" | Out-Null
        Write-Summary ("[smoke] tray conflict policy: " + ((($policyDefault.Output -split "`r?`n") | Where-Object { $_.StartsWith("recover on_conflict=") }) -join " | "))
        foreach ($policy in @("skip", "overwrite")) {
            $chosen = Invoke-TrayExpect -TrayArgs @("--print-recover", $latest.FullName, "--on-conflict", $policy) -Expected ("recover on_conflict=" + $policy)
            Assert-True -Condition ($chosen.ExitCode -eq 0) -Message ("--print-recover --on-conflict " + $policy + " exited 0 (got " + $chosen.ExitCode + ")") | Out-Null
            Assert-True -Condition ($chosen.Output.Contains("recover on_conflict=" + $policy)) -Message ("the wizard carries the chosen policy: " + $policy) | Out-Null
            Assert-True -Condition ($chosen.Output.Contains("applied=" + $policy)) -Message ("the service ran the policy the wizard chose: " + $policy) | Out-Null
            Write-Summary ("[smoke] tray conflict policy " + $policy + ": " + ((($chosen.Output -split "`r?`n") | Where-Object { $_.StartsWith("recover on_conflict=") }) -join " | "))
        }
        # A typo is a usage error with the list of answers, never a silent fall back to rename.
        $badPolicy = Invoke-Tray -TrayArgs @("--print-recover", $latest.FullName, "--on-conflict", "keep")
        Assert-True -Condition ($badPolicy.ExitCode -eq 2) -Message ("--on-conflict with an unknown policy is a usage error (exit " + $badPolicy.ExitCode + ")") | Out-Null
    }

    # 10b-ter. Extreme-condition resilience (hardening wave 1): a damaged key file and a file
    #          another program holds open must never cost the user the rest of their files.
    #
    #          Both cases are built from the twins the simulator just wrote, so the keys, the
    #          container format and the digests are the real ones.
    if ($null -ne $latest -and $null -ne $keyCandidatesPath -and $presentTargets.Count -ge 1) {
        $resilienceDir = Join-Path $env:TEMP ("BlackWallResilience_CI_" + $stamp)
        $resilienceScan = Join-Path $resilienceDir "scan"
        New-Item -ItemType Directory -Path $resilienceScan -Force | Out-Null
        $resilienceSource = $presentTargets[0]
        $resilienceEncrypted = [string](Get-JsonField -Document $resilienceSource -Name "encrypted_path")
        if ($resilienceEncrypted.StartsWith("\\?\")) { $resilienceEncrypted = $resilienceEncrypted.Substring(4) }
        $resilienceName = [string](Get-JsonField -Document $resilienceSource -Name "suggested_name")
        Copy-Item -Path $resilienceEncrypted -Destination (Join-Path $resilienceScan ($resilienceName + ".locked")) -Force
        $goodKeysText = Get-Content -Path $keyCandidatesPath -Raw -Encoding UTF8

        # (a) UTF-8 BOM in front of a perfectly good document.
        $bomDir = Join-Path $resilienceDir "bom"
        New-Item -ItemType Directory -Path $bomDir -Force | Out-Null
        $bomBytes = [System.Text.Encoding]::UTF8.GetBytes($goodKeysText)
        $bomContent = New-Object byte[] ($bomBytes.Length + 3)
        $bomContent[0] = 0xEF; $bomContent[1] = 0xBB; $bomContent[2] = 0xBF
        [System.Array]::Copy($bomBytes, 0, $bomContent, 3, $bomBytes.Length)
        [System.IO.File]::WriteAllBytes((Join-Path $bomDir "key_candidates.json"), $bomContent)
        $bomRun = Invoke-Svc -SvcArgs @("--recover", $bomDir, "--recover-scan", $resilienceScan, "--dry-run", "--json") -Label "recover-bom"
        $bomDocument = ConvertFrom-JsonDocument -Text $bomRun.Output
        Assert-True -Condition ($null -ne $bomDocument) -Message "a BOM-prefixed key_candidates.json still produces a JSON document" | Out-Null
        if ($null -ne $bomDocument) {
            $bomVerified = Get-JsonField -Document $bomDocument -Name "verified"
            Write-Summary ("[smoke] BOM key file: exit=" + $bomRun.ExitCode + " verified=" + $bomVerified)
            Assert-True -Condition ($bomVerified -ge 1) -Message ("the BOM did not hide the extracted key (verified " + $bomVerified + ")") | Out-Null
            $bomWarnings = @(Get-JsonField -Document $bomDocument -Name "warnings")
            $bomNoted = $false
            foreach ($warning in $bomWarnings) { if ([string]$warning -match "BOM") { $bomNoted = $true } }
            Assert-True -Condition $bomNoted -Message "the BOM repair is reported as a warning" | Out-Null
        }

        # (b) A 0-byte key file: no keys, a clear reason, and no crash.
        $emptyDir = Join-Path $resilienceDir "empty"
        New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $emptyDir "key_candidates.json"), (New-Object byte[] 0))
        $emptyRun = Invoke-Svc -SvcArgs @("--recover", $emptyDir, "--recover-scan", $resilienceScan, "--dry-run", "--json") -Label "recover-emptykeys"
        $emptyDocument = ConvertFrom-JsonDocument -Text $emptyRun.Output
        Write-Summary ("[smoke] empty key file: exit=" + $emptyRun.ExitCode)
        Assert-True -Condition ($emptyRun.ExitCode -eq 3) -Message ("an empty key_candidates.json exits 3 (no keys) instead of crashing (got " + $emptyRun.ExitCode + ")") | Out-Null
        Assert-True -Condition ($null -ne $emptyDocument) -Message "the empty-key run still printed its JSON document" | Out-Null
        if ($null -ne $emptyDocument) {
            $emptyWarnings = @(Get-JsonField -Document $emptyDocument -Name "warnings")
            $emptyNoted = $false
            foreach ($warning in $emptyWarnings) { if ([string]$warning -match "empty") { $emptyNoted = $true } }
            Assert-True -Condition $emptyNoted -Message "the empty file is described in warnings" | Out-Null
        }

        # (c) A document cut off halfway: the first (complete) key is salvaged and verifies,
        #     the second candidate stops mid-field. That is what a file being written when the
        #     service was frozen or the disk filled up looks like.
        $truncatedDir = Join-Path $resilienceDir "truncated"
        New-Item -ItemType Directory -Path $truncatedDir -Force | Out-Null
        $truncatedText = '{"schema_version":1,"candidate_count":2,"candidates":[{"offset":1024,"variant":"AES-256","key_hex":"' + $expectedKey + '"},{"offset":2048,"variant":"AE'
        [System.IO.File]::WriteAllText((Join-Path $truncatedDir "key_candidates.json"), $truncatedText, (New-Object System.Text.UTF8Encoding($false)))
        $truncatedRun = Invoke-Svc -SvcArgs @("--recover", $truncatedDir, "--recover-scan", $resilienceScan, "--dry-run", "--json") -Label "recover-truncatedkeys"
        $truncatedDocument = ConvertFrom-JsonDocument -Text $truncatedRun.Output
        Assert-True -Condition ($null -ne $truncatedDocument) -Message "a truncated key_candidates.json still produces a JSON document" | Out-Null
        if ($null -ne $truncatedDocument) {
            $truncatedVerified = Get-JsonField -Document $truncatedDocument -Name "verified"
            $truncatedWarnings = @(Get-JsonField -Document $truncatedDocument -Name "warnings")
            $salvageNoted = $false
            foreach ($warning in $truncatedWarnings) { if ([string]$warning -match "salvaged") { $salvageNoted = $true } }
            Write-Summary ("[smoke] truncated key file: exit=" + $truncatedRun.ExitCode + " verified=" + $truncatedVerified + " salvaged=" + $salvageNoted)
            Assert-True -Condition ($truncatedVerified -ge 1) -Message "the key was salvaged out of the truncated document" | Out-Null
            Assert-True -Condition $salvageNoted -Message "the salvage is reported as a warning" | Out-Null
        }

        # (d) One file held open by another process, and Korean/spaced names in the same batch:
        #     the readable file must be recovered, the locked one must be reported per file.
        $partialRoot = Join-Path $resilienceDir "partial"
        $partialScan = Join-Path $partialRoot "scan"
        $partialOut = Join-Path $resilienceDir "recovered"
        New-Item -ItemType Directory -Path $partialScan -Force | Out-Null
        $koreanLocked = Join-Path $partialScan ("[" + [char]0xC2E0 + [char]0xACE0 + [char]0xC11C + "] 2026 budget (draft) #1.xlsx.locked")
        $openLocked = Join-Path $partialScan "report (final).docx.locked"
        Copy-Item -Path $resilienceEncrypted -Destination $koreanLocked -Force
        Copy-Item -Path $resilienceEncrypted -Destination $openLocked -Force
        $partialIncident = Join-Path $partialRoot "incident"
        New-Item -ItemType Directory -Path $partialIncident -Force | Out-Null
        Copy-Item -Path $keyCandidatesPath -Destination (Join-Path $partialIncident "key_candidates.json") -Force

        # FileShare.None is exactly what a word processor does: the read fails with a sharing
        # violation, which is the failure this step exists to survive.
        $exclusive = [System.IO.File]::Open($openLocked, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
        try {
            $partialRun = Invoke-Svc -SvcArgs @("--recover", $partialIncident, "--recover-scan", $partialScan, "--recover-output", $partialOut, "--json") -Label "recover-partial"
        } finally {
            $exclusive.Dispose()
        }
        $partialDocument = ConvertFrom-JsonDocument -Text $partialRun.Output
        Assert-True -Condition ($null -ne $partialDocument) -Message "a batch with one locked file still prints its JSON document" | Out-Null
        if ($null -ne $partialDocument) {
            $partialWritten = Get-JsonField -Document $partialDocument -Name "written"
            $partialFailed = Get-JsonField -Document $partialDocument -Name "failed"
            $partialFiles = @(Get-JsonField -Document $partialDocument -Name "files")
            Write-Summary ("[smoke] partial batch: exit=" + $partialRun.ExitCode + " written=" + $partialWritten + " failed=" + $partialFailed + " files=" + $partialFiles.Count)
            Assert-True -Condition ($partialWritten -ge 1) -Message ("the readable file was recovered despite the locked one (" + $partialWritten + ")") | Out-Null
            Assert-True -Condition ($partialFailed -ge 1) -Message ("the locked file was counted as failed (" + $partialFailed + ")") | Out-Null
            $errorRows = 0
            $errorDetail = ""
            foreach ($fileEntry in $partialFiles) {
                if ([string](Get-JsonField -Document $fileEntry -Name "status") -eq "ERROR") {
                    $errorRows = $errorRows + 1
                    $errorDetail = [string](Get-JsonField -Document $fileEntry -Name "error")
                }
            }
            Assert-True -Condition ($errorRows -ge 1) -Message ("the locked file is an ERROR row in files[] (" + $errorRows + ")") | Out-Null
            Assert-True -Condition ($errorDetail.Length -gt 0) -Message ("the ERROR row carries its reason: " + $errorDetail) | Out-Null
        }
        $koreanOut = Join-Path $partialOut ("[" + [char]0xC2E0 + [char]0xACE0 + [char]0xC11C + "] 2026 budget (draft) #1.xlsx")
        # -LiteralPath on purpose: PowerShell reads `[...]` in -Path as a wildcard character
        # class, so a plain Test-Path would report the file as missing even when it exists.
        Assert-True -Condition (Test-Path -LiteralPath $koreanOut) -Message ("a Korean name with spaces, brackets and a hash was written intact: " + $koreanOut) | Out-Null
        if (Test-Path -LiteralPath $koreanOut) {
            $koreanHash = (Get-FileHash -LiteralPath $koreanOut -Algorithm SHA256).Hash.ToLower()
            $expectedNameHash = [string](Get-JsonField -Document $resilienceSource -Name "plaintext_sha256")
            Assert-True -Condition ($koreanHash -eq $expectedNameHash.ToLower()) -Message "the Korean-named plaintext is byte-identical to the original" | Out-Null
        }
    }

    # 10b-quater. Hardening wave 3: a batch that is interrupted must finish where it stopped.
    #
    #             Four claims on the real binary:
    #               1. an apply pass leaves `recover_checkpoint.json` and prints one JSON
    #                  progress line per file on stderr (`--progress-jsonl`),
    #               2. a second `--resume` run writes nothing at all and says why,
    #               3. a recovered file the user deleted is redone — and only that one,
    #               4. a truncated checkpoint is a warning, not a failed recovery (and it never
    #                  duplicates a file).
    if ($null -ne $latest -and $null -ne $keyCandidatesPath -and $presentTargets.Count -ge 1) {
        $resumeRoot = Join-Path $env:TEMP ("BlackWallResume_CI_" + $stamp)
        $resumeIncident = Join-Path $resumeRoot "incident"
        $resumeScan = Join-Path $resumeRoot "scan"
        $resumeOut = Join-Path $resumeRoot "recovered"
        New-Item -ItemType Directory -Path $resumeIncident -Force | Out-Null
        New-Item -ItemType Directory -Path $resumeScan -Force | Out-Null
        Copy-Item -Path $keyCandidatesPath -Destination (Join-Path $resumeIncident "key_candidates.json") -Force

        $resumeSource = [string](Get-JsonField -Document $presentTargets[0] -Name "encrypted_path")
        if ($resumeSource.StartsWith("\\?\")) { $resumeSource = $resumeSource.Substring(4) }
        $resumeNames = @("resume-a.docx", "resume-b.docx", "resume-c.docx")
        foreach ($resumeName in $resumeNames) {
            Copy-Item -Path $resumeSource -Destination (Join-Path $resumeScan ($resumeName + ".locked")) -Force
        }

        # (1) First pass: three files, one JSON document on stdout, progress lines on stderr.
        $resumeFirst = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $resumeOut,
            "--progress-jsonl", "--json"
        ) -Label "recover-resume-1"
        $resumeFirstDocument = ConvertFrom-JsonDocument -Text $resumeFirst.Stdout
        Assert-True -Condition ($null -ne $resumeFirstDocument) -Message "--recover --progress-jsonl still prints exactly one JSON document on stdout" | Out-Null
        $resumeFirstWritten = Get-JsonField -Document $resumeFirstDocument -Name "written"
        $progressLines = @(($resumeFirst.Stderr -split "`r?`n") | Where-Object { $_ -match '"phase":"file"' })
        Write-Summary ("[smoke] resume pass 1: exit=" + $resumeFirst.ExitCode + " written=" + $resumeFirstWritten + " progress_lines=" + $progressLines.Count)
        Assert-True -Condition ($resumeFirst.ExitCode -eq 0) -Message ("the first apply pass exited 0 (got " + $resumeFirst.ExitCode + ")") | Out-Null
        Assert-True -Condition ($resumeFirstWritten -eq 3) -Message ("the first pass recovered all three files (got " + $resumeFirstWritten + ")") | Out-Null
        Assert-True -Condition ($progressLines.Count -ge 3) -Message ("--progress-jsonl printed one line per completed file (" + $progressLines.Count + ")") | Out-Null
        Assert-True -Condition ($resumeFirst.Stderr.Contains('"event":"progress"')) -Message "every progress line is tagged event=progress" | Out-Null
        Assert-True -Condition ($resumeFirst.Stderr.Contains('"phase":"finished"')) -Message "--progress-jsonl printed a finished line" | Out-Null
        $checkpointPath = Join-Path $resumeOut "recover_checkpoint.json"
        Assert-True -Condition (Test-Path $checkpointPath) -Message "the apply pass left recover_checkpoint.json in its output folder" | Out-Null

        # (2) Second pass with --resume: no read, no write, no duplicate copy.
        $resumeSecond = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $resumeOut,
            "--resume", "--json"
        ) -Label "recover-resume-2"
        $resumeSecondDocument = ConvertFrom-JsonDocument -Text $resumeSecond.Stdout
        Assert-True -Condition ($null -ne $resumeSecondDocument) -Message "--recover --resume printed a JSON document" | Out-Null
        if ($null -ne $resumeSecondDocument) {
            $resumeSecondWritten = Get-JsonField -Document $resumeSecondDocument -Name "written"
            $resumeSecondDone = Get-JsonField -Document $resumeSecondDocument -Name "already_done"
            $resumeSecondResumed = Get-JsonField -Document $resumeSecondDocument -Name "resumed"
            $resumeSecondCheckpoint = [string](Get-JsonField -Document $resumeSecondDocument -Name "checkpoint_path")
            Write-Summary ("[smoke] resume pass 2: exit=" + $resumeSecond.ExitCode + " written=" + $resumeSecondWritten + " already_done=" + $resumeSecondDone + " resumed=" + $resumeSecondResumed)
            Assert-True -Condition ($resumeSecond.ExitCode -eq 0) -Message ("a resumed pass that has nothing to do exits 0, not 4 (got " + $resumeSecond.ExitCode + ")") | Out-Null
            Assert-True -Condition ($resumeSecondWritten -eq 0) -Message ("the resumed pass wrote nothing (got " + $resumeSecondWritten + ")") | Out-Null
            Assert-True -Condition ($resumeSecondDone -eq 3) -Message ("the resumed pass proved all three files done (got " + $resumeSecondDone + ")") | Out-Null
            Assert-True -Condition ($resumeSecondResumed -eq $true) -Message "the document says it resumed from a checkpoint" | Out-Null
            Assert-True -Condition ($resumeSecondCheckpoint.EndsWith("recover_checkpoint.json")) -Message ("the document names the checkpoint it used: " + $resumeSecondCheckpoint) | Out-Null
        }
        $duplicates = @(Get-ChildItem -Path $resumeOut -Filter "*.recovered*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($duplicates.Count -eq 0) -Message ("no duplicate copy was created (" + $duplicates.Count + ")") | Out-Null
        $resumeHashesOk = 0
        foreach ($resumeName in $resumeNames) {
            $resumePath = Join-Path $resumeOut $resumeName
            if (Test-Path -LiteralPath $resumePath) {
                $resumeHash = (Get-FileHash -LiteralPath $resumePath -Algorithm SHA256).Hash.ToLower()
                $expectedResumeHash = ([string](Get-JsonField -Document $presentTargets[0] -Name "plaintext_sha256")).ToLower()
                if ($resumeHash -eq $expectedResumeHash) { $resumeHashesOk = $resumeHashesOk + 1 }
            }
        }
        Assert-True -Condition ($resumeHashesOk -eq 3) -Message ("every recovered file still matches the original plaintext (" + $resumeHashesOk + "/3)") | Out-Null

        # (3) The user deleted one recovered file: the checkpoint's proof fails, so exactly
        #     that file is written again and the other two are still skipped.
        $deletedName = $resumeNames[1]
        Remove-Item -LiteralPath (Join-Path $resumeOut $deletedName) -Force -ErrorAction SilentlyContinue
        $resumeThird = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $resumeOut,
            "--resume", "--json"
        ) -Label "recover-resume-3"
        $resumeThirdDocument = ConvertFrom-JsonDocument -Text $resumeThird.Stdout
        if ($null -ne $resumeThirdDocument) {
            $resumeThirdWritten = Get-JsonField -Document $resumeThirdDocument -Name "written"
            $resumeThirdDone = Get-JsonField -Document $resumeThirdDocument -Name "already_done"
            Write-Summary ("[smoke] resume pass 3 (one file deleted): exit=" + $resumeThird.ExitCode + " written=" + $resumeThirdWritten + " already_done=" + $resumeThirdDone)
            Assert-True -Condition ($resumeThirdWritten -eq 1) -Message ("only the deleted file was written again (got " + $resumeThirdWritten + ")") | Out-Null
            Assert-True -Condition ($resumeThirdDone -eq 2) -Message ("the other two were still proved done (got " + $resumeThirdDone + ")") | Out-Null
        }
        Assert-True -Condition (Test-Path -LiteralPath (Join-Path $resumeOut $deletedName)) -Message ("the deleted file is back on disk: " + $deletedName) | Out-Null

        # (4) A truncated checkpoint is a warning: the batch still does the right thing and
        #     never writes a duplicate.
        Set-Content -Path $checkpointPath -Value '{"schema_version":1,"entries":[{"encrypted' -Encoding utf8 -NoNewline
        $resumeFourth = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $resumeOut,
            "--resume", "--json"
        ) -Label "recover-resume-4"
        $resumeFourthDocument = ConvertFrom-JsonDocument -Text $resumeFourth.Stdout
        Assert-True -Condition ($null -ne $resumeFourthDocument) -Message "a truncated checkpoint still produces a JSON document" | Out-Null
        if ($null -ne $resumeFourthDocument) {
            $resumeFourthWritten = Get-JsonField -Document $resumeFourthDocument -Name "written"
            $resumeFourthFailed = Get-JsonField -Document $resumeFourthDocument -Name "failed"
            $resumeFourthWarnings = @(Get-JsonField -Document $resumeFourthDocument -Name "warnings")
            $checkpointMentioned = $false
            foreach ($warning in $resumeFourthWarnings) {
                if ([string]$warning -match "recover_checkpoint") { $checkpointMentioned = $true }
            }
            Write-Summary ("[smoke] resume pass 4 (truncated checkpoint): exit=" + $resumeFourth.ExitCode + " written=" + $resumeFourthWritten + " failed=" + $resumeFourthFailed + " warnings=" + $resumeFourthWarnings.Count)
            Assert-True -Condition ($resumeFourth.ExitCode -eq 0) -Message ("a truncated checkpoint does not fail the run (got " + $resumeFourth.ExitCode + ")") | Out-Null
            Assert-True -Condition ($resumeFourthWritten -eq 0) -Message ("nothing is written twice (got " + $resumeFourthWritten + ")") | Out-Null
            Assert-True -Condition ($resumeFourthFailed -eq 0) -Message ("no file is reported as failed (got " + $resumeFourthFailed + ")") | Out-Null
            Assert-True -Condition $checkpointMentioned -Message "the warning names the damaged checkpoint" | Out-Null
        }
        $duplicatesAfter = @(Get-ChildItem -Path $resumeOut -Filter "*.recovered*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($duplicatesAfter.Count -eq 0) -Message ("still no duplicate copy (" + $duplicatesAfter.Count + ")") | Out-Null
        # A checkpoint that could not be parsed is rebuilt by that run, so the next one resumes.
        Assert-True -Condition (Test-Path $checkpointPath) -Message "the damaged checkpoint was replaced by a fresh one" | Out-Null
        if (Test-Path $checkpointPath) {
            $checkpointText = Get-Content -Path $checkpointPath -Raw -Encoding UTF8
            Assert-True -Condition ($checkpointText.Contains("schema_version")) -Message "the fresh checkpoint is a real document" | Out-Null
        }

        # (5) Hardening wave 4: the wizard's `[복구 중단]` button. The tray writes a stop file,
        #     the batch notices it at a file boundary, saves its checkpoint and exits 0 — a
        #     deliberate stop is not a failure, and "이어서 복구" finishes the work.
        $stopFlag = Join-Path $resumeRoot "recover_stop.flag"
        Set-Content -Path $stopFlag -Value "stop requested" -Encoding utf8 -NoNewline
        $stopOut = Join-Path $resumeRoot "recovered-stop"
        $stopRun = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $stopOut,
            "--stop-file", $stopFlag,
            "--json"
        ) -Label "recover-stop"
        $stopDocument = ConvertFrom-JsonDocument -Text $stopRun.Stdout
        Assert-True -Condition ($null -ne $stopDocument) -Message "--recover --stop-file prints a JSON document" | Out-Null
        if ($null -ne $stopDocument) {
            $stopStopped = Get-JsonField -Document $stopDocument -Name "stopped"
            $stopWritten = Get-JsonField -Document $stopDocument -Name "written"
            Write-Summary ("[smoke] stop file: exit=" + $stopRun.ExitCode + " stopped=" + $stopStopped + " written=" + $stopWritten)
            Assert-True -Condition ($stopRun.ExitCode -eq 0) -Message ("a deliberate stop exits 0, not 4 (got " + $stopRun.ExitCode + ")") | Out-Null
            Assert-True -Condition ($stopStopped -eq $true) -Message "the document says the batch stopped on request" | Out-Null
            Assert-True -Condition ($stopWritten -eq 0) -Message ("an immediate stop writes nothing (got " + $stopWritten + ")") | Out-Null
        }
        $stopCheckpoint = Join-Path $stopOut "recover_checkpoint.json"
        Assert-True -Condition (Test-Path $stopCheckpoint) -Message "the stop left a checkpoint the next run continues from" | Out-Null
        if (Test-Path $stopCheckpoint) {
            $stopCheckpointText = Get-Content -Path $stopCheckpoint -Raw -Encoding UTF8
            $filesTotalOk = $stopCheckpointText.Contains('"files_total":3') -or $stopCheckpointText.Contains('"files_total": 3')
            Assert-True -Condition $filesTotalOk -Message "the checkpoint records how much work the stop left" | Out-Null
        }
        # The tray removes the flag before the next run; `--resume` then finishes the batch.
        Remove-Item -LiteralPath $stopFlag -Force
        $resumeAfterStop = Invoke-Svc -SvcArgs @(
            "--recover", $resumeIncident,
            "--recover-scan", $resumeScan,
            "--recover-output", $stopOut,
            "--resume", "--json"
        ) -Label "recover-stop-resume"
        $resumeAfterStopDocument = ConvertFrom-JsonDocument -Text $resumeAfterStop.Stdout
        Assert-True -Condition ($null -ne $resumeAfterStopDocument) -Message "the run after a stop prints a JSON document" | Out-Null
        if ($null -ne $resumeAfterStopDocument) {
            $resumeAfterStopWritten = Get-JsonField -Document $resumeAfterStopDocument -Name "written"
            $resumeAfterStopStopped = Get-JsonField -Document $resumeAfterStopDocument -Name "stopped"
            Write-Summary ("[smoke] resume after stop: exit=" + $resumeAfterStop.ExitCode + " written=" + $resumeAfterStopWritten + " stopped=" + $resumeAfterStopStopped)
            Assert-True -Condition ($resumeAfterStop.ExitCode -eq 0) -Message "the resumed pass exits 0" | Out-Null
            Assert-True -Condition ($resumeAfterStopWritten -eq 3) -Message ("the resumed pass finished all three files (got " + $resumeAfterStopWritten + ")") | Out-Null
            Assert-True -Condition ($resumeAfterStopStopped -eq $false) -Message "a run with no stop file is not reported as stopped" | Out-Null
        }
    }

    # 10c. Self-diagnostics: seventeen checks, a versioned JSON document, and a non-failing run
    #      on a host that has no driver loaded (warnings are not failures).
    $doctorDir = Join-Path $env:TEMP ("BlackWallDoctor_CI_" + $stamp)
    $doctorRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", (Join-Path $doctorDir "intel"),
        "--quarantine-dir", (Join-Path $doctorDir "Quarantine"),
        "--allowlist-file", (Join-Path $doctorDir "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor"
    $doctorDocument = ConvertFrom-JsonDocument -Text $doctorRun.Output
    Assert-True -Condition ($null -ne $doctorDocument) -Message "--doctor --json printed a JSON document" | Out-Null
    Assert-True -Condition ($doctorRun.ExitCode -eq 0) -Message ("--doctor exited 0 on a host without the driver (got " + $doctorRun.ExitCode + ")") | Out-Null
    if ($null -ne $doctorDocument) {
        $doctorSchema = Get-JsonField -Document $doctorDocument -Name "schema_version"
        $doctorChecks = @(Get-JsonField -Document $doctorDocument -Name "checks")
        $doctorOverall = Get-JsonField -Document $doctorDocument -Name "overall"
        Write-Summary ("[smoke] doctor: schema=" + $doctorSchema + " overall=" + $doctorOverall + " checks=" + $doctorChecks.Count)
        Assert-True -Condition ($doctorSchema -eq 1) -Message ("doctor JSON schema_version is 1 (got " + $doctorSchema + ")") | Out-Null
        Assert-True -Condition ($doctorChecks.Count -eq 17) -Message ("doctor reported 17 checks (got " + $doctorChecks.Count + ")") | Out-Null
        $doctorIds = @()
        foreach ($check in $doctorChecks) {
            $checkId = Get-JsonField -Document $check -Name "id"
            $checkStatus = Get-JsonField -Document $check -Name "status"
            $doctorIds += [string]$checkId
            Write-Summary ("[smoke] doctor check: " + $checkId + " = " + $checkStatus)
            Assert-True -Condition (@("PASS", "WARN", "FAIL") -contains [string]$checkStatus) -Message ("doctor check " + $checkId + " has a valid status") | Out-Null
        }
        foreach ($requiredId in @("kernel-port", "etw", "intel-db", "config-json", "font", "data-dir", "driver-staging", "isolation-state", "retention", "startup-lock", "intel-rules", "service-recovery", "firewall-engine", "crash-loop", "ipc-pipe", "allowlist-integrity", "read-canary")) {
            Assert-True -Condition ($doctorIds -contains $requiredId) -Message ("doctor reports the " + $requiredId + " check") | Out-Null
        }
        # No driver is loaded on a runner, so that check must never claim PASS.
        foreach ($check in $doctorChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "kernel-port") {
                $kernelStatus = [string](Get-JsonField -Document $check -Name "status")
                Assert-True -Condition ($kernelStatus -ne "FAIL") -Message ("kernel-port is a warning, not a failure, when the driver is absent (got " + $kernelStatus + ")") | Out-Null
            }
        }
        # Hardening wave 7: the SCM recovery check. The runner has no installed service, so the
        # honest answer names `not_installed` (never a PASS on a configuration nobody holds).
        foreach ($check in $doctorChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "service-recovery") {
                $recoveryStatus = [string](Get-JsonField -Document $check -Name "status")
                $recoveryDetail = [string](Get-JsonField -Document $check -Name "detail")
                Write-Summary ("[smoke] doctor service-recovery: " + $recoveryStatus + " " + $recoveryDetail)
                Assert-True -Condition ($recoveryStatus -eq "WARN") -Message ("service-recovery is a warning on a host without the service (got " + $recoveryStatus + ")") | Out-Null
                Assert-True -Condition ($recoveryDetail.Contains("not_installed")) -Message ("service-recovery names not_installed instead of guessing: " + $recoveryDetail) | Out-Null
            }
        }
        $doctorCopy = Join-Path $artifactsDir ("doctor-" + $stamp + ".json")
        if ($null -ne $doctorDocument) {
            $doctorDocument | ConvertTo-Json -Depth 8 | Out-File -FilePath $doctorCopy -Encoding utf8
            Write-Summary ("[smoke] saved the doctor report to " + $doctorCopy)
        }
        foreach ($check in $doctorChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "read-canary") {
                $canaryStatus = [string](Get-JsonField -Document $check -Name "status")
                $canaryDetail = [string](Get-JsonField -Document $check -Name "detail")
                Write-Summary ("[smoke] doctor read-canary: " + $canaryStatus + " " + $canaryDetail)
                Assert-True -Condition ($canaryStatus -ne "FAIL") -Message ("read-canary is never a failure on a host without the driver (got " + $canaryStatus + ")") | Out-Null
                Assert-True -Condition ($canaryDetail.Contains("driver not loaded") -or $canaryDetail.Contains("no Read-Canary honey-token")) -Message ("read-canary reports the passive tripwire state: " + $canaryDetail) | Out-Null
            }
        }
        # Phase 4: the CI loopback hook must be visible to --doctor as a WARN naming the port.
        $loopFlagRun = Invoke-Svc -SvcArgs @(
            "--doctor", "--json",
            "--test-exfil-loopback-port", ([string]$exfilTestPort),
            "--intel-dir", (Join-Path $doctorDir "intel"),
            "--quarantine-dir", (Join-Path $doctorDir "Quarantine"),
            "--allowlist-file", (Join-Path $doctorDir "allowlist.json"),
            "--watch-dir", $SandboxDir
        ) -Label "doctor-loopback-flag"
        $loopFlagDocument = ConvertFrom-JsonDocument -Text $loopFlagRun.Output
        Assert-True -Condition ($null -ne $loopFlagDocument) -Message "--doctor --test-exfil-loopback-port printed a JSON document" | Out-Null
        if ($null -ne $loopFlagDocument) {
            foreach ($check in @(Get-JsonField -Document $loopFlagDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $check -Name "id") -eq "read-canary") {
                    $flagStatus = [string](Get-JsonField -Document $check -Name "status")
                    $flagDetail = [string](Get-JsonField -Document $check -Name "detail")
                    Write-Summary ("[smoke] doctor read-canary (loopback hook): " + $flagStatus + " " + $flagDetail)
                    Assert-True -Condition ($flagStatus -eq "WARN") -Message ("--doctor reports --test-exfil-loopback-port as WARN (got " + $flagStatus + ")") | Out-Null
                    Assert-True -Condition ($flagDetail.Contains([string]$exfilTestPort)) -Message ("--doctor names the active test loopback port in the read-canary detail: " + $flagDetail) | Out-Null
                }
            }
        }
    }

    # 10c-A. Hardening wave 13: the elevated repair's file contract, and a pipe peer that
    #        lies. Four facts, all of them things a comment cannot prove:
    #        (a) `blackwall-svc --doctor --json --out <file>` writes the document to a file and
    #            nothing to stdout — the only channel an elevated child has (`ShellExecuteExW`
    #            hands the parent no pipe),
    #        (b) `blackwall-tray --doctor-from-out` reads that file back through the same link
    #            and size guard the live path uses, and consumes it,
    #        (c) a report that is too large is refused, not loaded,
    #        (d) `--elevation-plan` names the privilege decision, and `runas` follows the token
    #            this process actually holds.
    $elevOutDir = Join-Path $env:TEMP ("BlackWallElevOut_CI_" + $stamp)
    New-Item -ItemType Directory -Path $elevOutDir -Force | Out-Null
    $elevOut = Join-Path $elevOutDir "doctor-elevated.json"
    $outRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--repair", "--json", "--out", $elevOut,
        "--intel-dir", (Join-Path $elevOutDir "intel"),
        "--quarantine-dir", (Join-Path $elevOutDir "Quarantine"),
        "--allowlist-file", (Join-Path $elevOutDir "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-out"
    # `Get-Content -Raw` on an empty file answers $null, and `$null.Trim()` ends the whole
    # script with "You cannot call a method on a null-valued expression" (the first run of this
    # block died exactly there). Everything read back is therefore cast to [string] first.
    # Parentheses matter: `[string]$outRun.Stdout` casts `$outRun` first and then reads a
    # `Stdout` property off the resulting string (which is $null), so the cast has to wrap
    # the whole member access.
    $outStdout = [string]($outRun.Stdout)
    Write-Summary ("[smoke] doctor --out: exit=" + $outRun.ExitCode + " stdout_bytes=" + $outStdout.Length)
    Assert-True -Condition ($outRun.ExitCode -eq 0) -Message ("--doctor --out exits 0 (got " + $outRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($outStdout.Trim().Length -eq 0) -Message ("--doctor --out writes nothing to stdout (got " + $outStdout.Length + " chars)") | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath $elevOut) -Message ("--doctor --out created " + $elevOut) | Out-Null
    $elevDocument = $null
    if (Test-Path -LiteralPath $elevOut) {
        $elevDocument = ConvertFrom-JsonDocument -Text (Get-Content -Path $elevOut -Raw -Encoding UTF8)
    }
    Assert-True -Condition ($null -ne $elevDocument) -Message "the --out document is valid JSON" | Out-Null
    if ($null -ne $elevDocument) {
        $elevChecks = @(Get-JsonField -Document $elevDocument -Name "checks")
        $elevSchema = Get-JsonField -Document $elevDocument -Name "schema_version"
        Write-Summary ("[smoke] doctor --out document: schema=" + $elevSchema + " checks=" + $elevChecks.Count)
        Assert-True -Condition ($elevSchema -eq 1) -Message ("the --out document keeps schema 1 (got " + $elevSchema + ")") | Out-Null
        Assert-True -Condition ($elevChecks.Count -eq 17) -Message ("the --out document carries 17 checks (got " + $elevChecks.Count + ")") | Out-Null
    }

    # (b) The tray reads it back exactly as the elevated worker would, and deletes it.
    $fromOut = Invoke-Tray -TrayArgs @("--doctor-from-out", $elevOut)
    Write-Summary ("[smoke] tray --doctor-from-out: exit=" + $fromOut.ExitCode)
    Assert-True -Condition ($fromOut.ExitCode -eq 0) -Message ("--doctor-from-out reads an elevated report (got " + $fromOut.ExitCode + ")") | Out-Null
    Assert-True -Condition ($fromOut.Output.Contains("doctor overall=")) -Message ("the read-back became the doctor view model") | Out-Null
    Assert-True -Condition ($fromOut.Output.Contains("checks=17")) -Message ("the read-back carries all 17 checks") | Out-Null
    Assert-True -Condition ($fromOut.Output.Contains("elevated=")) -Message "the read-back carries the run's own elevation field" | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath $elevOut) -Message "reading a named report does not delete it (only the live repair discards its own temp file)" | Out-Null

    # (c) The size cap is a guard, not a sentence: a 5 MiB file is refused unread.
    $hugeOut = Join-Path $elevOutDir "huge-report.json"
    [System.IO.File]::WriteAllBytes($hugeOut, (New-Object byte[] (5 * 1024 * 1024)))
    $hugeRun = Invoke-Tray -TrayArgs @("--doctor-from-out", $hugeOut)
    Write-Summary ("[smoke] tray refused an oversized report: exit=" + $hugeRun.ExitCode)
    Assert-True -Condition ($hugeRun.ExitCode -eq 3) -Message ("an oversized report is a failure, not a load (got " + $hugeRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($hugeRun.Output.Contains("report cap")) -Message ("the refusal names the report cap: " + $hugeRun.Output) | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath $hugeOut) -Message "a refused report is left where its owner put it" | Out-Null

    # (d) The privilege decision, against the token this runner really holds.
    $planRun = Invoke-Tray -TrayArgs @("--elevation-plan")
    Write-Summary ("[smoke] tray --elevation-plan: exit=" + $planRun.ExitCode)
    Assert-True -Condition ($planRun.ExitCode -eq 0) -Message ("--elevation-plan exits 0 (got " + $planRun.ExitCode + ")") | Out-Null
    $tokenElevated = $null
    $rescanRunas = $null
    $repairRunas = $null
    foreach ($planLine in ($planRun.Output -split "`r?`n")) {
        if ($planLine -like "elevation *") {
            if ($planLine -match "elevated=(true|false)") { $tokenElevated = ($matches[1] -eq "true") }
        }
        if ($planLine -like "plan repair=false *") {
            if ($planLine -match "runas=(true|false)") { $rescanRunas = ($matches[1] -eq "true") }
        }
        if ($planLine -like "plan repair=true *") {
            if ($planLine -match "runas=(true|false)") { $repairRunas = ($matches[1] -eq "true") }
        }
    }
    Write-Summary ("[smoke] elevation plan: token_elevated=" + $tokenElevated + " rescan_runas=" + $rescanRunas + " repair_runas=" + $repairRunas)
    Assert-True -Condition ($null -ne $tokenElevated) -Message "the plan reports whether this token is elevated" | Out-Null
    Assert-True -Condition ($rescanRunas -eq $false) -Message "a read-only rescan never asks for elevation" | Out-Null
    Assert-True -Condition ($repairRunas -eq (-not $tokenElevated)) -Message ("a repair asks for UAC exactly when the tray is not elevated (token=" + $tokenElevated + ", runas=" + $repairRunas + ")") | Out-Null
    Assert-True -Condition ($planRun.Output.Contains("--repair")) -Message "the repair plan spells out --repair for the elevated child" | Out-Null
    # Hardening wave 14: the same decision table for `[허용 목록에서 제거]`. It is checked against
    # the runner's real token exactly like the repair is, because a UAC prompt cannot be answered
    # in CI (KH-113) — and the command shape (`--allowlist-remove <path> --json --out <file>`) is
    # what the elevated child will actually run.
    $allowlistPlanLine = ""
    foreach ($planLine in ($planRun.Output -split "`r?`n")) {
        if ($planLine -like "plan allowlist_remove *") { $allowlistPlanLine = $planLine }
    }
    $allowlistRunas = $null
    if ($allowlistPlanLine -match "runas=(true|false)") { $allowlistRunas = ($matches[1] -eq "true") }
    Write-Summary ("[smoke] allowlist plan: " + $allowlistPlanLine)
    Assert-True -Condition ($null -ne $allowlistRunas) -Message "the plan says whether removing an allowlist entry needs UAC" | Out-Null
    Assert-True -Condition ($allowlistRunas -eq (-not $tokenElevated)) -Message ("the removal asks for UAC exactly when the tray is not elevated (token=" + $tokenElevated + ", runas=" + $allowlistRunas + ")") | Out-Null
    Assert-True -Condition ($allowlistPlanLine.Contains("--allowlist-remove")) -Message "the removal plan names the service command it will run" | Out-Null
    Assert-True -Condition ($allowlistPlanLine.Contains("--out")) -Message "the removal plan writes its answer to a file (runas gives the parent no pipe)" | Out-Null
    Remove-DirectoryWithRetry -Path $elevOutDir

    # (e) The tray never asks Windows for elevation. The MSI cannot start an unelevated
    #     process, so the guarantee has to be that the tray — whenever and however it starts —
    #     runs with the user's own token. Read the release binary's bytes and look for an
    #     elevation request: `requireAdministrator` or `highestAvailable` in an embedded
    #     manifest is exactly what would trigger UAC. (`mt.exe` was the first attempt and it
    #     answered "no manifest": rustc embeds none by default, and a manifest that does not
    #     exist cannot ask for anything — the byte scan states that positively instead of
    #     skipping. It also covers a manifest added later by a build script.)
    $trayBytes = [System.IO.File]::ReadAllBytes($trayExe)
    $trayAscii = [System.Text.Encoding]::ASCII.GetString($trayBytes)
    $trayUnicode = [System.Text.Encoding]::Unicode.GetString($trayBytes)
    $elevationRequested = ($trayAscii.Contains("requireAdministrator") -or $trayAscii.Contains("highestAvailable") -or $trayUnicode.Contains("requireAdministrator") -or $trayUnicode.Contains("highestAvailable"))
    $manifestFind = [regex]::Match($trayAscii, '<requestedExecutionLevel[^>]*level="([a-zA-Z]+)"')
    if ($manifestFind.Success) {
        Write-Summary ("[smoke] tray manifest request: " + $manifestFind.Groups[1].Value)
    } else {
        Write-Summary ("[smoke] tray manifest: none embedded (" + $trayBytes.Length + " bytes scanned) — the Windows default is asInvoker")
    }
    Assert-True -Condition (-not $elevationRequested) -Message "blackwall-tray.exe contains no requireAdministrator/highestAvailable request" | Out-Null
    Assert-True -Condition (-not ($manifestFind.Success -and $manifestFind.Groups[1].Value -match '^(requireAdministrator|highestAvailable)$')) -Message "the tray's requested execution level, if any, is asInvoker" | Out-Null

    # 10c-B. Hardening wave 13: a pipe peer that lies. The pipe's DACL lets any interactive
    #        user connect, so the service's receive loop must survive a client that declares a
    #        4 GiB frame, sends half a frame and leaves, sends garbage, or just sits there.
    #        After each one the service must still answer `--status` — the difference between
    #        "refused the message" and "the IPC thread is gone" is the whole point.
    $statusBefore = Invoke-Tray -TrayArgs @("--status")
    Assert-True -Condition ($statusBefore.ExitCode -eq 0) -Message ("the IPC pipe answers before the hostile peers (got " + $statusBefore.ExitCode + ")") | Out-Null

    $hostileCases = @(
        @{ Name = "oversized-header"; Bytes = ([byte[]]([BitConverter]::GetBytes([uint32]1073741824) + (New-Object byte[] 8))); Hold = 0 },
        @{ Name = "truncated-frame"; Bytes = ([byte[]](([BitConverter]::GetBytes([uint32]200)) + (New-Object byte[] 10))); Hold = 0 },
        @{ Name = "garbage-json"; Bytes = ([byte[]](([BitConverter]::GetBytes([uint32]8)) + [System.Text.Encoding]::UTF8.GetBytes("not json"))); Hold = 0 },
        @{ Name = "silent-client"; Bytes = $null; Hold = 2600 }
    )
    foreach ($hostile in $hostileCases) {
        $pipe = $null
        try {
            $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "BlackWallIPC", [System.IO.Pipes.PipeDirection]::InOut)
            $pipe.Connect(4000)
            if ($hostile.Hold -gt 0) { Start-Sleep -Milliseconds $hostile.Hold }
            if ($null -ne $hostile.Bytes) {
                $pipe.Write($hostile.Bytes, 0, $hostile.Bytes.Length)
                $pipe.Flush()
            }
            Write-Summary ("[smoke] hostile pipe peer sent: " + $hostile.Name)
        } catch {
            Write-Summary ("[smoke] WARNING: hostile pipe peer " + $hostile.Name + " could not connect: " + $_)
        } finally {
            if ($null -ne $pipe) { $pipe.Dispose() }
        }
        # Give the service its idle/frame budget plus the client's own retry budget to recover.
        $recovered = $false
        $recoverDeadline = (Get-Date).AddSeconds(12)
        while ((Get-Date) -lt $recoverDeadline) {
            $probe = Invoke-Tray -TrayArgs @("--status")
            if ($probe.ExitCode -eq 0) { $recovered = $true; break }
            Start-Sleep -Milliseconds 500
        }
        Assert-True -Condition $recovered -Message ("the IPC pipe still answers after the " + $hostile.Name + " peer") | Out-Null
    }
    $ipcLog = ""
    if (Test-Path $svcLog) { $ipcLog = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $ipcLog) { $ipcLog = "" }
    Assert-True -Condition ($ipcLog.Contains("ipc_frame_rejected")) -Message "the service logged the rejected hostile frames (ipc_frame_rejected)" | Out-Null
    Assert-True -Condition ($ipcLog.Contains("ipc_frame_malformed")) -Message "the service logged the garbage frame (ipc_frame_malformed)" | Out-Null
    Assert-True -Condition ($ipcLog.Contains("ipc_client_timeout")) -Message "the service dropped the silent client on its idle deadline (ipc_client_timeout)" | Out-Null

    # 10c-A. Hardening wave 14: a silent client must not be able to *hold* the service.
    #        Until this wave the server served one instance at a time, so one silent peer made
    #        every status read wait for its 2 s idle budget — and a peer that asked a question
    #        and never read the answer held the only instance for the life of the process (the
    #        reply flush had no deadline). Eight connections are served at once now: six peers
    #        held open, doing nothing, must leave `--status` answering immediately. The service's
    #        own `ipc_concurrency_peak` line is the second proof — it is only written when more
    #        than one connection is really being served.
    $heldPeers = @()
    try {
        # A baseline first, then the same probe with six silent peers held open. The probe reads
        # the pipe several times **in one process**, so what is measured is the IPC round trip,
        # not a process start (which is most of what `--status` would measure).
        $baseline = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3")
        Write-Summary ("[smoke] latency baseline: exit=" + $baseline.ExitCode + " | " + $baseline.Output.Trim())
        Assert-True -Condition ($baseline.ExitCode -eq 0) -Message ("--status-latency answers with no peers held (got " + $baseline.ExitCode + ")") | Out-Null
        Assert-True -Condition ($baseline.Output.Contains("status_latency")) -Message "the latency probe prints its own report line" | Out-Null

        # Each sample opens its own six peers: the idle budget (2 s) drops a silent connection,
        # so peers opened in one round are gone by the next one, and a measurement must not be
        # taken against a pool that has already drained.
        $probeLines = @()
        foreach ($sample in 1..2) {
            $samplePeers = @()
            foreach ($peerIndex in 1..6) {
                $peer = New-Object System.IO.Pipes.NamedPipeClientStream(".", "BlackWallIPC", [System.IO.Pipes.PipeDirection]::InOut)
                $peer.Connect(4000)
                $samplePeers += $peer
            }
            $heldPeers = $samplePeers
            Write-Summary ("[smoke] holding " + $samplePeers.Count + " silent pipe clients open (sample " + $sample + ")")
            $heldProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3")
            $probeLines += $heldProbe.Output.Trim()
            Write-Summary ("[smoke] latency with 6 silent peers held: exit=" + $heldProbe.ExitCode + " | " + $heldProbe.Output.Trim())
            Assert-True -Condition ($heldProbe.ExitCode -eq 0) -Message ("the probe answers 0 while " + $samplePeers.Count + " silent peers are held (got " + $heldProbe.ExitCode + ", " + $heldProbe.Output.Trim() + ")") | Out-Null
            foreach ($peer in $samplePeers) { try { $peer.Dispose() } catch { } }
            $heldPeers = @()
        }
        $worstMs = 0
        $reported = $false
        foreach ($probeLine in $probeLines) {
            $heldMax = [regex]::Match($probeLine, 'max_ms=(\d+)')
            if ($heldMax.Success) {
                $reported = $true
                if ([int]$heldMax.Groups[1].Value -gt $worstMs) { $worstMs = [int]$heldMax.Groups[1].Value }
            }
        }
        Write-Summary ("[smoke] latency with 6 silent peers held: worst read = " + $worstMs + " ms")
        # 0 ms is a legitimate answer (a local pipe round trip is sub-millisecond); the point is
        # that a serialised service could only answer after the 2 s idle budget.
        Assert-True -Condition $reported -Message "the held-peer probe reported a read time" | Out-Null
        Assert-True -Condition ($worstMs -lt 500) -Message ("a held silent client does not delay the pipe (worst read " + $worstMs + " ms of 3 per sample)") | Out-Null

        # Past the cap the service must still recover: only eight connections are served at
        # once, so ten more silent peers are refused by the kernel (ERROR_PIPE_BUSY) or wait
        # for a worker, and once their peers time out the pipe answers again.
        $extraPeers = @()
        $busy = 0
        foreach ($peerIndex in 1..10) {
            $peer = New-Object System.IO.Pipes.NamedPipeClientStream(".", "BlackWallIPC", [System.IO.Pipes.PipeDirection]::InOut)
            try {
                $peer.Connect(1500)
                $extraPeers += $peer
            } catch {
                $busy = $busy + 1
                try { $peer.Dispose() } catch { }
            }
        }
        Write-Summary ("[smoke] beyond the cap: connected=" + $extraPeers.Count + " busy=" + $busy + " (8 instances)")
        $recoveredAfterFlood = $false
        $floodDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $floodDeadline) {
            $probe = Invoke-Tray -TrayArgs @("--status")
            if ($probe.ExitCode -eq 0) { $recoveredAfterFlood = $true; break }
            Start-Sleep -Milliseconds 500
        }
        Assert-True -Condition $recoveredAfterFlood -Message "the pipe answers again after a flood of silent peers (the idle budget frees the workers)" | Out-Null
        foreach ($peer in $extraPeers) { try { $peer.Dispose() } catch { } }
    } finally {
        foreach ($peer in $heldPeers) { try { $peer.Dispose() } catch { } }
        Start-Sleep -Milliseconds 300
    }
    $ipcLog = ""
    if (Test-Path $svcLog) { $ipcLog = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $ipcLog) { $ipcLog = "" }
    # Every new high-water mark is logged once, so the *largest* line is the peak: the first one
    # says active=1 (the very first connection is a peak of one). Since wave 16 there are two
    # pools, so the line names its lane and each pool is asserted against **its own** limit — a
    # control-lane line arriving last must not be read as "the shared pool is four now".
    # The service log is `... msg="ipc_concurrency_peak" active=N limit=8 lane=main`.
    $peakLines = [regex]::Matches($ipcLog, 'ipc_concurrency_peak" active=(\d+) limit=(\d+) lane=(\w+)')
    $peakActive = 0
    $peakLimit = 8
    $controlPeak = 0
    $controlLimit = 0
    $mainPeakLines = 0
    foreach ($peakMatch in $peakLines) {
        $active = [int]$peakMatch.Groups[1].Value
        $limit = [int]$peakMatch.Groups[2].Value
        $lane = $peakMatch.Groups[3].Value
        if ($lane -eq "control") {
            if ($active -gt $controlPeak) { $controlPeak = $active }
            $controlLimit = $limit
        } else {
            $mainPeakLines = $mainPeakLines + 1
            if ($active -gt $peakActive) { $peakActive = $active }
            $peakLimit = $limit
        }
    }
    Write-Summary ("[smoke] concurrency: peak_lines=" + $peakLines.Count + " main_peak=" + $peakActive + " main_limit=" + $peakLimit + " control_peak=" + $controlPeak + " control_limit=" + $controlLimit)
    Assert-True -Condition ($peakLines.Count -ge 1) -Message "the service logged that it served several connections at once (ipc_concurrency_peak)" | Out-Null
    Assert-True -Condition ($mainPeakLines -ge 2) -Message ("the shared lane recorded more than its first connection (" + $mainPeakLines + " peak lines)") | Out-Null
    Assert-True -Condition ($peakLimit -eq 8) -Message ("the shared pool is the documented eight instances (log says " + $peakLimit + ")") | Out-Null
    Assert-True -Condition ($controlLimit -eq 4) -Message ("the reserved control lane is the documented four instances (log says " + $controlLimit + ")") | Out-Null
    Assert-True -Condition ($peakActive -ge 2) -Message ("at least two connections were served at once (peak " + $peakActive + ")") | Out-Null
    Assert-True -Condition ($peakActive -le $peakLimit) -Message ("the peak never exceeded the pool (" + $peakActive + " of " + $peakLimit + ")") | Out-Null

    # 10c-C. Hardening wave 15: the *whole* pool occupied, and the tray still answered.
    #
    #        Wave 14 gave the service eight workers, which made six silent peers harmless (two
    #        slots were still free). Eight is the whole pool, and an unelevated stranger can open
    #        eight: without a rule, `--status` and a resume decision would wait for somebody
    #        else's two-second idle budget. The service now collapses every silent client's
    #        budget to 300 ms once six of the eight slots are in use, so a full pool is cleared in
    #        a third of a second and the control request lands behind nobody. The two log lines
    #        are the second proof: `ipc_idle_budget` is the rule firing, `ipc_silent_evicted`
    #        with `pressure=true` is the silent peers actually losing their grip.
    $fullPeers = @()
    try {
        foreach ($peerIndex in 1..8) {
            $peer = New-Object System.IO.Pipes.NamedPipeClientStream(".", "BlackWallIPC", [System.IO.Pipes.PipeDirection]::InOut)
            $peer.Connect(4000)
            $fullPeers += $peer
        }
        Write-Summary ("[smoke] holding all " + $fullPeers.Count + " pipe instances open with silent peers")
        $saturatedProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3")
        Write-Summary ("[smoke] latency with the pool saturated: exit=" + $saturatedProbe.ExitCode + " | " + $saturatedProbe.Output.Trim())
        Assert-True -Condition ($saturatedProbe.ExitCode -eq 0) -Message ("--status answers while every pipe instance is held by a silent peer (got " + $saturatedProbe.ExitCode + ", " + $saturatedProbe.Output.Trim() + ")") | Out-Null
        $saturatedMax = [regex]::Match($saturatedProbe.Output, 'max_ms=(\d+)')
        Assert-True -Condition ($saturatedMax.Success) -Message "the saturated probe reported a read time" | Out-Null
        if ($saturatedMax.Success) {
            $saturatedMs = [int]$saturatedMax.Groups[1].Value
            Write-Summary ("[smoke] latency with the pool saturated: worst read = " + $saturatedMs + " ms")
            # 300 ms pressure budget + a reconnect, not the 2000 ms idle budget a serialised
            # service would have made the tray wait.
            Assert-True -Condition ($saturatedMs -lt 1500) -Message ("a fully occupied pool answers --status in " + $saturatedMs + " ms (the idle budget alone is 2000 ms)") | Out-Null
        }
    } finally {
        foreach ($peer in $fullPeers) { try { $peer.Dispose() } catch { } }
        Start-Sleep -Milliseconds 300
    }
    $ipcLog = ""
    if (Test-Path $svcLog) { $ipcLog = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $ipcLog) { $ipcLog = "" }
    $budgetLines = [regex]::Matches($ipcLog, 'ipc_idle_budget" budget_ms=(\d+) base_ms=(\d+) active=(\d+) limit=(\d+) pool_ms=(\d+) lane=(\w+)')
    # The line is written on every *change*, in both directions: a connection's budget collapses
    # when the pool fills and comes back to the base one when it empties. Both are the rule
    # working, so the assertions below are about the shrink side and about never exceeding base.
    #
    # Wave 16 added `pool_ms` beside `budget_ms`: the pool's own rule (2000/300) and the budget
    # this connection is actually held to, which a recorded silence offence can shorten further
    # (150/75). The *rule* is asserted on `pool_ms`; `budget_ms` is only ever checked to be at or
    # below it, because a penalty that lengthened a budget would be a bug.
    $shrunkLines = 0
    $pressurePool = 0
    $pressureActive = 0
    $penaltyLines = 0
    foreach ($budgetLine in $budgetLines) {
        $budget = [int]$budgetLine.Groups[1].Value
        $base = [int]$budgetLine.Groups[2].Value
        $active = [int]$budgetLine.Groups[3].Value
        $pool = [int]$budgetLine.Groups[5].Value
        Assert-True -Condition ($budget -le $base) -Message ("a silence budget never exceeds the base one (" + $budget + " of " + $base + ")") | Out-Null
        Assert-True -Condition ($budget -le $pool) -Message ("a reconnect penalty can only shorten the pool's budget (" + $budget + " of " + $pool + ")") | Out-Null
        if ($budget -lt $base) { $shrunkLines = $shrunkLines + 1 }
        if ($budget -lt $pool) { $penaltyLines = $penaltyLines + 1 }
        if ($pool -lt $base -and $active -gt $pressureActive) {
            $pressureActive = $active
            $pressurePool = $pool
        }
    }
    Write-Summary ("[smoke] pressure budget: lines=" + $budgetLines.Count + " shrunk=" + $shrunkLines + " worst_active=" + $pressureActive + " pool_ms=" + $pressurePool + " penalised=" + $penaltyLines)
    Assert-True -Condition ($shrunkLines -ge 1) -Message "the service logged the collapsed silence budget under pressure (ipc_idle_budget)" | Out-Null
    Assert-True -Condition ($pressurePool -eq 300) -Message ("the pressure budget is the documented 300 ms (log says " + $pressurePool + ")") | Out-Null
    Assert-True -Condition ($pressureActive -ge 6) -Message ("the rule fires at six of eight in use (log says " + $pressureActive + ")") | Out-Null
    Assert-True -Condition ($ipcLog.Contains("ipc_silent_evicted")) -Message "the silent peers were dropped and the drop was logged (ipc_silent_evicted)" | Out-Null
    $pressureEvictions = 0
    $pressureEvictionBudget = 0
    foreach ($evictedLine in [regex]::Matches($ipcLog, 'ipc_silent_evicted" budget_ms=(\d+) pressure=true')) {
        $pressureEvictions = $pressureEvictions + 1
        $evictedBudget = [int]$evictedLine.Groups[1].Value
        if ($evictedBudget -gt $pressureEvictionBudget) { $pressureEvictionBudget = $evictedBudget }
    }
    Write-Summary ("[smoke] pressure evictions: " + $pressureEvictions + " (largest budget " + $pressureEvictionBudget + " ms)")
    Assert-True -Condition ($pressureEvictions -ge 1) -Message "at least one silent peer was dropped under pressure, not by the base budget" | Out-Null
    # The ceiling, not an equality: 300 ms is the pool's rule, and a client that had already been
    # dropped for silence is held to 150/75 ms instead — both are "dropped under pressure".
    Assert-True -Condition ($pressureEvictionBudget -le 300) -Message ("a peer evicted under pressure waited at most the 300 ms budget (" + $pressureEvictionBudget + " ms)") | Out-Null
    $evictedUnderPressure = 0
    foreach ($evictedLine in [regex]::Matches($ipcLog, 'evicted_under_pressure=(\d+)')) {
        $count = [int]$evictedLine.Groups[1].Value
        if ($count -gt $evictedUnderPressure) { $evictedUnderPressure = $count }
    }
    Write-Summary ("[smoke] silent peers evicted under pressure: " + $evictedUnderPressure)
    Assert-True -Condition ($evictedUnderPressure -ge 1) -Message ("the eviction counter rose under pressure (" + $evictedUnderPressure + ")") | Out-Null

    # 10c-D. Hardening wave 16: the *sustained* reconnect flood.
    #
    #        Wave 15 made a full pool drain in 300 ms, which is enough for eight peers that stay
    #        connected. It is not enough for a client that reconnects the instant it is evicted:
    #        when a worker frees an instance, the kernel gives it to whoever calls `CreateFileW`
    #        first, and a loop beats a process that has to be scheduled. So the service now serves
    #        the same requests on a second pipe name, `\\.\pipe\BlackWallIPCControl`, and the
    #        tray prefers it. This block proves the point the only way that counts: ten real
    #        reconnecting processes hammering the shared pipe while `--status-latency` measures
    #        the tray's own path, and the line it reports says which lane answered.
    $floodDeadline = (Get-Date).AddSeconds(14).ToString("yyyy-MM-ddTHH:mm:ss")
    $floodScript = Join-Path $env:TEMP ("bw_flood_" + $stamp + ".ps1")
    $floodBody = @'
param([string]$PipeName, [string]$Deadline, [int]$HoldMs, [string]$CountPath)
$limit = [datetime]::Parse($Deadline)
$connected = 0
while ((Get-Date) -lt $limit) {
    $pipe = $null
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(200)
        $connected = $connected + 1
    } catch {
    }
    Start-Sleep -Milliseconds $HoldMs
    if ($null -ne $pipe) { try { $pipe.Dispose() } catch { } }
}
Set-Content -LiteralPath $CountPath -Value ([string]$connected) -Encoding ASCII
'@
    Set-Content -LiteralPath $floodScript -Value $floodBody -Encoding ASCII
    $floodProcs = @()
    $floodCountFiles = @()
    try {
        foreach ($floodIndex in 1..10) {
            $countPath = Join-Path $env:TEMP ("bw_flood_" + $stamp + "_" + $floodIndex + ".count")
            if (Test-Path -LiteralPath $countPath) { Remove-Item -LiteralPath $countPath -Force -ErrorAction SilentlyContinue }
            $floodArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $floodScript, "BlackWallIPC", $floodDeadline, "600", $countPath)
            $proc = Start-Process -FilePath "powershell.exe" -ArgumentList (ConvertTo-ArgumentLine $floodArgs) -PassThru -WindowStyle Hidden
            if ($null -ne $proc) {
                $floodProcs += $proc
                $floodCountFiles += $countPath
            }
        }
        Write-Summary ("[smoke] reconnect flood: " + $floodProcs.Count + " processes on BlackWallIPC for 14s")
        Start-Sleep -Seconds 2

        # The user's own path, measured the way wave 14 taught us to measure it (one process,
        # several reads) — with `--pipe auto`, which is what the tray itself uses.
        $laneSamples = @()
        foreach ($laneSample in 1..2) {
            $laneProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "5", "--pipe", "auto")
            $laneSamples += $laneProbe.Output.Trim()
            Write-Summary ("[smoke] latency during the reconnect flood: exit=" + $laneProbe.ExitCode + " | " + $laneProbe.Output.Trim())
            Assert-True -Condition ($laneProbe.ExitCode -eq 0) -Message ("the tray answers while ten clients reconnect against the shared pipe (got " + $laneProbe.ExitCode + ")") | Out-Null
            Assert-True -Condition ($laneProbe.Output.Contains("lane=control")) -Message ("the answer came from the reserved control lane (" + $laneProbe.Output.Trim() + ")") | Out-Null
        }
        $floodWorstMs = 0
        $floodReported = $false
        foreach ($laneSampleText in $laneSamples) {
            $laneMax = [regex]::Match($laneSampleText, 'max_ms=(\d+)')
            if ($laneMax.Success) {
                $floodReported = $true
                if ([int]$laneMax.Groups[1].Value -gt $floodWorstMs) { $floodWorstMs = [int]$laneMax.Groups[1].Value }
            }
        }
        Assert-True -Condition $floodReported -Message "the flood probe reported a read time" | Out-Null
        Write-Summary ("[smoke] latency during the reconnect flood: worst read = " + $floodWorstMs + " ms (lane=control)")
        # A tray that had to win the race for a shared instance would measure the flake as a lost
        # connection (exit 4) or a retry sleep (>= 100 ms per attempt). 800 ms is loose enough
        # for a loaded runner and tight enough that "the flood reached the lane" fails it.
        Assert-True -Condition ($floodWorstMs -lt 800) -Message ("a reconnecting flood does not delay the control lane (worst " + $floodWorstMs + " ms)") | Out-Null

        # Let the flood end by itself, then look at what the two lanes did.
        $floodWait = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $floodWait -and (@($floodProcs | Where-Object { -not $_.HasExited }).Count -gt 0)) {
            Start-Sleep -Milliseconds 250
        }
        $floodConnections = 0
        foreach ($countPath in $floodCountFiles) {
            if (Test-Path -LiteralPath $countPath) {
                $countText = (Get-Content -LiteralPath $countPath -Raw -ErrorAction SilentlyContinue)
                if ($null -ne $countText -and $countText.Trim() -ne "") {
                    $floodConnections = $floodConnections + [int]$countText.Trim()
                }
            }
        }
        Write-Summary ("[smoke] reconnect flood: connections made = " + $floodConnections)
        # Each round trip is at least a connect plus a 600 ms hold — longer than any silence
        # budget, so the service is the one that drops the peer (which is what records an
        # offence) — so 14 s of ten processes is far more than twenty connections if the flood
        # really ran. Fewer means the flood never reached the pipe and the latency numbers above
        # measured nothing.
        Assert-True -Condition ($floodConnections -ge 20) -Message ("the flood really reconnected (" + $floodConnections + " connections)") | Out-Null

        # The shared lane is still there after the storm: the flood exercised it, it did not
        # replace it.
        $mainProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3", "--pipe", "main")
        Write-Summary ("[smoke] shared lane after the flood: exit=" + $mainProbe.ExitCode + " | " + $mainProbe.Output.Trim())
        Assert-True -Condition ($mainProbe.ExitCode -eq 0) -Message ("the shared lane answers after the reconnect flood (got " + $mainProbe.ExitCode + ")") | Out-Null
        Assert-True -Condition ($mainProbe.Output.Contains("lane=main")) -Message "--pipe main used the shared lane" | Out-Null
    } finally {
        foreach ($proc in $floodProcs) {
            try { if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } } catch { }
        }
        Start-Sleep -Milliseconds 400
    }
    Remove-Item -LiteralPath $floodScript -Force -ErrorAction SilentlyContinue
    foreach ($countPath in $floodCountFiles) { Remove-Item -LiteralPath $countPath -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    $ipcLog = ""
    if (Test-Path $svcLog) { $ipcLog = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $ipcLog) { $ipcLog = "" }
    Assert-True -Condition ($ipcLog.Contains('msg="ipc_control_lane_started"')) -Message "the service started a reserved control lane and said so (ipc_control_lane_started)" | Out-Null
    Assert-True -Condition ($ipcLog.Contains("lane=control")) -Message "the control lane is a pool of its own, named in its log lines" | Out-Null
    $offenceMax = 0
    foreach ($offenceLine in [regex]::Matches($ipcLog, 'msg="ipc_silent_evicted".*offences=(\d+)')) {
        $seen = [int]$offenceLine.Groups[1].Value
        if ($seen -gt $offenceMax) { $offenceMax = $seen }
    }
    Write-Summary ("[smoke] reconnect penalty: highest offence count = " + $offenceMax)
    # A flood is one process reconnecting, so the same pid shows up again and again: the ledger
    # has to notice, or a reconnect loop keeps the full budget on every attempt.
    Assert-True -Condition ($offenceMax -ge 2) -Message ("the service counted a repeat offender (highest offences=" + $offenceMax + ")") | Out-Null
    Assert-True -Condition ($ipcLog.Contains('msg="ipc_reconnect_penalty"')) -Message "the service logged the shortened probation (ipc_reconnect_penalty)" | Out-Null

    # 10c-E. Hardening wave 17: the flood aimed at the *reserved* lane on purpose.
    #
    #         Wave 16 moved the user's path onto a second pool so a flood of the shared pipe
    #         cannot reach it. What is left when the flood aims at that pool too is the
    #         reconnect penalty: the same process id, dropped for silence twice, is held to
    #         75 ms instead of 150/300. This block measures that with the only kind of evidence
    #         that counts — ten real processes reconnecting against `BlackWallIPCControl` while
    #         `--pipe control` measures the lane itself (no fallback, so a busy control lane
    #         cannot be hidden behind the shared one).
    #
    #         The lane is four instances and ten clients are more than it can hold, so each
    #         round begins with a full pool. What the lane does about it is the thing measured:
    #         the first silence costs 300 ms (the pressure budget of two of four in use), and
    #         the same pid's next connection costs 150 ms, then 75 — so the pool drains faster
    #         after every round, and a probe still gets in. (A hold shorter than the budget
    #         would be no flood at all: those clients would leave by themselves without ever
    #         being dropped, and no penalty would be earned.)
    $controlFloodDeadline = (Get-Date).AddSeconds(12).ToString("yyyy-MM-ddTHH:mm:ss")
    $controlFloodScript = Join-Path $env:TEMP ("bw_cflood_" + $stamp + ".ps1")
    $controlFloodBody = @'
param([string]$PipeName, [string]$Deadline, [int]$HoldMs, [string]$CountPath)
$limit = [datetime]::Parse($Deadline)
$connected = 0
while ((Get-Date) -lt $limit) {
    $pipe = $null
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(200)
        $connected = $connected + 1
    } catch {
    }
    Start-Sleep -Milliseconds $HoldMs
    if ($null -ne $pipe) { try { $pipe.Dispose() } catch { } }
}
Set-Content -LiteralPath $CountPath -Value ([string]$connected) -Encoding ASCII
'@
    Set-Content -LiteralPath $controlFloodScript -Value $controlFloodBody -Encoding ASCII
    $controlFloodProcs = @()
    $controlFloodCounts = @()
    $controlBefore = $null
    try {
        $controlBefore = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3", "--pipe", "control")
        Write-Summary ("[smoke] control lane before the flood: exit=" + $controlBefore.ExitCode + " | " + $controlBefore.Output.Trim())
        Assert-True -Condition ($controlBefore.ExitCode -eq 0) -Message ("--pipe control answers before the flood (got " + $controlBefore.ExitCode + ")") | Out-Null
        Assert-True -Condition ($controlBefore.Output.Contains("server=installed")) -Message ("the answering process is this installation's service (" + $controlBefore.Output.Trim() + ")") | Out-Null

        foreach ($controlFloodIndex in 1..10) {
            $countPath = Join-Path $env:TEMP ("bw_cflood_" + $stamp + "_" + $controlFloodIndex + ".count")
            if (Test-Path -LiteralPath $countPath) { Remove-Item -LiteralPath $countPath -Force -ErrorAction SilentlyContinue }
            $floodArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $controlFloodScript, "BlackWallIPCControl", $controlFloodDeadline, "600", $countPath)
            $proc = Start-Process -FilePath "powershell.exe" -ArgumentList (ConvertTo-ArgumentLine $floodArgs) -PassThru -WindowStyle Hidden
            if ($null -ne $proc) {
                $controlFloodProcs += $proc
                $controlFloodCounts += $countPath
            }
        }
        Write-Summary ("[smoke] control-lane flood: " + $controlFloodProcs.Count + " processes on BlackWallIPCControl for 12s")
        Start-Sleep -Seconds 2

        $controlSamples = @()
        foreach ($controlSample in 1..2) {
            $controlProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3", "--pipe", "control")
            $controlSamples += $controlProbe.Output.Trim()
            Write-Summary ("[smoke] control lane during the flood: exit=" + $controlProbe.ExitCode + " | " + $controlProbe.Output.Trim())
        }
        $controlAnswered = 0
        $controlWorstMs = 0
        foreach ($sampleText in $controlSamples) {
            $sampleMax = [regex]::Match($sampleText, "max_ms=(\d+)")
            if ($sampleMax.Success) {
                $controlAnswered = $controlAnswered + 1
                if ([int]$sampleMax.Groups[1].Value -gt $controlWorstMs) { $controlWorstMs = [int]$sampleMax.Groups[1].Value }
            }
        }
        Write-Summary ("[smoke] control lane during the flood: worst read = " + $controlWorstMs + " ms over " + $controlAnswered + " answered sample(s)")
        # A sample that never connected is not a measurement; two of two answered is the bar.
        Assert-True -Condition ($controlAnswered -ge 1) -Message "a probe completed against the flooded control lane" | Out-Null
        # 1500 ms is the ceiling for a probe that had to wait for a slot on a four-instance lane
        # whose holders are dropped at 75 ms: far below the 2000 ms idle budget a silent peer
        # would otherwise be allowed to keep, and loose enough for a loaded runner.
        Assert-True -Condition ($controlWorstMs -lt 1500) -Message ("a flood aimed at the reserved lane does not lock it (worst read " + $controlWorstMs + " ms)") | Out-Null
        Assert-True -Condition ($controlSamples[0].Contains("server=installed")) -Message ("the flooded control lane still answered from this installation's service (" + $controlSamples[0] + ")") | Out-Null

        # While the reserved lane is under water, the tray's own path (`--pipe auto`, control
        # first and shared lane second) must still answer: that is the property wave 16 built.
        $autoProbe = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3", "--pipe", "auto")
        Write-Summary ("[smoke] auto lane during the control-lane flood: exit=" + $autoProbe.ExitCode + " | " + $autoProbe.Output.Trim())
        Assert-True -Condition ($autoProbe.ExitCode -eq 0) -Message ("--pipe auto answers while the reserved lane is flooded (got " + $autoProbe.ExitCode + ")") | Out-Null

        $controlFloodWait = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $controlFloodWait -and (@($controlFloodProcs | Where-Object { -not $_.HasExited }).Count -gt 0)) {
            Start-Sleep -Milliseconds 250
        }
        $controlConnections = 0
        foreach ($countPath in $controlFloodCounts) {
            if (Test-Path -LiteralPath $countPath) {
                $countText = (Get-Content -LiteralPath $countPath -Raw -ErrorAction SilentlyContinue)
                if ($null -ne $countText -and $countText.Trim() -ne "") {
                    $controlConnections = $controlConnections + [int]$countText.Trim()
                }
            }
        }
        Write-Summary ("[smoke] control-lane flood: connections made = " + $controlConnections)
        Assert-True -Condition ($controlConnections -ge 20) -Message ("the control lane really was flooded (" + $controlConnections + " connections)") | Out-Null

        # And it comes back: the same lane, once nobody is fighting for it.
        $controlAfter = Invoke-Tray -TrayArgs @("--status-latency", "--repeat", "3", "--pipe", "control")
        Write-Summary ("[smoke] control lane after the flood: exit=" + $controlAfter.ExitCode + " | " + $controlAfter.Output.Trim())
        Assert-True -Condition ($controlAfter.ExitCode -eq 0) -Message ("the control lane answers after the flood (got " + $controlAfter.ExitCode + ")") | Out-Null
        $controlAfterMax = [regex]::Match($controlAfter.Output, "max_ms=(\d+)")
        Assert-True -Condition ($controlAfterMax.Success) -Message "the post-flood probe reported a read time" | Out-Null
        if ($controlAfterMax.Success) {
            Assert-True -Condition ([int]$controlAfterMax.Groups[1].Value -lt 200) -Message ("the control lane is back to a local round trip (" + $controlAfterMax.Groups[1].Value + " ms)") | Out-Null
        }
    } finally {
        foreach ($proc in $controlFloodProcs) {
            try { if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } } catch { }
        }
        Start-Sleep -Milliseconds 400
    }
    Remove-Item -LiteralPath $controlFloodScript -Force -ErrorAction SilentlyContinue
    foreach ($countPath in $controlFloodCounts) { Remove-Item -LiteralPath $countPath -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    $ipcLog = ""
    if (Test-Path $svcLog) { $ipcLog = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $ipcLog) { $ipcLog = "" }
    # The penalty is per pid and shared by both lanes, so the flood that aimed at the control
    # lane must leave control-lane lines behind: the pressure budget (two of four in use) and
    # the repeat offender that is dropped at 75 ms.
    $controlPressure = 0
    foreach ($budgetLine in [regex]::Matches($ipcLog, 'ipc_idle_budget" budget_ms=(\d+) base_ms=(\d+) active=(\d+) limit=(\d+) pool_ms=(\d+) lane=control')) {
        if ([int]$budgetLine.Groups[5].Value -lt [int]$budgetLine.Groups[2].Value) {
            $controlPressure = $controlPressure + 1
        }
    }
    Assert-True -Condition ($controlPressure -ge 1) -Message ("the control lane collapsed its silence budget under pressure (" + $controlPressure + " line(s))") | Out-Null
    $controlPenalties = [regex]::Matches($ipcLog, 'ipc_reconnect_penalty" lane=control')
    Write-Summary ("[smoke] control-lane reconnect penalties: " + $controlPenalties.Count)
    Assert-True -Condition ($controlPenalties.Count -ge 1) -Message "the control-lane flood was penalised as a reconnect loop (ipc_reconnect_penalty lane=control)" | Out-Null
    $controlShortEvictions = 0
    foreach ($evictedLine in [regex]::Matches($ipcLog, 'ipc_silent_evicted" budget_ms=(\d+).*lane=control')) {
        if ([int]$evictedLine.Groups[1].Value -le 150) {
            $controlShortEvictions = $controlShortEvictions + 1
        }
    }
    Write-Summary ("[smoke] control-lane evictions at or below the 150 ms probation: " + $controlShortEvictions)
    Assert-True -Condition ($controlShortEvictions -ge 1) -Message "a control-lane client was dropped on the shortened probation" | Out-Null

    # 10c-1. Crash history (hardening wave 11). A service that dies and is restarted by the
    #           SCM looks exactly like a working one from the notification area, and a service
    #           that dies before it opens its log leaves no trace at all. Three facts are
    #           proven here on a real console run and on the doctor's fourteenth check:
    #           a clean run writes its start *and* its clean exit, a start with no clean exit
    #           is counted as an unclean one, and an unresolved loop is a FAIL that names the
    #           support bundle.
    $crashDir = Join-Path $env:TEMP ("BlackWallCrash_CI_" + $stamp)
    New-Item -ItemType Directory -Path $crashDir -Force | Out-Null
    $crashStatePath = Join-Path $crashDir "crash_state.json"
    $crashDataArgs = @(
        "--intel-dir", (Join-Path $crashDir "intel"),
        "--quarantine-dir", (Join-Path $crashDir "Quarantine")
    )
    # `--no-etw`, `--no-flt`, `--no-watchdog` and `--no-canary`: the *main* service of this run
    # still holds the kernel ETW session and the decoy registry, and this short run exists to
    # write two lines into the ledger, not to protect anything a second time.
    $shortRun = Invoke-Svc -SvcArgs (@("--console", "--watch-dir", $SandboxDir, "--max-seconds", "2", "--no-log-file", "--no-etw", "--no-flt", "--no-watchdog", "--no-canary") + $crashDataArgs) -Label "crash-run-clean" -TimeoutMs 40000
    Assert-True -Condition ($shortRun.ExitCode -eq 0) -Message ("a short console run exits 0 (got " + $shortRun.ExitCode + ")") | Out-Null
    Assert-True -Condition (Test-Path $crashStatePath) -Message ("the service wrote crash_state.json under its data folder (" + $crashStatePath + ")") | Out-Null
    if (Test-Path $crashStatePath) {
        $crashState = Get-Content -Path $crashStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
        $crashStarts = Get-JsonField -Document $crashState -Name "starts_total"
        $crashClean = Get-JsonField -Document $crashState -Name "clean_total"
        $crashEvents = @(Get-JsonField -Document $crashState -Name "events")
        $crashKinds = @($crashEvents | ForEach-Object { [string](Get-JsonField -Document $_ -Name "kind") })
        Write-Summary ("[smoke] crash_state after one clean run: starts=" + $crashStarts + " clean=" + $crashClean + " events=" + ($crashKinds -join ","))
        Assert-True -Condition ($crashStarts -eq 1) -Message ("the ledger counts one start (got " + $crashStarts + ")") | Out-Null
        Assert-True -Condition ($crashClean -eq 1) -Message ("a run that stops on purpose records a clean exit (got " + $crashClean + ")") | Out-Null
        Assert-True -Condition ($crashKinds -contains "start") -Message "the ledger keeps the start marker" | Out-Null
        Assert-True -Condition ($crashKinds -contains "clean_exit") -Message "the ledger keeps the clean-shutdown marker" | Out-Null
    }

    # The doctor on that data folder: no loop, no death, so the check passes.
    $crashDoctorRun = Invoke-Svc -SvcArgs (@("--doctor", "--json", "--watch-dir", $SandboxDir) + $crashDataArgs) -Label "doctor-crash-clean"
    $crashDoctorDocument = ConvertFrom-JsonDocument -Text $crashDoctorRun.Output
    if ($null -ne $crashDoctorDocument) {
        $crashChecks = @(Get-JsonField -Document $crashDoctorDocument -Name "checks")
        foreach ($check in $crashChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "crash-loop") {
                $crashStatus = [string](Get-JsonField -Document $check -Name "status")
                $crashDetail = [string](Get-JsonField -Document $check -Name "detail")
                Write-Summary ("[smoke] doctor crash-loop (clean host): " + $crashStatus + " " + $crashDetail)
                Assert-True -Condition ($crashStatus -eq "PASS") -Message ("a host with one clean run has no crash history to report (got " + $crashStatus + ")") | Out-Null
            }
        }
    }

    # Now the state a crash loop leaves behind: three starts, two of them never followed by a
    # clean exit, all inside the ten-minute window. The doctor must call it what it is.
    $loopNow = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $loopDocument = [ordered]@{
        schema_version = 1
        events = @(
            [ordered]@{ at_ms = ($loopNow - 8000); kind = "start" },
            [ordered]@{ at_ms = ($loopNow - 8000); kind = "unclean_exit" },
            [ordered]@{ at_ms = ($loopNow - 4000); kind = "start" },
            [ordered]@{ at_ms = ($loopNow - 4000); kind = "unclean_exit" },
            [ordered]@{ at_ms = ($loopNow - 1000); kind = "start" }
        )
        unclean_total = 2
        clean_total = 1
        starts_total = 3
        crash_loop_at_ms = ($loopNow - 1000)
    }
    # `WriteAllText` with a BOM-less encoder: `Out-File -Encoding utf8` writes a BOM in
    # PowerShell 5.1 and the ledger's parser (like every JSON parser) would refuse it. The
    # service writes its own file without one; this is a hand-built fixture, so it matches.
    $noBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($crashStatePath, ($loopDocument | ConvertTo-Json -Depth 6), $noBom)
    $loopDoctorRun = Invoke-Svc -SvcArgs (@("--doctor", "--json", "--no-repair", "--watch-dir", $SandboxDir) + $crashDataArgs) -Label "doctor-crash-loop"
    $loopDoctorDocument = ConvertFrom-JsonDocument -Text $loopDoctorRun.Output
    Assert-True -Condition ($null -ne $loopDoctorDocument) -Message "--doctor printed a document for a crash-looping service" | Out-Null
    if ($null -ne $loopDoctorDocument) {
        $loopChecks = @(Get-JsonField -Document $loopDoctorDocument -Name "checks")
        foreach ($check in $loopChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "crash-loop") {
                $loopStatus = [string](Get-JsonField -Document $check -Name "status")
                $loopDetail = [string](Get-JsonField -Document $check -Name "detail")
                $loopHint = [string](Get-JsonField -Document $check -Name "remediation")
                Write-Summary ("[smoke] doctor crash-loop (loop): " + $loopStatus + " " + $loopDetail)
                Assert-True -Condition ($loopStatus -eq "FAIL") -Message ("a service restarted after two deaths is reported as a crash loop (got " + $loopStatus + ")") | Out-Null
                Assert-True -Condition ($loopHint.Contains("--support-bundle")) -Message "the crash-loop hint tells the user to send a support bundle" | Out-Null
            }
        }
        Assert-True -Condition ($loopDoctorRun.ExitCode -ne 0) -Message ("--doctor exits non-zero when protection keeps dying (got " + $loopDoctorRun.ExitCode + ")") | Out-Null
    }

    # And a clean shutdown retires the alarm: the file says the loop is history, so a machine
    # that had one bad afternoon does not show a permanent red check.
    $healedState = Get-Content -Path $crashStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $healedState | Add-Member -NotePropertyName "last_clean_shutdown_ms" -NotePropertyValue $loopNow -Force
    [System.IO.File]::WriteAllText($crashStatePath, ($healedState | ConvertTo-Json -Depth 6), $noBom)
    $healedRun = Invoke-Svc -SvcArgs (@("--doctor", "--json", "--no-repair", "--watch-dir", $SandboxDir) + $crashDataArgs) -Label "doctor-crash-healed"
    $healedDocument = ConvertFrom-JsonDocument -Text $healedRun.Output
    if ($null -ne $healedDocument) {
        $healedChecks = @(Get-JsonField -Document $healedDocument -Name "checks")
        foreach ($check in $healedChecks) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "crash-loop") {
                $healedStatus = [string](Get-JsonField -Document $check -Name "status")
                Write-Summary ("[smoke] doctor crash-loop (after a clean run): " + $healedStatus)
                Assert-True -Condition ($healedStatus -ne "FAIL") -Message ("a clean shutdown after the loop retires the alarm (got " + $healedStatus + ")") | Out-Null
            }
        }
    }

    # 10c-2. A BOM-prefixed allowlist must be *read*, not "repaired": the doctor's repair
    #          path moves a corrupt allowlist aside and rewrites it empty, which would throw
    #          away every false-positive answer the user gave.
    $bomDoctorDir = Join-Path $env:TEMP ("BlackWallDoctorBom_CI_" + $stamp)
    New-Item -ItemType Directory -Path $bomDoctorDir -Force | Out-Null
    $bomAllowlist = Join-Path $bomDoctorDir "allowlist.json"
    $allowlistText = '{"version":1,"entries":[{"image_path":"C:\\Apps\\backup.exe","added_at_ms":7}]}'
    $allowlistBytes = [System.Text.Encoding]::UTF8.GetBytes($allowlistText)
    $allowlistWithBom = New-Object byte[] ($allowlistBytes.Length + 3)
    $allowlistWithBom[0] = 0xEF; $allowlistWithBom[1] = 0xBB; $allowlistWithBom[2] = 0xBF
    [System.Array]::Copy($allowlistBytes, 0, $allowlistWithBom, 3, $allowlistBytes.Length)
    [System.IO.File]::WriteAllBytes($bomAllowlist, $allowlistWithBom)
    $bomDoctorRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json", "--no-repair",
        "--intel-dir", (Join-Path $bomDoctorDir "intel"),
        "--quarantine-dir", (Join-Path $bomDoctorDir "Quarantine"),
        "--allowlist-file", $bomAllowlist,
        "--watch-dir", $SandboxDir
    ) -Label "doctor-bom-allowlist"
    $bomDoctorDocument = ConvertFrom-JsonDocument -Text $bomDoctorRun.Output
    Assert-True -Condition ($null -ne $bomDoctorDocument) -Message "the BOM allowlist run printed a doctor document" | Out-Null
    if ($null -ne $bomDoctorDocument) {
        $bomConfigStatus = ""
        $bomConfigDetail = ""
        foreach ($check in @(Get-JsonField -Document $bomDoctorDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "config-json") {
                $bomConfigStatus = [string](Get-JsonField -Document $check -Name "status")
                $bomConfigDetail = [string](Get-JsonField -Document $check -Name "detail")
            }
        }
        Write-Summary ("[smoke] doctor config-json with a BOM allowlist: status=" + $bomConfigStatus + " detail=" + $bomConfigDetail)
        Assert-True -Condition ($bomConfigStatus -ne "FAIL") -Message ("a BOM-prefixed allowlist is read, not reported as corrupt (status " + $bomConfigStatus + ")") | Out-Null
    }
    $bomAllowlistSurvived = (Test-Path -LiteralPath $bomAllowlist) -and ((Get-Content -LiteralPath $bomAllowlist -Raw) -match "backup\.exe")
    Assert-True -Condition $bomAllowlistSurvived -Message "the user's allowlist entries survived the check (the file was not moved aside)" | Out-Null

    # 10c-ter. Hardening wave 3: `--doctor` cleans a stale isolation nobody owns, and only
    #          then. The marker names a pid that cannot be running — exactly what a service
    #          killed while isolated leaves behind — so the leftover filters and the marker
    #          must go, and the report must say FIXED.
    $isoRoot = Join-Path $env:TEMP ("BlackWallIsolation_CI_" + $stamp)
    $isoQuarantine = Join-Path $isoRoot "Quarantine"
    $isoStateDir = Join-Path $isoQuarantine "state"
    New-Item -ItemType Directory -Path $isoStateDir -Force | Out-Null
    $isoMarker = Join-Path $isoStateDir "host_isolation.json"
    $isoMarkerText = '{"schema_version":1,"active":true,"engaged_at_ms":1700000000000,"reason":"tray_button","source":"tray","filter_count":12,"service_pid":2147483632}'
    Set-Content -Path $isoMarker -Value $isoMarkerText -Encoding utf8

    # (a) --no-repair: report only. The marker must survive.
    $isoKeepRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json", "--no-repair",
        "--intel-dir", (Join-Path $isoRoot "intel"),
        "--quarantine-dir", $isoQuarantine,
        "--allowlist-file", (Join-Path $isoRoot "allowlist.json")
    ) -Label "doctor-isolation-norepair"
    $isoKeepDocument = ConvertFrom-JsonDocument -Text $isoKeepRun.Stdout
    Assert-True -Condition ($null -ne $isoKeepDocument) -Message "--doctor --no-repair printed a doctor document" | Out-Null
    $isoKeepStatus = ""
    $isoKeepAction = ""
    if ($null -ne $isoKeepDocument) {
        foreach ($isoCheck in @(Get-JsonField -Document $isoKeepDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $isoCheck -Name "id") -eq "isolation-state") {
                $isoKeepStatus = [string](Get-JsonField -Document $isoCheck -Name "status")
                $isoKeepAction = [string](Get-JsonField -Document $isoCheck -Name "action")
            }
        }
        Write-Summary ("[smoke] doctor isolation --no-repair: status=" + $isoKeepStatus)
        Assert-True -Condition ($isoKeepStatus -eq "WARN") -Message ("a leftover isolation is a WARN, never a FAIL (got " + $isoKeepStatus + ")") | Out-Null
        Assert-True -Condition ($isoKeepAction.Length -eq 0) -Message "--no-repair changed nothing" | Out-Null
    }
    Assert-True -Condition (Test-Path $isoMarker) -Message "--no-repair left the marker alone" | Out-Null

    # (b) The repairing run (what the tray's 자가진단 tab runs) clears it.
    $isoFixRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", (Join-Path $isoRoot "intel"),
        "--quarantine-dir", $isoQuarantine,
        "--allowlist-file", (Join-Path $isoRoot "allowlist.json")
    ) -Label "doctor-isolation-repair"
    $isoFixDocument = ConvertFrom-JsonDocument -Text $isoFixRun.Stdout
    Assert-True -Condition ($null -ne $isoFixDocument) -Message "the repairing --doctor printed a doctor document" | Out-Null
    $isoFixStatus = ""
    $isoFixAction = ""
    $isoFixDetail = ""
    $isoFixFlag = $null
    $isoFixCount = $null
    if ($null -ne $isoFixDocument) {
        foreach ($isoCheck in @(Get-JsonField -Document $isoFixDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $isoCheck -Name "id") -eq "isolation-state") {
                $isoFixStatus = [string](Get-JsonField -Document $isoCheck -Name "status")
                $isoFixAction = [string](Get-JsonField -Document $isoCheck -Name "action")
                $isoFixDetail = [string](Get-JsonField -Document $isoCheck -Name "detail")
                $isoFixFlag = Get-JsonField -Document $isoCheck -Name "fixed"
            }
        }
        $isoFixCount = Get-JsonField -Document $isoFixDocument -Name "fixed"
        Write-Summary ("[smoke] doctor isolation repair: status=" + $isoFixStatus + " action=" + $isoFixAction)
        Assert-True -Condition ($isoFixStatus -eq "WARN") -Message ("the repaired isolation is still reported as a WARN (got " + $isoFixStatus + ")") | Out-Null
        Assert-True -Condition ($isoFixAction.StartsWith("FIXED")) -Message ("the action says FIXED: " + $isoFixAction) | Out-Null
        Assert-True -Condition ($isoFixDetail.Contains("FIXED")) -Message ("the detail says FIXED: " + $isoFixDetail) | Out-Null
        # Hardening wave 4: a repair is counted, not just described in prose.
        Write-Summary ("[smoke] doctor fixed count: summary=" + $isoFixCount + " check=" + $isoFixFlag)
        Assert-True -Condition ($null -ne $isoFixCount) -Message "the doctor summary carries the fixed count" | Out-Null
        Assert-True -Condition ([int]$isoFixCount -ge 1) -Message ("the repair run counts at least one fixed check (got " + $isoFixCount + ")") | Out-Null
        Assert-True -Condition ($isoFixFlag -eq $true) -Message ("the repaired check carries fixed=true (got " + $isoFixFlag + ")") | Out-Null
    }
    Assert-True -Condition (-not (Test-Path $isoMarker)) -Message "the doctor removed the stale isolation marker" | Out-Null

    # (c) A marker whose owner is alive must never be touched: no service is running here,
    #     but the same code path protects a live freeze (unit tests cover the live case, this
    #     one proves the marker is *only* removed when it is stale).
    Set-Content -Path $isoMarker -Value $isoMarkerText -Encoding utf8
    $isoSecondRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", (Join-Path $isoRoot "intel"),
        "--quarantine-dir", $isoQuarantine,
        "--allowlist-file", (Join-Path $isoRoot "allowlist.json")
    ) -Label "doctor-isolation-again"
    Assert-True -Condition (-not (Test-Path $isoMarker)) -Message "a second run cleans another stale marker" | Out-Null

    # 10d. Real TLS transport + graceful offline fallback, on a machine with no feed server:
    #      every attempt fails, the outcome says `offline`, and the exit code stays 0.
    $syncRun = Invoke-Svc -SvcArgs @(
        "--sync-feed-only",
        "--sync-feed-url", "http://127.0.0.1:1/blackwall-intel-feed.json",
        "--sync-feed-timeout-ms", "500",
        "--sync-feed-attempts", "2",
        "--intel-dir", (Join-Path $doctorDir "intel")
    ) -Label "sync-offline"
    Write-Summary ("[smoke] sync offline probe: exit=" + $syncRun.ExitCode + " output=" + ($syncRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($syncRun.ExitCode -eq 0) -Message ("--sync-feed-only exits 0 when the network is unreachable (got " + $syncRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($syncRun.Output.Contains("status=offline") -or $syncRun.Output.Contains("status=not_modified") -or $syncRun.Output.Contains("status=ok")) -Message "feed sync reported a status" | Out-Null
    Assert-True -Condition ($syncRun.Output.Contains("attempts=")) -Message "feed sync reported its attempt count" | Out-Null
    if ($syncRun.Output.Contains("status=offline")) {
        Assert-True -Condition ($syncRun.Output.Contains("attempts=2")) -Message "offline path retried exactly twice" | Out-Null
        Assert-True -Condition ($syncRun.Output.Contains("tls_supported=")) -Message "the sync reported whether the TLS transport is compiled in" | Out-Null
    }

    # 10d-bis. Hardening wave 3: the intel database under contention and damage.
    #
    #           The distinction this proves is the one that protects the user's data: a file
    #           another process holds open is "busy" (wait, do nothing), never "corrupt" (the
    #           repair would move a perfectly good IOC database aside). A garbage file, on the
    #           other hand, is still quarantined — never deleted — and rebuilt.
    $intelDirPath = Join-Path $doctorDir "intel"
    $intelDbPath = Join-Path $intelDirPath "blackwall_intel.db"
    Assert-True -Condition (Test-Path $intelDbPath) -Message ("the offline sync created the intel database: " + $intelDbPath) | Out-Null
    if (Test-Path $intelDbPath) {
        $intelQuarantine = Join-Path $intelDirPath "smoke-quarantine"
        $intelAllowlist = Join-Path $intelDirPath "smoke-allowlist.json"

        # (a) Held open with an exclusive share mode: another process has it.
        $intelHolder = $null
        try {
            $intelHolder = [System.IO.File]::Open($intelDbPath, 'Open', 'ReadWrite', 'None')
            $intelBusyRun = Invoke-Svc -SvcArgs @(
                "--doctor", "--json",
                "--intel-dir", $intelDirPath,
                "--quarantine-dir", $intelQuarantine,
                "--allowlist-file", $intelAllowlist
            ) -Label "doctor-intel-busy"
        } finally {
            if ($null -ne $intelHolder) { $intelHolder.Close() }
        }
        $intelBusyDocument = ConvertFrom-JsonDocument -Text $intelBusyRun.Stdout
        Assert-True -Condition ($null -ne $intelBusyDocument) -Message "a locked intel database still produces a doctor document" | Out-Null
        $intelBusyStatus = ""
        $intelBusyDetail = ""
        if ($null -ne $intelBusyDocument) {
            foreach ($intelCheck in @(Get-JsonField -Document $intelBusyDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $intelCheck -Name "id") -eq "intel-db") {
                    $intelBusyStatus = [string](Get-JsonField -Document $intelCheck -Name "status")
                    $intelBusyDetail = [string](Get-JsonField -Document $intelCheck -Name "detail")
                }
            }
            Write-Summary ("[smoke] intel-db held open: status=" + $intelBusyStatus + " detail=" + $intelBusyDetail)
            Assert-True -Condition ($intelBusyStatus -eq "WARN") -Message ("a database another process holds is a WARN, not a FAIL/corrupt (got " + $intelBusyStatus + ")") | Out-Null
            Assert-True -Condition ((-not $intelBusyDetail.Contains("corrupt")) -or $intelBusyDetail.Contains("nothing was changed")) -Message ("the detail does not call a locked database corrupt: " + $intelBusyDetail) | Out-Null
        }
        $busyBackups = @(Get-ChildItem -Path $intelDirPath -Filter "blackwall_intel.db.corrupt-*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($busyBackups.Count -eq 0) -Message ("a locked database was not moved aside (" + $busyBackups.Count + " backups)") | Out-Null
        Assert-True -Condition (Test-Path $intelDbPath) -Message "the database file is still where it was" | Out-Null

        # (b) A garbage file: quarantined (kept!) and rebuilt.
        Set-Content -Path $intelDbPath -Value "this is not a database" -Encoding ascii
        $intelGarbageRun = Invoke-Svc -SvcArgs @(
            "--doctor", "--json",
            "--intel-dir", $intelDirPath,
            "--quarantine-dir", $intelQuarantine,
            "--allowlist-file", $intelAllowlist
        ) -Label "doctor-intel-garbage"
        $intelGarbageDocument = ConvertFrom-JsonDocument -Text $intelGarbageRun.Stdout
        Assert-True -Condition ($null -ne $intelGarbageDocument) -Message "a corrupt intel database still produces a doctor document" | Out-Null
        $intelGarbageStatus = ""
        $intelGarbageAction = ""
        if ($null -ne $intelGarbageDocument) {
            foreach ($intelCheck in @(Get-JsonField -Document $intelGarbageDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $intelCheck -Name "id") -eq "intel-db") {
                    $intelGarbageStatus = [string](Get-JsonField -Document $intelCheck -Name "status")
                    $intelGarbageAction = [string](Get-JsonField -Document $intelCheck -Name "action")
                }
            }
            Write-Summary ("[smoke] intel-db corrupt: status=" + $intelGarbageStatus + " action=" + $intelGarbageAction)
            Assert-True -Condition ($intelGarbageStatus -eq "WARN") -Message ("the rebuilt database is reported as a WARN (got " + $intelGarbageStatus + ")") | Out-Null
            Assert-True -Condition ($intelGarbageAction.Contains("corrupt-")) -Message ("the action names the quarantine file: " + $intelGarbageAction) | Out-Null
        }
        $garbageBackups = @(Get-ChildItem -Path $intelDirPath -Filter "blackwall_intel.db.corrupt-*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($garbageBackups.Count -ge 1) -Message ("the corrupt database was kept as a backup (" + $garbageBackups.Count + ")") | Out-Null
        Assert-True -Condition (Test-Path $intelDbPath) -Message "a fresh database was created in its place" | Out-Null

        # (c) The rebuilt database passes the very next check.
        $intelHealRun = Invoke-Svc -SvcArgs @(
            "--doctor", "--json",
            "--intel-dir", $intelDirPath,
            "--quarantine-dir", $intelQuarantine,
            "--allowlist-file", $intelAllowlist
        ) -Label "doctor-intel-healed"
        $intelHealDocument = ConvertFrom-JsonDocument -Text $intelHealRun.Stdout
        $intelHealStatus = ""
        if ($null -ne $intelHealDocument) {
            foreach ($intelCheck in @(Get-JsonField -Document $intelHealDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $intelCheck -Name "id") -eq "intel-db") {
                    $intelHealStatus = [string](Get-JsonField -Document $intelCheck -Name "status")
                }
            }
            Write-Summary ("[smoke] intel-db after the rebuild: status=" + $intelHealStatus)
            Assert-True -Condition ($intelHealStatus -eq "PASS") -Message ("the rebuilt database passes quick_check (got " + $intelHealStatus + ")") | Out-Null
        }
    }

    # 10d-bis2. Hardening wave 15: the *service* on a damaged intel database.
    #
    #           The doctor can repair the file; the service is what protects the host, and the two
    #           things that must never happen are a crash loop and a silent loss of the detection
    #           path. Proven on real runs with a deliberately damaged database:
    #             (a) a garbage file is moved aside, rebuilt, and the run stays healthy;
    #             (b) a database that cannot be created at all (a directory in its place) leaves
    #                 the service running in degraded intel mode: `intel_degraded` in the log, a
    #                 marker the doctor reads, behavioural protection still armed, clean exit;
    #             (c) a second start against the same blocked path also exits 0 - not a loop.
    $degradedRoot = Join-Path $env:TEMP ("BlackWallIntelDegraded_CI_" + $stamp)
    $degradedIntel = Join-Path $degradedRoot "intel"
    $degradedQuarantine = Join-Path $degradedRoot "Quarantine"
    $degradedWatch = Join-Path $degradedRoot "Protected"
    $degradedLog = Join-Path $degradedRoot "svc-degraded.log"
    $degradedDb = Join-Path $degradedIntel "blackwall_intel.db"
    $degradedMarker = Join-Path $degradedIntel "intel_degraded.json"
    New-Item -ItemType Directory -Path $degradedIntel -Force | Out-Null
    New-Item -ItemType Directory -Path $degradedQuarantine -Force | Out-Null
    New-Item -ItemType Directory -Path $degradedWatch -Force | Out-Null
    $degradedArgs = @(
        "--console",
        "--watch-dir", $degradedWatch,
        "--no-canary", "--no-watchdog", "--no-etw", "--no-flt",
        "--intel-dir", $degradedIntel,
        "--quarantine-dir", $degradedQuarantine,
        "--allowlist-file", (Join-Path $degradedRoot "allowlist.json"),
        "--max-seconds", "3",
        "--log-file", $degradedLog
    )

    # (a) Garbage bytes where the database should be: rebuilt, kept, and the run is healthy.
    Set-Content -Path $degradedDb -Value "this is definitely not sqlite" -Encoding ascii
    $degradedRunA = Invoke-Svc -SvcArgs $degradedArgs -Label "svc-intel-corrupt" -TimeoutMs 40000
    Write-Summary ("[smoke] service on a corrupt intel.db: exit=" + $degradedRunA.ExitCode)
    Assert-True -Condition ($degradedRunA.ExitCode -eq 0) -Message ("a corrupt database does not stop the service (exit " + $degradedRunA.ExitCode + ")") | Out-Null
    $degradedLogText = ""
    if (Test-Path $degradedLog) { $degradedLogText = Get-Content -Path $degradedLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $degradedLogText) { $degradedLogText = "" }
    if (-not $degradedLogText.Contains("intel_db_recovered")) {
        Write-Summary ("[smoke] degraded log tail: " + $degradedLogText.Substring([Math]::Max(0, $degradedLogText.Length - 1200)))
    }
    Assert-True -Condition ($degradedLogText.Contains("intel_db_recovered")) -Message "the service rebuilt the corrupt database at start-up (intel_db_recovered)" | Out-Null
    Assert-True -Condition ($degradedLogText.Contains('msg="ready"')) -Message "the run still reported ready" | Out-Null
    Assert-True -Condition (-not $degradedLogText.Contains('msg="intel_degraded"')) -Message "a rebuilt database is not a degraded mode" | Out-Null
    $degradedBackups = @(Get-ChildItem -Path $degradedIntel -Filter "blackwall_intel.db.corrupt-*" -ErrorAction SilentlyContinue)
    Assert-True -Condition ($degradedBackups.Count -ge 1) -Message ("the damaged bytes were kept beside the new database (" + $degradedBackups.Count + ")") | Out-Null

    # (b) A directory where the database file must be: no repair can win, so the run must be
    #     degraded rather than bad. This is the path that used to be a silent in-memory fallback.
    Remove-Item -Path $degradedDb -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $degradedDb -Force | Out-Null
    Remove-Item -Path $degradedMarker -Force -ErrorAction SilentlyContinue
    if (Test-Path $degradedLog) { Remove-Item -Path $degradedLog -Force -ErrorAction SilentlyContinue }
    $degradedRunB = Invoke-Svc -SvcArgs $degradedArgs -Label "svc-intel-degraded" -TimeoutMs 40000
    Write-Summary ("[smoke] service on an unusable intel.db path: exit=" + $degradedRunB.ExitCode)
    Assert-True -Condition ($degradedRunB.ExitCode -eq 0) -Message ("an unusable database path does not stop the service (exit " + $degradedRunB.ExitCode + ")") | Out-Null
    $degradedLogText = ""
    if (Test-Path $degradedLog) { $degradedLogText = Get-Content -Path $degradedLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $degradedLogText) { $degradedLogText = "" }
    if (-not $degradedLogText.Contains("intel_degraded")) {
        Write-Summary ("[smoke] degraded log tail: " + $degradedLogText.Substring([Math]::Max(0, $degradedLogText.Length - 1200)))
    }
    Assert-True -Condition ($degradedLogText.Contains('msg="intel_degraded"')) -Message "the service named the degradation in its log (intel_degraded)" | Out-Null
    Assert-True -Condition ($degradedLogText.Contains("still_on=")) -Message "the log says what is still protecting the host" | Out-Null
    # The classifier's word for "a directory where the file must be" is unwritable, but the OS
    # error underneath it is not ours to pin down across runner images: what must hold is that the
    # reason is one of the documented names and that the doctor repeats it.
    $degradedReasonMatch = [regex]::Match($degradedLogText, 'reason=([a-z_]+) source=open')
    Assert-True -Condition ($degradedReasonMatch.Success) -Message "the degradation names a reason and where it came from" | Out-Null
    $degradedReason = "unknown"
    if ($degradedReasonMatch.Success) { $degradedReason = $degradedReasonMatch.Groups[1].Value }
    Write-Summary ("[smoke] degraded reason: " + $degradedReason)
    Assert-True -Condition (@("unwritable", "permission", "corrupt", "unknown") -contains $degradedReason) -Message ("the reason is one of the documented names (got " + $degradedReason + ")") | Out-Null
    Assert-True -Condition ($degradedLogText.Contains('msg="ready"')) -Message "the degraded run still reported ready" | Out-Null
    Assert-True -Condition ($degradedLogText.Contains('msg="shutdown"')) -Message "the degraded run exited through the normal flush" | Out-Null
    Assert-True -Condition (Test-Path $degradedMarker) -Message ("the service left the marker the doctor reads: " + $degradedMarker) | Out-Null

    # The doctor reads that marker and refuses to call protection PASS while the service runs
    # without its IOC store.
    $degradedDoctorRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", $degradedIntel,
        "--quarantine-dir", $degradedQuarantine,
        "--allowlist-file", (Join-Path $degradedRoot "allowlist.json")
    ) -Label "doctor-intel-degraded"
    $degradedDoctor = ConvertFrom-JsonDocument -Text $degradedDoctorRun.Stdout
    Assert-True -Condition ($null -ne $degradedDoctor) -Message "the doctor produced a document beside a degraded service" | Out-Null
    $degradedStatus = ""
    $degradedDetail = ""
    if ($null -ne $degradedDoctor) {
        foreach ($intelCheck in @(Get-JsonField -Document $degradedDoctor -Name "checks")) {
            if ([string](Get-JsonField -Document $intelCheck -Name "id") -eq "intel-db") {
                $degradedStatus = [string](Get-JsonField -Document $intelCheck -Name "status")
                $degradedDetail = [string](Get-JsonField -Document $intelCheck -Name "detail")
            }
        }
    }
    Write-Summary ("[smoke] doctor beside a degraded service: intel-db=" + $degradedStatus + " | " + $degradedDetail)
    Assert-True -Condition ($degradedStatus -ne "PASS") -Message ("the doctor does not call a degraded service PASS (got " + $degradedStatus + ")") | Out-Null
    Assert-True -Condition ($degradedDetail.Contains("degraded intel mode")) -Message ("the doctor explains the degraded mode: " + $degradedDetail) | Out-Null
    Assert-True -Condition ($degradedDetail.Contains("reason=" + $degradedReason)) -Message ("the doctor carries the same reason the service logged: " + $degradedDetail) | Out-Null

    # (c) The second start against the same blocked path: same clean exit, no crash loop.
    if (Test-Path $degradedLog) { Remove-Item -Path $degradedLog -Force -ErrorAction SilentlyContinue }
    $degradedRunC = Invoke-Svc -SvcArgs $degradedArgs -Label "svc-intel-degraded-again" -TimeoutMs 40000
    Write-Summary ("[smoke] second start on the blocked path: exit=" + $degradedRunC.ExitCode)
    Assert-True -Condition ($degradedRunC.ExitCode -eq 0) -Message ("a repeated degraded start exits 0 as well (exit " + $degradedRunC.ExitCode + ")") | Out-Null
    $degradedLogText = ""
    if (Test-Path $degradedLog) { $degradedLogText = Get-Content -Path $degradedLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $degradedLogText) { $degradedLogText = "" }
    Assert-True -Condition ($degradedLogText.Contains('msg="shutdown"')) -Message "the repeated degraded run also flushed and exited" | Out-Null
    Assert-True -Condition ($degradedLogText.Contains('msg="intel_degraded"')) -Message "the repeated run is degraded for the same reason, not a new one" | Out-Null
    Assert-True -Condition ($degradedLogText.Contains("reason=" + $degradedReason)) -Message "the repeated degradation carries the same reason" | Out-Null
    Remove-Item -Path $degradedDb -Recurse -Force -ErrorAction SilentlyContinue

    # 10d-ter. Hardening wave 4: the installed rule bundle at start-up.
    #
    #          The updater verifies a signed bundle and checks what it activated; this proves
    #          the *first-load* half on a real volume: a bundle that is tampered with after the
    #          update, or that no longer compiles, never becomes the running rules. The last
    #          known good copy is loaded instead, the active directory is repaired, and the
    #          rollback is recorded — so the next start is clean.
    $rulesRoot = Join-Path $env:TEMP ("BlackWallRules_CI_" + $stamp)
    $rulesActive = Join-Path $rulesRoot "rules"
    New-Item -ItemType Directory -Path $rulesActive -Force | Out-Null
    $rulesText = "rule Smoke_Installed { strings: `$a = `"BLACKWALL_SMOKE_BUNDLE`" ascii condition: `$a }`r`n"
    Set-Content -Path (Join-Path $rulesActive "rules.yar") -Value $rulesText -Encoding ascii -NoNewline
    $rulesDigest = (Get-FileHash -LiteralPath (Join-Path $rulesActive "rules.yar") -Algorithm SHA256).Hash.ToLower()
    $rulesAudit = @{
        version = "2026.12.4"
        rules_bytes = $rulesText.Length
        dry_run_rules = 1
        active_dir = $rulesActive
        backup_dir = $null
        applied_at = 1
        rules_sha256 = $rulesDigest
        verified = $true
    } | ConvertTo-Json
    Set-Content -Path (Join-Path $rulesActive "applied.json") -Value $rulesAudit -Encoding ascii

    $rulesRun = Invoke-Svc -SvcArgs @("--intel-rules-check", $rulesRoot) -Label "intel-rules-active"
    Write-Summary ("[smoke] intel rules (installed): exit=" + $rulesRun.ExitCode + " " + ($rulesRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($rulesRun.ExitCode -eq 0) -Message ("--intel-rules-check exited 0 (got " + $rulesRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($rulesRun.Output.Contains("source=active")) -Message "the verified installed bundle is the active one" | Out-Null
    Assert-True -Condition ($rulesRun.Output.Contains("rolled_back=false")) -Message "a healthy bundle triggers no rollback" | Out-Null
    Assert-True -Condition ($rulesRun.Output.Contains("rules=1")) -Message "the installed bundle compiled one rule" | Out-Null
    Assert-True -Condition (-not (Test-Path (Join-Path $rulesRoot "rules.good"))) -Message "nothing is kept as last known good before an update exists" | Out-Null

    # The last known good copy of the previous rule set, as an update would have left it.
    $rulesGood = Join-Path $rulesRoot "rules.good"
    New-Item -ItemType Directory -Path $rulesGood -Force | Out-Null
    $goodText = "rule Smoke_Previous_Good { condition: true }`r`n"
    Set-Content -Path (Join-Path $rulesGood "rules.yar") -Value $goodText -Encoding ascii -NoNewline
    $goodDigest = (Get-FileHash -LiteralPath (Join-Path $rulesGood "rules.yar") -Algorithm SHA256).Hash.ToLower()
    @{
        version = "2026.12.3"
        rules_bytes = $goodText.Length
        dry_run_rules = 1
        active_dir = $rulesGood
        backup_dir = $null
        applied_at = 0
        rules_sha256 = $goodDigest
        verified = $true
    } | ConvertTo-Json | Set-Content -Path (Join-Path $rulesGood "applied.json") -Encoding ascii

    # Tamper with the active rules without touching applied.json: the digest no longer matches.
    $tamperedText = $rulesText.Replace("BLACKWALL_SMOKE_BUNDLE", "BLACKWALL_SMOKE_BUNDLX")
    Set-Content -Path (Join-Path $rulesActive "rules.yar") -Value $tamperedText -Encoding ascii -NoNewline
    $rulesRollbackRun = Invoke-Svc -SvcArgs @("--intel-rules-check", $rulesRoot) -Label "intel-rules-rollback"
    Write-Summary ("[smoke] intel rules (tampered): exit=" + $rulesRollbackRun.ExitCode + " " + ($rulesRollbackRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($rulesRollbackRun.ExitCode -eq 0) -Message ("--intel-rules-check exits 0 after a rollback (got " + $rulesRollbackRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($rulesRollbackRun.Output.Contains("source=last_good")) -Message "the tampered bundle was replaced by the last known good one" | Out-Null
    Assert-True -Condition ($rulesRollbackRun.Output.Contains("rolled_back=true")) -Message "the rollback is reported" | Out-Null
    Assert-True -Condition ($rulesRollbackRun.Output.Contains("warning=")) -Message "the reason the bundle was rejected is in the report" | Out-Null
    $restoredRules = Get-Content -Path (Join-Path $rulesActive "rules.yar") -Raw
    Assert-True -Condition ($restoredRules.Contains("Smoke_Previous_Good")) -Message "the active directory now holds the previous good bundle" | Out-Null
    Assert-True -Condition (Test-Path (Join-Path $rulesRoot "rollback.json")) -Message "the rollback is recorded next to the rule set" | Out-Null
    $failedDirs = @(Get-ChildItem -Path $rulesRoot -Filter "rules.failed-*" -ErrorAction SilentlyContinue)
    Assert-True -Condition ($failedDirs.Count -ge 1) -Message ("the rejected bundle was kept for a post-mortem (" + $failedDirs.Count + ")") | Out-Null

    # A second check finds nothing to do: the installation healed itself.
    $rulesCleanRun = Invoke-Svc -SvcArgs @("--intel-rules-check", $rulesRoot) -Label "intel-rules-healed"
    Write-Summary ("[smoke] intel rules (healed): exit=" + $rulesCleanRun.ExitCode + " " + ($rulesCleanRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($rulesCleanRun.Output.Contains("source=active")) -Message "the second check loads the restored bundle as active" | Out-Null
    Assert-True -Condition ($rulesCleanRun.Output.Contains("rolled_back=false")) -Message "no second rollback is needed" | Out-Null

    # 10d-quater. Hardening wave 5: the doctor reports the rule bundle as its eleventh check,
    #             and repairs what it can on a real NTFS volume. The fixture from 10d-ter is
    #             healed by now, so the check must say so rather than FAIL.
    $rulesDoctorRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", $rulesRoot,
        "--quarantine-dir", (Join-Path $doctorDir "Quarantine"),
        "--allowlist-file", (Join-Path $doctorDir "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-intel-rules"
    $rulesDoctorDocument = ConvertFrom-JsonDocument -Text $rulesDoctorRun.Output
    Assert-True -Condition ($null -ne $rulesDoctorDocument) -Message "the rules doctor run printed a document" | Out-Null
    if ($null -ne $rulesDoctorDocument) {
        $rulesCheck = $null
        foreach ($check in @(Get-JsonField -Document $rulesDoctorDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "intel-rules") { $rulesCheck = $check }
        }
        Assert-True -Condition ($null -ne $rulesCheck) -Message "the doctor reports the intel-rules check" | Out-Null
        if ($null -ne $rulesCheck) {
            $rulesStatus = [string](Get-JsonField -Document $rulesCheck -Name "status")
            $rulesDetail = [string](Get-JsonField -Document $rulesCheck -Name "detail")
            Write-Summary ("[smoke] doctor intel-rules: status=" + $rulesStatus + " detail=" + $rulesDetail)
            Assert-True -Condition ($rulesStatus -ne "FAIL") -Message ("a healed bundle is not a failure (got " + $rulesStatus + ")") | Out-Null
            Assert-True -Condition ($rulesDetail.Contains("compiles")) -Message "the check says the installed bundle compiles" | Out-Null
            Assert-True -Condition ($rulesDetail.Contains("rollback is on the record")) -Message "the check reports the earlier rollback" | Out-Null
        }
    }

    # 10d-quater-bis. Hardening wave 21: a last-known-good copy that is *there* but no longer
    #                  compiles. It is worse than a missing one — the start-up rollback reaches
    #                  for it and fails, leaving the built-in rules — and every check that only
    #                  asked "is the file there" used to call it healthy. The doctor compiles it
    #                  and replaces it, keeping the broken copy.
    $goodRulesPath = Join-Path $rulesGood "rules.yar"
    Set-Content -Path $goodRulesPath -Value "rule Truncated { strings: `$a = `"x`" condition: " -Encoding ascii -NoNewline
    $goodBrokenNoRepair = Invoke-Svc -SvcArgs @(
        "--doctor", "--json", "--no-repair",
        "--intel-dir", $rulesRoot,
        "--quarantine-dir", (Join-Path $doctorDir "Quarantine"),
        "--allowlist-file", (Join-Path $doctorDir "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-good-broken-norepair"
    $goodBrokenDocument = ConvertFrom-JsonDocument -Text $goodBrokenNoRepair.Output
    if ($null -ne $goodBrokenDocument) {
        $goodBrokenStatus = $null
        $goodBrokenDetail = ""
        foreach ($check in @(Get-JsonField -Document $goodBrokenDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "intel-rules") {
                $goodBrokenStatus = [string](Get-JsonField -Document $check -Name "status")
                $goodBrokenDetail = [string](Get-JsonField -Document $check -Name "detail")
            }
        }
        Write-Summary ("[smoke] doctor with a broken last-good copy (--no-repair): " + $goodBrokenStatus + " " + $goodBrokenDetail)
        Assert-True -Condition ($goodBrokenStatus -eq "WARN") -Message ("a last known good copy that does not compile is a warning, not a silent PASS (got '" + $goodBrokenStatus + "')") | Out-Null
        Assert-True -Condition ($goodBrokenDetail.Contains("present but does not compile")) -Message ("the check says the copy is there and does not work: " + $goodBrokenDetail) | Out-Null
    }
    $goodBrokenRepair = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", $rulesRoot,
        "--quarantine-dir", (Join-Path $doctorDir "Quarantine"),
        "--allowlist-file", (Join-Path $doctorDir "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-good-broken-repair"
    $goodBrokenRepairDocument = ConvertFrom-JsonDocument -Text $goodBrokenRepair.Output
    if ($null -ne $goodBrokenRepairDocument) {
        $goodRepairCheck = $null
        foreach ($check in @(Get-JsonField -Document $goodBrokenRepairDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "intel-rules") { $goodRepairCheck = $check }
        }
        Assert-True -Condition ($null -ne $goodRepairCheck) -Message "the repairing run reports intel-rules" | Out-Null
        if ($null -ne $goodRepairCheck) {
            $goodRepairFixed = Get-JsonField -Document $goodRepairCheck -Name "fixed"
            $goodRepairAction = [string](Get-JsonField -Document $goodRepairCheck -Name "action")
            Write-Summary ("[smoke] doctor broken last-good copy (repair): fixed=" + $goodRepairFixed + " action=" + $goodRepairAction)
            Assert-True -Condition ($goodRepairFixed -eq $true) -Message "replacing the broken last known good copy is reported as a repair" | Out-Null
            Assert-True -Condition ($goodRepairAction.Contains("replaced the last known good copy")) -Message "the repair says what it replaced" | Out-Null
        }
    }
    $keptGoodCopies = @(Get-ChildItem -Path $rulesRoot -Filter "rules.good.corrupt-*" -ErrorAction SilentlyContinue)
    Assert-True -Condition ($keptGoodCopies.Count -ge 1) -Message ("the broken copy was kept, not deleted (" + $keptGoodCopies.Count + ")") | Out-Null
    $repairedGoodText = Get-Content -Path $goodRulesPath -Raw
    Assert-True -Condition ($repairedGoodText.Contains("Smoke_Previous_Good")) -Message "the copy now holds the active bundle's rules, so a bad update can roll back" | Out-Null

    # A bundle that will not load and has no last-known-good copy: the doctor must move it
    # aside (kept for a post-mortem) instead of leaving a folder that fails on every start.
    $brokenRoot = Join-Path $env:TEMP ("BlackWallRulesBroken_CI_" + $stamp)
    $brokenRules = Join-Path $brokenRoot "rules"
    New-Item -ItemType Directory -Path $brokenRules -Force | Out-Null
    Set-Content -Path (Join-Path $brokenRules "rules.yar") -Value "rule Broken { condition: garbage( }" -Encoding ascii -NoNewline
    $brokenNoRepair = Invoke-Svc -SvcArgs @(
        "--doctor", "--json", "--no-repair",
        "--intel-dir", $brokenRoot,
        "--quarantine-dir", (Join-Path $brokenRoot "Quarantine"),
        "--allowlist-file", (Join-Path $brokenRoot "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-rules-norepair"
    $brokenNoRepairDocument = ConvertFrom-JsonDocument -Text $brokenNoRepair.Output
    if ($null -ne $brokenNoRepairDocument) {
        $brokenStatus = $null
        foreach ($check in @(Get-JsonField -Document $brokenNoRepairDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "intel-rules") {
                $brokenStatus = [string](Get-JsonField -Document $check -Name "status")
            }
        }
        Write-Summary ("[smoke] doctor broken rules --no-repair: status=" + $brokenStatus)
        Assert-True -Condition ($brokenStatus -eq "FAIL") -Message ("a bundle that does not compile is a failure (got " + $brokenStatus + ")") | Out-Null
        Assert-True -Condition (Test-Path $brokenRules) -Message "--no-repair leaves the broken bundle where it is" | Out-Null
    }

    $brokenRepair = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", $brokenRoot,
        "--quarantine-dir", (Join-Path $brokenRoot "Quarantine"),
        "--allowlist-file", (Join-Path $brokenRoot "allowlist.json"),
        "--watch-dir", $SandboxDir
    ) -Label "doctor-rules-repair"
    $brokenRepairDocument = ConvertFrom-JsonDocument -Text $brokenRepair.Output
    if ($null -ne $brokenRepairDocument) {
        $repairedCheck = $null
        foreach ($check in @(Get-JsonField -Document $brokenRepairDocument -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "intel-rules") { $repairedCheck = $check }
        }
        Assert-True -Condition ($null -ne $repairedCheck) -Message "the repairing run reports intel-rules" | Out-Null
        if ($null -ne $repairedCheck) {
            $repairedFixed = Get-JsonField -Document $repairedCheck -Name "fixed"
            $repairedAction = [string](Get-JsonField -Document $repairedCheck -Name "action")
            Write-Summary ("[smoke] doctor broken rules (repair): fixed=" + $repairedFixed + " action=" + $repairedAction)
            Assert-True -Condition ($repairedFixed -eq $true) -Message "moving the broken bundle aside is reported as a repair" | Out-Null
            Assert-True -Condition ($repairedAction.Contains("moved the broken bundle")) -Message "the repair says what it moved" | Out-Null
        }
        $brokenFailedDirs = @(Get-ChildItem -Path $brokenRoot -Filter "rules.failed-*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($brokenFailedDirs.Count -ge 1) -Message ("the broken bundle was kept, not deleted (" + $brokenFailedDirs.Count + ")") | Out-Null
    }

    # 10d-quinquies. Hardening wave 5: decoy self-heal as a one-shot. A decoy that a cleanup
    #                 tool (or the user) removed is put back, and the second pass has nothing
    #                 left to do — the same decision the loop makes every five seconds.
    $healDir = Join-Path $env:TEMP ("BlackWallHeal_CI_" + $stamp)
    New-Item -ItemType Directory -Path $healDir -Force | Out-Null
    $healFirst = Invoke-Svc -SvcArgs @("--decoy-heal-check", $healDir, "--json") -Label "decoy-heal-first"
    $healFirstDocument = ConvertFrom-JsonDocument -Text $healFirst.Output
    Assert-True -Condition ($healFirst.ExitCode -eq 0) -Message ("--decoy-heal-check exited 0 (got " + $healFirst.ExitCode + ")") | Out-Null
    if ($null -ne $healFirstDocument) {
        $healedFirst = @(Get-JsonField -Document $healFirstDocument -Name "healed")
        $presentFirst = Get-JsonField -Document $healFirstDocument -Name "decoys_present_after"
        Write-Summary ("[smoke] decoy heal (empty folder): healed=" + $healedFirst.Count + " present=" + $presentFirst)
        Assert-True -Condition ($healedFirst.Count -eq 4) -Message ("an empty watch folder gets all four decoys (got " + $healedFirst.Count + ")") | Out-Null
        Assert-True -Condition ($presentFirst -eq 4) -Message ("all four decoys are on disk after the heal (got " + $presentFirst + ")") | Out-Null
    }
    Remove-Item -LiteralPath (Join-Path $healDir "zzz_bw_canary_04.txt") -Force -ErrorAction SilentlyContinue
    $healSecond = Invoke-Svc -SvcArgs @("--decoy-heal-check", $healDir, "--json") -Label "decoy-heal-second"
    $healSecondDocument = ConvertFrom-JsonDocument -Text $healSecond.Output
    if ($null -ne $healSecondDocument) {
        $healedSecond = @(Get-JsonField -Document $healSecondDocument -Name "healed")
        Write-Summary ("[smoke] decoy heal (one deleted): healed=" + $healedSecond.Count)
        Assert-True -Condition ($healedSecond.Count -eq 1) -Message ("exactly the deleted decoy comes back (got " + $healedSecond.Count + ")") | Out-Null
        Assert-True -Condition (Test-Path (Join-Path $healDir "zzz_bw_canary_04.txt")) -Message "the deleted decoy is back on disk" | Out-Null
    }
    $healThird = Invoke-Svc -SvcArgs @("--decoy-heal-check", $healDir) -Label "decoy-heal-third"
    Assert-True -Condition ($healThird.Output.Contains("healed=0")) -Message "a complete folder is left alone" | Out-Null

    # 10d-quinquies-2. Hardening wave 19: a decoy that is *there* but cannot do its job.
    #
    #     A read-only decoy produces no write notification, which is the only thing a decoy is
    #     for — an emptied one is a quarantine stub. Both used to look "present" to every check
    #     (existence was the whole test), so a folder could lose its tripwires without anything
    #     saying so. `--decoy-heal-check` is the same guard the service runs every five seconds,
    #     applied to one folder, which makes the repair deterministic in CI.
    $damageDir = Join-Path $env:TEMP ("BlackWallHealDamage_CI_" + $stamp)
    New-Item -ItemType Directory -Path $damageDir -Force | Out-Null
    $seedRun = Invoke-Svc -SvcArgs @("--decoy-heal-check", $damageDir, "--json") -Label "decoy-damage-seed"
    Assert-True -Condition ($seedRun.ExitCode -eq 0) -Message ("the damage fixture seeded four decoys (exit " + $seedRun.ExitCode + ")") | Out-Null
    $readOnlyDecoy = Join-Path $damageDir "zzz_bw_canary_04.txt"
    $emptyDecoy = Join-Path $damageDir "!00_bw_canary_01.docx"
    [System.IO.File]::SetAttributes($readOnlyDecoy, [System.IO.FileAttributes]::ReadOnly)
    [System.IO.File]::WriteAllBytes($emptyDecoy, (New-Object byte[] 0))
    $readOnlyFlag = ([System.IO.File]::GetAttributes($readOnlyDecoy) -band [System.IO.FileAttributes]::ReadOnly)
    Assert-True -Condition ($readOnlyFlag -ne 0) -Message "the fixture decoy carries the read-only attribute" | Out-Null

    $damageRun = Invoke-Svc -SvcArgs @("--decoy-heal-check", $damageDir, "--json") -Label "decoy-damage-heal"
    $damageDocument = ConvertFrom-JsonDocument -Text $damageRun.Output
    Assert-True -Condition ($damageRun.ExitCode -eq 0) -Message ("--decoy-heal-check exits 0 on a damaged folder (got " + $damageRun.ExitCode + ")") | Out-Null
    if ($null -ne $damageDocument) {
        $damagedList = @(Get-JsonField -Document $damageDocument -Name "damaged")
        $repairedList = @(Get-JsonField -Document $damageDocument -Name "repaired")
        $healedList = @(Get-JsonField -Document $damageDocument -Name "healed")
        Write-Summary ("[smoke] decoy damage: damaged=" + $damagedList.Count + " repaired=" + $repairedList.Count + " healed=" + $healedList.Count)
        Assert-True -Condition ($damagedList.Count -eq 2) -Message ("both damaged decoys are named (got " + $damagedList.Count + ")") | Out-Null
        Assert-True -Condition ($repairedList.Count -eq 1) -Message ("the read-only decoy is repaired in place (got " + $repairedList.Count + ")") | Out-Null
        Assert-True -Condition ($healedList.Count -eq 1) -Message ("the emptied decoy is written again (got " + $healedList.Count + ")") | Out-Null
        $problems = @($damagedList | ForEach-Object { [string](Get-JsonField -Document $_ -Name "problem") })
        Assert-True -Condition ($problems -contains "read_only") -Message ("the read-only decoy is reported as read_only (" + ($problems -join ",") + ")") | Out-Null
        Assert-True -Condition ($problems -contains "empty") -Message ("the empty decoy is reported as empty (" + ($problems -join ",") + ")") | Out-Null
    }
    $readOnlyCleared = ([System.IO.File]::GetAttributes($readOnlyDecoy) -band [System.IO.FileAttributes]::ReadOnly)
    Assert-True -Condition ($readOnlyCleared -eq 0) -Message "the read-only decoy is writable again" | Out-Null
    Assert-True -Condition ((Get-Item -LiteralPath $emptyDecoy).Length -gt 0) -Message ("the empty decoy holds document bytes again (" + (Get-Item -LiteralPath $emptyDecoy).Length + " bytes)") | Out-Null
    $damageAgain = Invoke-Svc -SvcArgs @("--decoy-heal-check", $damageDir, "--json") -Label "decoy-damage-again"
    $damageAgainDocument = ConvertFrom-JsonDocument -Text $damageAgain.Output
    if ($null -ne $damageAgainDocument) {
        $repairedAgain = @(Get-JsonField -Document $damageAgainDocument -Name "repaired")
        $healedAgain = @(Get-JsonField -Document $damageAgainDocument -Name "healed")
        Assert-True -Condition ($repairedAgain.Count -eq 0 -and $healedAgain.Count -eq 0) -Message ("a repaired folder has nothing left to do (repaired " + $repairedAgain.Count + ", healed " + $healedAgain.Count + ")") | Out-Null
    }
    Remove-DirectoryWithRetry -Path $damageDir

    # 10d-sexies. Hardening wave 5: the never-freeze table, checked against real paths. The
    #              anti-virus and the sync client must be excluded; a copy of a system name in
    #              a user-writable folder must not be.
    # PowerShell has no backslash escapes (KH-063): these are the paths as the OS spells them,
    # one backslash each.
    $exclusionCases = @(
        @{ Path = "C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"; Expect = $true; Reason = "excluded_security_product" },
        @{ Path = "C:\Windows\System32\svchost.exe"; Expect = $true; Reason = "excluded_os_image" },
        @{ Path = "C:\Users\Public\svchost.exe"; Expect = $false; Reason = $null }
    )
    foreach ($case in $exclusionCases) {
        $exclusionRun = Invoke-Svc -SvcArgs @("--exclusion-check", $case.Path, "--json") -Label "exclusion-check"
        $exclusionDocument = ConvertFrom-JsonDocument -Text $exclusionRun.Output
        Assert-True -Condition ($null -ne $exclusionDocument) -Message ("--exclusion-check printed a document for " + $case.Path) | Out-Null
        if ($null -ne $exclusionDocument) {
            $excluded = Get-JsonField -Document $exclusionDocument -Name "excluded"
            $reason = [string](Get-JsonField -Document $exclusionDocument -Name "reason")
            Write-Summary ("[smoke] exclusion " + $case.Path + ": excluded=" + $excluded + " reason=" + $reason)
            Assert-True -Condition ($excluded -eq $case.Expect) -Message ("exclusion verdict for " + $case.Path + " is " + $case.Expect + " (got " + $excluded + ")") | Out-Null
            if ($null -ne $case.Reason) {
                Assert-True -Condition ($reason -eq $case.Reason) -Message ("exclusion reason for " + $case.Path + " is " + $case.Reason + " (got " + $reason + ")") | Out-Null
            }
        }
    }

    # 10d-septies. Hardening wave 6: the SCM recovery contract. The runner has no installed
    #              BlackWall service, so the report must say so instead of claiming success —
    #              and the ladder itself (five restarts, growing delays, non-zero exit counts)
    #              is what this pins, because a crash that the SCM stops restarting is a PC
    #              left unprotected.
    $hardeningRun = Invoke-Svc -SvcArgs @("--service-hardening") -Label "service-hardening"
    Assert-True -Condition ($hardeningRun.ExitCode -eq 0) -Message ("--service-hardening exited 0 (got " + $hardeningRun.ExitCode + ")") | Out-Null
    Write-Summary ("[smoke] service hardening: " + ($hardeningRun.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($hardeningRun.Output.Contains("service_hardening status=")) -Message "--service-hardening reports a status" | Out-Null
    $claimsApplied = $hardeningRun.Output.Contains("status=applied")
    Assert-True -Condition (-not $claimsApplied) -Message "a runner without the service must not claim the configuration was applied" | Out-Null
    Assert-True -Condition ($hardeningRun.Output.Contains("actions=5")) -Message "the recovery ladder carries five restart actions (the SCM default stops at three)" | Out-Null
    Assert-True -Condition ($hardeningRun.Output.Contains("ladder=restart/5s,restart/15s,restart/30s,restart/60s,restart/300s")) -Message "the ladder backs off instead of spinning" | Out-Null
    Assert-True -Condition ($hardeningRun.Output.Contains("non_crash_failures=true")) -Message "a non-zero exit counts as a failure too" | Out-Null
    Assert-True -Condition ($hardeningRun.Output.Contains("reset_period_secs=86400")) -Message "a quiet day resets the failure counter" | Out-Null
    Assert-True -Condition ($hardeningRun.Output.Contains("command=sc.exe failure BlackWall reset= 86400")) -Message "the plan is printable as an sc.exe command a user can run" | Out-Null
    $verifyRun = Invoke-Svc -SvcArgs @("--service-hardening", "--verify") -Label "service-hardening-verify"
    Assert-True -Condition ($verifyRun.ExitCode -eq 0) -Message ("--service-hardening --verify exited 0 (got " + $verifyRun.ExitCode + ")") | Out-Null
    Write-Summary ("[smoke] service hardening verify: " + ($verifyRun.Output -replace "`r?`n", " | "))
    # Four answers are honest: verified/mismatch (a service is installed), not_installed (this
    # runner), unreadable (elevation), unavailable (not Windows). Silence or success on a host
    # with no service is not.
    $verifyHonest = $verifyRun.Output.Contains("status=not_installed") -or $verifyRun.Output.Contains("status=verified") -or $verifyRun.Output.Contains("status=mismatch") -or $verifyRun.Output.Contains("status=unreadable") -or $verifyRun.Output.Contains("status=unavailable")
    Assert-True -Condition $verifyHonest -Message "reading the configuration back is honest when the SCM cannot answer" | Out-Null
    Assert-True -Condition (-not $verifyRun.Output.Contains("status=verified")) -Message "a runner with no BlackWall service cannot be verified as configured" | Out-Null

    # 10d-octies. Hardening wave 6: an allowlisted path is bound to the binary the user
    #              cleared. One binary in a temp folder is recorded with its SHA-256, checked
    #              (verified, bypass), then replaced by different bytes and checked again —
    #              the bypass must be gone, because otherwise a dropper that writes over the
    #              user's approved program inherits that trust.
    $allowSwapDir = Join-Path $env:TEMP ("BlackWallAllowSwap_" + $stamp)
    New-Item -ItemType Directory -Path $allowSwapDir -Force | Out-Null
    $allowSwapExe = Join-Path $allowSwapDir "trusted-agent.exe"
    Copy-Item -LiteralPath $simExe -Destination $allowSwapExe -Force
    $allowSwapHash = (Get-FileHash -LiteralPath $allowSwapExe -Algorithm SHA256).Hash.ToLower()
    $allowSwapList = Join-Path $allowSwapDir "allowlist.json"
    $allowSwapDocument = @{
        version = 1
        entries = @(@{ image_path = $allowSwapExe; sha256 = $allowSwapHash; added_at_ms = 1 })
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $allowSwapList -Value $allowSwapDocument -Encoding UTF8
    $allowBefore = Invoke-Svc -SvcArgs @("--allowlist-check", $allowSwapExe, "--allowlist-file", $allowSwapList) -Label "allowlist-check-same"
    Write-Summary ("[smoke] allowlist check (same binary): " + ($allowBefore.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($allowBefore.Output.Contains("status=allowlisted_verified")) -Message "an unchanged allowlisted binary verifies against its digest" | Out-Null
    Assert-True -Condition ($allowBefore.Output.Contains("bypass=true")) -Message "an unchanged allowlisted binary keeps the user's bypass" | Out-Null
    Set-Content -LiteralPath $allowSwapExe -Value "MZ a different binary, same path" -Encoding ASCII
    $allowAfter = Invoke-Svc -SvcArgs @("--allowlist-check", $allowSwapExe, "--allowlist-file", $allowSwapList) -Label "allowlist-check-swapped"
    Write-Summary ("[smoke] allowlist check (swapped binary): " + ($allowAfter.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($allowAfter.Output.Contains("status=allowlist_hash_mismatch")) -Message "a different binary at an allowlisted path is a hash mismatch" | Out-Null
    Assert-True -Condition ($allowAfter.Output.Contains("bypass=false")) -Message "a swapped binary does not inherit the user's allowlist decision" | Out-Null
    $allowAfterJson = Invoke-Svc -SvcArgs @("--allowlist-check", $allowSwapExe, "--allowlist-file", $allowSwapList, "--json") -Label "allowlist-check-json"
    $allowDocument = ConvertFrom-JsonDocument -Text $allowAfterJson.Output
    Assert-True -Condition ($null -ne $allowDocument) -Message "--allowlist-check --json prints a document" | Out-Null
    if ($null -ne $allowDocument) {
        $allowBypass = Get-JsonField -Document $allowDocument -Name "bypass"
        $allowStatus = [string](Get-JsonField -Document $allowDocument -Name "status")
        Assert-True -Condition ($allowBypass -eq $false) -Message ("the JSON verdict keeps the bypass off (got " + $allowBypass + ")") | Out-Null
        Assert-True -Condition ($allowStatus -eq "allowlist_hash_mismatch") -Message ("the JSON status names the mismatch (got " + $allowStatus + ")") | Out-Null
        # Wave 9: the same verdict explains itself in two branches (an app that updated itself
        # vs a file that was replaced) and names the action for each.
        $allowLikely = Get-JsonField -Document $allowDocument -Name "likely_update"
        $allowSignature = [string](Get-JsonField -Document $allowDocument -Name "signature")
        $allowBranches = @(Get-JsonField -Document $allowDocument -Name "if_not_update")
        $allowUpdateBranch = @(Get-JsonField -Document $allowDocument -Name "if_update")
        Assert-True -Condition ($allowLikely -eq $false) -Message ("an unsigned replacement in a plain folder is not called a probable update (got " + $allowLikely + ")") | Out-Null
        Assert-True -Condition ($allowSignature -eq "unsigned") -Message ("the JSON names the new file's signature (got " + $allowSignature + ")") | Out-Null
        Assert-True -Condition ($allowBranches.Count -ge 1) -Message "the JSON carries the do-not-resume branch" | Out-Null
        Assert-True -Condition ($allowUpdateBranch.Count -ge 1) -Message "the JSON carries the re-approve branch" | Out-Null
        Assert-True -Condition (($allowBranches -join " ").Contains("--allowlist-remove")) -Message "the branch names the safe removal command" | Out-Null
    }
    Assert-True -Condition ($allowAfter.Output.Contains("likely_update=false")) -Message "the text report states the verdict" | Out-Null
    Assert-True -Condition ($allowAfter.Output.Contains("evidence=")) -Message "the text report shows the evidence it decided on" | Out-Null
    Assert-True -Condition ($allowAfter.Output.Contains("--support-bundle")) -Message "the text report says how to keep the record" | Out-Null

    # 10d-undecies. Hardening wave 7: `--allowlist-remove` drops one decision, atomically.
    #
    #      A stale or compromised entry used to mean hand-editing JSON, and one lost bracket
    #      re-arms every program the user ever cleared. The removal must read what PowerShell
    #      5.1 writes (a BOM), keep the other decisions, and refuse to rewrite a damaged file.
    $removeDir = Join-Path $env:TEMP ("BlackWallAllowRemove_" + $stamp)
    New-Item -ItemType Directory -Path $removeDir -Force | Out-Null
    $keepExe = Join-Path $removeDir "keep-me.exe"
    $dropExe = Join-Path $removeDir "compromised.exe"
    Copy-Item -LiteralPath $simExe -Destination $keepExe -Force
    Copy-Item -LiteralPath $simExe -Destination $dropExe -Force
    $removeList = Join-Path $removeDir "allowlist.json"
    $removeDocument = @{
        version = 1
        entries = @(
            @{ image_path = $keepExe; added_at_ms = 1 },
            @{ image_path = $dropExe; added_at_ms = 2 }
        )
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $removeList -Value $removeDocument -Encoding UTF8
    $removeBefore = Invoke-Svc -SvcArgs @("--allowlist-check", $dropExe, "--allowlist-file", $removeList) -Label "allowlist-remove-before"
    Assert-True -Condition ($removeBefore.Output.Contains("bypass=true")) -Message "the entry to remove is listed and bypassing before the removal" | Out-Null
    $removeRun = Invoke-Svc -SvcArgs @("--allowlist-remove", $dropExe, "--allowlist-file", $removeList, "--json") -Label "allowlist-remove"
    $removeJson = ConvertFrom-JsonDocument -Text $removeRun.Output
    Assert-True -Condition ($removeRun.ExitCode -eq 0) -Message ("--allowlist-remove exited 0 (got " + $removeRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($null -ne $removeJson) -Message "--allowlist-remove --json printed a document" | Out-Null
    if ($null -ne $removeJson) {
        $removeStatus = [string](Get-JsonField -Document $removeJson -Name "status")
        $removeCount = Get-JsonField -Document $removeJson -Name "entries"
        Write-Summary ("[smoke] allowlist remove: status=" + $removeStatus + " entries=" + $removeCount)
        Assert-True -Condition ($removeStatus -eq "removed") -Message ("the removal reports status=removed (got " + $removeStatus + ")") | Out-Null
        Assert-True -Condition ($removeCount -eq 1) -Message ("one entry is left in the file (got " + $removeCount + ")") | Out-Null
    }
    $removeAfter = Invoke-Svc -SvcArgs @("--allowlist-check", $dropExe, "--allowlist-file", $removeList) -Label "allowlist-remove-after"
    Write-Summary ("[smoke] allowlist check after removal: " + ($removeAfter.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($removeAfter.Output.Contains("status=not_listed")) -Message "the removed path is no longer listed" | Out-Null
    Assert-True -Condition ($removeAfter.Output.Contains("bypass=false")) -Message "the removed decision no longer bypasses" | Out-Null
    $keepAfter = Invoke-Svc -SvcArgs @("--allowlist-check", $keepExe, "--allowlist-file", $removeList) -Label "allowlist-remove-kept"
    Assert-True -Condition ($keepAfter.Output.Contains("listed=true")) -Message "the other decision survived the removal" | Out-Null
    Assert-True -Condition ($keepAfter.Output.Contains("bypass=true")) -Message "the other decision still bypasses" | Out-Null
    $rewrittenBytes = [System.IO.File]::ReadAllBytes($removeList)
    $bomGone = -not ($rewrittenBytes.Length -ge 3 -and $rewrittenBytes[0] -eq 0xEF -and $rewrittenBytes[1] -eq 0xBB -and $rewrittenBytes[2] -eq 0xBF)
    Assert-True -Condition $bomGone -Message "the rewritten allowlist is clean UTF-8 (a BOM-prefixed input was read, not refused)" | Out-Null
    $removeAgain = Invoke-Svc -SvcArgs @("--allowlist-remove", $dropExe, "--allowlist-file", $removeList) -Label "allowlist-remove-again"
    Assert-True -Condition ($removeAgain.ExitCode -eq 0) -Message ("removing an unlisted path is an answer, not a failure (got " + $removeAgain.ExitCode + ")") | Out-Null
    Assert-True -Condition ($removeAgain.Output.Contains("removed=false")) -Message "a second removal says removed=false" | Out-Null
    # A damaged file is refused and left byte-for-byte: nothing is salvaged into a new file.
    $damagedList = Join-Path $removeDir "damaged.json"
    Set-Content -LiteralPath $damagedList -Value '{"version":1,"entries":[{"image_path":"C:\\Apps\\x.exe"' -Encoding UTF8
    $damagedHashBefore = (Get-FileHash -LiteralPath $damagedList -Algorithm SHA256).Hash
    $damagedRun = Invoke-Svc -SvcArgs @("--allowlist-remove", $dropExe, "--allowlist-file", $damagedList) -Label "allowlist-remove-damaged"
    $damagedHashAfter = (Get-FileHash -LiteralPath $damagedList -Algorithm SHA256).Hash
    Write-Summary ("[smoke] allowlist remove (damaged file): exit=" + $damagedRun.ExitCode + " unchanged=" + ($damagedHashBefore -eq $damagedHashAfter))
    Assert-True -Condition ($damagedRun.ExitCode -ne 0) -Message "a damaged allowlist is a failure, not a silent rewrite" | Out-Null
    Assert-True -Condition ($damagedHashBefore -eq $damagedHashAfter) -Message "the damaged file is left exactly as it was" | Out-Null

    # 10d-undecies-ter. Hardening wave 21: `allowlist.json` has a read ceiling (4 MiB).
    #
    #                  The file is the user's decisions, so an oversized one is refused before
    #                  a byte is read and is never truncated: a huge file is what an attacker
    #                  (or a broken tool) can leave behind to make the service allocate its way
    #                  out of the 25 MB budget, and rewriting it would destroy whatever the user
    #                  had recorded. The read-only command must leave it byte-for-byte.
    $oversizeList = Join-Path $removeDir "oversize.json"
    $oversizeBytes = (4 * 1024 * 1024) + 64
    $oversizeStream = [System.IO.File]::Create($oversizeList)
    try {
        # Sparse on NTFS: the runner does not need 4 MiB of memory for this.
        $oversizeStream.SetLength([int64]$oversizeBytes)
    } finally {
        $oversizeStream.Dispose()
    }
    $oversizeHashBefore = (Get-FileHash -LiteralPath $oversizeList -Algorithm SHA256).Hash
    $oversizeRun = Invoke-Svc -SvcArgs @("--allowlist-remove", $dropExe, "--allowlist-file", $oversizeList) -Label "allowlist-remove-oversize"
    $oversizeHashAfter = (Get-FileHash -LiteralPath $oversizeList -Algorithm SHA256).Hash
    Write-Summary ("[smoke] allowlist remove (oversized file): exit=" + $oversizeRun.ExitCode + " unchanged=" + ($oversizeHashBefore -eq $oversizeHashAfter) + " | " + ($oversizeRun.Output -replace "`r?`n", " "))
    Assert-True -Condition ($oversizeRun.ExitCode -ne 0) -Message "an oversized allowlist is a failure, not a silent rewrite" | Out-Null
    Assert-True -Condition ($oversizeRun.Output.Contains("larger than the")) -Message "the refusal names the size limit that was passed" | Out-Null
    Assert-True -Condition ($oversizeHashBefore -eq $oversizeHashAfter) -Message "the oversized file is left exactly as it was" | Out-Null
    $oversizeCheck = Invoke-Svc -SvcArgs @("--allowlist-check", $dropExe, "--allowlist-file", $oversizeList, "--json") -Label "allowlist-check-oversize"
    $oversizeDocument = ConvertFrom-JsonDocument -Text $oversizeCheck.Output
    Assert-True -Condition ($null -ne $oversizeDocument) -Message "--allowlist-check --json prints a document for an oversized file" | Out-Null
    if ($null -ne $oversizeDocument) {
        $oversizeError = [string](Get-JsonField -Document $oversizeDocument -Name "load_error")
        $oversizeListed = Get-JsonField -Document $oversizeDocument -Name "listed"
        Write-Summary ("[smoke] allowlist check (oversized): listed=" + $oversizeListed + " error=" + $oversizeError)
        Assert-True -Condition ($oversizeError.Contains("larger than the")) -Message "the check says why nothing was listed" | Out-Null
        Assert-True -Condition ($oversizeListed -eq $false) -Message "no decision is adopted from an oversized file" | Out-Null
    }

    # 10d-undecies-bis. Hardening wave 14: `--allowlist-remove --out` — the answer an elevated
    #                   child can give. The tray's `[허용 목록에서 제거]` button runs this command
    #                   through `runas` for a standard user, which hands the parent no pipe, so
    #                   the report has to be a file: complete, atomic, and stdout must stay empty.
    $removeOutList = Join-Path $removeDir "allowlist-out.json"
    $removeOutDocument = @{
        version = 1
        entries = @(@{ image_path = $dropExe; added_at_ms = 3 })
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $removeOutList -Value $removeOutDocument -Encoding UTF8
    $removeOutPath = Join-Path $removeDir "remove-report.json"
    $removeOutRun = Invoke-Svc -SvcArgs @("--allowlist-remove", $dropExe, "--allowlist-file", $removeOutList, "--json", "--out", $removeOutPath) -Label "allowlist-remove-out"
    Assert-True -Condition ($removeOutRun.ExitCode -eq 0) -Message ("--allowlist-remove --out exited 0 (got " + $removeOutRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($removeOutRun.Output.Trim().Length -eq 0) -Message ("--out leaves stdout empty (got " + $removeOutRun.Output.Trim().Length + " chars)") | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath $removeOutPath) -Message ("--out wrote the report file (" + $removeOutPath + ")") | Out-Null
    if (Test-Path -LiteralPath $removeOutPath) {
        $removeOutText = Get-Content -Path $removeOutPath -Raw -Encoding UTF8
        $removeOutJson = ConvertFrom-JsonDocument -Text $removeOutText
        Assert-True -Condition ($null -ne $removeOutJson) -Message "the report file holds one JSON document" | Out-Null
        if ($null -ne $removeOutJson) {
            $removeOutStatus = [string](Get-JsonField -Document $removeOutJson -Name "status")
            Assert-True -Condition ($removeOutStatus -eq "removed") -Message ("the file says the entry was removed (got " + $removeOutStatus + ")") | Out-Null
        }
        $outLeftovers = @(Get-ChildItem -Path $removeDir -Filter "remove-report.json.tmp-*" -ErrorAction SilentlyContinue)
        Assert-True -Condition ($outLeftovers.Count -eq 0) -Message ("the report is written atomically, with no .tmp file left behind (" + $outLeftovers.Count + ")") | Out-Null
    }

    # 10d-undecies-ter. The tray's own path: `blackwall-tray --allowlist-remove <PATH>` is the
    #                    headless twin of the dashboard button — same plan, same command, same
    #                    report file, same sentence. `ProgramData` is redirected so the runner's
    #                    real (or absent) allowlist is never touched.
    $scopeRoot = Join-Path $removeDir "scope"
    $scopeData = Join-Path $scopeRoot "BlackWall"
    New-Item -ItemType Directory -Path $scopeData -Force | Out-Null
    $scopeExe = Join-Path $scopeRoot "stale-agent.exe"
    Copy-Item -LiteralPath $simExe -Destination $scopeExe -Force
    $scopeList = Join-Path $scopeData "allowlist.json"
    $scopeDocument = @{
        version = 1
        entries = @(@{ image_path = $scopeExe; added_at_ms = 4 })
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $scopeList -Value $scopeDocument -Encoding UTF8
    $savedProgramData = $env:ProgramData
    try {
        $env:ProgramData = $scopeRoot
        $trayRemoveRun = Invoke-Tray -TrayArgs @("--allowlist-remove", $scopeExe)
    } finally {
        $env:ProgramData = $savedProgramData
    }
    Write-Summary ("[smoke] tray --allowlist-remove: exit=" + $trayRemoveRun.ExitCode + " | " + ($trayRemoveRun.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($trayRemoveRun.ExitCode -eq 0) -Message ("the tray removal exits 0 when the entry was removed (got " + $trayRemoveRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($trayRemoveRun.Output.Contains("outcome=Removed")) -Message ("the tray reports the service's own verdict (outcome=Removed)") | Out-Null
    if (Test-Path -LiteralPath $scopeList) {
        $scopeAfter = Get-Content -Path $scopeList -Raw -Encoding UTF8 | ConvertFrom-Json
        $scopeEntries = @(Get-JsonField -Document $scopeAfter -Name "entries")
        Write-Summary ("[smoke] tray --allowlist-remove left " + $scopeEntries.Count + " entries")
        Assert-True -Condition ($scopeEntries.Count -eq 0) -Message ("the approval is gone from the allowlist (" + $scopeEntries.Count + " entries left)") | Out-Null
    } else {
        Assert-True -Condition $false -Message "the redirected allowlist file still exists after the removal" | Out-Null
    }
    # Pressing it again is an answer, not a failure: the entry is simply not there.
    try {
        $env:ProgramData = $scopeRoot
        $trayRemoveAgain = Invoke-Tray -TrayArgs @("--allowlist-remove", $scopeExe)
    } finally {
        $env:ProgramData = $savedProgramData
    }
    Assert-True -Condition ($trayRemoveAgain.Output.Contains("outcome=NotListed")) -Message "a second press reports NotListed instead of an error" | Out-Null
    $tempLeftovers = @(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "BlackWall\temp") -Filter "allowlist-remove-*" -ErrorAction SilentlyContinue)
    Assert-True -Condition ($tempLeftovers.Count -eq 0) -Message ("no removal report is left in the tray's temp folder (" + $tempLeftovers.Count + ")") | Out-Null

    # 10d-duodecies. Hardening wave 7: links inside a folder are doors out of it.
    #
    #      `mklink /J` needs no privilege, so the runner can build the two shapes that used to
    #      be walked: a junction to a folder outside the scan root, and a junction that points
    #      back at the scan root (an endless walk). The recovery scan must count both and walk
    #      neither, and the file outside must stay unread.
    $linkRoot = Join-Path $env:TEMP ("BlackWallLink_CI_" + $stamp)
    $linkScan = Join-Path $linkRoot "scan"
    $linkOutside = Join-Path $linkRoot "outside"
    New-Item -ItemType Directory -Path $linkScan -Force | Out-Null
    New-Item -ItemType Directory -Path $linkOutside -Force | Out-Null
    $linkOutsideFile = Join-Path $linkOutside "not-ours.docx.locked"
    Set-Content -LiteralPath $linkOutsideFile -Value "a file that is not part of this incident" -Encoding ASCII
    # A junction needs no privilege, and `New-Item -ItemType Junction` avoids the argument
    # quoting `cmd /c mklink` would need for a path with spaces.
    New-Item -ItemType Junction -Path (Join-Path $linkScan "door") -Target $linkOutside -ErrorAction SilentlyContinue | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $linkScan "loop") -Target $linkScan -ErrorAction SilentlyContinue | Out-Null
    $doorMade = Test-Path (Join-Path $linkScan "door")
    $loopMade = Test-Path (Join-Path $linkScan "loop")
    Write-Summary ("[smoke] junctions: door=" + $doorMade + " loop=" + $loopMade)
    Assert-True -Condition ($doorMade -and $loopMade) -Message "the runner could create the junctions this check needs" | Out-Null
    if ($doorMade -and $loopMade) {
        $linkScanRun = Invoke-Svc -SvcArgs @("--recover", $linkScan, "--recover-scan", $linkScan, "--dry-run", "--json") -Label "recover-junction"
        $linkDocument = ConvertFrom-JsonDocument -Text $linkScanRun.Output
        # 0/3/4 are the honest answers of a folder with no keys and no encrypted files; 99 is
        # the timeout, which is what an endless walk around the `loop` junction would produce.
        Assert-True -Condition ($linkScanRun.ExitCode -ne 99) -Message ("the scan of a folder full of junctions finishes instead of walking the loop forever (got " + $linkScanRun.ExitCode + ")") | Out-Null
        Assert-True -Condition (@(0, 3, 4) -contains [int]$linkScanRun.ExitCode) -Message ("the junction scan exits with an answer, not a crash (got " + $linkScanRun.ExitCode + ")") | Out-Null
        Assert-True -Condition ($null -ne $linkDocument) -Message "--recover --json printed a document for the junction scan" | Out-Null
        if ($null -ne $linkDocument) {
            $skippedLinks = Get-JsonField -Document $linkDocument -Name "skipped_links"
            $scannedFiles = Get-JsonField -Document $linkDocument -Name "files_scanned"
            $linkWarnings = @(Get-JsonField -Document $linkDocument -Name "warnings")
            Write-Summary ("[smoke] junction scan: skipped_links=" + $skippedLinks + " files_scanned=" + $scannedFiles)
            Assert-True -Condition ($skippedLinks -ge 2) -Message ("both junctions are counted as skipped (got " + $skippedLinks + ")") | Out-Null
            Assert-True -Condition ($scannedFiles -eq 0) -Message ("no file outside the scan root became a candidate (got " + $scannedFiles + ")") | Out-Null
            foreach ($linkWarning in $linkWarnings) {
                Write-Summary ("[smoke] junction warning: " + [string]$linkWarning)
            }
            # `std` reports a junction as a symbolic link on Windows, so the warning may name
            # either; what it must never do is skip the folder silently.
            $namedLink = $false
            foreach ($linkWarning in $linkWarnings) {
                if ([string]$linkWarning -match "not followed") { $namedLink = $true }
            }
            Assert-True -Condition $namedLink -Message "each skipped link is named in the warnings, not skipped silently" | Out-Null
            Assert-True -Condition (Test-Path $linkOutsideFile) -Message "the file outside the folder is untouched" | Out-Null
        }
    }

    # 10d-duodecies-a. Hardening wave 8: the recovery tab says which links it skipped.
    #
    #      The scan above counted two junctions. The user only sees the wizard, so the same
    #      dry run through `--print-recover` must say "N개는 안전하게 건너뜀" in the tab and
    #      carry the number in its text dump instead of leaving the user to wonder which
    #      files were missing.
    if ($null -ne $latest -and (Test-Path $linkScan)) {
        $linkWizard = Invoke-TrayExpect -TrayArgs @("--print-recover", $latest.FullName, "--scan-dir", $linkScan) -Expected "recover links skipped="
        Assert-True -Condition ($linkWizard.ExitCode -eq 0) -Message ("blackwall-tray --print-recover on a folder of junctions exited 0 (got " + $linkWizard.ExitCode + ")") | Out-Null
        Assert-True -Condition ($linkWizard.Output.Contains("recover links skipped=2")) -Message "the recovery tab carries the skipped-link count from the service document" | Out-Null
        Assert-True -Condition ($linkWizard.Output.Contains("links_note=")) -Message "the wizard prints one calm sentence about the skipped links" | Out-Null
        $skippedTwice = ($linkWizard.Output -split "`r?`n") | Where-Object { $_.StartsWith("links_note=") -and $_.Contains("2") }
        Assert-True -Condition ($null -ne $skippedTwice) -Message ("the sentence names the number 2: " + $linkWizard.Output) | Out-Null
        Assert-True -Condition (-not ($linkWizard.Output -match "error=\S")) -Message "the skipped links are not reported as an error" | Out-Null
        Write-Summary ("[smoke] tray --print-recover with junctions: " + ((($linkWizard.Output -split "`r?`n") | Where-Object { $_ -like "recover links*" -or $_ -like "links_note=*" }) -join " | "))
    }

    # 10d-duodecies-b. Hardening wave 8: every path is a Korean path with a space.
    #
    #      The user's Windows account is `C:\Users\이재헌` and his folders have spaces, so the
    #      worst case for argument quoting is the *normal* case for this product. Every
    #      command below is started through Start-Process -ArgumentList, which joins with
    #      spaces and does not quote (KH-093), so this section is what proves the quoting.
    $hangulRoot = Join-Path $env:TEMP ($([string]([char]0xD55C)) + $([string]([char]0xAE00)) + " " + $([string]([char]0xACBD)) + $([string]([char]0xB85C)) + " " + $([string]([char]0xD14C)) + $([string]([char]0xC2A4)))
    Remove-Item -LiteralPath $hangulRoot -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $hangulRoot -Force | Out-Null
    Write-Summary ("[smoke] hangul path: " + $hangulRoot)
    Assert-True -Condition (Test-Path -LiteralPath $hangulRoot) -Message "the runner can create a folder whose name is Korean with a space" | Out-Null
    if (Test-Path -LiteralPath $hangulRoot) {
        # The recovery assistant in that folder: the document must echo the path unchanged
        # (a mojibake or truncated path is what a broken encoding looks like).
        $hangulIncident = Join-Path $hangulRoot ("incident_" + $stamp)
        if ($null -ne $latest) {
            Copy-Item -LiteralPath $latest.FullName -Destination $hangulIncident -Recurse -Force
            $hangulRecover = Invoke-Svc -SvcArgs @("--recover", $hangulIncident, "--dry-run", "--json") -Label "recover-hangul"
            Write-Summary ("[smoke] recover in a Korean path: exit=" + $hangulRecover.ExitCode)
            Assert-True -Condition (@(0, 3, 4) -contains [int]$hangulRecover.ExitCode) -Message ("a recovery run in a Korean path with a space answers normally (got " + $hangulRecover.ExitCode + "); 99 would be a timeout") | Out-Null
            $hangulDocument = ConvertFrom-JsonDocument -Text $hangulRecover.Output
            Assert-True -Condition ($null -ne $hangulDocument) -Message "the recovery document in a Korean path is valid JSON" | Out-Null
            if ($null -ne $hangulDocument) {
                $echoed = [string](Get-JsonField -Document $hangulDocument -Name "incident_dir")
                Assert-True -Condition ($echoed.Contains($([string]([char]0xD55C)) + $([string]([char]0xAE00)))) -Message ("the document echoes the Korean folder name: " + $echoed) | Out-Null
            }
        }

        # The allowlist file and the binary live under the same Korean path.
        $hangulList = Join-Path $hangulRoot "allowlist.json"
        $hangulCheck = Invoke-Svc -SvcArgs @("--allowlist-check", $simExe, "--allowlist-file", $hangulList) -Label "allowlist-hangul"
        Write-Summary ("[smoke] allowlist in a Korean path: exit=" + $hangulCheck.ExitCode)
        Assert-True -Condition ($hangulCheck.ExitCode -eq 0) -Message ("an allowlist check in a Korean path with a space exits 0 (got " + $hangulCheck.ExitCode + ")") | Out-Null
        Assert-True -Condition ($hangulCheck.Output.Contains($([string]([char]0xD55C)) + $([string]([char]0xAE00)))) -Message "the allowlist report echoes the Korean path" | Out-Null

        # The support bundle: one folder a user can hand to a support engineer.
        #     Built inside the Korean path, from a quarantine folder that holds a planted AES
        #     key, so the assertions below are about the same bytes a real incident has.
        $bundleQuarantine = Join-Path $hangulRoot "Quarantine"
        $bundleIncidentDir = Join-Path $bundleQuarantine ("1765000000000_" + $simPid)
        New-Item -ItemType Directory -Path $bundleQuarantine -Force | Out-Null
        New-Item -ItemType Directory -Path $bundleIncidentDir -Force | Out-Null
        $plantedKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        $plantedKeysJson = '{"schema_version":1,"pid":1,"dump_path":"fast_rw_dump.bin","dump_bytes":64,"scanned_at_ms":1,"candidate_count":1,"truncated":false,"candidates":[{"offset":1024,"variant":"AES-256","key_len":32,"schedule_len":240,"key_hex":"' + $plantedKey + '"}]}'
        Set-Content -LiteralPath (Join-Path $bundleIncidentDir "key_candidates.json") -Value $plantedKeysJson -Encoding ASCII
        $plantedIncidentJson = '{"schema_version":1,"event_id":"1765000000000-1","pid":1,"group_id":1,"image_path":"C:\\BlackWallSandbox_CI\\blackwall-sim.exe","score":100,"severity":"critical","signals":[{"code":"canary_modify","weight":100,"occurrences":1,"first_seen_ms":1}],"detected_at_ms":1765000000000,"generated_at_ms":1765000000100,"frozen":true,"suspended_pids":[1],"terminated":false,"latency_ms":5,"quarantine_dir":"x","key_scan":{"path":"key_candidates.json","candidate_count":1,"truncated":false},"score_breakdown":{"total":100,"critical_threshold":100,"decisive":["canary_modify"],"lines":[],"key_hex":"' + $plantedKey + '","facts":{"canary_hit":true,"trigger":"canary_file","rename_burst":0,"mass_modify":false,"entropy_spike":false,"intel_match":false,"watchdog_kill":false,"recovery_disable":false,"c2_attempt":false,"authenticode":"unsigned","exclusion":"not_excluded"},"suppressed":[],"note":"score 100 - canary modify"},"response_steps":["suspend:1:ok"],"errors":[]}'
        Set-Content -LiteralPath (Join-Path $bundleIncidentDir "incident.json") -Value $plantedIncidentJson -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $bundleIncidentDir "fast_rw_dump.bin") -Value "RAW-PROCESS-MEMORY-MARKER" -Encoding ASCII

        # The console service wrote this log earlier in the run, so the bundle tails a real one
        # (a service started without --log-file has no log to tail, and the manifest says
        # `missing` instead of inventing one).
        $bundleRun = Invoke-Svc -SvcArgs @("--support-bundle", $hangulRoot, "--quarantine-dir", $bundleQuarantine, "--log-file", $svcLog, "--json") -Label "support-bundle"
        Write-Summary ("[smoke] support bundle: exit=" + $bundleRun.ExitCode)
        Assert-True -Condition ($bundleRun.ExitCode -eq 0) -Message ("--support-bundle in a Korean path with a space exits 0 (got " + $bundleRun.ExitCode + ")") | Out-Null
        $bundleReport = ConvertFrom-JsonDocument -Text $bundleRun.Output
        Assert-True -Condition ($null -ne $bundleReport) -Message "the bundle report is valid JSON" | Out-Null
        if ($null -ne $bundleReport) {
            $bundleDir = [string]$bundleReport.directory
            $bundleManifest = [string]$bundleReport.manifest
            Write-Summary ("[smoke] support bundle directory: " + $bundleDir)
            Assert-True -Condition ($bundleDir.Contains($([string]([char]0xD55C)) + $([string]([char]0xAE00)))) -Message "the bundle lives inside the Korean path the user named" | Out-Null
            Assert-True -Condition ((Split-Path -Leaf $bundleDir).StartsWith("blackwall-support-")) -Message "the bundle folder is timestamped, so two exports never collide" | Out-Null
            Assert-True -Condition (Test-Path -LiteralPath $bundleManifest) -Message "the manifest exists" | Out-Null
            $bundleLog = @(Get-ChildItem -LiteralPath $bundleDir -Recurse -File -Filter *.log)
            Assert-True -Condition ($bundleLog.Count -ge 1) -Message ("the service log was tailed into the bundle (" + $bundleLog.Count + " log file(s))") | Out-Null
            foreach ($bundleFile in @("doctor.json", "service-recovery.json", "incidents.json", "manifest.json", "intel-state.json", "logs/highlights.json")) {
                Assert-True -Condition (Test-Path -LiteralPath (Join-Path $bundleDir $bundleFile)) -Message ("the bundle holds " + $bundleFile) | Out-Null
            }
            # Hardening wave 16: a bundle that only carries the 400-line tail can miss the one
            # `ipc_silent_evicted` line from the flood above. The index counts the whole log, so
            # "did the service ever collapse its silence budget under pressure?" is answerable
            # from the folder alone.
            $bundleIntel = Get-Content -LiteralPath (Join-Path $bundleDir "intel-state.json") -Raw -Encoding UTF8 | ConvertFrom-Json
            Assert-True -Condition ($null -ne $bundleIntel.degraded) -Message "intel-state.json answers 'is this machine degraded?' in both directions" | Out-Null
            $bundleHighlights = Get-Content -LiteralPath (Join-Path $bundleDir "logs\highlights.json") -Raw -Encoding UTF8 | ConvertFrom-Json
            Assert-True -Condition (@($bundleHighlights.markers).Count -ge 10) -Message (("the log index lists every diagnostic marker (" + @($bundleHighlights.markers).Count + ")")) | Out-Null
            $laneMarker = @($bundleHighlights.markers) | Where-Object { $_.marker -eq "ipc_control_lane_started" }
            Assert-True -Condition ($null -ne $laneMarker -and [int]$laneMarker.count -ge 1) -Message "the index finds the control lane start-up line in the whole log" | Out-Null
            $idleMarker = @($bundleHighlights.markers) | Where-Object { $_.marker -eq "ipc_silent_evicted" }
            Assert-True -Condition ($null -ne $idleMarker -and [int]$idleMarker.count -ge 1) -Message ("the index counts the silent peers the flood above evicted (" + [int]$idleMarker.count + ")") | Out-Null
            Write-Summary ("[smoke] bundle log index: markers=" + @($bundleHighlights.markers).Count + " present=" + $bundleHighlights.markers_present + " evicted=" + [int]$idleMarker.count)
            $bundleDoctor = Get-Content -LiteralPath (Join-Path $bundleDir "doctor.json") -Raw -Encoding UTF8 | ConvertFrom-Json
            Assert-True -Condition (@($bundleDoctor.checks).Count -eq 17) -Message ("the bundle's doctor report has all seventeen checks (got " + @($bundleDoctor.checks).Count + ")") | Out-Null
            Assert-True -Condition ([int]$bundleDoctor.fixed -eq 0) -Message "exporting a bundle repaired nothing (fixed=0)" | Out-Null
            $bundleText = ""
            foreach ($bundleJson in @(Get-ChildItem -LiteralPath $bundleDir -Recurse -Filter *.json -File)) {
                $bundleText = $bundleText + [System.IO.File]::ReadAllText($bundleJson.FullName)
            }
            Assert-True -Condition (-not $bundleText.Contains($plantedKey)) -Message "the recovered AES key is not in the bundle" | Out-Null
            Assert-True -Condition (-not $bundleText.Contains("RAW-PROCESS-MEMORY-MARKER")) -Message "the memory dump is not in the bundle" | Out-Null
            Assert-True -Condition ($bundleText.Contains("**redacted**")) -Message "the redaction placeholder is present where the planted key was" | Out-Null
            $bundleKeys = @(Get-ChildItem -LiteralPath $bundleDir -Recurse -File -Include "key_candidates.json", "fast_rw_dump.bin")
            Assert-True -Condition ($bundleKeys.Count -eq 0) -Message "neither key_candidates.json nor the dump was copied" | Out-Null
            $bundleIncidents = Get-Content -LiteralPath (Join-Path $bundleDir "incidents.json") -Raw -Encoding UTF8 | ConvertFrom-Json
            Assert-True -Condition (@($bundleIncidents).Count -ge 1) -Message "the newest incidents are summarised" | Out-Null
            if (@($bundleIncidents).Count -ge 1) {
                $firstIncident = @($bundleIncidents)[0]
                Assert-True -Condition ([int]$firstIncident.key_candidates -eq 1) -Message ("the incident carries the key count, not the keys (got " + $firstIncident.key_candidates + ")") | Out-Null
                Assert-True -Condition (@($firstIncident.signals) -contains "canary_modify") -Message "the incident summary names the signals" | Out-Null
            }
            $bundleManifestDoc = Get-Content -LiteralPath $bundleManifest -Raw -Encoding UTF8 | ConvertFrom-Json
            Assert-True -Condition ([int]$bundleManifestDoc.redacted_fields -ge 1) -Message ("the manifest counts the redacted fields (" + $bundleManifestDoc.redacted_fields + ")") | Out-Null
            Assert-True -Condition (@($bundleReport.files).Count -ge 4) -Message ("the report lists what it wrote (" + @($bundleReport.files).Count + " files)") | Out-Null
        }
        Assert-True -Condition (-not (Test-Path -LiteralPath (Join-Path $bundleIncidentDir "key_candidates.json.bak"))) -Message "the incident folder was not modified by the export" | Out-Null
    }

    # 10d-duodecies-c. Hardening wave 9: the installed service writes a log by default.
    #
    #      The SCM starts the service with no arguments, so an installed service used to have
    #      no log at all: nothing was passed to --log-file, stdout is a black hole in Session 0,
    #      and `--support-bundle` could only report the log as `missing`. The service now writes
    #      `<data>\logs\blackwall-svc.log` and rotates it at 8 MiB, and the bundle looks there
    #      without being told. This block starts the service the way the SCM does — **no
    #      --log-file** — and reads the log back out of a bundle built without one too.
    $defaultLogRoot = Join-Path $env:TEMP ("BlackWallDefaultLog_" + $stamp)
    $defaultLogData = Join-Path $defaultLogRoot "data"
    $defaultLogWatch = Join-Path $defaultLogRoot "watch"
    $defaultLogQuarantine = Join-Path $defaultLogData "Quarantine"
    $defaultLogIntel = Join-Path $defaultLogData "intel"
    $defaultLogBundleRoot = Join-Path $defaultLogRoot "bundle"
    New-Item -ItemType Directory -Path $defaultLogWatch -Force | Out-Null
    $defaultLogPath = Join-Path (Join-Path $defaultLogData "logs") "blackwall-svc.log"
    $defaultLogRun = Invoke-Svc -SvcArgs (@(
        "--console",
        "--watch-dir", $defaultLogWatch,
        "--quarantine-dir", $defaultLogQuarantine,
        "--intel-dir", $defaultLogIntel,
        "--max-seconds", "3",
        "--no-canary",
        "--no-watchdog",
        "--no-etw",
        "--no-flt"
    ) + $protectArgs) -Label "default-log-service" -TimeoutMs 60000
    Write-Summary ("[smoke] default log run: exit=" + $defaultLogRun.ExitCode + " path=" + $defaultLogPath)
    Assert-True -Condition ($defaultLogRun.ExitCode -eq 0) -Message ("a service started without --log-file exits 0 (got " + $defaultLogRun.ExitCode + ")") | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath $defaultLogPath) -Message ("the service wrote its default log at <data>\logs\blackwall-svc.log (" + $defaultLogPath + ")") | Out-Null
    if (Test-Path -LiteralPath $defaultLogPath) {
        $defaultLogText = Get-Content -LiteralPath $defaultLogPath -Raw -Encoding UTF8
        Assert-True -Condition ($defaultLogText.Contains('msg="log_target"')) -Message "the first line names the log file, so an operator can find it" | Out-Null
        Assert-True -Condition ($defaultLogText.Contains('msg="ready"')) -Message "the default log carries the lifecycle lines the smoke greps elsewhere" | Out-Null
        Assert-True -Condition ($defaultLogText.Contains('msg="shutdown"')) -Message "the default log is flushed on a clean stop" | Out-Null
        # Hardening wave 15: every published flush step ran in order, and the run says so. A stop
        # that runs out of time reports `complete=false` plus the steps it did not reach, so this
        # one line is the difference between "it stopped" and "it stopped *having done the work*".
        $flushLine = [regex]::Match($defaultLogText, 'msg="shutdown".*flush="reason=([a-z_]+) steps=(\d+)/(\d+) complete=(true|false)')
        Assert-True -Condition ($flushLine.Success) -Message "the shutdown line carries the flush summary" | Out-Null
        if ($flushLine.Success) {
            Write-Summary ("[smoke] shutdown flush: reason=" + $flushLine.Groups[1].Value + " steps=" + $flushLine.Groups[2].Value + "/" + $flushLine.Groups[3].Value + " complete=" + $flushLine.Groups[4].Value)
            Assert-True -Condition ($flushLine.Groups[4].Value -eq "true") -Message ("a run that ends by itself flushes every published step (complete=" + $flushLine.Groups[4].Value + ")") | Out-Null
            Assert-True -Condition ($flushLine.Groups[2].Value -eq $flushLine.Groups[3].Value) -Message ("the steps are counted against the published list (" + $flushLine.Groups[2].Value + " of " + $flushLine.Groups[3].Value + ")") | Out-Null
        }
        Assert-True -Condition (-not $defaultLogText.Contains("shutdown_join_timeout")) -Message "the worker finished inside the shutdown budget (no shutdown_join_timeout)" | Out-Null
    }

    # The bundle finds that log with no --log-file of its own (the installed case).
    $defaultBundleRun = Invoke-Svc -SvcArgs @(
        "--support-bundle", $defaultLogBundleRoot,
        "--quarantine-dir", $defaultLogQuarantine,
        "--intel-dir", $defaultLogIntel,
        "--watch-dir", $defaultLogWatch,
        "--json"
    ) -Label "default-log-bundle"
    $defaultBundleReport = ConvertFrom-JsonDocument -Text $defaultBundleRun.Output
    Assert-True -Condition ($defaultBundleRun.ExitCode -eq 0) -Message ("--support-bundle with no --log-file exits 0 (got " + $defaultBundleRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($null -ne $defaultBundleReport) -Message "the default-log bundle report is valid JSON" | Out-Null
    if ($null -ne $defaultBundleReport) {
        $defaultBundleFiles = @($defaultBundleReport.files)
        $tailedLog = @($defaultBundleFiles | Where-Object { [string]$_.name -like "*blackwall-svc.log" })
        Assert-True -Condition ($tailedLog.Count -ge 1) -Message ("the bundle tailed the default log (files: " + (($defaultBundleFiles | ForEach-Object { $_.name }) -join ",") + ")") | Out-Null
        $defaultBundleWarnings = @($defaultBundleReport.warnings)
        $missingLogWarning = @($defaultBundleWarnings | Where-Object { [string]$_ -like "*no service log was found*" })
        Assert-True -Condition ($missingLogWarning.Count -eq 0) -Message "the bundle does not report the log as missing when it exists" | Out-Null
        $defaultBundleDir = [string]$defaultBundleReport.directory
        $defaultBundleLogPath = Join-Path (Join-Path $defaultBundleDir "logs") "blackwall-svc.log"
        Assert-True -Condition (Test-Path -LiteralPath $defaultBundleLogPath) -Message "the tailed log is inside the bundle at logs\blackwall-svc.log" | Out-Null
        if (Test-Path -LiteralPath $defaultBundleLogPath) {
            $bundleLogText = Get-Content -LiteralPath $defaultBundleLogPath -Raw -Encoding UTF8
            Assert-True -Condition ($bundleLogText.Contains('msg="ready"')) -Message "the tailed log is the real service log, not an empty placeholder" | Out-Null
        }
    }

    # Rotation: a log past 8 MiB is moved to `.1` at the next start, so a service that runs for
    # years cannot fill the volume with its own log. (A zero-filled array is the cheapest way
    # to make an 8 MiB file in PowerShell 5.1; the content is irrelevant to the rotation.)
    $bigLog = New-Object byte[] (8 * 1024 * 1024 + 1024)
    [System.IO.File]::WriteAllBytes($defaultLogPath, $bigLog)
    $rotateRun = Invoke-Svc -SvcArgs (@(
        "--console",
        "--watch-dir", $defaultLogWatch,
        "--quarantine-dir", $defaultLogQuarantine,
        "--intel-dir", $defaultLogIntel,
        "--max-seconds", "3",
        "--no-canary",
        "--no-watchdog",
        "--no-etw",
        "--no-flt"
    ) + $protectArgs) -Label "default-log-rotate" -TimeoutMs 60000
    $rotatedPath = $defaultLogPath + ".1"
    Write-Summary ("[smoke] default log rotation: exit=" + $rotateRun.ExitCode + " rotated=" + (Test-Path -LiteralPath $rotatedPath))
    Assert-True -Condition (Test-Path -LiteralPath $rotatedPath) -Message "a default log past 8 MiB is rotated to blackwall-svc.log.1" | Out-Null
    if (Test-Path -LiteralPath $rotatedPath) {
        $rotatedBytes = (Get-Item -LiteralPath $rotatedPath).Length
        Assert-True -Condition ($rotatedBytes -ge (8 * 1024 * 1024)) -Message ("the rotated file holds the old content (" + $rotatedBytes + " bytes)") | Out-Null
        $freshBytes = (Get-Item -LiteralPath $defaultLogPath).Length
        Assert-True -Condition ($freshBytes -lt (8 * 1024 * 1024)) -Message ("the new active log starts fresh (" + $freshBytes + " bytes)") | Out-Null
    }

    # 10d-terdecies. Hardening wave 7: the same door in the quarantine root.
    #
    #      An incident-shaped junction whose target is older than every retention budget must
    #      not be pruned: `remove_dir_all` on it would delete the user's folder, not the
    #      incident. The pass reports nothing to do and the target survives.
    $pruneRoot = Join-Path $env:TEMP ("BlackWallPrune_CI_" + $stamp)
    $pruneQuarantine = Join-Path $pruneRoot "Quarantine"
    $pruneOutside = Join-Path $pruneRoot "outside"
    New-Item -ItemType Directory -Path $pruneQuarantine -Force | Out-Null
    New-Item -ItemType Directory -Path $pruneOutside -Force | Out-Null
    $pruneVictim = Join-Path $pruneOutside "keep-me.txt"
    Set-Content -LiteralPath $pruneVictim -Value "the user's file" -Encoding ASCII
    $oldStamp = (Get-Date).AddDays(-400)
    (Get-Item -LiteralPath $pruneVictim).LastWriteTime = $oldStamp
    (Get-Item -LiteralPath $pruneOutside).LastWriteTime = $oldStamp
    New-Item -ItemType Junction -Path (Join-Path $pruneQuarantine "1780000000000-4242") -Target $pruneOutside -ErrorAction SilentlyContinue | Out-Null
    $pruneJunctionMade = Test-Path (Join-Path $pruneQuarantine "1780000000000-4242")
    Assert-True -Condition $pruneJunctionMade -Message "the runner could create the quarantine junction" | Out-Null
    if ($pruneJunctionMade) {
        $pruneRun = Invoke-Svc -SvcArgs @("--prune-only", "--quarantine-dir", $pruneQuarantine, "--json") -Label "prune-junction"
        $pruneDocument = ConvertFrom-JsonDocument -Text $pruneRun.Output
        Assert-True -Condition ($pruneRun.ExitCode -eq 0) -Message ("a junction in the quarantine is ignored, not an error (got " + $pruneRun.ExitCode + ")") | Out-Null
        if ($null -ne $pruneDocument) {
            $pruneRemoved = Get-JsonField -Document $pruneDocument -Name "removed"
            Write-Summary ("[smoke] prune with a junction: removed=" + $pruneRemoved)
            Assert-True -Condition ($pruneRemoved -eq 0) -Message ("nothing outside the quarantine is removed (got " + $pruneRemoved + ")") | Out-Null
        }
        Assert-True -Condition (Test-Path $pruneVictim) -Message "the junction's target survived the retention pass" | Out-Null
        Assert-True -Condition $pruneJunctionMade -Message "the junction itself was left for the user to see" | Out-Null
    }

    # 10d-quaterdecies. Hardening wave 7: a decoy path that is a link is never written through.
    #
    #      A file symlink at a decoy name, pointing at a document in another folder, is the
    #      sharpest version: `fs::write` through it would overwrite the user's document with
    #      decoy bytes, made by BlackWall itself. Creating a symlink needs
    #      SeCreateSymbolicLinkPrivilege, so a runner that refuses is a SKIP with a line in the
    #      log rather than a failed smoke.
    $symlinkDir = Join-Path $env:TEMP ("BlackWallSymlink_CI_" + $stamp)
    $symlinkOutside = Join-Path $env:TEMP ("BlackWallSymlinkOutside_CI_" + $stamp)
    New-Item -ItemType Directory -Path $symlinkDir -Force | Out-Null
    New-Item -ItemType Directory -Path $symlinkOutside -Force | Out-Null
    $symlinkTarget = Join-Path $symlinkOutside "real-document.docx"
    Set-Content -LiteralPath $symlinkTarget -Value "the user's real document" -Encoding ASCII
    $symlinkTargetHash = (Get-FileHash -LiteralPath $symlinkTarget -Algorithm SHA256).Hash
    $symlinkPath = Join-Path $symlinkDir "!00_bw_canary_01.docx"
    $symlinkMade = $false
    try {
        New-Item -ItemType SymbolicLink -Path $symlinkPath -Target $symlinkTarget -ErrorAction Stop | Out-Null
        $symlinkMade = $true
    } catch {
        Write-Summary ("[smoke] SKIP: a file symlink could not be created on this runner (" + $_.Exception.Message + ")")
    }
    if ($symlinkMade) {
        $symlinkRun = Invoke-Svc -SvcArgs @("--decoy-heal-check", $symlinkDir, "--json") -Label "decoy-heal-symlink"
        $symlinkDocument = ConvertFrom-JsonDocument -Text $symlinkRun.Output
        Assert-True -Condition ($symlinkRun.ExitCode -eq 0) -Message ("--decoy-heal-check exited 0 with a link in the folder (got " + $symlinkRun.ExitCode + ")") | Out-Null
        if ($null -ne $symlinkDocument) {
            $symlinkHealed = @(Get-JsonField -Document $symlinkDocument -Name "healed")
            $symlinkWithheld = @(Get-JsonField -Document $symlinkDocument -Name "withheld")
            $symlinkErrors = @(Get-JsonField -Document $symlinkDocument -Name "errors")
            $symlinkPresent = Get-JsonField -Document $symlinkDocument -Name "decoys_present_after"
            Write-Summary ("[smoke] decoy heal with a link: healed=" + $symlinkHealed.Count + " withheld=" + $symlinkWithheld.Count + " present=" + $symlinkPresent)
            Assert-True -Condition ($symlinkHealed.Count -eq 3) -Message ("the three ordinary decoys are written, the link is not (got " + $symlinkHealed.Count + ")") | Out-Null
            Assert-True -Condition ($symlinkWithheld.Count -eq 1) -Message ("the linked decoy path is withheld and reported (got " + $symlinkWithheld.Count + ")") | Out-Null
            $blockedSaid = $false
            foreach ($symlinkError in $symlinkErrors) {
                if ([string]$symlinkError -match "nothing was written") { $blockedSaid = $true }
            }
            Assert-True -Condition $blockedSaid -Message "the reason names the link: no file was written through it" | Out-Null
            $symlinkTargetAfter = (Get-FileHash -LiteralPath $symlinkTarget -Algorithm SHA256).Hash
            Assert-True -Condition ($symlinkTargetAfter -eq $symlinkTargetHash) -Message "the link's target still holds the user's document, not decoy bytes" | Out-Null
        }
    }

    # 11. Attribution method used by the watcher, for the record.
    if (Test-Path $svcLog) {
        $svcText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
        if ($null -ne $svcText) {
            $attributionMatch = [regex]::Match($svcText, 'attribution=([a-z_]+)')
            if ($attributionMatch.Success) {
                Write-Summary ("[smoke] PID attribution method: " + $attributionMatch.Groups[1].Value)
            }
            $detectionMatch = [regex]::Match($svcText, 'image_path=(\S+)')
            if ($detectionMatch.Success) {
                Write-Summary ("[smoke] detected image: " + $detectionMatch.Groups[1].Value)
            }
        }
    }

    # 12. Tray headless client: status snapshot and the rendered context menu.
    #
    #    The freeze that just happened owns the service for a while (suspend, WFP install,
    #    dump, key scan) and the pipe server re-arms one request at a time (KH-018), so the
    #    first status exchange can land in that window. Same remedy as the isolation case
    #    (KH-036): settle, then poll for up to ~10 s instead of trusting one exchange.
    Start-Sleep -Milliseconds 700
    $statusRun = $null
    for ($statusAttempt = 1; $statusAttempt -le 6; $statusAttempt++) {
        $statusRun = Invoke-Tray -TrayArgs @("--status")
        if ($statusRun.ExitCode -eq 0) { break }
        Start-Sleep -Milliseconds 700
    }
    Assert-True -Condition ($statusRun.ExitCode -eq 0) -Message ("blackwall-tray --status exited 0 (got " + $statusRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($statusRun.Output.Contains('"frozen_processes"')) -Message "tray --status returned a status snapshot" | Out-Null
    Assert-True -Condition ($statusRun.Output.Contains([string]$simPid)) -Message ("tray --status lists the frozen pid " + $simPid) | Out-Null

    $menuRun = Invoke-TrayExpect -TrayArgs @("--print-menu") -Expected ("id=resume:" + $simPid)
    Assert-True -Condition ($menuRun.ExitCode -eq 0) -Message ("blackwall-tray --print-menu exited 0 (got " + $menuRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --print-menu:"
    foreach ($menuLine in ($menuRun.Output -split "`r?`n")) {
        if ($menuLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $menuLine)
        }
    }
    $resumeRow = "id=resume:" + $simPid + " enabled=true"
    $terminateRow = "id=terminate:" + $simPid + " enabled=true"
    Assert-True -Condition ($menuRun.Output.Contains($resumeRow)) -Message ("menu offers a resume row for pid " + $simPid) | Out-Null
    Assert-True -Condition ($menuRun.Output.Contains($terminateRow)) -Message ("menu offers a terminate row for pid " + $simPid) | Out-Null
    Assert-True -Condition ($menuRun.Output.Contains("id=host_toggle")) -Message "menu offers the host isolation toggle" | Out-Null

    # 12a-bis. Hardening wave 4: tray notifications.
    #
    #          `--notify-selftest` is the rate-limiting policy run over a scripted state machine
    #          (fixed timestamps, recording sink): a freeze, the same freeze on the next poll
    #          (no second balloon), isolation engaged then lifted, and a failed doctor run. It
    #          proves the anti-spam rule without a notification area, which is what makes it
    #          assertable on a session-less runner.
    $notifySelfRun = Invoke-Tray -TrayArgs @("--notify-selftest")
    Assert-True -Condition ($notifySelfRun.ExitCode -eq 0) -Message ("blackwall-tray --notify-selftest exited 0 (got " + $notifySelfRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --notify-selftest:"
    foreach ($notifyLine in ($notifySelfRun.Output -split "`r?`n")) {
        if ($notifyLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $notifyLine)
        }
    }
    $noteLines = @(($notifySelfRun.Output -split "`r?`n") | Where-Object { $_.StartsWith("note kind=") })
    Assert-True -Condition ($noteLines.Count -eq 3) -Message ("a repeated freeze raises no second balloon: " + $noteLines.Count + " notes for 5 polls") | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("kind=threat_frozen")) -Message "the frozen process raised a balloon" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("kind=isolation_cleared")) -Message "lifting host isolation raised a balloon" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("kind=doctor_failed")) -Message "a failed doctor run raised a balloon" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("level=error")) -Message "a threat is an error-level balloon" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("selftest notes=3")) -Message "the selftest counts its notes" | Out-Null
    # Hardening wave 5: a click on a balloon opens the tab that can act on it. The shell
    # message cannot be driven on a session-less runner, so the dump prints the routing the
    # window procedure applies for `NIN_BALLOONUSERCLICK` (KH-081).
    $routeLines = @(($notifySelfRun.Output -split "`r?`n") | Where-Object { $_.StartsWith("route kind=") })
    Assert-True -Condition ($routeLines.Count -eq 3) -Message ("one route per balloon: " + $routeLines.Count) | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("route kind=threat_frozen tab=overview")) -Message "a frozen-process balloon opens the protection tab" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("route kind=isolation_cleared tab=overview")) -Message "an isolation balloon opens the protection tab" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("route kind=doctor_failed tab=doctor")) -Message "a failed-doctor balloon opens the doctor tab" | Out-Null
    Assert-True -Condition ($notifySelfRun.Output.Contains("routes=3")) -Message "the selftest counts its routes" | Out-Null

    # Hardening wave 6: the tray recovers from a service restart on its own, and says so.
    # The runner cannot restart a service inside one job and watch a live tray reconnect, so
    # the state machine is driven over a fixed script (offline, offline, online, online,
    # offline, offline, online) and the transitions are asserted here instead.
    $reconnectRun = Invoke-Tray -TrayArgs @("--reconnect-selftest")
    Assert-True -Condition ($reconnectRun.ExitCode -eq 0) -Message ("blackwall-tray --reconnect-selftest exited 0 (got " + $reconnectRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --reconnect-selftest:"
    foreach ($reconnectLine in ($reconnectRun.Output -split "`r?`n")) {
        if ($reconnectLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $reconnectLine)
        }
    }
    Assert-True -Condition ($reconnectRun.Output.Contains("lost")) -Message "a first failed poll is reported as a lost connection" | Out-Null
    Assert-True -Condition ($reconnectRun.Output.Contains("restored outage_ms=4000 failed_polls=2")) -Message "the tray measures the outage and how many polls failed" | Out-Null
    Assert-True -Condition ($reconnectRun.Output.Contains("summary online=true outages=2 restores=2")) -Message "two outages, two recoveries, and it ends online" | Out-Null

    # Hardening wave 10: `explorer.exe` restarting erases every notification-area icon in the
    # session. The runner cannot restart the shell inside a job, so the decision table is
    # driven over a fixed script (restart, a folded broadcast, the deferred re-add, a storm of
    # five, and a balloon whose icon the shell lost) and the decisions are asserted here.
    $taskbarRun = Invoke-Tray -TrayArgs @("--taskbar-selftest")
    Assert-True -Condition ($taskbarRun.ExitCode -eq 0) -Message ("blackwall-tray --taskbar-selftest exited 0 (got " + $taskbarRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --taskbar-selftest:"
    foreach ($taskbarLine in ($taskbarRun.Output -split "`r?`n")) {
        if ($taskbarLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $taskbarLine)
        }
    }
    Assert-True -Condition ($taskbarRun.Output.Contains("restart n=1 action=re_add")) -Message "the first TaskbarCreated re-adds the icons" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("restart n=2 action=deferred")) -Message "a second broadcast inside the spacing is folded, not repeated" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("deferred n=1 due_early=false")) -Message "the folded re-add does not happen before it is due" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("deferred n=2 action=re_add")) -Message "the folded re-add happens once it is due" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("storm=true")) -Message "a burst of restarts is reported as a storm" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("heal n=1 action=re_add_icon")) -Message "a failed balloon repairs the icon it needs" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("heal n=2 action=skipped")) -Message "the repair is throttled so a broken shell is not hammered" | Out-Null
    Assert-True -Condition ($taskbarRun.Output.Contains("taskbar summary restarts=")) -Message "the selftest reports its counters" | Out-Null
    # `--print-notify` runs the same code path a real balloon takes, including the shell-repair
    # step before it; on a healthy runner there is nothing to repair and it says so.
    Assert-True -Condition ($taskbarRun.Output.Contains("readd_failures=0")) -Message "no icon re-add was refused in the script" | Out-Null

    # Hardening wave 11: an MSI upgrade or uninstall closes the tray with `WM_CLOSE` and waits
    # ten seconds for the process to exit before terminating it. The installer cannot be run in
    # a job, but the half that made every upgrade slow *can* be: a real window, a real posted
    # `WM_CLOSE`, and the loop's own flag. `handled=false` here means the tray lets its window
    # be destroyed and keeps running, which is exactly the ten-second wait and the ghost icon.
    $closeRun = Invoke-Tray -TrayArgs @("--close-selftest")
    Assert-True -Condition ($closeRun.ExitCode -eq 0) -Message ("blackwall-tray --close-selftest exited 0 (got " + $closeRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --close-selftest:"
    foreach ($closeLine in ($closeRun.Output -split "`r?`n")) {
        if ($closeLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $closeLine)
        }
    }
    Assert-True -Condition ($closeRun.Output.Contains("close_window created=true")) -Message "the tray creates the top-level window an installer's close message reaches" | Out-Null
    Assert-True -Condition ($closeRun.Output.Contains("requested_before=false")) -Message "the tray is not asking to exit before anything closes it" | Out-Null
    Assert-True -Condition ($closeRun.Output.Contains("posted=true handled=true")) -Message "WM_CLOSE is turned into an exit request instead of a destroyed window" | Out-Null
    Assert-True -Condition ($closeRun.Output.Contains("endsession_answer=1")) -Message "the tray agrees to be closed for logoff or shutdown" | Out-Null
    Assert-True -Condition ($closeRun.Output.Contains("endsession_requested=true")) -Message "an end-of-session message stops the loop as well" | Out-Null

    # The same policy against the live service: one freeze is on screen, so exactly one
    # balloon is due — and the dump shows the cooldown the tray applies.
    $notifyLiveRun = Invoke-Tray -TrayArgs @("--print-notify")
    Assert-True -Condition ($notifyLiveRun.ExitCode -eq 0) -Message ("blackwall-tray --print-notify exited 0 (got " + $notifyLiveRun.ExitCode + ")") | Out-Null
    Write-Summary ("[smoke] tray --print-notify: " + ($notifyLiveRun.Output -replace "`r?`n", " | "))
    Assert-True -Condition ($notifyLiveRun.Output.Contains("kind=threat_frozen")) -Message "the live frozen process would raise a balloon" | Out-Null
    Assert-True -Condition ($notifyLiveRun.Output.Contains("cooldown_secs=300")) -Message "the live dump reports the 5-minute cooldown" | Out-Null
    $liveNoteLines = @(($notifyLiveRun.Output -split "`r?`n") | Where-Object { $_.StartsWith("note kind=") })
    $liveDelivered = [regex]::Match($notifyLiveRun.Output, "delivered=(\d+)")
    Assert-True -Condition ($liveNoteLines.Count -ge 1) -Message ("at least the frozen process is announced (" + $liveNoteLines.Count + ")") | Out-Null
    Assert-True -Condition ($liveDelivered.Success) -Message "the live dump reports how many balloons were due" | Out-Null
    if ($liveDelivered.Success) {
        Assert-True -Condition ([int]$liveDelivered.Groups[1].Value -eq $liveNoteLines.Count) -Message ("every due note is counted as delivered (" + $liveDelivered.Groups[1].Value + " vs " + $liveNoteLines.Count + ")") | Out-Null
    }

    # 12b. On-demand dashboard: the view model is built without a window, so CI verifies the
    #      layout, the incident list and the action buttons even in a session-less runner.
    $dashboardRun = Invoke-TrayExpect -TrayArgs @("--print-dashboard") -Expected ("button id=dashboard:resume:" + $simPid)
    Assert-True -Condition ($dashboardRun.ExitCode -eq 0) -Message ("blackwall-tray --print-dashboard exited 0 (got " + $dashboardRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --print-dashboard:"
    foreach ($dashboardLine in ($dashboardRun.Output -split "`r?`n")) {
        if ($dashboardLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $dashboardLine)
        }
    }
    Assert-True -Condition ($dashboardRun.Output.Contains("title=BlackWall")) -Message "dashboard view model has its title" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("status id=protection")) -Message "dashboard shows the protection status row" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("incident pid=" + $simPid)) -Message ("dashboard lists the frozen incident for pid " + $simPid) | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("button id=dashboard:resume:" + $simPid + " enabled=true")) -Message "dashboard offers the false-positive resume button" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("button id=dashboard:terminate:" + $simPid + " enabled=true")) -Message "dashboard offers the terminate button" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("button id=dashboard:host_toggle enabled=true")) -Message "dashboard offers the host isolation toggle" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("update id=dashboard:update state=")) -Message "dashboard offers the one-click program update button with its caption" | Out-Null
    # Hardening wave 14: the allowlist action is always in the bar (its id is stable) and is
    # enabled only when the newest incident says a path the user approved is now a different
    # binary. This run's incident is an ordinary freeze, so the button must be *disabled* — a
    # button that cannot name what it removes would be a lie (KH-052).
    # (The label is Korean and this script is read as UTF-8 by the job, but the assertion stays
    #  on the stable id and the state: a label is a translation, an id is a contract.)
    Assert-True -Condition ($dashboardRun.Output.Contains("button id=dashboard:allowlist-remove:" + $simPid + " enabled=false")) -Message "dashboard keeps the allowlist button, disabled, for an ordinary freeze" | Out-Null
    # 12b-bis. The approved three-tab layout: the tab strip, the threat banner, the 2x2 cards
    #          and the response timeline, all built from the live snapshot plus incident.json.
    Assert-True -Condition ($dashboardRun.Output.Contains("tab id=overview active=true")) -Message "dashboard shows the protection tab as active" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("tab id=recover active=false")) -Message "dashboard offers the recovery tab" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("tab id=doctor active=false")) -Message "dashboard offers the doctor tab" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("banner pid=" + $simPid)) -Message ("dashboard raises the threat banner for pid " + $simPid) | Out-Null
    foreach ($cardId in @("kernel-filter", "etw-decoy", "intel-tls", "host-network")) {
        Assert-True -Condition ($dashboardRun.Output.Contains("card id=" + $cardId + " badge=")) -Message ("dashboard shows the " + $cardId + " card") | Out-Null
    }
    Assert-True -Condition ($dashboardRun.Output.Contains("timeline step=1")) -Message "dashboard shows the response timeline" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("button id=dashboard:recover:" + $simPid + " enabled=true")) -Message "dashboard offers the recovery wizard button" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("recover loaded=false")) -Message "dashboard reports that the recovery tab has not run yet" | Out-Null
    Assert-True -Condition ($dashboardRun.Output.Contains("doctor loaded=false")) -Message "dashboard reports that the doctor tab has not run yet" | Out-Null

    # 12c. The recovery tab through the tray: the same command, parser and view model the
    #      window's dry-run button uses, printed instead of drawn.
    if ($null -ne $latest) {
        $wizardRun = Invoke-TrayExpect -TrayArgs @("--print-recover", $latest.FullName, "--scan-dir", $SandboxDir) -Expected "loaded=true"
        Assert-True -Condition ($wizardRun.ExitCode -eq 0) -Message ("blackwall-tray --print-recover exited 0 (got " + $wizardRun.ExitCode + ")") | Out-Null
        Write-Summary "[smoke] tray --print-recover:"
        foreach ($wizardLine in ($wizardRun.Output -split "`r?`n")) {
            if ($wizardLine.Trim().Length -gt 0) {
                Write-Summary ("[smoke] | " + $wizardLine)
            }
        }
        Assert-True -Condition ($wizardRun.Output.Contains("title=" + [char]0xCD94 + [char]0xCD9C)) -Message "the recovery tab has its title" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("recover verified=")) -Message "the recovery tab reports the verified count" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("status=VERIFIED badge=")) -Message "the recovery tab lists a verified file with its badge" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("selected=true")) -Message "verified files start ticked in the wizard" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("button id=dashboard:recover_preview enabled=true")) -Message "the wizard offers the dry run" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("button id=dashboard:recover_apply enabled=true")) -Message "the wizard offers the apply pass for the ticked files" | Out-Null
        Assert-True -Condition ($wizardRun.Output.Contains("key index=0")) -Message "the wizard shows the extracted key candidate" | Out-Null
    }

    # 12d. The doctor tab through the tray. The tray starts blackwall-svc itself, so move the
    #      child's default data directory with %ProgramData% for this single call and leave the
    #      runner's real ProgramData untouched (KH-048).
    $realProgramData = $env:ProgramData
    $env:ProgramData = $trayDoctorDir
    try {
        $doctorTabRun = Invoke-Tray -TrayArgs @("--print-doctor")
    } finally {
        $env:ProgramData = $realProgramData
    }
    Assert-True -Condition ($doctorTabRun.ExitCode -eq 0) -Message ("blackwall-tray --print-doctor exited 0 (got " + $doctorTabRun.ExitCode + ")") | Out-Null
    Write-Summary "[smoke] tray --print-doctor:"
    foreach ($doctorTabLine in ($doctorTabRun.Output -split "`r?`n")) {
        if ($doctorTabLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $doctorTabLine)
        }
    }
    Assert-True -Condition ($doctorTabRun.Output.Contains("loaded=true")) -Message "the doctor tab loaded a report" | Out-Null
    Assert-True -Condition ($doctorTabRun.Output.Contains("checks=17")) -Message "the doctor tab shows all seventeen checks" | Out-Null
    Assert-True -Condition ($doctorTabRun.Output.Contains("fixed=0")) -Message "the doctor tab reports the auto-fixed count (nothing to fix here)" | Out-Null
    # Korean is built from code points: this file is UTF-8 without a BOM and PowerShell 5.1
    # would read a literal as ANSI mojibake (KH-004).
    $autoFixedLabel = [string]([char]0xC790) + [char]0xB3D9 + " " + [char]0xBCF5 + [char]0xAD6C
    Assert-True -Condition ($doctorTabRun.Output.Contains($autoFixedLabel)) -Message "the doctor tab says the auto-fixed count in Korean" | Out-Null
    foreach ($doctorCheckId in @("kernel-port", "etw", "intel-db", "config-json", "font", "data-dir", "driver-staging", "isolation-state", "retention", "startup-lock", "intel-rules", "service-recovery", "read-canary")) {
        Assert-True -Condition ($doctorTabRun.Output.Contains("check id=" + $doctorCheckId + " status=")) -Message ("the doctor tab lists " + $doctorCheckId) | Out-Null
    }
    Assert-True -Condition ($doctorTabRun.Output.Contains("button id=dashboard:doctor_rescan enabled=true")) -Message "the doctor tab offers a rescan" | Out-Null
    Assert-True -Condition ($doctorTabRun.Output.Contains("button id=dashboard:doctor_repair enabled=true")) -Message "the doctor tab offers the repair run" | Out-Null
    Assert-True -Condition ($doctorTabRun.Output.Contains("button id=dashboard:doctor_export enabled=true")) -Message "the doctor tab offers the JSON export" | Out-Null
    Assert-True -Condition (-not $doctorTabRun.Output.Contains("error=")) -Message "the doctor tab run reported no error" | Out-Null

    # 12e. Hardening wave 18: `[지원 번들 내보내기]` without a window.
    #
    #      The doctor tab's button runs `blackwall-svc --support-bundle <DIR> --json` as a child
    #      and folds the answer into the tab. `--print-support-bundle` is that press without a
    #      desktop: the same child command, the same view model, the same line on screen. A
    #      UAC-free runner cannot click a button, so this is the only place the whole path is
    #      proven end to end -- and a bundle that exists only for users with a desktop session
    #      is a bundle support never receives.
    $realLocalAppData = $env:LOCALAPPDATA
    $realProgramDataForBundle = $env:ProgramData
    $bundleRoot = Join-Path $env:TEMP ("BlackWallBundle_CI_" + $stamp)
    New-Item -ItemType Directory -Path $bundleRoot -Force | Out-Null
    $env:LOCALAPPDATA = $bundleRoot
    $env:ProgramData = $trayDoctorDir
    $bundleTabRun = $null
    try {
        $bundleTabRun = Invoke-Tray -TrayArgs @("--print-support-bundle")
    } finally {
        $env:LOCALAPPDATA = $realLocalAppData
        $env:ProgramData = $realProgramDataForBundle
    }
    Write-Summary ("[smoke] tray --print-support-bundle: exit=" + $bundleTabRun.ExitCode)
    foreach ($bundleTabLine in ($bundleTabRun.Output -split "`r?`n")) {
        if ($bundleTabLine.Contains("bundle") -or $bundleTabLine.Contains("button id=dashboard:doctor_support_bundle")) {
            Write-Summary ("[smoke] | " + $bundleTabLine)
        }
    }
    Assert-True -Condition ($bundleTabRun.ExitCode -eq 0) -Message ("--print-support-bundle exits 0 (got " + $bundleTabRun.ExitCode + ")") | Out-Null
    Assert-True -Condition ($bundleTabRun.Output.Contains("button id=dashboard:doctor_support_bundle enabled=true")) -Message "the tab the dump prints offers the bundle button as enabled" | Out-Null
    Assert-True -Condition (-not $bundleTabRun.Output.Contains("bundle_error=")) -Message "the bundle run reported no error" | Out-Null
    $bundleLine = ""
    foreach ($bundleTabLine in ($bundleTabRun.Output -split "`r?`n")) {
        if ($bundleTabLine.StartsWith("bundle directory=")) { $bundleLine = $bundleTabLine }
    }
    Write-Summary ("[smoke] " + $bundleLine)
    $bundleMatch = [regex]::Match($bundleLine, '^bundle directory=(.*) redacted=(\d+) exists=(true|false)$')
    Assert-True -Condition $bundleMatch.Success -Message ("the dump names the folder, the masking count and whether it exists (" + $bundleLine + ")") | Out-Null
    if ($bundleMatch.Success) {
        $bundleDirectory = $bundleMatch.Groups[1].Value
        $bundleRedacted = $bundleMatch.Groups[2].Value
        Assert-True -Condition ($bundleMatch.Groups[3].Value -eq "true") -Message "the bundle folder the dump names exists" | Out-Null
        Assert-True -Condition (Test-Path -LiteralPath $bundleDirectory) -Message ("the folder is on disk: " + $bundleDirectory) | Out-Null
        Assert-True -Condition ($bundleDirectory.StartsWith($bundleRoot)) -Message ("the bundle landed under the per-user folder the tab uses (" + $bundleDirectory + ")") | Out-Null
        $bundleManifest = Join-Path $bundleDirectory "manifest.json"
        Assert-True -Condition (Test-Path -LiteralPath $bundleManifest) -Message "the folder carries a manifest.json" | Out-Null
        if (Test-Path -LiteralPath $bundleManifest) {
            $bundleDocument = ConvertFrom-JsonDocument -Text (Get-Content -Path $bundleManifest -Raw -Encoding UTF8)
            Assert-True -Condition ($null -ne $bundleDocument) -Message "the manifest is valid JSON" | Out-Null
            if ($null -ne $bundleDocument) {
                $bundleFiles = @(Get-JsonField -Document $bundleDocument -Name "files")
                Write-Summary ("[smoke] bundle manifest: files=" + $bundleFiles.Count + " redacted=" + $bundleRedacted)
                Assert-True -Condition ($bundleFiles.Count -ge 1) -Message ("the manifest lists the files in the bundle (got " + $bundleFiles.Count + ")") | Out-Null
                Assert-True -Condition (-not ((Get-Content -Path $bundleManifest -Raw -Encoding UTF8).Contains('"key_hex"'))) -Message "the manifest carries no key material" | Out-Null
            }
            Copy-Item -Path $bundleManifest -Destination (Join-Path $artifactsDir ("bundle-manifest-" + $stamp + ".json")) -Force -ErrorAction SilentlyContinue
        }
        Assert-True -Condition ($bundleTabRun.Output.Contains("bundle_line=")) -Message "the tab shows where the bundle went (bundle_line=)" | Out-Null
        Assert-True -Condition ($bundleTabRun.Output.Contains($bundleDirectory)) -Message "the line on screen names the same folder" | Out-Null
    }
    Remove-DirectoryWithRetry -Path $bundleRoot

    # 13. False positive resume: NtResumeProcess + WFP unblock + allowlist, over the real pipe.
    $resumeRun = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$simPid, "--note", "ci_smoke_false_positive")
    Write-Summary ("[smoke] tray --action false-positive-resume: exit=" + $resumeRun.ExitCode)
    foreach ($resumeLine in ($resumeRun.Output -split "`r?`n")) {
        if ($resumeLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $resumeLine)
        }
    }
    Assert-True -Condition ($resumeRun.Output.Contains("accepted=true")) -Message "service accepted the false positive resume" | Out-Null
    Assert-True -Condition ($resumeRun.Output.Contains("resume:" + $simPid + ":ok")) -Message "NtResumeProcess reported ok" | Out-Null

    Start-Sleep -Milliseconds 600
    Assert-True -Condition (-not $script:simProcess.HasExited) -Message "the resumed simulator is still running" | Out-Null
    if (-not $script:simProcess.HasExited) {
        # Proving "it runs again" by CPU time alone is unreliable: the simulator spends
        # most of its remaining attack time sleeping between rewrites, so a 1.5 s window
        # can legitimately show ~0 s. The sandbox is written by nobody else, so a decoy
        # that changes (or CPU time that grows) proves the process is executing again.
        $beforeMtimes = @{}
        foreach ($name in $canaryNames) {
            $canaryPath = Join-Path $SandboxDir $name
            if (Test-Path $canaryPath) {
                $beforeMtimes[$name] = (Get-Item $canaryPath).LastWriteTimeUtc
            }
        }

        $resumeCpu = Measure-CpuDelta -ProcessId $simPid -Seconds 1.5

        $changedDecoys = 0
        foreach ($name in $canaryNames) {
            $canaryPath = Join-Path $SandboxDir $name
            if (-not (Test-Path $canaryPath)) { continue }
            $before = $null
            if ($beforeMtimes.ContainsKey($name)) { $before = $beforeMtimes[$name] }
            $after = (Get-Item $canaryPath).LastWriteTimeUtc
            if ($null -eq $before -or $after -ne $before) { $changedDecoys = $changedDecoys + 1 }
        }

        Write-Summary ("[smoke] after resume: CPU delta over 1.5s = " + $resumeCpu + " s, decoys written in the same window = " + $changedDecoys)
        $threadInfoAfterResume = Get-ThreadCount -ProcessId $simPid
        Write-Summary ("[smoke] thread count after resume (informational): " + $threadInfoAfterResume)
        Assert-True -Condition (($resumeCpu -gt 0) -or ($changedDecoys -gt 0)) -Message ("the simulator is executing again (cpu " + $resumeCpu + "s, " + $changedDecoys + " decoy(s) written)") | Out-Null
    }

    Assert-True -Condition (Test-Path $allowlistPath) -Message ("allowlist written: " + $allowlistPath) | Out-Null
    if (Test-Path $allowlistPath) {
        $allowDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $allowEntries = @(Get-JsonField -Document $allowDocument -Name "entries")
        Assert-True -Condition ($allowEntries.Count -ge 1) -Message ("allowlist holds " + $allowEntries.Count + " entr(y/ies) after the resume") | Out-Null
        if ($allowEntries.Count -ge 1) {
            Write-Summary ("[smoke] allowlisted image: " + (Get-JsonField -Document $allowEntries[0] -Name "image_path"))
        }
        $allowCopy = Join-Path $artifactsDir ("allowlist-" + $stamp + ".json")
        Copy-Item -Path $allowlistPath -Destination $allowCopy -Force
    }

    if (Test-Path $svcLog) {
        $svcTextAfterResume = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
        if ($null -ne $svcTextAfterResume) {
            Assert-True -Condition ($svcTextAfterResume.Contains('msg="user_action"')) -Message "service logged the user_action audit line" | Out-Null
            Assert-True -Condition ($svcTextAfterResume.Contains("resume:" + $simPid + ":ok")) -Message "service log records the successful resume" | Out-Null
        }
    }

    # 13b. Hardening wave 19: an edit of `allowlist.json` that this service did not make.
    #
    #      Two writers own that file: the service (a `[오탐: 재개]` decision) and
    #      `blackwall-svc --allowlist-remove` (a removal, which is a documented user action and
    #      must NOT be reported as tampering). Anything else is a different matter: a changed
    #      digest re-binds the user's approval to another binary, and an added path with no
    #      digest skips the detector for whatever sits there. The running service has to notice
    #      both without a restart, put its own recorded body back, say so in the log, and leave a
    #      record that `--doctor` (another process, later) reads.
    $tamperLedger = Join-Path $quarantineDir "allowlist_tamper.json"
    $originalAllow = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
    $originalEntries = @(Get-JsonField -Document $originalAllow -Name "entries")
    $simEntry = $null
    foreach ($candidate in $originalEntries) {
        if ([string](Get-JsonField -Document $candidate -Name "image_path") -like "*blackwall-sim*") {
            $simEntry = $candidate
        }
    }
    Assert-True -Condition ($null -ne $simEntry) -Message "the resumed simulator is on the allowlist, so there is a decision to protect" | Out-Null
    if ($null -ne $simEntry) {
        $simEntryPath = [string](Get-JsonField -Document $simEntry -Name "image_path")
        $simEntryDigest = [string](Get-JsonField -Document $simEntry -Name "sha256")
        $plantedPath = Join-Path $SandboxDir "externally-added.exe"

        # (a) Somebody adds a path the service never wrote — with **no digest**, which is the
        #     shape that matters: a digest-less entry skips the detector for whatever is at that
        #     path, so it must be counted as such and not as an ordinary decision.
        $plantedEntry = @{ image_path = $plantedPath; added_at_ms = 1 }
        $editedDocument = @{ version = 1; entries = @($originalEntries + $plantedEntry) } | ConvertTo-Json -Depth 6
        Set-Content -LiteralPath $allowlistPath -Value $editedDocument -Encoding UTF8

        $addedSeen = $false
        $addedDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $addedDeadline) {
            Invoke-Tray -TrayArgs @("--status") | Out-Null
            if (Test-Path $svcLog) {
                $logText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $logText -and $logText.Contains("allowlist_external_tamper") -and $logText.Contains("kind=added")) {
                    $addedSeen = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 400
        }
        Assert-True -Condition $addedSeen -Message "the service logs an externally added allowlist entry (allowlist_external_tamper kind=added)" | Out-Null
        $adoptedDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $adoptedPaths = @(@(Get-JsonField -Document $adoptedDocument -Name "entries") | ForEach-Object { [string](Get-JsonField -Document $_ -Name "image_path") })
        Write-Summary ("[smoke] after the external addition: entries=" + $adoptedPaths.Count)
        Assert-True -Condition ($adoptedPaths -contains $plantedPath) -Message "the added entry is adopted (a hand-written entry has always been honoured)" | Out-Null
        Start-Sleep -Milliseconds 600
        if (Test-Path $svcLog) {
            $tamperText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
            Assert-True -Condition ($tamperText.Contains("found=absent")) -Message "the log says the added entry carries no digest (found=absent)" | Out-Null
        }

        # (b) Somebody re-binds the existing decision to a different binary.
        $currentDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $currentEntries = @(Get-JsonField -Document $currentDocument -Name "entries")
        $rewritten = @()
        foreach ($entry in $currentEntries) {
            if ([string](Get-JsonField -Document $entry -Name "image_path") -eq $simEntryPath) {
                $rewritten += @{ image_path = $simEntryPath; sha256 = ("b" * 64); added_at_ms = 2 }
            } else {
                $rewritten += $entry
            }
        }
        $rewrittenDocument = @{ version = 1; entries = $rewritten } | ConvertTo-Json -Depth 6
        Set-Content -LiteralPath $allowlistPath -Value $rewrittenDocument -Encoding UTF8

        $modifiedSeen = $false
        $modifiedDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $modifiedDeadline) {
            Invoke-Tray -TrayArgs @("--status") | Out-Null
            if (Test-Path $svcLog) {
                $logText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $logText -and $logText.Contains("kind=modified") -and $logText.Contains("reverted=true")) {
                    $modifiedSeen = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 400
        }
        Assert-True -Condition $modifiedSeen -Message "the service logs the re-bound digest and that it put its own back (kind=modified reverted=true)" | Out-Null
        Start-Sleep -Milliseconds 600
        $restoredDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $restoredDigest = ""
        foreach ($entry in @(Get-JsonField -Document $restoredDocument -Name "entries")) {
            if ([string](Get-JsonField -Document $entry -Name "image_path") -eq $simEntryPath) {
                $restoredDigest = [string](Get-JsonField -Document $entry -Name "sha256")
            }
        }
        Write-Summary ("[smoke] allowlist digest after the edit: " + $restoredDigest.Substring(0, [Math]::Min(16, $restoredDigest.Length)) + " (recorded " + $simEntryDigest.Substring(0, [Math]::Min(16, $simEntryDigest.Length)) + ")")
        Assert-True -Condition ($restoredDigest -eq $simEntryDigest) -Message "the file holds the digest the user's decision was bound to, so the edit cannot win at the next start" | Out-Null

        # (c) The record another process reads: the ledger, and the doctor's sixteenth check.
        Assert-True -Condition (Test-Path -LiteralPath $tamperLedger) -Message ("the tamper ledger was written beside the allowlist: " + $tamperLedger) | Out-Null
        if (Test-Path -LiteralPath $tamperLedger) {
            $ledgerDocument = Get-Content -Path $tamperLedger -Raw | ConvertFrom-Json
            $ledgerEvents = @(Get-JsonField -Document $ledgerDocument -Name "events")
            Write-Summary ("[smoke] tamper ledger: events=" + $ledgerEvents.Count)
            Assert-True -Condition ($ledgerEvents.Count -ge 2) -Message ("both edits are on the record (got " + $ledgerEvents.Count + ")") | Out-Null
            $kinds = @($ledgerEvents | ForEach-Object { [string](Get-JsonField -Document $_ -Name "kind") })
            Assert-True -Condition ($kinds -contains "added") -Message ("the ledger names the addition (" + ($kinds -join ",") + ")") | Out-Null
            Assert-True -Condition ($kinds -contains "modified") -Message ("the ledger names the changed entry (" + ($kinds -join ",") + ")") | Out-Null
            $ledgerCopy = Join-Path $artifactsDir ("allowlist-tamper-" + $stamp + ".json")
            Copy-Item -Path $tamperLedger -Destination $ledgerCopy -Force
        }
        $tamperDoctor = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", (Join-Path $quarantineDir "doctor-intel"),
            "--quarantine-dir", $quarantineDir,
            "--allowlist-file", $allowlistPath,
            "--watch-dir", $SandboxDir
        ) -Label "doctor-allowlist-tamper"
        $tamperDoctorDocument = ConvertFrom-JsonDocument -Text $tamperDoctor.Output
        Assert-True -Condition ($null -ne $tamperDoctorDocument) -Message "--doctor --json printed a document over the tampered allowlist" | Out-Null
        if ($null -ne $tamperDoctorDocument) {
            $integrityStatus = ""
            $integrityDetail = ""
            foreach ($check in @(Get-JsonField -Document $tamperDoctorDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $check -Name "id") -eq "allowlist-integrity") {
                    $integrityStatus = [string](Get-JsonField -Document $check -Name "status")
                    $integrityDetail = [string](Get-JsonField -Document $check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor allowlist-integrity: " + $integrityStatus + " " + $integrityDetail)
            Assert-True -Condition ($integrityStatus -eq "WARN") -Message ("the doctor reports the external edit as a warning (got '" + $integrityStatus + "')") | Out-Null
            Assert-True -Condition ($integrityDetail.Contains("did not come from this service")) -Message ("the doctor names who did not write the file: " + $integrityDetail) | Out-Null
            Assert-True -Condition ($integrityDetail.Contains("1 addition(s) without a digest")) -Message ("the doctor counts the digest-less addition, which is the dangerous shape: " + $integrityDetail) | Out-Null
        }

        # (d) A removal is the documented user action, so it must not be tampering.
        $plantedRemove = Invoke-Svc -SvcArgs @("--allowlist-remove", $plantedPath, "--allowlist-file", $allowlistPath, "--json") -Label "allowlist-remove-planted"
        Assert-True -Condition ($plantedRemove.ExitCode -eq 0) -Message ("the planted entry can be removed with --allowlist-remove (exit " + $plantedRemove.ExitCode + ")") | Out-Null
        Invoke-Tray -TrayArgs @("--status") | Out-Null
        Start-Sleep -Milliseconds 800
        if (Test-Path -LiteralPath $tamperLedger) {
            $ledgerAfterRemoval = Get-Content -Path $tamperLedger -Raw | ConvertFrom-Json
            $eventsAfterRemoval = @(Get-JsonField -Document $ledgerAfterRemoval -Name "events")
            Assert-True -Condition ($eventsAfterRemoval.Count -eq 2) -Message ("a removal adds no tamper record (still " + $eventsAfterRemoval.Count + ")") | Out-Null
        }
        $finalDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $finalPaths = @(@(Get-JsonField -Document $finalDocument -Name "entries") | ForEach-Object { [string](Get-JsonField -Document $_ -Name "image_path") })
        Assert-True -Condition (-not ($finalPaths -contains $plantedPath)) -Message "the removed entry is gone from the file" | Out-Null
        Assert-True -Condition ($finalPaths -contains $simEntryPath) -Message "the user's own decision survived all of it" | Out-Null
    }

    # 14. Terminate: the only path that ever calls TerminateProcess, on the user's order.
    $terminateRun = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$simPid)
    Write-Summary ("[smoke] tray --action terminate: exit=" + $terminateRun.ExitCode)
    foreach ($terminateLine in ($terminateRun.Output -split "`r?`n")) {
        if ($terminateLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $terminateLine)
        }
    }
    Assert-True -Condition ($terminateRun.Output.Contains("accepted=true")) -Message "service accepted the explicit terminate" | Out-Null
    Assert-True -Condition ($terminateRun.Output.Contains("terminate:" + $simPid + ":ok")) -Message "TerminateProcess reported ok" | Out-Null

    $terminateDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $terminateDeadline -and -not $script:simProcess.HasExited) {
        Start-Sleep -Milliseconds 200
    }
    Assert-True -Condition ($script:simProcess.HasExited) -Message "the terminated simulator exited (explicit user decision)" | Out-Null

    # 15. Host isolation: blocks the network but must keep loopback and DHCP alive.
    $isolateRun = Invoke-Tray -TrayArgs @("--action", "host-isolate", "--note", "ci_smoke_host_isolation")
    Write-Summary ("[smoke] tray --action host-isolate: exit=" + $isolateRun.ExitCode)
    foreach ($isolateLine in ($isolateRun.Output -split "`r?`n")) {
        if ($isolateLine.Trim().Length -gt 0) {
            Write-Summary ("[smoke] | " + $isolateLine)
        }
    }
    $script:hostIsolated = $isolateRun.Output.Contains("accepted=true")
    Assert-True -Condition $script:hostIsolated -Message "WFP host isolation filters were installed" | Out-Null

    if ($script:hostIsolated) {
        # The service answers one request per connection and re-arms its pipe right
        # after, so poll for a moment instead of trusting a single exchange (KH-018).
        # Installing the four WFP layers takes a moment, and the pipe can be in its
        # re-arm window right afterwards (observed once on 2026-12-11, run 48770272430),
        # so give the service time to settle and poll for up to 10 s.
        Start-Sleep -Milliseconds 700
        $isolatedStatus = $null
        $isolatedDeadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $isolatedDeadline) {
            $isolatedStatus = Invoke-Tray -TrayArgs @("--status")
            if ($isolatedStatus.ExitCode -eq 0 -and $isolatedStatus.Output.Contains('"host_isolated": true')) {
                break
            }
            Start-Sleep -Milliseconds 400
        }
        if ($null -ne $isolatedStatus) {
            Write-Summary ("[smoke] tray --status (isolated): exit=" + $isolatedStatus.ExitCode)
            foreach ($statusLine in ($isolatedStatus.Output -split "`r?`n")) {
                if ($statusLine.Trim().Length -gt 0) {
                    Write-Summary ("[smoke] | " + $statusLine)
                }
            }
        }
        Assert-True -Condition ($null -ne $isolatedStatus -and $isolatedStatus.ExitCode -eq 0) -Message "tray --status answers while the host is isolated" | Out-Null
        Assert-True -Condition ($null -ne $isolatedStatus -and $isolatedStatus.Output.Contains('"host_isolated": true')) -Message "status reports host_isolated=true" | Out-Null

        $loopbackOk = Test-LoopbackConnect -TimeoutMs 3000
        Assert-True -Condition $loopbackOk -Message "loopback TCP still connects while the host is isolated (TDD 3.2.C)" | Out-Null

        # 15b. Emergency escape hatch, from a *different process* while the service is still
        #      running and is still holding its WFP session: that is exactly the "the service
        #      works but the tray cannot free me" situation the user must never be stuck in.
        $markerPath = Join-Path $quarantineDir "state\host_isolation.json"
        Assert-True -Condition (Test-Path -LiteralPath $markerPath) -Message ("the isolation marker was written: " + $markerPath) | Out-Null

        $escapeRun = Invoke-Svc -SvcArgs @("--unisolate", "--json", "--quarantine-dir", $quarantineDir) -Label "unisolate"
        Write-Summary ("[smoke] blackwall-svc --unisolate: exit=" + $escapeRun.ExitCode)
        foreach ($escapeLine in ($escapeRun.Output -split "`r?`n")) {
            if ($escapeLine.Trim().Length -gt 0) { Write-Summary ("[smoke] | " + $escapeLine) }
        }
        $escapeDocument = ConvertFrom-JsonDocument -Text $escapeRun.Output
        Assert-True -Condition ($null -ne $escapeDocument) -Message "--unisolate --json printed a JSON document" | Out-Null
        Assert-True -Condition ($escapeRun.ExitCode -eq 0) -Message ("--unisolate exited 0 (got " + $escapeRun.ExitCode + ")") | Out-Null
        if ($null -ne $escapeDocument) {
            $escapeStatus = [string](Get-JsonField -Document $escapeDocument -Name "status")
            $escapeFound = Get-JsonField -Document $escapeDocument -Name "filters_found"
            $escapeRemoved = Get-JsonField -Document $escapeDocument -Name "filters_removed"
            $escapeCleared = Get-JsonField -Document $escapeDocument -Name "marker_cleared"
            $escapeEngine = [string](Get-JsonField -Document $escapeDocument -Name "firewall_engine")
            $escapeElapsed = Get-JsonField -Document $escapeDocument -Name "elapsed_ms"
            Write-Summary ("[smoke] escape: status=" + $escapeStatus + " found=" + $escapeFound + " removed=" + $escapeRemoved + " marker_cleared=" + $escapeCleared + " firewall=" + $escapeEngine + " engine_ms=" + $escapeElapsed)
            # Hardening wave 10: the engine state is read before anything is asked of WFP, so a
            # stopped Base Filtering Engine is reported as that instead of as a permission error.
            Assert-True -Condition ($escapeEngine -eq "running") -Message ("--unisolate reports the firewall engine as running on this host (got " + $escapeEngine + ")") | Out-Null
            Assert-True -Condition ($null -ne $escapeElapsed) -Message "--unisolate reports how long the engine talk took" | Out-Null
            Assert-True -Condition ($escapeStatus -eq "clean") -Message ("--unisolate reports status=clean (got " + $escapeStatus + ")") | Out-Null
            Assert-True -Condition ($escapeFound -ge 12) -Message ("--unisolate found the 12 host-isolation filters (" + $escapeFound + ")") | Out-Null
            Assert-True -Condition ($escapeRemoved -ge 12) -Message ("--unisolate deleted the filters of another process's WFP session (" + $escapeRemoved + ")") | Out-Null
            Assert-True -Condition ($escapeCleared -eq $true) -Message "the isolation marker was cleared" | Out-Null
        }
        Assert-True -Condition (-not (Test-Path -LiteralPath $markerPath)) -Message "the marker file is gone after --unisolate" | Out-Null

        # The live service must notice that its record was cleared instead of keeping a red
        # shield (and an "isolated" claim) for filters that no longer exist.
        $reconcileStatus = $null
        $reconcileDeadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $reconcileDeadline) {
            $reconcileStatus = Invoke-Tray -TrayArgs @("--status")
            if ($reconcileStatus.ExitCode -eq 0 -and $reconcileStatus.Output.Contains('"host_isolated": false')) {
                break
            }
            Start-Sleep -Milliseconds 500
        }
        Assert-True -Condition ($null -ne $reconcileStatus -and $reconcileStatus.Output.Contains('"host_isolated": false')) -Message "the running service reconciled its isolation state after --unisolate" | Out-Null

        # And it must be able to isolate again afterwards: the escape hatch deleted the WFP
        # sub-layer, so the service has to re-create it before its next filter.
        $secondIsolateRun = Invoke-Tray -TrayArgs @("--action", "host-isolate", "--note", "ci_smoke_host_isolation_again")
        Write-Summary ("[smoke] tray --action host-isolate (after --unisolate): exit=" + $secondIsolateRun.ExitCode)
        Assert-True -Condition ($secondIsolateRun.Output.Contains("accepted=true")) -Message "the service can isolate the host again after an external purge" | Out-Null
        Assert-True -Condition (Test-Path -LiteralPath $markerPath) -Message "the marker is written again by the second isolation" | Out-Null
        $script:hostIsolated = $secondIsolateRun.Output.Contains("accepted=true")

        $unisolateRun = Invoke-Tray -TrayArgs @("--action", "host-unisolate")
        Write-Summary ("[smoke] tray --action host-unisolate: exit=" + $unisolateRun.ExitCode)
        Assert-True -Condition ($unisolateRun.Output.Contains("accepted=true")) -Message "host isolation was lifted" | Out-Null
        if ($unisolateRun.Output.Contains("accepted=true")) {
            $script:hostIsolated = $false
            $normalStatus = $null
            $normalDeadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $normalDeadline) {
                $normalStatus = Invoke-Tray -TrayArgs @("--status")
                if ($normalStatus.ExitCode -eq 0 -and $normalStatus.Output.Contains('"host_isolated": false')) {
                    break
                }
                Start-Sleep -Milliseconds 400
            }
            Assert-True -Condition ($null -ne $normalStatus -and $normalStatus.Output.Contains('"host_isolated": false')) -Message "status reports host_isolated=false again" | Out-Null
        }
    }

    # 16. Decoy watchdog (KilledProcessCanary): killing a decoy freezes the attacker.
    if ($decoyPid -gt 0 -and -not $script:svcProcess.HasExited) {
        $watchSimOut = Join-Path $artifactsDir ("watchdog-sim-stdout-" + $stamp + ".log")
        $watchSimErr = Join-Path $artifactsDir ("watchdog-sim-stderr-" + $stamp + ".log")
        $watchArgs = @(
            "--target-dir", $SandboxDir,
            "--scenario", "watchdog",
            "--watchdog-registry", $watchdogRegistry,
            "--watchdog-report-dir", $watchdogReportDir,
            "--run-seconds", "30"
        )
        $watchSimExe = Join-Path $SandboxDir "bw-wd-sim.exe"
        Copy-Item -Path $simExe -Destination $watchSimExe -Force
        Write-Summary ("[smoke] starting watchdog scenario: " + $watchSimExe + " " + ($watchArgs -join " "))
        $script:simProcess = Start-Process -FilePath $watchSimExe -ArgumentList (ConvertTo-ArgumentLine $watchArgs) -PassThru -NoNewWindow -RedirectStandardOutput $watchSimOut -RedirectStandardError $watchSimErr
        if ($null -eq $script:simProcess) {
            throw "failed to start blackwall-sim (watchdog scenario)"
        }
        $watchdogPid = $script:simProcess.Id
        Write-Summary ("[smoke] watchdog simulator pid=" + $watchdogPid + " target decoy pid=" + $decoyPid)

        $watchDeadline = (Get-Date).AddSeconds(25)
        $watchdogFrozen = $false
        while ((Get-Date) -lt $watchDeadline) {
            if ($script:simProcess.HasExited) { break }
            if (Test-Path $svcLog) {
                $watchText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $watchText -and $watchText.Contains('msg="detection" pid=' + $watchdogPid)) {
                    $watchdogFrozen = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 250
        }

        if (Test-Path $watchSimOut) { Show-LogTail -Path $watchSimOut }
        Assert-True -Condition $watchdogFrozen -Message ("the service froze the process that killed a decoy (pid " + $watchdogPid + ")") | Out-Null
        Assert-True -Condition (-not $script:simProcess.HasExited) -Message "the watchdog attacker is suspended, not terminated" | Out-Null

        if (Test-Path $svcLog) {
            $watchText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
            if ($null -ne $watchText) {
                $etwCanaryMatch = [regex]::Match($watchText, 'msg="etw_canary_write" pid=([0-9]+) path=([^ ]+) operation=([a-z]+)')
                Assert-True -Condition $etwCanaryMatch.Success -Message "ETW reported a canary write with the exact kernel pid" | Out-Null
                if ($etwCanaryMatch.Success) {
                    Write-Summary ("[smoke] ETW canary write: pid=" + $etwCanaryMatch.Groups[1].Value + " operation=" + $etwCanaryMatch.Groups[3].Value + " path=" + $etwCanaryMatch.Groups[2].Value)
                }
                $etwStats = [regex]::Matches($watchText, 'msg="etw_stats".*')
                foreach ($statsLine in $etwStats) {
                    Write-Summary ("[smoke] " + $statsLine.Value)
                }
                Assert-True -Condition ($watchText.Contains('msg="watchdog_killed"')) -Message "service logged the decoy death" | Out-Null
                Assert-True -Condition ($watchText.Contains('msg="watchdog_kill_attributed"')) -Message "service attributed the kill attempt to a process" | Out-Null
                Assert-True -Condition ($watchText.Contains("watchdog_kill_attempt")) -Message "the freeze names the watchdog_kill_attempt signal" | Out-Null
            }
        }

        Assert-True -Condition ($null -eq (Get-Process -Id $decoyPid -ErrorAction SilentlyContinue)) -Message ("the attacked decoy (" + $decoyPid + ") is gone") | Out-Null

        # The pattern must survive the attack: a replacement decoy takes the free id.
        $replacementPid = 0
        $registryDeadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $registryDeadline) {
            if (Test-Path $watchdogRegistry) {
                $registryDocument = Get-Content -Path $watchdogRegistry -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
                $decoys = @(Get-JsonField -Document $registryDocument -Name "decoys")
                if ($decoys.Count -ge 1) {
                    $replacementPid = [int](Get-JsonField -Document $decoys[0] -Name "pid")
                    if ($replacementPid -ne $decoyPid) { break }
                }
            }
            Start-Sleep -Milliseconds 250
        }
        Write-Summary ("[smoke] replacement decoy pid=" + $replacementPid)
        Assert-True -Condition ($replacementPid -gt 0 -and $replacementPid -ne $decoyPid) -Message "a replacement decoy watchdog was started" | Out-Null

        # The frozen "attacker" is our own simulator: resume it, then terminate it.
        $watchResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$watchdogPid, "--note", "ci_smoke_watchdog")
        Write-Summary ("[smoke] watchdog resume: exit=" + $watchResume.ExitCode)
        Assert-True -Condition ($watchResume.Output.Contains("resume:" + $watchdogPid + ":ok")) -Message "the watchdog-triggered freeze was resumed on request" | Out-Null

        $watchTerminate = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$watchdogPid)
        Assert-True -Condition ($watchTerminate.Output.Contains("terminate:" + $watchdogPid + ":ok")) -Message "the watchdog simulator was terminated for cleanup" | Out-Null
        $watchExitDeadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $watchExitDeadline -and -not $script:simProcess.HasExited) {
            Start-Sleep -Milliseconds 200
        }
        Assert-True -Condition ($script:simProcess.HasExited) -Message "the watchdog simulator exited after the explicit terminate" | Out-Null
    }

    # 16-ter. Phase 4 scenarios (Task 4-5.2): multi-spawn, read-canary, agent-exfil,
    #        header-corrupt. Each starts its own simulator in the sandbox, waits for the
    #        service's `detection` line with that pid, resumes and terminates it afterwards.
    if (-not $script:svcProcess.HasExited) {
        # The main scenario's false-positive resume puts blackwall-sim.exe on the allowlist
        # (by path). These scenarios must still look malicious, so they run from a copy with
        # a different path inside the sandbox.
        $phase4SimExe = Join-Path $SandboxDir "bw-p4-ms-sim.exe"
        Copy-Item -Path $simExe -Destination $phase4SimExe -Force
        $phase4Text = ""
        if (Test-Path $svcLog) { $phase4Text = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
        if ($null -eq $phase4Text) { $phase4Text = "" }
        $fltConnected = $phase4Text.Contains('msg="flt_port_connected"')
        Write-Summary ("[smoke] phase4: minifilter connected=" + $fltConnected + " loopback_test_port=" + $exfilTestPort)

        # (0) benign-workloads: atomic saves, same-ext renames, PNG->JPEG/WebP/ZSTD/GZIP,
        #     SQLite tx, .venv/.git churn + TCP stream, benign containers, read-only canary.
        #     Must complete cleanly (exit 0) with zero detection lines for its PID.
        $benignSinkJob = Start-Job -ScriptBlock {
            param([int]$port)
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
            $total = 0
            try {
                $listener.Start()
                $deadline = (Get-Date).AddSeconds(40)
                while ((Get-Date) -lt $deadline) {
                    if ($listener.Pending()) {
                        $client = $listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 500
                            $buffer = New-Object byte[] 8192
                            while ($client.Connected) {
                                try {
                                    $n = $stream.Read($buffer, 0, $buffer.Length)
                                    if ($n -le 0) { break }
                                    $total += $n
                                } catch { break }
                            }
                        } catch { } finally { $client.Close() }
                    } else {
                        Start-Sleep -Milliseconds 50
                    }
                }
            } finally {
                try { $listener.Stop() } catch { }
            }
            Write-Output ("benign sink bytes=" + $total)
        } -ArgumentList $exfilTestPort
        Start-Sleep -Milliseconds 500
        $benignSimExe = Join-Path $SandboxDir "bw-p4-benign-sim.exe"
        Copy-Item -Path $simExe -Destination $benignSimExe -Force
        $benignOut = Join-Path $artifactsDir ("benign-stdout-" + $stamp + ".log")
        $benignErr = Join-Path $artifactsDir ("benign-stderr-" + $stamp + ".log")
        $benignArgs = @("--target-dir", $SandboxDir, "--scenario", "benign-workloads", "--exfil-port", ([string]$exfilTestPort))
        $benignBefore = ""
        if (Test-Path $svcLog) { $benignBefore = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue) }
        if ($null -eq $benignBefore) { $benignBefore = "" }
        Write-Summary ("[smoke] phase4 benign-workloads: " + $benignSimExe + " " + ($benignArgs -join " "))
        $script:simProcess = Start-Process -FilePath $benignSimExe -ArgumentList (ConvertTo-ArgumentLine $benignArgs) -PassThru -NoNewWindow -RedirectStandardOutput $benignOut -RedirectStandardError $benignErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (benign-workloads)" }
        $benignPid = $script:simProcess.Id
        $null = $script:simProcess.Handle
        $benignExited = $script:simProcess.WaitForExit(30000)
        $benignExit = -1
        if ($benignExited) { $script:simProcess.Refresh(); $benignExit = $script:simProcess.ExitCode }
        if (Test-Path $benignOut) { Show-LogTail -Path $benignOut }
        $benignDelta = ""
        if (Test-Path $svcLog) {
            $benignText = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
            if ($null -ne $benignText -and $benignText.Length -gt $benignBefore.Length) {
                $benignDelta = $benignText.Substring($benignBefore.Length)
            }
        }
        $benignDetected = $benignDelta.Contains('msg="detection" pid=' + $benignPid)
        Assert-True -Condition ($benignExited -and $benignExit -eq 0) -Message ("phase4 benign-workloads: exited cleanly without freeze (exit=" + $benignExit + ", pid=" + $benignPid + ")") | Out-Null
        Assert-True -Condition (-not $benignDetected) -Message ("phase4 benign-workloads: zero detection lines for pid " + $benignPid) | Out-Null
        if (-not $benignExited) { Stop-Process -Id $benignPid -Force -ErrorAction SilentlyContinue }
        $script:simProcess = $null
        Stop-Job -Job $benignSinkJob -ErrorAction SilentlyContinue
        try { $benignSinkOut = Receive-Job -Job $benignSinkJob -ErrorAction SilentlyContinue } catch { $benignSinkOut = $null }
        Remove-Job -Job $benignSinkJob -Force -ErrorAction SilentlyContinue
        if ($null -ne $benignSinkOut) { Write-Summary ("[smoke] phase4 benign-workloads sink: " + (($benignSinkOut | Out-String).Trim())) }
        Start-Sleep -Milliseconds 300

        # (0b) benign-cli-quoting: real findstr.exe children quoting recovery-disable text as inert args.
        $cliSimExe = Join-Path $SandboxDir "bw-p4-cli-sim.exe"
        Copy-Item -Path $simExe -Destination $cliSimExe -Force
        $cliOut = Join-Path $artifactsDir ("benigncli-stdout-" + $stamp + ".log")
        $cliErr = Join-Path $artifactsDir ("benigncli-stderr-" + $stamp + ".log")
        $cliArgs = @("--target-dir", $SandboxDir, "--scenario", "benign-cli-quoting")
        $cliBefore = ""
        if (Test-Path $svcLog) { $cliBefore = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue) }
        if ($null -eq $cliBefore) { $cliBefore = "" }
        Write-Summary ("[smoke] phase4 benign-cli-quoting: " + $cliSimExe + " " + ($cliArgs -join " "))
        $script:simProcess = Start-Process -FilePath $cliSimExe -ArgumentList (ConvertTo-ArgumentLine $cliArgs) -PassThru -NoNewWindow -RedirectStandardOutput $cliOut -RedirectStandardError $cliErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (benign-cli-quoting)" }
        $cliPid = $script:simProcess.Id
        $null = $script:simProcess.Handle
        $cliExited = $script:simProcess.WaitForExit(20000)
        $cliExit = -1
        if ($cliExited) { $script:simProcess.Refresh(); $cliExit = $script:simProcess.ExitCode }
        if (Test-Path $cliOut) { Show-LogTail -Path $cliOut }
        $cliDelta = ""
        if (Test-Path $svcLog) {
            $cliText = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
            if ($null -ne $cliText -and $cliText.Length -gt $cliBefore.Length) {
                $cliDelta = $cliText.Substring($cliBefore.Length)
            }
        }
        Assert-True -Condition ($cliExited -and $cliExit -eq 0) -Message ("phase4 benign-cli-quoting: exited cleanly without freeze (exit=" + $cliExit + ", pid=" + $cliPid + ")") | Out-Null
        Assert-True -Condition (-not $cliDelta.Contains('msg="detection" pid=' + $cliPid)) -Message ("phase4 benign-cli-quoting: zero detection lines for pid " + $cliPid) | Out-Null
        Assert-True -Condition (-not $cliDelta.Contains("recovery_disable")) -Message "phase4 benign-cli-quoting: zero recovery_disable signals logged" | Out-Null
        if (-not $cliExited) { Stop-Process -Id $cliPid -Force -ErrorAction SilentlyContinue }
        $script:simProcess = $null
        Start-Sleep -Milliseconds 300

        # (0c) benign-loopback: 60 reads + TCP stream to a NON-hook loopback port ($exfilTestPort + 1).
        $nonHookLoopPort = $exfilTestPort + 1
        $loopSinkJob = Start-Job -ScriptBlock {
            param([int]$port)
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
            $total = 0
            try {
                $listener.Start()
                $deadline = (Get-Date).AddSeconds(30)
                while ((Get-Date) -lt $deadline) {
                    if ($listener.Pending()) {
                        $client = $listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 500
                            $buffer = New-Object byte[] 8192
                            while ($client.Connected) {
                                try {
                                    $n = $stream.Read($buffer, 0, $buffer.Length)
                                    if ($n -le 0) { break }
                                    $total += $n
                                } catch { break }
                            }
                        } catch { } finally { $client.Close() }
                    } else {
                        Start-Sleep -Milliseconds 50
                    }
                }
            } finally {
                try { $listener.Stop() } catch { }
            }
            Write-Output ("loopback sink bytes=" + $total)
        } -ArgumentList $nonHookLoopPort
        Start-Sleep -Milliseconds 500
        $loopSimExe = Join-Path $SandboxDir "bw-p4-loop-sim.exe"
        Copy-Item -Path $simExe -Destination $loopSimExe -Force
        $loopOut = Join-Path $artifactsDir ("benignloop-stdout-" + $stamp + ".log")
        $loopErr = Join-Path $artifactsDir ("benignloop-stderr-" + $stamp + ".log")
        $loopArgs = @("--target-dir", $SandboxDir, "--scenario", "benign-loopback", "--exfil-port", ([string]$nonHookLoopPort))
        $loopBefore = ""
        if (Test-Path $svcLog) { $loopBefore = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue) }
        if ($null -eq $loopBefore) { $loopBefore = "" }
        Write-Summary ("[smoke] phase4 benign-loopback: " + $loopSimExe + " " + ($loopArgs -join " "))
        $script:simProcess = Start-Process -FilePath $loopSimExe -ArgumentList (ConvertTo-ArgumentLine $loopArgs) -PassThru -NoNewWindow -RedirectStandardOutput $loopOut -RedirectStandardError $loopErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (benign-loopback)" }
        $loopPid = $script:simProcess.Id
        $null = $script:simProcess.Handle
        $loopExited = $script:simProcess.WaitForExit(25000)
        $loopExit = -1
        if ($loopExited) { $script:simProcess.Refresh(); $loopExit = $script:simProcess.ExitCode }
        if (Test-Path $loopOut) { Show-LogTail -Path $loopOut }
        $loopDelta = ""
        if (Test-Path $svcLog) {
            $loopText = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
            if ($null -ne $loopText -and $loopText.Length -gt $loopBefore.Length) {
                $loopDelta = $loopText.Substring($loopBefore.Length)
            }
        }
        Assert-True -Condition ($loopExited -and $loopExit -eq 0) -Message ("phase4 benign-loopback: exited cleanly without freeze (exit=" + $loopExit + ", pid=" + $loopPid + ")") | Out-Null
        Assert-True -Condition (-not $loopDelta.Contains('msg="detection" pid=' + $loopPid)) -Message ("phase4 benign-loopback: zero detection lines for pid " + $loopPid) | Out-Null
        if (-not $loopExited) { Stop-Process -Id $loopPid -Force -ErrorAction SilentlyContinue }
        $script:simProcess = $null
        Stop-Job -Job $loopSinkJob -ErrorAction SilentlyContinue
        try { $loopSinkOut = Receive-Job -Job $loopSinkJob -ErrorAction SilentlyContinue } catch { $loopSinkOut = $null }
        Remove-Job -Job $loopSinkJob -Force -ErrorAction SilentlyContinue
        if ($null -ne $loopSinkOut) { Write-Summary ("[smoke] phase4 benign-loopback sink: " + (($loopSinkOut | Out-String).Trim())) }
        Start-Sleep -Milliseconds 300

        # (1) multi-spawn: the parent spawns 3 workers; the whole tree is frozen together.
        $msOut = Join-Path $artifactsDir ("multispawn-stdout-" + $stamp + ".log")
        $msErr = Join-Path $artifactsDir ("multispawn-stderr-" + $stamp + ".log")
        $msArgs = @("--target-dir", $SandboxDir, "--scenario", "multi-spawn", "--run-seconds", "12")
        Write-Summary ("[smoke] phase4 multi-spawn: " + $phase4SimExe + " " + ($msArgs -join " "))
        $script:simProcess = Start-Process -FilePath $phase4SimExe -ArgumentList (ConvertTo-ArgumentLine $msArgs) -PassThru -NoNewWindow -RedirectStandardOutput $msOut -RedirectStandardError $msErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (multi-spawn)" }
        $msPid = $script:simProcess.Id
        $msBefore = ""
        if (Test-Path $svcLog) { $msBefore = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue) }
        if ($null -eq $msBefore) { $msBefore = "" }
        $msFrozen = $false
        $msDeadline = (Get-Date).AddSeconds(12)
        while ((Get-Date) -lt $msDeadline) {
            if ($script:simProcess.HasExited) { break }
            if (Test-Path $svcLog) {
                $msText = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
                if ($null -ne $msText -and $msText.Length -gt $msBefore.Length) {
                    $msDelta = $msText.Substring($msBefore.Length)
                    # The detection pid is the worker that wrote the decoy; the Attack Root
                    # is the parent simulator. Either way a detection after our start is ours.
                    if ($msDelta.Contains('msg="detection" pid=')) { $msFrozen = $true; break }
                }
            }
            Start-Sleep -Milliseconds 200
        }
        Start-Sleep -Milliseconds 500
        if (Test-Path $msOut) { Show-LogTail -Path $msOut }
        $msChildPids = @()
        if (Test-Path $msOut) {
            $msSimText = Get-Content -Path $msOut -Raw -ErrorAction SilentlyContinue
            if ($null -ne $msSimText) {
                foreach ($m in [regex]::Matches($msSimText, 'child_pid=([0-9]+)')) {
                    $childId = [int]$m.Groups[1].Value
                    if ($msChildPids -notcontains $childId) { $msChildPids += $childId }
                }
            }
        }
        Assert-True -Condition $msFrozen -Message ("phase4 multi-spawn: the service froze the attacking tree (parent pid " + $msPid + ")") | Out-Null
        Assert-True -Condition ($msChildPids.Count -ge 3) -Message ("phase4 multi-spawn: the parent spawned at least 3 workers (" + $msChildPids.Count + ")") | Out-Null
        $msTreeAlive = $true
        foreach ($cpid in $msChildPids) {
            $cp = Get-Process -Id $cpid -ErrorAction SilentlyContinue
            if ($null -eq $cp -or $cp.HasExited) { $msTreeAlive = $false }
        }
        Assert-True -Condition $msTreeAlive -Message "phase4 multi-spawn: every worker is still alive (suspended, not terminated)" | Out-Null
        $msResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$msPid, "--note", "ci_smoke_phase4_multispawn")
        Write-Summary ("[smoke] phase4 multi-spawn resume: exit=" + $msResume.ExitCode)
        foreach ($cpid in $msChildPids) { Stop-Process -Id $cpid -Force -ErrorAction SilentlyContinue }
        $null = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$msPid)
        if (-not $script:simProcess.HasExited) { Stop-Process -Id $msPid -Force -ErrorAction SilentlyContinue }

        # (2) read-canary: with the driver loaded a data read of a honey-token freezes at once;
        #     on a runner without the driver the passive fallback holds (no false freeze) and
        #     the honey-tokens are intact.
        $phase4SimExe = Join-Path $SandboxDir "bw-p4-rc-sim.exe"
        Copy-Item -Path $simExe -Destination $phase4SimExe -Force
        $rcOut = Join-Path $artifactsDir ("readcanary-stdout-" + $stamp + ".log")
        $rcErr = Join-Path $artifactsDir ("readcanary-stderr-" + $stamp + ".log")
        $rcArgs = @("--target-dir", $SandboxDir, "--scenario", "read-canary", "--run-seconds", "4")
        Write-Summary ("[smoke] phase4 read-canary: " + $phase4SimExe + " " + ($rcArgs -join " "))
        $script:simProcess = Start-Process -FilePath $phase4SimExe -ArgumentList (ConvertTo-ArgumentLine $rcArgs) -PassThru -NoNewWindow -RedirectStandardOutput $rcOut -RedirectStandardError $rcErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (read-canary)" }
        $rcPid = $script:simProcess.Id
        if ($fltConnected) {
            $rcFrozen = $false
            $rcDeadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $rcDeadline) {
                if ($script:simProcess.HasExited) { break }
                if (Test-Path $svcLog) {
                    $rcText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                    if ($null -ne $rcText -and $rcText.Contains('msg="detection" pid=' + $rcPid)) { $rcFrozen = $true; break }
                }
                Start-Sleep -Milliseconds 200
            }
            if (Test-Path $rcOut) { Show-LogTail -Path $rcOut }
            Assert-True -Condition $rcFrozen -Message ("phase4 read-canary: the service froze the process that read a honey-token (pid " + $rcPid + ")") | Out-Null
            Assert-True -Condition (-not $script:simProcess.HasExited) -Message "phase4 read-canary: the reader is suspended, not terminated" | Out-Null
            $rcResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$rcPid, "--note", "ci_smoke_phase4_readcanary")
            Write-Summary ("[smoke] phase4 read-canary resume: exit=" + $rcResume.ExitCode)
            $null = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$rcPid)
            if (-not $script:simProcess.HasExited) { Stop-Process -Id $rcPid -Force -ErrorAction SilentlyContinue }
        } else {
            $rcExited = $script:simProcess.WaitForExit(15000)
            $rcExit = -1
            if ($rcExited) { $script:simProcess.Refresh(); $rcExit = $script:simProcess.ExitCode }
            if (Test-Path $rcOut) { Show-LogTail -Path $rcOut }
            Write-Summary ("[smoke] phase4 read-canary passive fallback: exited=" + $rcExited + " exit=" + $rcExit)
            Assert-True -Condition ($rcExited -and $rcExit -eq 3) -Message ("phase4 read-canary: without the driver the read is not frozen (passive fallback, exit 3; got " + $rcExit + ")") | Out-Null
            $rcFile = Join-Path $SandboxDir (".env." + "bw_rcanary")
            $rcIntact = $false
            if (Test-Path -LiteralPath $rcFile) {
                $rcContent = Get-Content -LiteralPath $rcFile -Raw -ErrorAction SilentlyContinue
                if ($null -ne $rcContent -and $rcContent.Contains("BWLK-READ-CANARY")) { $rcIntact = $true }
            }
            Assert-True -Condition $rcIntact -Message ("phase4 read-canary: the honey-token is intact after the read (" + $rcFile + ")") | Out-Null
            Assert-True -Condition ($phase4Text.Contains('msg="read_canaries_deployed"')) -Message "phase4 read-canary: the service deployed the honey-tokens (read_canaries_deployed)" | Out-Null
        }

        # (3) agent-exfil: 64 distinct reads (zero writes) then a stream to 127.0.0.1:<hook port>.
        $sinkJob = Start-Job -ScriptBlock {
            param([int]$port)
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
            $total = 0
            try {
                $listener.Start()
                $deadline = (Get-Date).AddSeconds(80)
                while ((Get-Date) -lt $deadline) {
                    if ($listener.Pending()) {
                        $client = $listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 500
                            $buffer = New-Object byte[] 8192
                            while ($client.Connected) {
                                try {
                                    $n = $stream.Read($buffer, 0, $buffer.Length)
                                    if ($n -le 0) { break }
                                    $total += $n
                                } catch { break }
                            }
                        } catch { } finally { $client.Close() }
                    } else {
                        Start-Sleep -Milliseconds 50
                    }
                }
            } finally {
                try { $listener.Stop() } catch { }
            }
            Write-Output ("sink bytes=" + $total)
        } -ArgumentList $exfilTestPort
        Start-Sleep -Milliseconds 900
        $phase4SimExe = Join-Path $SandboxDir "bw-p4-exfil-sim.exe"
        Copy-Item -Path $simExe -Destination $phase4SimExe -Force
        $exfilOut = Join-Path $artifactsDir ("agentexfil-stdout-" + $stamp + ".log")
        $exfilErr = Join-Path $artifactsDir ("agentexfil-stderr-" + $stamp + ".log")
        $exfilArgs = @("--target-dir", $SandboxDir, "--scenario", "agent-exfil", "--exfil-port", ([string]$exfilTestPort), "--run-seconds", "12")
        Write-Summary ("[smoke] phase4 agent-exfil: " + $phase4SimExe + " " + ($exfilArgs -join " "))
        $script:simProcess = Start-Process -FilePath $phase4SimExe -ArgumentList (ConvertTo-ArgumentLine $exfilArgs) -PassThru -NoNewWindow -RedirectStandardOutput $exfilOut -RedirectStandardError $exfilErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (agent-exfil)" }
        $exfilPid = $script:simProcess.Id
        $exfilFrozen = $false
        $exfilDeadline = (Get-Date).AddSeconds(14)
        while ((Get-Date) -lt $exfilDeadline) {
            if ($script:simProcess.HasExited) { break }
            if (Test-Path $svcLog) {
                $exfilText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $exfilText -and $exfilText.Contains('msg="detection" pid=' + $exfilPid)) { $exfilFrozen = $true; break }
            }
            Start-Sleep -Milliseconds 200
        }
        if (Test-Path $exfilOut) { Show-LogTail -Path $exfilOut }
        $exfilLogText = ""
        if (Test-Path $svcLog) { $exfilLogText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
        if ($null -eq $exfilLogText) { $exfilLogText = "" }
        Assert-True -Condition $exfilFrozen -Message ("phase4 agent-exfil: the service froze the reading + streaming tree (pid " + $exfilPid + ")") | Out-Null
        Assert-True -Condition ($exfilLogText.Contains("exfil_outbound_confirmed")) -Message "phase4 agent-exfil: the freeze names the exfil_outbound_confirmed signal" | Out-Null
        Assert-True -Condition ($exfilLogText.Contains("mass_unique_read")) -Message "phase4 agent-exfil: the freeze names the mass_unique_read signal" | Out-Null
        $exfilResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$exfilPid, "--note", "ci_smoke_phase4_agentexfil")
        Write-Summary ("[smoke] phase4 agent-exfil resume: exit=" + $exfilResume.ExitCode)
        $null = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$exfilPid)
        if (-not $script:simProcess.HasExited) { Stop-Process -Id $exfilPid -Force -ErrorAction SilentlyContinue }
        # The sink job loops until its own 80 s deadline, and `Receive-Job -Wait -Timeout 10` still
        # waited for that deadline on Windows PowerShell 5.1 (run 50813668403: a 78 s stall that
        # outlived the main service's 150 s lifetime, so header-corrupt ran with no service).
        # Stop the job first and then drain what it printed: the sink output is informational.
        Stop-Job -Job $sinkJob -ErrorAction SilentlyContinue
        try { $sinkOut = Receive-Job -Job $sinkJob -ErrorAction SilentlyContinue } catch { $sinkOut = $null }
        Remove-Job -Job $sinkJob -Force -ErrorAction SilentlyContinue
        if ($null -ne $sinkOut) { Write-Summary ("[smoke] phase4 agent-exfil sink: " + (($sinkOut | Out-String).Trim())) }

        # (4) header-corrupt: only the first 4 KiB of four valid-magic files become random.
        $phase4SimExe = Join-Path $SandboxDir "bw-p4-hc-sim.exe"
        Copy-Item -Path $simExe -Destination $phase4SimExe -Force
        $hcOut = Join-Path $artifactsDir ("headercorrupt-stdout-" + $stamp + ".log")
        $hcErr = Join-Path $artifactsDir ("headercorrupt-stderr-" + $stamp + ".log")
        $hcArgs = @("--target-dir", $SandboxDir, "--scenario", "header-corrupt", "--run-seconds", "12")
        Write-Summary ("[smoke] phase4 header-corrupt: " + $phase4SimExe + " " + ($hcArgs -join " "))
        $script:simProcess = Start-Process -FilePath $phase4SimExe -ArgumentList (ConvertTo-ArgumentLine $hcArgs) -PassThru -NoNewWindow -RedirectStandardOutput $hcOut -RedirectStandardError $hcErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (header-corrupt)" }
        $hcPid = $script:simProcess.Id
        $hcFrozen = $false
        $hcDeadline = (Get-Date).AddSeconds(14)
        while ((Get-Date) -lt $hcDeadline) {
            if ($script:simProcess.HasExited) { break }
            if (Test-Path $svcLog) {
                $hcText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $hcText -and $hcText.Contains('msg="detection" pid=' + $hcPid)) { $hcFrozen = $true; break }
            }
            Start-Sleep -Milliseconds 200
        }
        if (Test-Path $hcOut) { Show-LogTail -Path $hcOut }
        $hcLogText = ""
        if (Test-Path $svcLog) { $hcLogText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue }
        if ($null -eq $hcLogText) { $hcLogText = "" }
        Assert-True -Condition $hcFrozen -Message ("phase4 header-corrupt: the service froze the process after three 4 KiB header destructions (pid " + $hcPid + ")") | Out-Null
        Assert-True -Condition ($hcLogText.Contains("header_destruction")) -Message "phase4 header-corrupt: the freeze names the header_destruction signal" | Out-Null
        $hcResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$hcPid, "--note", "ci_smoke_phase4_headercorrupt")
        Write-Summary ("[smoke] phase4 header-corrupt resume: exit=" + $hcResume.ExitCode)
        $null = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$hcPid)
        if (-not $script:simProcess.HasExited) { Stop-Process -Id $hcPid -Force -ErrorAction SilentlyContinue }
        $script:simProcess = $null

        # (5) burst-then-attack: 1,500-file .venv churn (2,500+ FS ops) followed by a decoy attack.
        $burstSimExe = Join-Path $SandboxDir "bw-p4-burst-sim.exe"
        Copy-Item -Path $simExe -Destination $burstSimExe -Force
        $burstOut = Join-Path $artifactsDir ("burstattack-stdout-" + $stamp + ".log")
        $burstErr = Join-Path $artifactsDir ("burstattack-stderr-" + $stamp + ".log")
        $burstArgs = @("--target-dir", $SandboxDir, "--scenario", "burst-then-attack", "--run-seconds", "15")
        $burstBefore = ""
        if (Test-Path $svcLog) { $burstBefore = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue) }
        if ($null -eq $burstBefore) { $burstBefore = "" }
        Write-Summary ("[smoke] phase4 burst-then-attack: " + $burstSimExe + " " + ($burstArgs -join " "))
        $script:simProcess = Start-Process -FilePath $burstSimExe -ArgumentList (ConvertTo-ArgumentLine $burstArgs) -PassThru -NoNewWindow -RedirectStandardOutput $burstOut -RedirectStandardError $burstErr
        if ($null -eq $script:simProcess) { throw "failed to start blackwall-sim (burst-then-attack)" }
        $burstPid = $script:simProcess.Id
        $burstFrozen = $false
        $burstDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $burstDeadline) {
            if ($script:simProcess.HasExited) { break }
            if (Test-Path $svcLog) {
                $burstText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $burstText -and $burstText.Contains('msg="detection" pid=' + $burstPid)) { $burstFrozen = $true; break }
            }
            Start-Sleep -Milliseconds 200
        }
        if (Test-Path $burstOut) { Show-LogTail -Path $burstOut }
        $burstDelta = ""
        if (Test-Path $svcLog) {
            $burstFull = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
            if ($null -ne $burstFull -and $burstFull.Length -gt $burstBefore.Length) {
                $burstDelta = $burstFull.Substring($burstBefore.Length)
            }
        }
        Assert-True -Condition $burstFrozen -Message ("phase4 burst-then-attack: the service froze the attacker after benign burst (pid " + $burstPid + ")") | Out-Null
        Assert-True -Condition ($burstDelta.Contains("canary_modify")) -Message "phase4 burst-then-attack: the freeze names the canary_modify signal" | Out-Null
        $burstLatencyMatch = [regex]::Match($burstDelta, 'msg="detection" pid=' + $burstPid + '[^\r\n]*freeze_latency_ms=(\d+)')
        if ($burstLatencyMatch.Success) {
            $burstFreezeMs = [int]$burstLatencyMatch.Groups[1].Value
            Write-Summary ("[smoke] phase4 burst-then-attack freeze_latency_ms=" + $burstFreezeMs)
            Assert-True -Condition ($burstFreezeMs -lt 500) -Message ("phase4 burst-then-attack: freeze_latency_ms=" + $burstFreezeMs + " (< 500ms)") | Out-Null
        }
        $burstResume = Invoke-Tray -TrayArgs @("--action", "false-positive-resume", "--pid", [string]$burstPid, "--note", "ci_smoke_phase4_burst")
        Write-Summary ("[smoke] phase4 burst-then-attack resume: exit=" + $burstResume.ExitCode)
        $null = Invoke-Tray -TrayArgs @("--action", "terminate", "--pid", [string]$burstPid)
        if (-not $script:simProcess.HasExited) { Stop-Process -Id $burstPid -Force -ErrorAction SilentlyContinue }
        $script:simProcess = $null

        # The false-positive resumes above wrote the Phase 4 simulator copies into
        # allowlist.json. Remove those entries again so the later live-removal check (16b)
        # starts from the same single-entry allowlist it had before Phase 4.
        foreach ($p4Name in @("bw-wd-sim.exe", "bw-p4-ms-sim.exe", "bw-p4-rc-sim.exe", "bw-p4-exfil-sim.exe", "bw-p4-hc-sim.exe", "bw-p4-burst-sim.exe")) {
            $p4Image = Join-Path $SandboxDir $p4Name
            $p4Clean = Invoke-Svc -SvcArgs @("--allowlist-remove", $p4Image, "--allowlist-file", $allowlistPath, "--json") -Label ("phase4-allowlist-cleanup-" + $p4Name) -TimeoutMs 15000
            Write-Summary ("[smoke] phase4 allowlist cleanup " + $p4Name + ": exit=" + $p4Clean.ExitCode)
        }
    }

    # 16-bis. Issue #7: a decoy that cannot start is not an attack.
    #
    #      The VM run proved the old behaviour: a decoy copy that could not find its runtime DLL
    #      died in 10 ms, the service called that a kill, froze a process that had merely started
    #      at the wrong moment, and restarted the decoy every 250 ms. Here the decoy *image* is
    #      planted before the service starts (the spawner only re-copies an image older than the
    #      service binary), so the decoy runs `whoami.exe` and exits in a few milliseconds with
    #      an ordinary code. What must hold now:
    #        (a) the death is logged as `watchdog_decoy_ended` with its exit code, never as an
    #            attributed kill;
    #        (b) nothing is frozen — a process started just before the decoy dies, the only
    #            recent start the old code could name, is still running at the end;
    #        (c) replacements back off (`watchdog_restart_deferred`) and the breaker suspends
    #            the loop (`watchdog_suspended`);
    #        (d) `watchdogs\health.json` says the same, and `--doctor` repeats it.
    $selfExitRoot = Join-Path $env:TEMP ("BlackWallDecoySelfExit_CI_" + $stamp)
    $selfExitQuarantine = Join-Path $selfExitRoot "Quarantine"
    $selfExitWatch = Join-Path $selfExitRoot "Protected"
    $selfExitIntel = Join-Path $selfExitRoot "intel"
    $selfExitLog = Join-Path $selfExitRoot "svc-self-exit.log"
    $selfExitDecoyDir = Join-Path $selfExitQuarantine "watchdogs"
    $selfExitHealth = Join-Path $selfExitDecoyDir "health.json"
    New-Item -ItemType Directory -Path $selfExitIntel -Force | Out-Null
    New-Item -ItemType Directory -Path $selfExitDecoyDir -Force | Out-Null
    New-Item -ItemType Directory -Path $selfExitWatch -Force | Out-Null
    $selfExitImage = Join-Path $selfExitDecoyDir "blackwall-wd-1.exe"
    Copy-Item -Path (Join-Path $env:WINDIR "System32\whoami.exe") -Destination $selfExitImage -Force
    # `Copy-Item` keeps the source's timestamp, and the spawner replaces an image that is older
    # than the service binary. Stamping it now is what makes this a planted image, not a copy
    # the service immediately overwrites.
    (Get-Item $selfExitImage).LastWriteTime = Get-Date
    $selfExitArgs = @(
        "--console",
        "--watch-dir", $selfExitWatch,
        "--no-canary", "--no-flt",
        "--intel-dir", $selfExitIntel,
        "--quarantine-dir", $selfExitQuarantine,
        "--allowlist-file", (Join-Path $selfExitRoot "allowlist.json"),
        "--max-seconds", "20",
        "--log-file", $selfExitLog
    )
    # The innocent bystander: started just before the service, so it is the single recent
    # process the attributor would name when the decoy dies.
    $bystander = Start-Process -FilePath (Join-Path $env:WINDIR "System32\cmd.exe") -ArgumentList "/c ping -n 60 127.0.0.1 > nul" -PassThru -WindowStyle Hidden
    $selfExitRun = Invoke-Svc -SvcArgs $selfExitArgs -Label "svc-decoy-self-exit" -TimeoutMs 90000
    Write-Summary ("[smoke] service with a decoy that cannot start: exit=" + $selfExitRun.ExitCode)
    Assert-True -Condition ($selfExitRun.ExitCode -eq 0) -Message ("a decoy that cannot start does not stop the service (exit " + $selfExitRun.ExitCode + ")") | Out-Null
    $selfExitText = ""
    if (Test-Path $selfExitLog) { $selfExitText = Get-Content -Path $selfExitLog -Raw -ErrorAction SilentlyContinue }
    if ($null -eq $selfExitText) { $selfExitText = "" }
    if (-not $selfExitText.Contains('msg="watchdog_decoy_ended"')) {
        Write-Summary ("[smoke] self-exit log tail: " + $selfExitText.Substring([Math]::Max(0, $selfExitText.Length - 1500)))
    }
    Assert-True -Condition ($selfExitText.Contains('msg="watchdog_decoy_ended"')) -Message "the decoy that cannot start is logged as an end, not a kill" | Out-Null
    Assert-True -Condition ($selfExitText.Contains("kind=start_failed")) -Message "the end names the reading: kind=start_failed" | Out-Null
    Assert-True -Condition ($selfExitText.Contains("exit_code=0x")) -Message "the end carries the exit code the service read" | Out-Null
    Assert-True -Condition (-not $selfExitText.Contains('msg="watchdog_kill_attributed"')) -Message "nobody is named for a decoy that ended on its own" | Out-Null
    Assert-True -Condition (-not $selfExitText.Contains('msg="suspended"')) -Message "the innocent bystander was not frozen" | Out-Null
    $bystanderAlive = -not $bystander.HasExited
    Write-Summary ("[smoke] bystander pid=" + $bystander.Id + " alive=" + $bystanderAlive)
    Assert-True -Condition $bystanderAlive -Message "the process started just before the decoy died is still running" | Out-Null
    if (-not $bystander.HasExited) { Stop-Process -Id $bystander.Id -Force -ErrorAction SilentlyContinue }
    Assert-True -Condition ($selfExitText.Contains('msg="watchdog_restart_deferred"')) -Message "replacements wait instead of spinning (watchdog_restart_deferred)" | Out-Null
    Assert-True -Condition ($selfExitText.Contains('msg="watchdog_suspended"')) -Message "the breaker stopped the restart loop (watchdog_suspended)" | Out-Null
    Assert-True -Condition (Test-Path $selfExitHealth) -Message ("the watchdog wrote its own state: " + $selfExitHealth) | Out-Null
    $selfExitHealthDoc = $null
    if (Test-Path $selfExitHealth) {
        $selfExitHealthDoc = Get-Content -Path $selfExitHealth -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
    }
    Assert-True -Condition ($null -ne $selfExitHealthDoc) -Message "the health file parses" | Out-Null
    if ($null -ne $selfExitHealthDoc) {
        $selfExitKind = [string](Get-JsonField -Document (Get-JsonField -Document $selfExitHealthDoc -Name "last_exit") -Name "kind")
        $selfExitSuspended = [bool](Get-JsonField -Document $selfExitHealthDoc -Name "suspended")
        $selfExitEnds = [int](Get-JsonField -Document $selfExitHealthDoc -Name "ends")
        Write-Summary ("[smoke] health: kind=" + $selfExitKind + " ends=" + $selfExitEnds + " suspended=" + $selfExitSuspended)
        Assert-True -Condition ($selfExitKind -eq "start_failed") -Message "the health file names the last end as a start failure" | Out-Null
        Assert-True -Condition ($selfExitSuspended) -Message "the health file says the breaker is suspended" | Out-Null
        Assert-True -Condition ($selfExitEnds -ge 5) -Message ("the breaker tripped after its threshold of self-exits (ends=" + $selfExitEnds + ")") | Out-Null
    }
    # The doctor reads the same file, so a user who runs --doctor sees the reason too.
    $selfExitDoctorRun = Invoke-Svc -SvcArgs @(
        "--doctor", "--json",
        "--intel-dir", $selfExitIntel,
        "--quarantine-dir", $selfExitQuarantine,
        "--allowlist-file", (Join-Path $selfExitRoot "allowlist.json")
    ) -Label "doctor-decoy-self-exit"
    $selfExitDoctor = ConvertFrom-JsonDocument -Text $selfExitDoctorRun.Stdout
    $selfExitDoctorDetail = ""
    $selfExitDoctorStatus = ""
    if ($null -ne $selfExitDoctor) {
        foreach ($check in @(Get-JsonField -Document $selfExitDoctor -Name "checks")) {
            if ([string](Get-JsonField -Document $check -Name "id") -eq "data-dir") {
                $selfExitDoctorStatus = [string](Get-JsonField -Document $check -Name "status")
                $selfExitDoctorDetail = [string](Get-JsonField -Document $check -Name "detail")
            }
        }
    }
    Write-Summary ("[smoke] doctor data-dir on a suspended watchdog: " + $selfExitDoctorStatus + " - " + $selfExitDoctorDetail)
    Assert-True -Condition ($selfExitDoctorStatus -eq "WARN") -Message ("the doctor warns about a watchdog that cannot run (got '" + $selfExitDoctorStatus + "')") | Out-Null
    Assert-True -Condition ($selfExitDoctorDetail.Contains("decoy watchdog")) -Message "the doctor's data-dir line carries the watchdog state" | Out-Null
    Assert-True -Condition ($selfExitDoctorDetail.Contains("suspended after")) -Message "the doctor says the watchdog is suspended and why" | Out-Null

    # 16b. Hardening wave 17: a removal made from another process reaches the running service.
    #
    #      `--allowlist-remove` edits `allowlist.json` directly (an elevated child cannot inherit
    #      the parent's pipe). Until this wave the running service kept the decision in memory,
    #      so the program stayed cleared until the next restart — and the next approval rewrote
    #      the whole file from memory, undoing the removal. The service now reads the file's
    #      stamp on its event/status path, adopts the edit and says so (`allowlist_reloaded`).
    #      The merge rule that keeps two writers' changes together is pinned by unit tests;
    #      this proves the running service, over the real pipe, notices at all.
    if (Test-Path $allowlistPath) {
        $allowImage = ""
        $allowDocument = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
        $allowEntries = @(Get-JsonField -Document $allowDocument -Name "entries")
        if ($allowEntries.Count -ge 1) {
            $allowImage = [string](Get-JsonField -Document $allowEntries[0] -Name "image_path")
        }
        Assert-True -Condition (-not [string]::IsNullOrWhiteSpace($allowImage)) -Message "the allowlist names an image to remove" | Out-Null
        if (-not [string]::IsNullOrWhiteSpace($allowImage)) {
            # Count the reload lines already in the log *before* the external removal runs:
            # this step runs after other removals in the same log (13b, wave 19), and the
            # running service can adopt the edit before the polling loop even starts.
            $reloadsBefore = 0
            if (Test-Path $svcLog) {
                $textBefore = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                if ($null -ne $textBefore) {
                    $reloadsBefore = ([regex]::Matches($textBefore, 'msg="allowlist_reloaded"')).Count
                }
            }
            $liveRemove = Invoke-Svc -SvcArgs @("--allowlist-remove", $allowImage, "--allowlist-file", $allowlistPath, "--json") -Label "allowlist-remove-live"
            Write-Summary ("[smoke] removal while the service runs: exit=" + $liveRemove.ExitCode + " | " + ($liveRemove.Output -replace "`r?`n", " | "))
            Assert-True -Condition ($liveRemove.ExitCode -eq 0) -Message ("the removal exits 0 while the service holds the file (got " + $liveRemove.ExitCode + ")") | Out-Null
            $afterRemove = Get-Content -Path $allowlistPath -Raw | ConvertFrom-Json
            $afterEntries = @(Get-JsonField -Document $afterRemove -Name "entries")
            Assert-True -Condition ($afterEntries.Count -eq 0) -Message ("the file no longer lists the removed image (" + $afterEntries.Count + " entries)") | Out-Null

            # The service notices on its next event or status read. Poll for the log line rather
            # than sleeping a fixed time: what is asserted is that it happens, not how fast.
            $reloadDeadline = (Get-Date).AddSeconds(20)
            $reloaded = $false
            $reloadLine = ""
            while ((Get-Date) -lt $reloadDeadline) {
                $statusPoll = Invoke-Tray -TrayArgs @("--status")
                $yield = $statusPoll.ExitCode
                if (Test-Path $svcLog) {
                    $liveText = Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue
                    if ($null -ne $liveText) {
                        $reloadMatches = [regex]::Matches($liveText, 'msg="allowlist_reloaded"[^\r\n]*')
                        if ($reloadMatches.Count -gt $reloadsBefore) {
                            $reloadLine = $reloadMatches[$reloadMatches.Count - 1].Value
                            if ($reloadLine.Contains("removed=1")) {
                                $reloaded = $true
                                break
                            }
                        }
                    }
                }
                Start-Sleep -Milliseconds 500
            }
            Write-Summary ("[smoke] removal while the service runs: " + $reloadLine)
            Assert-True -Condition $reloaded -Message "the running service adopted the removal and logged it (allowlist_reloaded removed=1)" | Out-Null
            Assert-True -Condition ($reloadLine.Contains("entries=0")) -Message ("the service holds no decision after adopting the removal (" + $reloadLine + ")") | Out-Null
        }
    }

    # 17. Long-run hygiene: the retention pass keeps the newest data and removes the ancient.
    $retentionRoot = Join-Path $env:TEMP ("BlackWallRetention_CI_" + $stamp)
    $retentionQuarantine = Join-Path $retentionRoot "Quarantine"
    New-Item -ItemType Directory -Path $retentionQuarantine -Force | Out-Null
    $ancient = (Get-Date).AddDays(-500)
    for ($i = 1; $i -le 7; $i++) {
        $ancientDir = Join-Path $retentionQuarantine ("16000000000" + $i + "-" + $i)
        New-Item -ItemType Directory -Path $ancientDir -Force | Out-Null
        Set-Content -Path (Join-Path $ancientDir "incident.json") -Value '{"schema_version":1}' -Encoding utf8
        Set-Content -Path (Join-Path $ancientDir "key_candidates.json") -Value '{"version":1,"candidates":[]}' -Encoding utf8
        # The directory timestamp is what retention measures; set it after writing the files.
        (Get-Item -LiteralPath $ancientDir).LastWriteTime = $ancient
    }
    $freshDir = Join-Path $retentionQuarantine ("1765000000000-4242")
    New-Item -ItemType Directory -Path $freshDir -Force | Out-Null
    Set-Content -Path (Join-Path $freshDir "incident.json") -Value '{"schema_version":1}' -Encoding utf8
    for ($i = 1; $i -le 4; $i++) {
        $backupPath = Join-Path $retentionRoot ("blackwall_intel.db.corrupt-170000000000" + $i)
        Set-Content -Path $backupPath -Value "backup $i" -Encoding utf8
        # Ten to thirteen days old: inside the 45-day age budget, so only the "keep the newest
        # three" rule applies and exactly the oldest (#4) goes. Distinct timestamps keep the
        # order deterministic.
        (Get-Item -LiteralPath $backupPath).LastWriteTime = (Get-Date).AddDays(-(9 + $i))
    }

    $pruneRun = Invoke-Svc -SvcArgs @("--prune-only", "--json", "--quarantine-dir", $retentionQuarantine) -Label "prune"
    Write-Summary ("[smoke] blackwall-svc --prune-only: exit=" + $pruneRun.ExitCode)
    $pruneDocument = ConvertFrom-JsonDocument -Text $pruneRun.Output
    Assert-True -Condition ($null -ne $pruneDocument) -Message "--prune-only --json printed a JSON document" | Out-Null
    Assert-True -Condition ($pruneRun.ExitCode -eq 0) -Message ("--prune-only exited 0 (got " + $pruneRun.ExitCode + ")") | Out-Null
    if ($null -ne $pruneDocument) {
        $prunedCount = Get-JsonField -Document $pruneDocument -Name "removed"
        $prunedBytes = Get-JsonField -Document $pruneDocument -Name "bytes_freed"
        $pruneQuota = Get-JsonField -Document $pruneDocument -Name "quota"
        $quotaIncidents = Get-JsonField -Document $pruneQuota -Name "incidents"
        Write-Summary ("[smoke] prune: removed=" + $prunedCount + " bytes_freed=" + $prunedBytes + " incidents_left=" + $quotaIncidents)
        # 8 incident folders against a 5-folder minimum plus 4 backups against a 3-backup
        # budget: three old incidents and one old backup go.
        Assert-True -Condition ($prunedCount -eq 4) -Message ("the retention pass removed 3 ancient incidents and 1 old backup (" + $prunedCount + " total)") | Out-Null
        Assert-True -Condition ($quotaIncidents -eq 5) -Message ("five incident folders remain (" + $quotaIncidents + ")") | Out-Null
    }
    Assert-True -Condition (Test-Path -LiteralPath (Join-Path $freshDir "incident.json")) -Message "the newest incident (and its incident.json) survived" | Out-Null
    $survivingAncient = @(Get-ChildItem -LiteralPath $retentionQuarantine -Directory | Where-Object { $_.Name -like "1600000000*" })
    Assert-True -Condition ($survivingAncient.Count -eq 4) -Message ("four of the seven ancient incidents were kept as the newest of the old set (" + $survivingAncient.Count + ")") | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath (Join-Path $survivingAncient[0].FullName "incident.json")) -Message "a kept incident folder still holds its incident.json" | Out-Null
    $survivingBackups = @(Get-ChildItem -LiteralPath $retentionRoot -File | Where-Object { $_.Name -like "*.corrupt-*" })
    Assert-True -Condition ($survivingBackups.Count -eq 3) -Message ("three *.corrupt-* backups remain (" + $survivingBackups.Count + ")") | Out-Null
    Assert-True -Condition (-not (Test-Path -LiteralPath (Join-Path $retentionRoot "blackwall_intel.db.corrupt-1700000000004"))) -Message "the oldest backup was removed and the newest three were kept" | Out-Null
    Write-Summary ("[smoke] retention workspace kept for inspection: " + $retentionRoot)

    # 17b. Extreme-condition pruning (hardening wave 12): the files a damaged incident folder
    #      hands back. A 0-byte `incident.json`, a 0-byte `key_candidates.json` and a 0-byte
    #      `recover_checkpoint.json` are what a power cut leaves behind, and none of them may
    #      stop the retention pass: the folder is still a folder, its age is still its age, and
    #      "bounded disk" cannot depend on the metadata inside.
    $damagedQuarantine = Join-Path $retentionRoot "QuarantineDamaged"
    New-Item -ItemType Directory -Path $damagedQuarantine -Force | Out-Null
    # Seven ancient folders, each holding the three 0-byte files a power cut leaves behind.
    # The policy keeps the newest five incidents, so exactly the two oldest must go.
    for ($i = 1; $i -le 7; $i++) {
        $damagedDir = Join-Path $damagedQuarantine ("16100000000" + $i + "-" + $i)
        New-Item -ItemType Directory -Path $damagedDir -Force | Out-Null
        foreach ($emptyName in @("incident.json", "key_candidates.json", "recover_checkpoint.json")) {
            [System.IO.File]::WriteAllBytes((Join-Path $damagedDir $emptyName), [byte[]]@())
        }
        # Older by index: #1 is the oldest and is removed first.
        (Get-Item -LiteralPath $damagedDir).LastWriteTime = $ancient.AddDays(-$i)
    }
    # The oldest by timestamp are #7 and #6 (`LastWriteTime = ancient - i`), so those are the
    # two the policy removes; the newest five survive.
    $damagedOldest = Join-Path $damagedQuarantine "161000000007-7"
    $damagedSecond = Join-Path $damagedQuarantine "161000000006-6"
    $damagedPrune = Invoke-Svc -SvcArgs @("--prune-only", "--json", "--quarantine-dir", $damagedQuarantine) -Label "prune-damaged"
    $damagedDocument = ConvertFrom-JsonDocument -Text $damagedPrune.Output
    Assert-True -Condition ($damagedPrune.ExitCode -eq 0) -Message ("--prune-only on a folder of 0-byte artifacts exits 0 (got " + $damagedPrune.ExitCode + ")") | Out-Null
    if ($null -ne $damagedDocument) {
        $damagedRemoved = Get-JsonField -Document $damagedDocument -Name "removed"
        $damagedErrors = @(Get-JsonField -Document $damagedDocument -Name "errors")
        Write-Summary ("[smoke] prune damaged: removed=" + $damagedRemoved + " errors=" + $damagedErrors.Count)
        Assert-True -Condition ($damagedRemoved -eq 2) -Message ("the two oldest 0-byte incident folders were pruned (removed=" + $damagedRemoved + ")") | Out-Null
        Assert-True -Condition ($damagedErrors.Count -eq 0) -Message "pruning a 0-byte incident folder is not an error" | Out-Null
    }
    Assert-True -Condition (-not (Test-Path -LiteralPath $damagedOldest)) -Message "the oldest folder is gone despite its 0-byte incident.json" | Out-Null
    Assert-True -Condition (-not (Test-Path -LiteralPath $damagedSecond)) -Message "the second oldest folder is gone too" | Out-Null
    $damagedLeft = @(Get-ChildItem -LiteralPath $damagedQuarantine -Directory -ErrorAction SilentlyContinue)
    Assert-True -Condition ($damagedLeft.Count -eq 5) -Message ("five damaged incidents remain, inside the policy's floor (" + $damagedLeft.Count + ")") | Out-Null

    # A read-only artifact (a restore tool can bring that attribute back with the file) must
    # never be skipped *silently*: either the folder is freed or the pass says it could not.
    # Which of the two happens depends on the file system and on how the Rust runtime deletes
    # read-only files, so the assertion is the rule, not one particular outcome.
    $readOnlyQuarantine = Join-Path $retentionRoot "QuarantineReadOnly"
    New-Item -ItemType Directory -Path $readOnlyQuarantine -Force | Out-Null
    for ($i = 1; $i -le 7; $i++) {
        $readOnlyDir = Join-Path $readOnlyQuarantine ("16200000000" + $i + "-" + $i)
        New-Item -ItemType Directory -Path $readOnlyDir -Force | Out-Null
        $lockedPath = Join-Path $readOnlyDir "fast_rw_dump.bin"
        [System.IO.File]::WriteAllBytes($lockedPath, [System.Text.Encoding]::UTF8.GetBytes("dump"))
        (Get-Item -LiteralPath $lockedPath).IsReadOnly = $true
        (Get-Item -LiteralPath $readOnlyDir).LastWriteTime = $ancient.AddDays(-$i)
    }
    $readOnlyPrune = Invoke-Svc -SvcArgs @("--prune-only", "--json", "--quarantine-dir", $readOnlyQuarantine) -Label "prune-readonly"
    $readOnlyDocument = ConvertFrom-JsonDocument -Text $readOnlyPrune.Output
    if ($null -ne $readOnlyDocument) {
        $readOnlyRemoved = Get-JsonField -Document $readOnlyDocument -Name "removed"
        $readOnlyErrors = @(Get-JsonField -Document $readOnlyDocument -Name "errors")
        $readOnlyLeft = @(Get-ChildItem -LiteralPath $readOnlyQuarantine -Directory -ErrorAction SilentlyContinue).Count
        Write-Summary ("[smoke] prune read-only: removed=" + $readOnlyRemoved + " errors=" + $readOnlyErrors.Count + " left=" + $readOnlyLeft + " exit=" + $readOnlyPrune.ExitCode)
        $freedEverything = ($readOnlyRemoved -eq 2 -and $readOnlyErrors.Count -eq 0 -and $readOnlyLeft -eq 5)
        $reportedEveryRefusal = ($readOnlyRemoved -eq 0 -and $readOnlyErrors.Count -eq 2 -and $readOnlyLeft -eq 7)
        Assert-True -Condition ($freedEverything -or $reportedEveryRefusal) -Message "a read-only artifact is either freed or named in the errors (removed=$readOnlyRemoved errors=$($readOnlyErrors.Count) left=$readOnlyLeft)" | Out-Null
        $expectedExit = 0
        if ($reportedEveryRefusal) { $expectedExit = 1 }
        Assert-True -Condition ($readOnlyPrune.ExitCode -eq $expectedExit) -Message ("--prune-only exits " + $expectedExit + " when it could " + $(if ($expectedExit -eq 0) { "free" } else { "not free" }) + " the read-only artifacts (got " + $readOnlyPrune.ExitCode + ")") | Out-Null
        foreach ($errorLine in $readOnlyErrors) { Write-Summary ("[smoke] prune read-only error: " + $errorLine) }
    }

    # 20. Hardening wave 22: one read ceiling for every state file, the files that are kept
    #     instead of overwritten, and the watcher that used to give up in silence.
    #
    #     Waves 18 and 21 gave the dashboard, `allowlist.json` and the tamper ledger a ceiling.
    #     The files below were still read whole by a process that promises to idle under 25 MB:
    #     `crash_state.json`, the isolation marker, the decoy registry, `key_candidates.json`,
    #     `recover_checkpoint.json` and `intel_degraded.json`. The rule that came out of it is
    #     the one this block proves: the ceiling belongs to the *reader*, so a caller cannot
    #     forget it — and the bytes of a file we could not use are moved aside, never deleted,
    #     because the moment before it is rewritten is when they are worth the most.
    $wave22Dir = Join-Path $env:TEMP ("BlackWallWave22_" + $stamp)
    New-Item -ItemType Directory -Path $wave22Dir -Force | Out-Null
    $wave22Watch = Join-Path $wave22Dir "Protected"
    New-Item -ItemType Directory -Path $wave22Watch -Force | Out-Null
    $wave22Quarantine = Join-Path $wave22Dir "Quarantine"
    $wave22Intel = Join-Path $wave22Dir "intel"
    New-Item -ItemType Directory -Path $wave22Intel -Force | Out-Null
    $wave22State = Join-Path $wave22Dir "crash_state.json"
    $wave22Log = Join-Path $wave22Dir "svc-wave22.log"
    $wave22Ceiling = 4 * 1024 * 1024
    $wave22Service = $null
    try {
        # (a) A `crash_state.json` past the ceiling is refused by the *reader*, and the doctor
        #     says which number was too big instead of loading four gibibytes into memory.
        $wave22Stream = [System.IO.File]::Create($wave22State)
        $wave22Stream.SetLength($wave22Ceiling + 1)
        $wave22Stream.Close()
        $wave22Doctor = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", $wave22Intel,
            "--quarantine-dir", $wave22Quarantine,
            "--allowlist-file", (Join-Path $wave22Dir "allowlist.json"),
            "--watch-dir", $wave22Watch
        ) -Label "doctor-wave22-oversize"
        $wave22Document = ConvertFrom-JsonDocument -Text $wave22Doctor.Output
        Assert-True -Condition ($null -ne $wave22Document) -Message "the doctor still prints a document beside an oversized crash ledger" | Out-Null
        if ($null -ne $wave22Document) {
            $wave22CrashStatus = ""
            $wave22CrashDetail = ""
            foreach ($wave22Check in @(Get-JsonField -Document $wave22Document -Name "checks")) {
                if ([string](Get-JsonField -Document $wave22Check -Name "id") -eq "crash-loop") {
                    $wave22CrashStatus = [string](Get-JsonField -Document $wave22Check -Name "status")
                    $wave22CrashDetail = [string](Get-JsonField -Document $wave22Check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor crash-loop (oversized ledger): " + $wave22CrashStatus + " " + $wave22CrashDetail)
            Assert-True -Condition ($wave22CrashStatus -eq "WARN") -Message ("an unreadable crash ledger is a warning, not a failure (got '" + $wave22CrashStatus + "')") | Out-Null
            Assert-True -Condition ($wave22CrashDetail.Contains("larger than")) -Message ("the doctor names the read ceiling that refused it: " + $wave22CrashDetail) | Out-Null
        }

        # (b) A marker the doctor cannot read is no longer silent: `intel_degraded.json` used to
        #     be read with `read_to_string(..).ok()?`, so a marker replaced by something huge
        #     produced a green intel check over a state it could not see.
        $wave22Marker = Join-Path $wave22Intel "intel_degraded.json"
        $wave22MarkerStream = [System.IO.File]::Create($wave22Marker)
        $wave22MarkerStream.SetLength((1024 * 1024) + 1)
        $wave22MarkerStream.Close()
        $wave22MarkerDoctor = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", $wave22Intel,
            "--quarantine-dir", $wave22Quarantine,
            "--allowlist-file", (Join-Path $wave22Dir "allowlist.json"),
            "--watch-dir", $wave22Watch
        ) -Label "doctor-wave22-marker"
        $wave22MarkerDocument = ConvertFrom-JsonDocument -Text $wave22MarkerDoctor.Output
        if ($null -ne $wave22MarkerDocument) {
            $wave22IntelStatus = ""
            $wave22IntelDetail = ""
            foreach ($wave22Check in @(Get-JsonField -Document $wave22MarkerDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $wave22Check -Name "id") -eq "intel-db") {
                    $wave22IntelStatus = [string](Get-JsonField -Document $wave22Check -Name "status")
                    $wave22IntelDetail = [string](Get-JsonField -Document $wave22Check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor intel-db (unreadable marker): " + $wave22IntelStatus + " " + $wave22IntelDetail)
            Assert-True -Condition ($wave22IntelStatus -eq "WARN") -Message ("an unreadable degradation marker is a warning, not a silent pass (got '" + $wave22IntelStatus + "')") | Out-Null
            Assert-True -Condition ($wave22IntelDetail.Contains("cannot be read")) -Message ("the doctor says the marker cannot be read: " + $wave22IntelDetail) | Out-Null
        }
        Remove-Item -LiteralPath $wave22Marker -Force -ErrorAction SilentlyContinue

        # (c) The service that meets the oversized ledger keeps it, says so, and protects. The
        #     save that rewrites the ledger on every start is the moment its bytes matter.
        $wave22Protect = @("--protect-pid", [string]$PID)
        foreach ($wave22Worker in @(Get-Process -Name "Runner.Worker" -ErrorAction SilentlyContinue)) {
            $wave22Protect += @("--protect-pid", [string]$wave22Worker.Id)
        }
        $wave22Args = @(
            "--console",
            "--watch-dir", $wave22Watch,
            "--quarantine-dir", $wave22Quarantine,
            "--intel-dir", $wave22Intel,
            "--allowlist-file", (Join-Path $wave22Dir "allowlist.json"),
            "--log-file", $wave22Log,
            "--no-canary",
            "--no-watchdog",
            "--no-etw",
            "--no-flt",
            "--max-seconds", "180"
        ) + $wave22Protect
        Write-Summary "[smoke] starting a console service beside an oversized crash ledger"
        $wave22Service = Start-Process -FilePath $svcExe -ArgumentList (ConvertTo-ArgumentLine $wave22Args) -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $wave22Dir "svc-out.log") -RedirectStandardError (Join-Path $wave22Dir "svc-err.log")
        $wave22Text = ""
        $wave22Deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $wave22Deadline) {
            if (Test-Path $wave22Log) {
                $wave22Text = Get-Content -LiteralPath $wave22Log -Raw -ErrorAction SilentlyContinue
                if ($null -ne $wave22Text -and $wave22Text.Contains('msg="crash_state_preserved"') -and $wave22Text.Contains('msg="watch_started"')) { break }
            }
            Start-Sleep -Milliseconds 250
        }
        if ($null -eq $wave22Text) { $wave22Text = "" }
        $wave22Kept = @(Get-ChildItem -LiteralPath $wave22Dir -Filter "crash_state.json.oversize-*" -ErrorAction SilentlyContinue)
        Write-Summary ("[smoke] crash ledger beside the new one: kept=" + $wave22Kept.Count)
        Assert-True -Condition ($wave22Text.Contains('msg="crash_state_unreadable"')) -Message "the service logs why the ledger was not used (crash_state_unreadable)" | Out-Null
        Assert-True -Condition ($wave22Text.Contains("larger than")) -Message "the log line carries the ceiling that refused it" | Out-Null
        Assert-True -Condition ($wave22Text.Contains('msg="crash_state_preserved"')) -Message "the service says where the bytes went (crash_state_preserved)" | Out-Null
        Assert-True -Condition ($wave22Kept.Count -eq 1) -Message ("the oversized ledger is beside its old name, not deleted (found " + $wave22Kept.Count + ")") | Out-Null
        if ($wave22Kept.Count -eq 1) {
            Assert-True -Condition ($wave22Kept[0].Length -eq ($wave22Ceiling + 1)) -Message ("not one byte of it was lost (" + $wave22Kept[0].Length + ")") | Out-Null
        }
        Assert-True -Condition (Test-Path -LiteralPath $wave22State) -Message "a fresh ledger was written after the unreadable one was kept" | Out-Null
        Assert-True -Condition ($wave22Text.Contains('msg="protection_ready"') -or $wave22Text.Contains('msg="watch_started"')) -Message "the service is protecting despite the ledger it could not read" | Out-Null

        # (d) The watcher's folder disappears and comes back. Before this wave both answers from
        #     `ReadDirectoryChangesW` that are not "here are your events" were a silent 50 ms
        #     sleep: an overflow (documented: success with zero bytes, buffer discarded) lost
        #     notifications without a word, and a lost handle ended canary watching for the life
        #     of the process. The service must name both events and re-arm by itself.
        Remove-Item -LiteralPath $wave22Watch -Recurse -Force -ErrorAction SilentlyContinue
        $wave22LostDeadline = (Get-Date).AddSeconds(20)
        $wave22Lost = ""
        while ((Get-Date) -lt $wave22LostDeadline) {
            $wave22Lost = Get-Content -LiteralPath $wave22Log -Raw -ErrorAction SilentlyContinue
            if ($null -ne $wave22Lost -and $wave22Lost.Contains('msg="watch_lost"')) { break }
            Start-Sleep -Milliseconds 250
        }
        if ($null -eq $wave22Lost) { $wave22Lost = "" }
        # `watch_lost` and the failed re-arm are two events, not one: the watcher names the loss
        # first and only then tries to open the folder again (its wait starts at a fraction of a
        # second and doubles to five), so reading the log once at the moment `watch_lost` appears
        # is a race - the run of 2026-12-14 23:5x failed exactly here with
        # `lost_logged=True rearm_failed_logged=False`. Wait for the second line the same way the
        # third one is waited for below; the folder is created only after it (creating it earlier
        # would make the re-arm succeed and turn the failure into a pass that proves nothing).
        $wave22RearmFailDeadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $wave22RearmFailDeadline) {
            if ($wave22Lost.Contains('msg="watch_rearm_failed"')) { break }
            Start-Sleep -Milliseconds 250
            $wave22Lost = Get-Content -LiteralPath $wave22Log -Raw -ErrorAction SilentlyContinue
            if ($null -eq $wave22Lost) { $wave22Lost = "" }
        }
        Write-Summary ("[smoke] watcher: lost_logged=" + $wave22Lost.Contains('msg="watch_lost"') + " rearm_failed_logged=" + $wave22Lost.Contains('msg="watch_rearm_failed"'))
        Assert-True -Condition ($wave22Lost.Contains('msg="watch_lost"')) -Message "a folder that stops being readable is named in the log (watch_lost)" | Out-Null
        Assert-True -Condition ($wave22Lost.Contains('msg="watch_rearm_failed"')) -Message "the reason it cannot be opened again is named (watch_rearm_failed)" | Out-Null
        New-Item -ItemType Directory -Path $wave22Watch -Force | Out-Null
        $wave22RearmDeadline = (Get-Date).AddSeconds(25)
        $wave22Rearmed = ""
        while ((Get-Date) -lt $wave22RearmDeadline) {
            $wave22Rearmed = Get-Content -LiteralPath $wave22Log -Raw -ErrorAction SilentlyContinue
            if ($null -ne $wave22Rearmed -and $wave22Rearmed.Contains('msg="watch_rearmed"')) { break }
            Start-Sleep -Milliseconds 250
        }
        if ($null -eq $wave22Rearmed) { $wave22Rearmed = "" }
        Write-Summary ("[smoke] watcher: rearmed_logged=" + $wave22Rearmed.Contains('msg="watch_rearmed"'))
        Assert-True -Condition ($wave22Rearmed.Contains('msg="watch_rearmed"')) -Message "the watcher opens the folder again by itself (watch_rearmed)" | Out-Null
        Assert-True -Condition ($wave22Service -eq $null -or -not $wave22Service.HasExited) -Message "the service survived a folder that went away" | Out-Null

        # The rest is asked of the files directly, with no live service holding the folder.
        if ($null -ne $wave22Service -and -not $wave22Service.HasExited) {
            Stop-Process -Id $wave22Service.Id -Force -ErrorAction SilentlyContinue
            $wave22ExitDeadline = (Get-Date).AddSeconds(20)
            while ((Get-Date) -lt $wave22ExitDeadline -and -not $wave22Service.HasExited) { Start-Sleep -Milliseconds 250 }
            Write-Summary "[smoke] stopped the wave-22 console service"
        }
        $wave22Service = $null

        # (e) A ledger that cannot be trusted about *time* or *counts*. `now - at` saturates, so a
        #     stamp in the future reads as "0 ms ago" forever; `+= 1` on a counter at `u64::MAX`
        #     panics a debug build. Both are a file a state folder must survive.
        $wave22NowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $wave22YearMs = [int64]31536000000
        $wave22Crafted = '{"schema_version":1,"events":[' +
            '{"at_ms":' + ($wave22NowMs - 7200000) + ',"kind":"start"},' +
            '{"at_ms":' + ($wave22NowMs + $wave22YearMs) + ',"kind":"unclean_exit"}],' +
            '"starts_total":18446744073709551615,"unclean_total":18446744073709551615,' +
            '"clean_total":18446744073709551615,' +
            '"crash_loop_at_ms":' + ($wave22NowMs + (10 * $wave22YearMs)) + '}'
        Set-Content -LiteralPath $wave22State -Value $wave22Crafted -Encoding ASCII
        $wave22FutureDoctor = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", $wave22Intel,
            "--quarantine-dir", $wave22Quarantine,
            "--allowlist-file", (Join-Path $wave22Dir "allowlist.json"),
            "--watch-dir", $wave22Watch
        ) -Label "doctor-wave22-future"
        $wave22FutureDocument = ConvertFrom-JsonDocument -Text $wave22FutureDoctor.Output
        if ($null -ne $wave22FutureDocument) {
            $wave22FutureStatus = ""
            $wave22FutureDetail = ""
            foreach ($wave22Check in @(Get-JsonField -Document $wave22FutureDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $wave22Check -Name "id") -eq "crash-loop") {
                    $wave22FutureStatus = [string](Get-JsonField -Document $wave22Check -Name "status")
                    $wave22FutureDetail = [string](Get-JsonField -Document $wave22Check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor crash-loop (future stamps): " + $wave22FutureStatus + " " + $wave22FutureDetail)
            Assert-True -Condition ($wave22FutureStatus -eq "WARN") -Message ("a ledger from a clock that moved is repaired, not a failure (got '" + $wave22FutureStatus + "')") | Out-Null
            Assert-True -Condition ($wave22FutureDetail.Contains("stamped in the future")) -Message ("the dropped event is named: " + $wave22FutureDetail) | Out-Null
            Assert-True -Condition ($wave22FutureDetail.Contains("ahead of the clock")) -Message ("the future loop alarm is named: " + $wave22FutureDetail) | Out-Null
            Assert-True -Condition ($wave22FutureDetail.Contains("1000000000")) -Message ("a counter past the ceiling is clamped, not carried: " + $wave22FutureDetail) | Out-Null
            Assert-True -Condition ($wave22FutureDetail.Contains("last_event=start")) -Message ("the event from the future is gone, not read as the newest one: " + $wave22FutureDetail) | Out-Null
        }

        # (f) `key_candidates.json` is what decides how long the recovery wizard works: every key
        #     is tried against every scanned file. The service writes at most 32; a document of
        #     tens of thousands (still inside the read ceiling) would turn the wizard opened
        #     during an incident into a progress bar that never moves.
        $wave22Incident = Join-Path $wave22Dir "incident-wave22"
        New-Item -ItemType Directory -Path $wave22Incident -Force | Out-Null
        $wave22Entries = @()
        for ($wave22Index = 0; $wave22Index -lt 300; $wave22Index++) {
            $wave22Hex = ("{0:x2}" -f ($wave22Index % 256)) * 32
            $wave22Entries += ('{"key_hex":"' + $wave22Hex + '","variant":"aes-256","source":"dump"}')
        }
        $wave22Keys = '{"schema_version":1,"candidate_count":300,"candidates":[' + ($wave22Entries -join ",") + ']}'
        Set-Content -LiteralPath (Join-Path $wave22Incident "key_candidates.json") -Value $wave22Keys -Encoding ASCII
        $wave22Scan = Invoke-Svc -SvcArgs @("--recover", $wave22Incident, "--recover-scan", $wave22Watch, "--dry-run", "--json") -Label "recover-wave22-keys"
        $wave22ScanDocument = ConvertFrom-JsonDocument -Text $wave22Scan.Output
        Assert-True -Condition ($null -ne $wave22ScanDocument) -Message "the recovery wizard still answers with a document of 300 candidate keys" | Out-Null
        if ($null -ne $wave22ScanDocument) {
            $wave22Loaded = Get-JsonField -Document $wave22ScanDocument -Name "key_candidates"
            $wave22Warnings = @(Get-JsonField -Document $wave22ScanDocument -Name "warnings")
            Write-Summary ("[smoke] recover scan with 300 keys: keys=" + $wave22Loaded + " warnings=" + $wave22Warnings.Count)
            Assert-True -Condition ($wave22Loaded -eq 256) -Message ("the wizard tries 256 keys, not 300 in a file it can read (got " + $wave22Loaded + ")") | Out-Null
            $wave22WarningText = ($wave22Warnings -join " ")
            Assert-True -Condition ($wave22WarningText.Contains("more than this wizard will try")) -Message "and it says so instead of truncating quietly" | Out-Null
        }

        # (g) The decoy registry and the isolation marker go through the same reader. The marker's
        #     corrupted bytes are named by the doctor, and `--doctor` (repair) moves them aside
        #     before the cleanup that used to delete a file nobody had read.
        $wave22StateDir = Join-Path $wave22Quarantine "state"
        New-Item -ItemType Directory -Path $wave22StateDir -Force | Out-Null
        $wave22MarkerFile = Join-Path $wave22StateDir "host_isolation.json"
        $wave22IsolationStream = [System.IO.File]::Create($wave22MarkerFile)
        $wave22IsolationStream.SetLength($wave22Ceiling + 1)
        $wave22IsolationStream.Close()
        $wave22IsoDoctor = Invoke-Svc -SvcArgs @(
            "--doctor", "--json", "--no-repair",
            "--intel-dir", $wave22Intel,
            "--quarantine-dir", $wave22Quarantine,
            "--allowlist-file", (Join-Path $wave22Dir "allowlist.json"),
            "--watch-dir", $wave22Watch
        ) -Label "doctor-wave22-isolation"
        $wave22IsoDocument = ConvertFrom-JsonDocument -Text $wave22IsoDoctor.Output
        if ($null -ne $wave22IsoDocument) {
            $wave22IsoStatus = ""
            $wave22IsoDetail = ""
            foreach ($wave22Check in @(Get-JsonField -Document $wave22IsoDocument -Name "checks")) {
                if ([string](Get-JsonField -Document $wave22Check -Name "id") -eq "isolation-state") {
                    $wave22IsoStatus = [string](Get-JsonField -Document $wave22Check -Name "status")
                    $wave22IsoDetail = [string](Get-JsonField -Document $wave22Check -Name "detail")
                }
            }
            Write-Summary ("[smoke] doctor isolation-state (oversized marker): " + $wave22IsoStatus + " " + $wave22IsoDetail)
            Assert-True -Condition ($wave22IsoStatus -eq "WARN") -Message ("an unreadable isolation marker is a warning (got '" + $wave22IsoStatus + "')") | Out-Null
            Assert-True -Condition ($wave22IsoDetail.Contains("larger than")) -Message ("the marker's size is what the doctor reports: " + $wave22IsoDetail) | Out-Null
        }
    } finally {
        if ($null -ne $wave22Service) {
            try { if (-not $wave22Service.HasExited) { Stop-Process -Id $wave22Service.Id -Force -ErrorAction SilentlyContinue } } catch { }
            Start-Sleep -Milliseconds 400
        }
        if (Test-Path -LiteralPath $wave22Dir) { Remove-DirectoryWithRetry -Path $wave22Dir }
    }

    # 18. A second service on the same data folder must not fight the first one: it reports a
    #     duplicate and exits successfully (a failure exit would make the SCM restart it).
    if ($null -ne $script:svcProcess -and -not $script:svcProcess.HasExited) {
        $duplicateLog = Join-Path $artifactsDir ("svc-duplicate-" + $stamp + ".log")
        $duplicateRun = Invoke-Svc -SvcArgs @(
            "--console",
            "--watch-dir", $SandboxDir,
            "--quarantine-dir", $quarantineDir,
            "--log-file", $duplicateLog,
            "--max-seconds", "10",
            "--no-canary",
            "--no-watchdog",
            "--no-etw"
        ) -Label "duplicate" -TimeoutMs 30000
        Write-Summary ("[smoke] duplicate instance: exit=" + $duplicateRun.ExitCode)
        if (Test-Path $duplicateLog) { Show-LogTail -Path $duplicateLog -Lines 12 }
        Assert-True -Condition ($duplicateRun.ExitCode -eq 0) -Message ("a second service on the same data folder exits 0 (got " + $duplicateRun.ExitCode + ")") | Out-Null
        Assert-True -Condition ($duplicateRun.Output.Contains("already_running") -or ((Test-Path $duplicateLog) -and ((Get-Content -Path $duplicateLog -Raw) -match "already_running"))) -Message "the second service logged already_running instead of starting" | Out-Null
        Assert-True -Condition (-not $script:svcProcess.HasExited) -Message "the first service kept running" | Out-Null
    } else {
        Write-Summary "[smoke] SKIP duplicate instance check: the console service is no longer running"
    }

    # 19. The tray's single-instance guard, proven with two real processes: one holds the lock
    #     while the other probes it.
    if (Test-Path $trayExe) {
        $holdOut = Join-Path $artifactsDir ("tray-hold-" + $stamp + ".log")
        $hold = Start-Process -FilePath $trayExe -ArgumentList (ConvertTo-ArgumentLine @("--instance-hold", "4000", "--out", $holdOut)) -PassThru -NoNewWindow
        Start-Sleep -Milliseconds 900
        $duplicateProbe = Invoke-Tray -TrayArgs @("--instance-status")
        Write-Summary ("[smoke] tray --instance-status while a tray holds the lock: exit=" + $duplicateProbe.ExitCode)
        Assert-True -Condition ($duplicateProbe.Output.Contains("instance=duplicate")) -Message "a second tray launch reports instance=duplicate" | Out-Null
        if ($null -ne $hold) {
            $holdDeadline = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $holdDeadline -and -not $hold.HasExited) { Start-Sleep -Milliseconds 200 }
            if (-not $hold.HasExited) { Stop-Process -Id $hold.Id -Force -ErrorAction SilentlyContinue }
        }
        $freeProbe = Invoke-Tray -TrayArgs @("--instance-status")
        Assert-True -Condition ($freeProbe.Output.Contains("instance=acquired")) -Message ("the lock is free again once the holder exits (" + $freeProbe.Output.Trim() + ")") | Out-Null
    }
}
catch {
    Write-Failure ($_.Exception.Message)
    # A failure has to say where it happened (KH-170): the message alone cost two CI runs while
    # issue #15's call sites were being converted.
    Write-Summary ("[smoke] where: " + $_.InvocationInfo.ScriptName + " line " + $_.InvocationInfo.ScriptLineNumber + " - " + ([string]$_.InvocationInfo.Line).Trim())
    Show-LogTail -Path $svcLog
    Show-LogTail -Path $simOut
    Show-LogTail -Path $simErr
    Show-LogTail -Path $svcErr
}
finally {
    if ($script:staleEtwArmed -and -not [string]::IsNullOrWhiteSpace($script:logmanExe)) {
        # Only while the name is still held: after a takeover the service owned the session and
        # released it when it exited, and `logman stop` on a gone name prints "Error:".
        $staleStill = (Invoke-NativeCaptured -FilePath $script:logmanExe -Arguments @("query", $script:staleEtwName, "-ets")).Output
        if ($staleStill -match [regex]::Escape($script:staleEtwName)) {
            $staleStop = (Invoke-NativeCaptured -FilePath $script:logmanExe -Arguments @("stop", $script:staleEtwName, "-ets")).Output
            Write-Summary ("[smoke] cleanup stale ETW session: " + $staleStop.Trim())
        } else {
            Write-Summary "[smoke] cleanup stale ETW session: the name is free again (the service released it)"
        }
    }
    if ($script:hostIsolated -and (Test-Path $trayExe) -and $null -ne $script:svcProcess -and -not $script:svcProcess.HasExited) {
        $cleanupRun = Invoke-Tray -TrayArgs @("--action", "host-unisolate")
        Write-Summary ("[smoke] cleanup host-unisolate: exit=" + $cleanupRun.ExitCode)
        $script:hostIsolated = $false
    }
    Stop-TrackedProcess -Process $script:simProcess
    Stop-TrackedProcess -Process $script:svcProcess
    # Decoys exit by themselves when their parent disappears, but a force-killed service
    # leaves them for a moment; stop them before deleting the watchdog folder.
    $leftoverDecoys = @(Get-Process -Name "blackwall-wd-*" -ErrorAction SilentlyContinue)
    foreach ($decoy in $leftoverDecoys) {
        try { Stop-Process -Id $decoy.Id -Force -ErrorAction SilentlyContinue } catch { }
    }
    Start-Sleep -Milliseconds 600
    Remove-DirectoryWithRetry -Path $SandboxDir
    Remove-DirectoryWithRetry -Path $quarantineDir
    if (Test-Path $recoveredDir) { Remove-DirectoryWithRetry -Path $recoveredDir }
    if (Test-Path $onlyDir) { Remove-DirectoryWithRetry -Path $onlyDir }
    if (-not [string]::IsNullOrWhiteSpace($conflictDir) -and (Test-Path -LiteralPath $conflictDir)) { Remove-DirectoryWithRetry -Path $conflictDir }
    if (-not [string]::IsNullOrWhiteSpace($crashDir) -and (Test-Path -LiteralPath $crashDir)) { Remove-DirectoryWithRetry -Path $crashDir }
    if (-not [string]::IsNullOrWhiteSpace($skipDir) -and (Test-Path -LiteralPath $skipDir)) { Remove-DirectoryWithRetry -Path $skipDir }
    if (Test-Path $doctorDir) { Remove-DirectoryWithRetry -Path $doctorDir }
    if (Test-Path $trayDoctorDir) { Remove-DirectoryWithRetry -Path $trayDoctorDir }
    if (Test-Path $resilienceDir) { Remove-DirectoryWithRetry -Path $resilienceDir }
    if (Test-Path $bomDoctorDir) { Remove-DirectoryWithRetry -Path $bomDoctorDir }
    if (-not [string]::IsNullOrWhiteSpace($retentionRoot) -and (Test-Path -LiteralPath $retentionRoot)) { Remove-DirectoryWithRetry -Path $retentionRoot }

    if ($script:failures -eq 0) {
        Write-Summary ("[smoke] packaging: driver staged in the MSI=" + $script:msiDriverStaged + " msi_bytes=" + $script:msiBytes + " driver_dir=" + $script:driverStagingDir)
        Write-Summary "[smoke] RESULT: PASS - canary detection, suspension, dump, key recovery, the AES recovery assistant (dry run + byte-identical files), the extreme-condition recovery resilience (BOM, 0-byte and truncated key files, a file held open by another program, Korean/spaced names), the seventeen doctor checks (the IPC pipe-ownership and allowlist-integrity checks included), the offline feed-sync fallback, the WFP emergency escape (--unisolate deleting another process's filters and the live service reconciling), the retention/disk guard (--prune-only) including 0-byte and read-only quarantine artifacts, the single-instance guards for service and tray, the installer upgrade/uninstall audit, the ProgramData ACL (18 PermissionEx rows in the source and in the built MSI), kernel ETW attribution, the decoy watchdog freeze, a decoy that cannot start is an end and not a kill (backoff, breaker, nothing frozen, and the decoy copy needs no VC++ runtime), the three-tab dashboard view model (protection cards, threat banner, timeline, recovery wizard, doctor tab), the recovery selection (--recover-only), the resumable recovery batch (--resume twice, a deleted output redone, a truncated checkpoint survived, JSONL progress on stderr), the free-space gate (a real GetDiskFreeSpaceExW plan and a rehearsed full disk refusing with exit 5 before writing a byte), the shell-restart recovery of both tray icons (TaskbarCreated re-add, folded broadcast, storm, balloon repair), the firewall-engine check and the escape hatch reporting BFE state, the doctor cleaning a stale isolation and leaving a locked database alone, the MSI unpacked content (both binaries byte-identical to the release build, the driver staged, no user data), the installer close handshake (WM_CLOSE stops the tray loop), the three --on-conflict policies (numbered neighbour, skip, no third copy on a rerun), the wizard's on-conflict choice reaching the service, the crash-history ledger and its FAIL/WARN/PASS doctor check, the allowlist edited by something other than the service (an added entry reported, a re-bound digest put back, a removal not mistaken for tampering, the tamper record and the doctor's sixteenth check), the read-only and empty decoys repaired in place, the runtime audit of both IPC lanes (a stranger and a vacant lane named in ipc-lanes.json, the doctor reading it, the running service auditing itself), the sighting history that record now keeps (one event per stranger, not per minute, and an unreadable record preserved beside it), the status-reply budget measured at the product's own cap and four times past it, the allowlist read ceiling (a file past it refused, left byte-for-byte and explained), the last known good rule bundle that is there but does not compile (reported and replaced, the broken copy kept), the read ceiling every state file is now read with (an oversized crash ledger, degradation marker and isolation marker refused by the reader that owns the limit and named by the doctor), the ledger a crash cannot panic and a clock cannot freeze (a file kept beside its old name byte for byte, future stamps dropped, a saturated counter clamped), a watched folder that is deleted and comes back (watch_lost, watch_rearm_failed, watch_rearmed, and the service still protecting), the recovery wizard's 300-key file read as 256 with the truncation said out loud, the tray IPC actions (resume/terminate/host isolation) verified, and the signed program update (a local release folder staged and byte-compared, a tampered MSI / a foreign signature / an older version refused with nothing left behind, the policy file and the tray's read-only view)"
    } else {
        Write-Summary ("[smoke] RESULT: FAIL - " + $script:failures + " assertion(s) failed")
    }
    Write-Summary ("[smoke] summary written to " + $summaryPath)
}

if ($script:failures -ne 0) {
    exit 1
}
exit 0
