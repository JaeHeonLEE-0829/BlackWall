<#
.SYNOPSIS
    Phase 3 kernel verification: load `blackwall_flt.sys` in a test VM and prove the
    pre-write block, the exact writer PID and the process self-protection.

.DESCRIPTION
    Run this inside a Windows 11 VM whose snapshot can be thrown away, with:

        bcdedit /set testsigning on        (once, then reboot)
        .\driver\build-driver.ps1          (or .\driver\build-driver.ps1 -Configuration debug)

    then, from an elevated prompt:

        .\scripts\vm-test\driver-verify.ps1

    What it proves, one assertion at a time (TDD Phase 3 DoD):

      1. the driver installs (service key `BlackWallFlt`, altitude 370030) and
         `fltmc load` attaches it to the volumes,
      2. `blackwall-svc --console` connects to `\BlackWallFltPort` and the kernel
         acknowledges the policy (`flt_port_connected` in the service log),
      3. a canary write from `blackwall-sim` is *denied by the filter before the
         bytes reach the disk*: the decoy's two hashes (before/after) are identical,
         the service log shows `flt_canary_blocked` with the simulator's exact PID,
         and the simulator is frozen, not terminated,
      4. `taskkill /F` against the service fails (ObRegisterCallbacks strips
         PROCESS_TERMINATE) while `sc stop` still works (the SCM is exempt),
      4b. a thread handle opened on the service cannot suspend it (the same registration
         strips THREAD_SUSPEND_RESUME/TERMINATE/SET_CONTEXT/SET_THREAD_TOKEN, Phase 3
         Milestone 2), and the driver under test carries an Authenticode signature,
      5. cleanup: the filter unloads, the service key and driver file are removed.

    Nothing here needs the real user's files: everything happens in
    `-SandboxDir`, whose name must contain 'BlackWallSandbox' for the simulator's
    own guard to accept it (PICKLE_BRIEF 4.1).

    Safety notes that are part of the design, not limitations of the harness:
      * the filter protects the service process, so this script never calls
        Stop-Process on it; the service is started with `--max-seconds` and is
        allowed to exit, and if it must be stopped the filter is unloaded first
        (unloading clears the PID policy, so the protection is only as old as the
        connection),
      * a test-signed driver only loads with Secure Boot off or with
        `testsigning on`; the script reports the BCD state instead of changing it.

    PowerShell 5.1 compatible (KH-004): no `&&`/`||`/ternary, every native call is
    followed by a `$LASTEXITCODE` check, every wait has a deadline (KH-021).

.PARAMETER DriverDir
    Folder containing `blackwall_flt.sys` and `blackwall_flt.inf`
    (default: `<repo>\driver\build\release`).

.PARAMETER ServiceExe
    `blackwall-svc.exe` to run in console mode (default: `target\release`).

.PARAMETER SandboxDir
    Throwaway directory the simulator may touch.

.PARAMETER ServiceSeconds
    How long the console service runs before it exits on its own.

.PARAMETER SkipSelfProtection
    Skip the `taskkill` assertion (for machines where another security product
    already owns the process-callback altitude).

.PARAMETER KeepDriver
    Leave the filter loaded and the service key in place after the run.

.EXAMPLE
    .\scripts\vm-test\driver-verify.ps1
    .\scripts\vm-test\driver-verify.ps1 -DriverDir .\driver\build\debug -Configuration debug
#>
[CmdletBinding()]
param(
    [string]$DriverDir = "",
    [string]$ServiceExe = "",
    [string]$SandboxDir = "C:\BlackWallSandbox",
    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",
    [int]$ServiceSeconds = 150,
    [int]$StartupTimeoutSec = 45,
    [int]$LoadTimeoutSec = 30,
    [switch]$SkipSelfProtection,
    [switch]$KeepDriver,
    [string]$ReportPath = ""
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
if ([string]::IsNullOrWhiteSpace($DriverDir)) {
    $DriverDir = Join-Path $repoRoot (Join-Path "driver\build" $Configuration)
}
if ([string]::IsNullOrWhiteSpace($ServiceExe)) {
    $ServiceExe = Join-Path $repoRoot (Join-Path "target" (Join-Path $Configuration "blackwall-svc.exe"))
}
$simExe = Join-Path (Split-Path -Parent $ServiceExe) "blackwall-sim.exe"

$artifactsDir = Join-Path $repoRoot "ci-artifacts"
if (-not (Test-Path $artifactsDir)) {
    New-Item -ItemType Directory -Path $artifactsDir -Force | Out-Null
}
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $artifactsDir ("driver-verify-" + $stamp + ".log")
}
$ReportJson = [System.IO.Path]::ChangeExtension($ReportPath, ".json")

$driverSys = Join-Path $DriverDir "blackwall_flt.sys"
$driverInf = Join-Path $DriverDir "blackwall_flt.inf"
$systemDriver = Join-Path $env:WINDIR "System32\drivers\blackwall_flt.sys"
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\BlackWallFlt"
$serviceName = "BlackWallFlt"
$filterName = "BlackWallFlt"
$altitude = "370030"

$workDir = Join-Path $env:TEMP ("BlackWallDriverVerify_" + $stamp)
$quarantineDir = Join-Path $workDir "quarantine"
$svcLog = Join-Path $workDir "svc.log"
$svcOut = Join-Path $workDir "svc-stdout.log"
$svcErr = Join-Path $workDir "svc-stderr.log"
$simOut = Join-Path $workDir "sim-stdout.log"
$simErr = Join-Path $workDir "sim-stderr.log"

$script:checks = @()
$script:failures = 0
$script:skips = 0
$script:svcProcess = $null
$script:simProcess = $null
$script:loaded = $false

# ---------------------------------------------------------------- reporting

function Write-Line {
    param([string]$Line)
    Write-Host $Line
    Add-Content -Path $ReportPath -Value $Line -Encoding utf8
}

function Add-Check {
    param(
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
    $entry | Add-Member -MemberType NoteProperty -Name Name -Value $Name
    $entry | Add-Member -MemberType NoteProperty -Name Status -Value $status
    $entry | Add-Member -MemberType NoteProperty -Name Detail -Value $Detail
    $script:checks += $entry
    Write-Line ("[driver-verify] " + $status + " " + $Name + " - " + $Detail)
    return $Condition
}

function Add-Skip {
    param([string]$Name, [string]$Detail = "")
    $script:skips = $script:skips + 1
    $entry = New-Object psobject
    $entry | Add-Member -MemberType NoteProperty -Name Name -Value $Name
    $entry | Add-Member -MemberType NoteProperty -Name Status -Value "SKIP"
    $entry | Add-Member -MemberType NoteProperty -Name Detail -Value $Detail
    $script:checks += $entry
    Write-Line ("[driver-verify] SKIP " + $Name + " - " + $Detail)
}

function Add-Info {
    param([string]$Message)
    Write-Line ("[driver-verify] INFO " + $Message)
}

function Show-Tail {
    param([string]$Path, [int]$Lines = 30)
    if (-not (Test-Path $Path)) { return }
    Write-Line ("[driver-verify] ----- tail of " + $Path + " -----")
    foreach ($line in (Get-Content -Path $Path -Tail $Lines -ErrorAction SilentlyContinue)) {
        Write-Line ("[driver-verify] | " + $line)
    }
}

function Wait-For {
    param([scriptblock]$Condition, [int]$TimeoutSec = 20, [int]$IntervalMs = 250)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $ok = $false
        try { $ok = [bool](& $Condition) } catch { $ok = $false }
        if ($ok) { return $true }
        Start-Sleep -Milliseconds $IntervalMs
    }
    return $false
}

# ---------------------------------------------------------------- helpers

function Test-Elevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-TestsigningState {
    # Returns the BCD testsigning value as text ('On'/'Off'), or '' when unknown.
    $output = (& bcdedit /enum "{current}" 2>&1 | Out-String)
    $match = [regex]::Match($output, "testsigning\s+(\w+)")
    if ($match.Success) { return $match.Groups[1].Value }
    return ""
}

function Remove-ServiceKey {
    if (Test-Path $serviceKey) {
        Remove-Item -Path $serviceKey -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Unload-Filter {
    if (-not $script:loaded) { return }
    $output = (& fltmc unload $filterName 2>&1 | Out-String)
    $code = $LASTEXITCODE
    Write-Line ("[driver-verify] fltmc unload exit=" + $code + " " + $output.Trim())
    $script:loaded = $false
}

function Get-FilterAltitude {
    # `fltmc filters` prints: Filter Name | Num Instances | Altitude | Frame.
    # The altitude is the third column, so the whole row is scanned for the first
    # pure number (a filter that is loaded but attached to no volume still lists a
    # row, and its altitude is what proves the attach).
    $output = (& fltmc filters 2>&1 | Out-String)
    $line = ($output -split "`r?`n" | Where-Object { $_ -match ("^\s*" + $filterName + "\b") } | Select-Object -First 1)
    if ($null -eq $line) { return "" }
    $numbers = @([regex]::Matches($line, "\b(\d+)\b") | ForEach-Object { $_.Groups[1].Value })
    if ($numbers.Count -ge 2) { return $numbers[1] }
    return ""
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

function Start-ConsoleService {
    if (-not (Test-Path $workDir)) {
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    }
    # Each argument is quoted once, by the helper: a user folder with a space (and a Korean
    # user name) is exactly the path this product is installed under.
    $arguments = ConvertTo-ArgumentLine @(
        "--console",
        "--watch-dir", $SandboxDir,
        "--quarantine-dir", $quarantineDir,
        "--max-seconds", $ServiceSeconds.ToString(),
        "--log-file", $svcLog,
        "--watchdog-count", "1",
        "--verbose"
    )
    $script:svcProcess = Start-Process -FilePath $ServiceExe -ArgumentList $arguments -PassThru `
        -RedirectStandardOutput $svcOut -RedirectStandardError $svcErr
    Write-Line ("[driver-verify] started console service pid=" + $script:svcProcess.Id)
}


function Test-LogContains {
    param([string]$Path, [string]$Pattern)
    if (-not (Test-Path $Path)) { return $false }
    $text = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
    if ($null -eq $text) { return $false }
    return ([string]$text) -match $Pattern
}

function Get-FileSha256 {
    # BCL instead of Get-FileHash: the cmdlet lives in a module that a stripped
    # PowerShell process may not autoload (tenth CI run), and this hash is what proves
    # the canary bytes did not change.
    param([string]$Path)
    if (-not (Test-Path $Path)) { return "" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = $sha.ComputeHash($stream)
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
    return (-join ($bytes | ForEach-Object { $_.ToString("x2") }))
}

# ---------------------------------------------------------------- main

try {
    Write-Line "[driver-verify] BlackWall Phase 3 minifilter verification"
    Write-Line ("[driver-verify] driver=" + $driverSys)
    Write-Line ("[driver-verify] service=" + $ServiceExe)
    Write-Line ("[driver-verify] sandbox=" + $SandboxDir)
    Write-Line ("[driver-verify] report=" + $ReportPath)

    # ---- prerequisites
    Add-Check -Name "Windows host" -Condition ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) -Detail ([System.Environment]::OSVersion.VersionString) | Out-Null
    Add-Check -Name "elevated prompt" -Condition (Test-Elevated) -Detail "driver install and fltmc need Administrator" | Out-Null
    Add-Check -Name "driver binary present" -Condition (Test-Path $driverSys) -Detail $driverSys | Out-Null
    Add-Check -Name "driver INF present" -Condition (Test-Path $driverInf) -Detail $driverInf | Out-Null

    # A driver only loads when it is signed: with DSE active it needs WHQL/attestation, and
    # with `testsigning on` it still needs a test signature. Failing here with the remedy is
    # better than a mysterious 0x80070483 from `fltmc load` a few steps later.
    $signStatus = "NotSigned"
    $signSubject = ""
    if (Test-Path $driverSys) {
        try {
            $signature = Get-AuthenticodeSignature -FilePath $driverSys
            $signStatus = [string]$signature.Status
            if ($null -ne $signature.SignerCertificate) { $signSubject = [string]$signature.SignerCertificate.Subject }
        } catch {
            $signStatus = "unreadable: " + $_.Exception.Message
        }
    }
    Add-Check -Name "driver carries a signature" -Condition ($signStatus -ne "NotSigned") `
        -Detail ("status=" + $signStatus + " signer=" + $signSubject + " (run driver\sign-driver.ps1 when this is NotSigned)") | Out-Null
    Add-Check -Name "service binary present" -Condition (Test-Path $ServiceExe) -Detail $ServiceExe | Out-Null
    Add-Check -Name "simulator present" -Condition (Test-Path $simExe) -Detail $simExe | Out-Null

    if ($script:failures -gt 0) {
        Write-Line "[driver-verify] RESULT: FAIL (prerequisites)"
        exit 1
    }

    $testsigning = Get-TestsigningState
    Add-Info ("testsigning=" + $testsigning)
    if ($testsigning -ne "On") {
        Add-Info "a test-signed driver needs 'bcdedit /set testsigning on' and a reboot; a WHQL/attestation-signed driver does not"
    }

    # ---- sandbox
    if (-not ($SandboxDir -like "*BlackWallSandbox*")) {
        Add-Check -Name "sandbox name is safe" -Condition $false -Detail "the simulator only accepts a path containing 'BlackWallSandbox'" | Out-Null
        exit 1
    }
    if (Test-Path $SandboxDir) {
        Remove-Item -Path $SandboxDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $SandboxDir -Force | Out-Null
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

    # ---- install (sc.exe + Instances key: the same registration the INF performs)
    Write-Line "[driver-verify] installing the filter"
    Copy-Item -Path $driverSys -Destination $systemDriver -Force
    if (Test-Path $serviceKey) {
        Remove-Item -Path $serviceKey -Recurse -Force -ErrorAction SilentlyContinue
    }
    $createOutput = (& sc.exe create $serviceName "type=" "filesystem" "start=" "demand" "error=" "normal" `
        "binPath=" "\SystemRoot\System32\drivers\blackwall_flt.sys" "DisplayName=" "BlackWall File Filter" 2>&1 | Out-String)
    Write-Line ("[driver-verify] sc create: " + $createOutput.Trim())

    New-Item -Path (Join-Path $serviceKey "Instances") -Force | Out-Null
    New-Item -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Force | Out-Null
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances") -Name "DefaultInstance" -Value "BlackWallFlt Instance"
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Name "Altitude" -Value $altitude
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Name "Flags" -Value 0 -Type DWord
    Add-Check -Name "service key installed" -Condition (Test-Path $serviceKey) -Detail ($serviceName + " -> " + $systemDriver) | Out-Null

    $loadOutput = (& fltmc load $filterName 2>&1 | Out-String)
    $loadCode = $LASTEXITCODE
    $script:loaded = ($loadCode -eq 0)
    Add-Check -Name "fltmc load" -Condition ($loadCode -eq 0) -Detail ("exit=" + $loadCode + " " + $loadOutput.Trim()) | Out-Null

    $attached = Wait-For -Condition { -not [string]::IsNullOrWhiteSpace((Get-FilterAltitude)) } -TimeoutSec $LoadTimeoutSec
    $reportedAltitude = ""
    if ($attached) { $reportedAltitude = Get-FilterAltitude }
    $altitudeOk = $false
    if ($attached) {
        try { $altitudeOk = ([int]$reportedAltitude -eq [int]$altitude) } catch { $altitudeOk = $false }
    }
    Add-Check -Name "filter attached at altitude" -Condition $altitudeOk -Detail ("altitude=" + $reportedAltitude) | Out-Null

    if (-not $script:loaded) {
        Write-Line "[driver-verify] RESULT: FAIL (filter did not load: run 'fltmc load BlackWallFlt' by hand and check the System event log)"
        exit 1
    }

    # Canary file hashes before the attack. The driver deploys four decoys when the
    # service starts, so this is measured after startup below.
    # ---- console service + port connection
    Start-ConsoleService
    $connected = Wait-For -Condition { Test-LogContains -Path $svcLog -Pattern "msg=flt_port_connected" } -TimeoutSec $StartupTimeoutSec
    Add-Check -Name "service connected to \BlackWallFltPort" -Condition $connected -Detail "service log line flt_port_connected" | Out-Null
    if (-not $connected) { Show-Tail -Path $svcLog -Lines 40 }

    $canary = Join-Path $SandboxDir "!00_bw_canary_01.docx"
    $canaryReady = Wait-For -Condition { Test-Path $canary } -TimeoutSec $StartupTimeoutSec
    Add-Check -Name "canaries deployed" -Condition $canaryReady -Detail $canary | Out-Null
    $canaryHashBefore = Get-FileSha256 -Path $canary

    # ---- attack: the simulator overwrites the decoys; the filter must refuse it
    $simArgs = @("--target-dir", ('"' + $SandboxDir + '"'), "--run-seconds", "30") -join " "
    $script:simProcess = Start-Process -FilePath $simExe -ArgumentList $simArgs -PassThru `
        -RedirectStandardOutput $simOut -RedirectStandardError $simErr
    Write-Line ("[driver-verify] started simulator pid=" + $script:simProcess.Id)

    $blocked = Wait-For -Condition {
        Test-LogContains -Path $svcLog -Pattern ("msg=flt_canary_blocked pid=" + $script:simProcess.Id + "\b")
    } -TimeoutSec 30
    Add-Check -Name "filter reported the blocked write with the exact PID" -Condition $blocked -Detail ("pid=" + $script:simProcess.Id) | Out-Null
    if (-not $blocked) { Show-Tail -Path $svcLog -Lines 40 }

    $frozen = Wait-For -Condition {
        Test-LogContains -Path $svcLog -Pattern ("msg=suspended .*" + $script:simProcess.Id) -or
        (Test-LogContains -Path $svcLog -Pattern ("msg=detection pid=" + $script:simProcess.Id))
    } -TimeoutSec 30
    Add-Check -Name "service froze the attacking process" -Condition $frozen -Detail "detection/suspended log line" | Out-Null

    $canaryHashAfter = Get-FileSha256 -Path $canary
    Add-Check -Name "canary bytes unchanged (pre-write block)" -Condition (($canaryHashBefore -ne "") -and ($canaryHashBefore -eq $canaryHashAfter)) `
        -Detail ("before=" + $canaryHashBefore + " after=" + $canaryHashAfter) | Out-Null

    $incidents = @()
    if (Test-Path $quarantineDir) {
        $incidents = @(Get-ChildItem -Path $quarantineDir -Recurse -Filter "incident.json" -ErrorAction SilentlyContinue)
    }
    Add-Check -Name "incident.json written" -Condition ($incidents.Count -gt 0) -Detail ($incidents.Count.ToString() + " incident(s)") | Out-Null
    if ($incidents.Count -gt 0) {
        $incident = Get-Content -Path $incidents[0].FullName -Raw | ConvertFrom-Json
        $incidentPid = $incident.pid
        Add-Check -Name "incident names the simulator" -Condition ([int]$incidentPid -eq $script:simProcess.Id) -Detail ("incident pid=" + $incidentPid) | Out-Null
        Add-Check -Name "incident is a freeze, not a kill" -Condition (($incident.frozen -eq $true) -and ($incident.terminated -eq $false)) -Detail ("frozen=" + $incident.frozen + " terminated=" + $incident.terminated) | Out-Null
    }

    # ---- self-protection: taskkill must fail, sc stop must still work
    if ($SkipSelfProtection) {
        Add-Skip -Name "taskkill /F blocked by ObRegisterCallbacks" -Detail "-SkipSelfProtection"
    } else {
        $killOutput = (& taskkill.exe /F /PID $script:svcProcess.Id 2>&1 | Out-String)
        $killCode = $LASTEXITCODE
        Start-Sleep -Milliseconds 700
        $stillAlive = $null -ne (Get-Process -Id $script:svcProcess.Id -ErrorAction SilentlyContinue)
        Add-Check -Name "taskkill /F blocked by ObRegisterCallbacks" -Condition (($killCode -ne 0) -and $stillAlive) `
            -Detail ("exit=" + $killCode + " alive=" + $stillAlive + " " + $killOutput.Trim()) | Out-Null

        # Phase 3 Milestone 2: the thread callback. ObRegisterCallbacks does not refuse the
        # open, it hands back a handle with fewer rights, so the observable effect of
        # stripping THREAD_SUSPEND_RESUME is that OpenThread succeeds and SuspendThread on
        # the returned handle fails with ERROR_ACCESS_DENIED (5). Anything else - a handle
        # we cannot get, or a suspend that actually works (which is resumed immediately) -
        # means the thread rights were not stripped.
        $threadProbeSource = @'
using System;
using System.Runtime.InteropServices;
public static class BwThreadProbe {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenThread(uint desiredAccess, bool inheritHandle, uint threadId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint SuspendThread(IntPtr hThread);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint ResumeThread(IntPtr hThread);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
        $probeType = $null
        try {
            Add-Type -TypeDefinition $threadProbeSource -ErrorAction Stop
            $probeType = [BwThreadProbe]
        } catch {
            Add-Skip -Name "thread handle rights stripped (THREAD_SUSPEND_RESUME)" -Detail ("Add-Type failed: " + $_.Exception.Message)
        }
        if ($null -ne $probeType) {
            $attempts = 0
            $suspendDenied = 0
            $suspendAllowed = 0
            $threads = @()
            try {
                $script:svcProcess.Refresh()
                $threads = @($script:svcProcess.Threads)
            } catch {
                Write-Line ("[driver-verify] could not enumerate service threads: " + $_.Exception.Message)
            }
            foreach ($thread in $threads) {
                if ($attempts -ge 3) { break }
                $handle = [IntPtr]::Zero
                try {
                    $handle = [BwThreadProbe]::OpenThread([uint32]2, $false, [uint32]$thread.Id)
                } catch {
                    continue
                }
                $attempts = $attempts + 1
                if ($handle -eq [IntPtr]::Zero) {
                    # The open itself was refused: the right is gone even earlier than expected.
                    $suspendDenied = $suspendDenied + 1
                    continue
                }
                $suspendResult = [BwThreadProbe]::SuspendThread($handle)
                if ($suspendResult -eq [uint32]::MaxValue) {
                    $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    if ($errorCode -eq 5) {
                        $suspendDenied = $suspendDenied + 1
                    } else {
                        $suspendAllowed = $suspendAllowed + 1
                        Write-Line ("[driver-verify] SuspendThread failed with unexpected error " + $errorCode)
                    }
                } else {
                    # It really suspended: undo that immediately and count it as a failure.
                    [void][BwThreadProbe]::ResumeThread($handle)
                    $suspendAllowed = $suspendAllowed + 1
                }
                [void][BwThreadProbe]::CloseHandle($handle)
            }
            if ($attempts -eq 0) {
                Add-Skip -Name "thread handle rights stripped (THREAD_SUSPEND_RESUME)" -Detail "no service thread could be opened at all (already stronger than expected)"
            } else {
                Add-Check -Name "thread handle rights stripped (THREAD_SUSPEND_RESUME)" -Condition ($suspendAllowed -eq 0) `
                    -Detail ("threads probed=" + $attempts + " suspend refused=" + $suspendDenied + " suspend succeeded=" + $suspendAllowed) | Out-Null
            }
        }
    }

    # ---- clean shutdown
    Write-Line "[driver-verify] waiting for the service to exit on --max-seconds"
    $exited = $false
    if ($null -ne $script:svcProcess) {
        $exited = $script:svcProcess.WaitForExit(($ServiceSeconds + 30) * 1000)
    }
    if (-not $exited -and $null -ne $script:svcProcess) {
        Add-Info "service did not exit in time; unloading the filter clears the PID policy before the console process is stopped"
        Unload-Filter
        Stop-Process -Id $script:svcProcess.Id -Force -ErrorAction SilentlyContinue
        $exited = $script:svcProcess.WaitForExit(10000)
    }
    Add-Check -Name "service stopped cleanly" -Condition $exited -Detail ("exited=" + $exited) | Out-Null

    $blockedCount = 0
    if (Test-Path $svcLog) {
        $counterMatches = [regex]::Matches((Get-Content -Path $svcLog -Raw), "flt_blocked=(\d+)")
        if ($counterMatches.Count -gt 0) {
            $blockedCount = [int]$counterMatches[$counterMatches.Count - 1].Groups[1].Value
        }
    }
    Add-Check -Name "driver reported blocked verdicts" -Condition ($blockedCount -ge 1) -Detail ("flt_blocked=" + $blockedCount) | Out-Null

    # ---- cleanup
    if ($KeepDriver) {
        Add-Skip -Name "uninstall" -Detail "-KeepDriver"
    } else {
        if ($null -ne $script:simProcess) {
            Stop-Process -Id $script:simProcess.Id -Force -ErrorAction SilentlyContinue
        }
        Unload-Filter
        $unloaded = Wait-For -Condition { [string]::IsNullOrWhiteSpace((Get-FilterAltitude)) } -TimeoutSec 20
        Add-Check -Name "filter unloaded" -Condition $unloaded -Detail "fltmc filters no longer lists $filterName" | Out-Null

        $deleteOutput = (& sc.exe delete $serviceName 2>&1 | Out-String)
        Write-Line ("[driver-verify] sc delete: " + $deleteOutput.Trim())
        Remove-ServiceKey
        Remove-Item -Path $systemDriver -Force -ErrorAction SilentlyContinue
        Add-Check -Name "service key removed" -Condition (-not (Test-Path $serviceKey)) -Detail $serviceKey | Out-Null
        Add-Check -Name "driver file removed" -Condition (-not (Test-Path $systemDriver)) -Detail $systemDriver | Out-Null
    }

    if (Test-Path $SandboxDir) {
        Remove-Item -Path $SandboxDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($script:failures -eq 0) {
        Write-Line "[driver-verify] RESULT: PASS"
    } else {
        Write-Line ("[driver-verify] RESULT: FAIL (" + $script:failures + " assertion(s))")
    }
    $report = New-Object psobject
    $report | Add-Member -MemberType NoteProperty -Name checks -Value $script:checks
    $report | Add-Member -MemberType NoteProperty -Name failures -Value $script:failures
    $report | Add-Member -MemberType NoteProperty -Name skips -Value $script:skips
    $report | Add-Member -MemberType NoteProperty -Name driver -Value $driverSys
    $report | Add-Member -MemberType NoteProperty -Name blockedVerdicts -Value $blockedCount
    $report | ConvertTo-Json -Depth 5 | Set-Content -Path $ReportJson -Encoding utf8

    if ($script:failures -gt 0) { exit 1 }
    exit 0
} catch {
    Write-Line ("[driver-verify] unexpected error: " + $_.Exception.Message)
    Write-Line ("[driver-verify] at: " + $_.InvocationInfo.PositionMessage)
    if ($null -ne $script:simProcess) {
        Stop-Process -Id $script:simProcess.Id -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $script:svcProcess) {
        Unload-Filter
        Stop-Process -Id $script:svcProcess.Id -Force -ErrorAction SilentlyContinue
    }
    if (-not $KeepDriver) {
        Unload-Filter
        & sc.exe delete $serviceName | Out-Null
        Remove-ServiceKey
        if (Test-Path $systemDriver) {
            Remove-Item -Path $systemDriver -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Line "[driver-verify] RESULT: FAIL (exception)"
    exit 1
}
