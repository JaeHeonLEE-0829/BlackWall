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
         PROCESS_TERMINATE) while `sc stop` still works (the SCM is exempt). When the kernel
         acknowledged the policy without self-protection, the connection line names the
         NTSTATUS (`self_protect_status=0x...`, issue #10) and the assertions that need a
         living service - the thread probe and the clean shutdown with its `flt_blocked`
         counter - are SKIPped instead of passed (issue #9-6, #9-7),
      4b. a thread handle opened on the service cannot suspend it (the same registration
         strips THREAD_SUSPEND_RESUME/TERMINATE/SET_CONTEXT/SET_THREAD_TOKEN, Phase 3
         Milestone 2), and the driver under test carries an Authenticode signature,
      5. cleanup: the filter unloads, the service key and driver file are removed.

    Nothing here needs the real user's files: everything happens in
    `-SandboxDir`, whose name must contain 'BlackWallSandbox' for the simulator's
    own guard to accept it (PICKLE_BRIEF 4.1).

    Safety notes that are part of the design, not limitations of the harness:
      * **VM guest only** (issue #2-1): this script copies a driver into
        `System32\drivers`, registers a service key and runs `fltmc load` on the
        machine it is started on. It therefore first identifies the firmware as a
        virtual machine (manufacturer/model, SMBIOS product vendor/name/version,
        BIOS manufacturer - *not* "a hypervisor is present", which a physical PC with
        VBS reports too, and not the BIOS serial number or BIOS version, which are
        asset tags and firmware build strings, issue #3-1 - and every token matches on
        a word boundary) and **refuses to start with exit 4** on anything else.
        `-ConfirmVmGuest` asserts
        the guest identity by hand for a VM whose SMBIOS is unusual.
      * `-SandboxDir` is normalised to an absolute path and refused when it contains
        `..`, when it is a drive root or a system location, or when the folder that
        would be deleted holds anything other than canary decoys (issue #2-3).
      * the filter protects the service process, so this script never calls
        Stop-Process on it; the service is started with `--max-seconds` and is
        allowed to exit, and if it must be stopped the filter is unloaded first
        (unloading clears the PID policy, so the protection is only as old as the
        connection),
      * a test-signed driver only loads with Secure Boot off or with
        `testsigning on`; the script reports the BCD state instead of changing it.

    Exit codes: 0 = PASS, 1 = FAIL, 4 = REFUSED (not a VM guest).

    PowerShell 5.1 compatible (KH-004): no `&&`/`||`/ternary, every native call goes through
    `Invoke-NativeCaptured` and its exit code is checked, every wait has a deadline (KH-021).
    That helper exists for the calls whose standard error is an *answer* - `taskkill /F` being
    refused is self-protection working, not a failure - because Windows PowerShell 5.1 turns such
    a standard error into a terminating error under `$ErrorActionPreference = "Stop"` (issue #15,
    KH-183).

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

.PARAMETER ConfirmVmGuest
    Assert that this computer is a throwaway VM guest. Needed only when the guest
    identity cannot be read; the check itself is a positive identification of a
    virtual machine, not a hypervisor probe.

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
    [switch]$ConfirmVmGuest,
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
# Set when `taskkill /F` actually ended the service (self-protection off). A killed service
# proves nothing about clean shutdown, the shutdown counters or its thread handles, so those
# assertions are skipped instead of passed (issue #9-6, #9-7).
$script:serviceKilled = $false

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

function Test-Elevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-TestsigningState {
    # Returns the BCD testsigning value as text ('On'/'Off'), or '' when unknown.
    # Issue #9-8: Windows 11 IoT Enterprise LTSC 2024 prints `Yes`/`No` where other builds
    # print `On`/`Off`, so both spellings are folded here and the caller keeps comparing
    # against 'On' only. An unfamiliar spelling is returned as written, so the run log shows
    # it instead of the script quietly calling testsigning off.
    $output = (Invoke-NativeCaptured -FilePath "bcdedit.exe" -Arguments @("/enum", "{current}")).Output
    $match = [regex]::Match($output, "testsigning\s+(\w+)")
    if (-not $match.Success) { return "" }
    $value = $match.Groups[1].Value
    if ($value -eq "Yes" -or $value -eq "On") { return "On" }
    if ($value -eq "No" -or $value -eq "Off") { return "Off" }
    return $value
}

function Remove-ServiceKey {
    if (Test-Path $serviceKey) {
        Remove-Item -Path $serviceKey -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Unload-Filter {
    if (-not $script:loaded) { return }
    $unloadCaptured = Invoke-NativeCaptured -FilePath "fltmc.exe" -Arguments @("unload", $filterName)
    $output = $unloadCaptured.Output
    $code = $unloadCaptured.ExitCode
    Write-Line ("[driver-verify] fltmc unload exit=" + $code + " " + $output.Trim())
    $script:loaded = $false
}

function Remove-DriverInstall {
    # Removes what an install attempt left behind, in the one order that always works:
    # unload first (a loaded filter owns its service key), then the service, then the key,
    # then the driver file. Every step tolerates a missing artefact, so the failure paths and
    # the normal cleanup can both call it (issue #9-3: the load-failure path used to `exit 1`
    # and leave System32\drivers\blackwall_flt.sys and the Services key on the machine).
    Unload-Filter
    $deleteOutput = (Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @("delete", $serviceName)).Output
    Write-Line ("[driver-verify] sc delete: " + $deleteOutput.Trim())
    Remove-ServiceKey
    if (Test-Path $systemDriver) {
        Remove-Item -Path $systemDriver -Force -ErrorAction SilentlyContinue
    }
    Write-Line ("[driver-verify] install cleanup: service key present=" + (Test-Path $serviceKey) + " driver file present=" + (Test-Path $systemDriver))
}

function Get-LogFieldValue {
    # One `key=value` field out of a service log line, or '' when the line does not carry it.
    # The logger writes a value with spaces or '=' in quotes, so quoted values are returned
    # without their quotes; every field this script reads (self_protected, thread_protected,
    # self_protect_status) is a single token.
    param([string]$Line, [string]$Field)
    if ([string]::IsNullOrWhiteSpace($Line)) { return "" }
    $match = [regex]::Match($Line, '(^|\s)' + [regex]::Escape($Field) + '=([^\s\x22]+)')
    if ($match.Success) { return $match.Groups[2].Value }
    return ""
}

function Get-LogFieldLine {
    # The first log line that matches `Pattern`, so the fields of one event can be read
    # together (issue #10-1: the connection line carries the NTSTATUS of the driver's
    # ObRegisterCallbacks, and it is read here instead of asking for a kernel debugger).
    param([string]$Path, [string]$Pattern)
    if (-not (Test-Path $Path)) { return "" }
    foreach ($line in (Get-Content -Path $Path -ErrorAction SilentlyContinue)) {
        if ([string]$line -match $Pattern) { return [string]$line }
    }
    return ""
}

function Describe-NtStatus {
    # The NTSTATUS values a failed ObRegisterCallbacks is known to return, in the words an
    # operator needs. Everything else is reported as unmapped - this table is a convenience,
    # not an authority on what happened in a particular load.
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return "the driver did not report a status"
    }
    if ($Value -eq "unknown") {
        return "the driver does not report a status (built before issue #10)"
    }
    switch ($Value.ToUpperInvariant()) {
        "0X00000000" { return "STATUS_SUCCESS - process and thread callbacks are registered" }
        "0XC0000022" { return "STATUS_ACCESS_DENIED - the registration was refused; /INTEGRITYCHECK in the image and the driver's signature/testing state are the first things to check" }
        "0XC0000023" { return "STATUS_BUFFER_TOO_SMALL - the OB_CALLBACK_REGISTRATION layout did not fit, so this is a driver/build mismatch" }
        "0XC00000BB" { return "STATUS_NOT_SUPPORTED - the registration never ran (self-protection was not attempted)" }
        "0XC000000D" { return "STATUS_INVALID_PARAMETER - the registration was refused as malformed" }
        default { return "not a value this script maps - look it up in the NTSTATUS table" }
    }
}

function Get-FilterAltitude {
    # `fltmc filters` prints: Filter Name | Num Instances | Altitude | Frame.
    # The altitude is the third column, so the whole row is scanned for the first
    # pure number (a filter that is loaded but attached to no volume still lists a
    # row, and its altitude is what proves the attach).
    $output = (Invoke-NativeCaptured -FilePath "fltmc.exe" -Arguments @("filters")).Output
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
    # KH-169: Windows PowerShell 5.1 opens a process handle lazily, so `ExitCode` read after the
    # child has exited is empty unless the handle was opened while it was alive. The VM run that
    # closed issue #15 recorded `service stopped cleanly - exited=True exit_code=unreadable` for
    # exactly this reason (the patch it applied only touched the taskkill line). Opening the
    # handle here turns that into the actual number, so the assertion checks the code.
    if ($null -ne $script:svcProcess) {
        try { $null = $script:svcProcess.Handle } catch { }
    }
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

function Get-ImageDllCharacteristics {
    # Reads IMAGE_OPTIONAL_HEADER.DllCharacteristics out of a PE image, so this check looks at
    # the binary that is about to be loaded rather than at the command line that built it
    # (issue #1-3: ObRegisterCallbacks needs IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY, 0x0080).
    param([string]$Path)
    $stream = $null
    $reader = $null
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        $reader = New-Object System.IO.BinaryReader($stream)
        if ($stream.Length -lt 0x40) { return -1 }
        $stream.Position = 0x3C
        $peOffset = $reader.ReadInt32()
        if ($peOffset -le 0 -or ($peOffset + 0x60) -gt $stream.Length) { return -1 }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) { return -1 }
        $stream.Position = $peOffset + 24
        $magic = $reader.ReadUInt16()
        $dllOffset = $peOffset + 24 + 0x42
        if ($magic -eq 0x20B) { $dllOffset = $peOffset + 24 + 0x46 }
        $stream.Position = $dllOffset
        return [int]$reader.ReadUInt16()
    } catch {
        return -1
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Resolve-SafeSandboxPath {
    # Issue #2-3: `-SandboxDir` is deleted with Remove-Item -Recurse -Force before the run, so
    # a wrong value is destructive. Accept only an absolute, already-normalised path whose
    # leaf names a BlackWall sandbox, that contains no `..`, that is not a drive root or a
    # system location, and (when it already exists) that holds nothing but canary decoys.
    param([string]$Path)
    $result = New-Object psobject
    $result | Add-Member -MemberType NoteProperty -Name FullPath -Value ""
    $result | Add-Member -MemberType NoteProperty -Name IsSafe -Value $false
    $result | Add-Member -MemberType NoteProperty -Name Reason -Value ""

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $result.Reason = "empty"
        return $result
    }
    if ($Path -match '[<>|?*]') {
        $result.Reason = "contains a wildcard or a reserved character"
        return $result
    }
    $segments = $Path.Split([char[]]@([char]92, [char]47))
    foreach ($segment in $segments) {
        if ($segment -eq "..") {
            $result.Reason = "contains '..'"
            return $result
        }
    }
    $full = ""
    try {
        if (-not [System.IO.Path]::IsPathRooted($Path)) {
            $Path = Join-Path (Get-Location).Path $Path
        }
        $full = [System.IO.Path]::GetFullPath($Path)
    } catch {
        $result.Reason = "is not a valid path (" + $_.Exception.Message + ")"
        return $result
    }
    $trimmed = $full.TrimEnd([char]92)
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed -match '^[A-Za-z]:$') {
        $result.Reason = "is a drive root"
        return $result
    }
    $leaf = [System.IO.Path]::GetFileName($trimmed)
    if ($leaf -notlike "*BlackWallSandbox*") {
        $result.Reason = "the folder name does not contain 'BlackWallSandbox'"
        return $result
    }
    $systemRoots = @()
    if (-not [string]::IsNullOrWhiteSpace($env:WINDIR)) { $systemRoots += $env:WINDIR }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) { $systemRoots += $env:ProgramFiles }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { $systemRoots += $env:ProgramData }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) { $systemRoots += $programFilesX86 }
    foreach ($root in $systemRoots) {
        $rootTrimmed = ([string]$root).TrimEnd([char]92)
        if ([string]::IsNullOrWhiteSpace($rootTrimmed)) { continue }
        if ($trimmed -eq $rootTrimmed) { $result.Reason = ("is the system location " + $rootTrimmed); return $result }
        if ($trimmed.StartsWith($rootTrimmed + [string][char]92, [System.StringComparison]::OrdinalIgnoreCase)) {
            $result.Reason = ("is inside the system location " + $rootTrimmed)
            return $result
        }
    }
    if (Test-Path $trimmed) {
        $entries = @(Get-ChildItem -Path $trimmed -Force -ErrorAction SilentlyContinue)
        if ($entries.Count -gt 64) {
            $result.Reason = ("already holds " + $entries.Count + " entries, more than a canary sandbox ever has")
            return $result
        }
        foreach ($entry in $entries) {
            if ($entry.PSIsContainer) {
                $result.Reason = ("already holds a folder (" + $entry.Name + ") that this script would delete")
                return $result
            }
            if ($entry.Name -notlike "*bw_canary_*") {
                $result.Reason = ("already holds " + $entry.Name + ", which is not a canary decoy")
                return $result
            }
        }
    }
    $result.FullPath = $trimmed
    $result.IsSafe = $true
    return $result
}

# ---------------------------------------------------------------- main

try {
    Write-Line "[driver-verify] BlackWall Phase 3 minifilter verification"
    Write-Line ("[driver-verify] driver=" + $driverSys)
    Write-Line ("[driver-verify] service=" + $ServiceExe)
    Write-Line ("[driver-verify] sandbox=" + $SandboxDir)
    Write-Line ("[driver-verify] report=" + $ReportPath)

    # ---- vm guest gate (issue #2-1)
    # This script copies a driver into System32\drivers, writes a service key and runs
    # `fltmc load` on the machine it is started on. On a real PC that is an experiment with
    # the user's working machine, so the firmware identity is checked first and the run is
    # refused with exit 4 when it does not name a virtual machine guest.
    $vm = Get-VirtualMachineEvidence
    Write-Line ("[driver-verify] vm guest=" + $vm.IsGuest + " (" + $vm.Detection + ") manufacturer='" + $vm.Vendor + "' model='" + $vm.Model + "' product='" + $vm.Product + "'")
    Write-Line "[driver-verify] vm guest identity fields compared: system manufacturer, system model, product vendor/name/version, BIOS manufacturer (BIOS serial number and BIOS version are not compared; tokens match on word boundaries - issue #3-1)"
    if ($ConfirmVmGuest) {
        Write-Line "[driver-verify] vm guest asserted by -ConfirmVmGuest"
    }
    if (-not $vm.IsGuest -and -not $ConfirmVmGuest) {
        Write-Line "[driver-verify] REFUSED: this computer is not a virtual machine guest, and this script loads a kernel driver into it."
        Write-Line "[driver-verify] REFUSED: run it inside the disposable Windows 11 VM (or pass -ConfirmVmGuest if the VM identity cannot be read)."
        Write-Line ("[driver-verify] REFUSED: bios='" + $vm.Bios + "'")
        Write-Line "[driver-verify] RESULT: REFUSED (not a VM guest)"
        exit 4
    }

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
    # Issue #9-8: Get-AuthenticodeSignature reports `UnknownError` when it cannot build the
    # certificate chain (a self-signed test certificate, or an offline VM with no revocation
    # endpoint). This assertion proves an embedded signature is present - `NotSigned` is the
    # only failing state - and says so, so PASS is never read as "the chain was verified".
    Add-Check -Name "driver carries a signature" -Condition ($signStatus -ne "NotSigned") `
        -Detail ("status=" + $signStatus + " signer=" + $signSubject + " - an embedded signature is present; the trust chain is NOT verified here (UnknownError is accepted) and testsigning decides whether the kernel accepts it (run driver\sign-driver.ps1 when this is NotSigned)") | Out-Null
    Add-Check -Name "service binary present" -Condition (Test-Path $ServiceExe) -Detail $ServiceExe | Out-Null
    Add-Check -Name "simulator present" -Condition (Test-Path $simExe) -Detail $simExe | Out-Null

    # Issue #1-3: ObRegisterCallbacks needs IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY in the
    # image itself (linker /INTEGRITYCHECK), otherwise it returns STATUS_ACCESS_DENIED and the
    # service silently loses handle-level self-protection (the taskkill assertion below would
    # then fail with no explanation of why). The PE header is read, not the build command line.
    if (Test-Path $driverSys) {
        $dllCharacteristics = Get-ImageDllCharacteristics -Path $driverSys
        $forceIntegrity = $false
        if ($dllCharacteristics -ge 0) {
            $forceIntegrity = (($dllCharacteristics -band 0x0080) -ne 0)
        }
        Add-Check -Name "/INTEGRITYCHECK (IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY)" -Condition $forceIntegrity `
            -Detail ("dll_characteristics=0x" + $dllCharacteristics.ToString("X4") + " - ObRegisterCallbacks fails with STATUS_ACCESS_DENIED without it") | Out-Null
    }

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
    # Issue #2-3: the folder is emptied with Remove-Item -Recurse -Force before the run, so a
    # mistyped -SandboxDir is destructive. Accept only an absolute path without '..', outside
    # system locations, whose leaf names a BlackWall sandbox and which holds nothing but decoys.
    $sandbox = Resolve-SafeSandboxPath -Path $SandboxDir
    if (-not $sandbox.IsSafe) {
        Add-Check -Name "sandbox path is safe" -Condition $false -Detail ("refused '" + $SandboxDir + "': " + $sandbox.Reason) | Out-Null
        exit 1
    }
    $SandboxDir = $sandbox.FullPath
    Write-Line ("[driver-verify] sandbox resolved=" + $SandboxDir)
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
    # Issue #9-1: `sc create` accepts own|share|kernel|filesys|rec|interact for `type=`; the
    # word `filesystem` made it fail with "Invalid type= field" and no service was created, so
    # `fltmc load` ended in 0x800704db ("The specified service does not exist").
    # Issue #9-2: the exit code was not checked, and the `New-Item` calls below create the
    # service key as a side effect - so the next line reported "service key installed" PASS on
    # a machine where nothing had been installed. The create is now an assertion of its own,
    # and the Instances values are only written once it succeeded.
    $createCaptured = Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @(
        "create", $serviceName, "type=", "filesys", "start=", "demand", "error=", "normal",
        "binPath=", "\SystemRoot\System32\drivers\blackwall_flt.sys", "DisplayName=", "BlackWall File Filter")
    $createOutput = $createCaptured.Output
    $createCode = $createCaptured.ExitCode
    Write-Line ("[driver-verify] sc create: exit=" + $createCode + " " + $createOutput.Trim())
    $serviceCreated = Add-Check -Name "sc create (type= filesys start= demand)" -Condition ($createCode -eq 0) `
        -Detail ("exit=" + $createCode + " " + $createOutput.Trim())

    if (-not $serviceCreated) {
        Write-Line "[driver-verify] the service could not be created; removing the driver file this run copied"
        Remove-DriverInstall
        Write-Line "[driver-verify] RESULT: FAIL (service install)"
        exit 1
    }

    New-Item -Path (Join-Path $serviceKey "Instances") -Force | Out-Null
    New-Item -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Force | Out-Null
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances") -Name "DefaultInstance" -Value "BlackWallFlt Instance"
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Name "Altitude" -Value $altitude
    Set-ItemProperty -Path (Join-Path $serviceKey "Instances\BlackWallFlt Instance") -Name "Flags" -Value 0 -Type DWord
    Add-Check -Name "service key installed" -Condition (Test-Path $serviceKey) -Detail ($serviceName + " -> " + $systemDriver) | Out-Null

    $loadCaptured = Invoke-NativeCaptured -FilePath "fltmc.exe" -Arguments @("load", $filterName)
    $loadOutput = $loadCaptured.Output
    $loadCode = $loadCaptured.ExitCode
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
        # Issue #9-3: this used to `exit 1` with the driver copied into System32\drivers and
        # the service key still registered, so the next run started from a machine another
        # experiment had already touched. Clean up first, then fail with the same message.
        Write-Line "[driver-verify] the filter did not load; removing the service key and driver file this run installed"
        Remove-DriverInstall
        Write-Line "[driver-verify] RESULT: FAIL (filter did not load: run 'fltmc load BlackWallFlt' by hand and check the System event log)"
        exit 1
    }

    # Canary file hashes before the attack. The driver deploys four decoys when the
    # service starts, so this is measured after startup below.
    # ---- console service + port connection
    Start-ConsoleService
    # Issue #9-4: the logger quotes the message name (`msg=\"flt_port_connected\"`), so the
    # unquoted pattern could not match a real line. The single-quoted strings below keep the
    # double quotes literal, and `-match` reads the pattern as a regular expression in which a
    # double quote is just itself.
    $connected = Wait-For -Condition { Test-LogContains -Path $svcLog -Pattern 'msg="flt_port_connected"' } -TimeoutSec $StartupTimeoutSec
    Add-Check -Name "service connected to \BlackWallFltPort" -Condition $connected -Detail "service log line flt_port_connected" | Out-Null
    if (-not $connected) { Show-Tail -Path $svcLog -Lines 40 }

    # Issue #10-1: the acknowledgement now carries the NTSTATUS of the driver's
    # ObRegisterCallbacks, so the reason self-protection is missing is in the log instead of
    # only in a kernel debugger. This line is what the next VM run is read for.
    $connectLine = Get-LogFieldLine -Path $svcLog -Pattern 'msg="flt_port_connected"'
    if (-not [string]::IsNullOrWhiteSpace($connectLine)) {
        $selfStatus = Get-LogFieldValue -Line $connectLine -Field "self_protect_status"
        Add-Info ("kernel self-protection: self_protected=" + (Get-LogFieldValue -Line $connectLine -Field "self_protected") + " thread_protected=" + (Get-LogFieldValue -Line $connectLine -Field "thread_protected") + " self_protect_status=" + $selfStatus + " (" + (Describe-NtStatus -Value $selfStatus) + ")")
    }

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
        Test-LogContains -Path $svcLog -Pattern ('msg="flt_canary_blocked" pid=' + $script:simProcess.Id + '\b')
    } -TimeoutSec 30
    Add-Check -Name "filter reported the blocked write with the exact PID" -Condition $blocked -Detail ("pid=" + $script:simProcess.Id) | Out-Null
    if (-not $blocked) { Show-Tail -Path $svcLog -Lines 40 }

    # Issue #9-5: `-or` at the end of a line does not continue an expression inside a command
    # call - the next line became a separate statement, the script block emitted two values and
    # `[bool]` reads a two-element array as true, so this assertion passed without looking at
    # the log. Each test is parenthesised (one boolean is returned) and the patterns carry the
    # log's quotes and the real field names: `msg="detection" pid=<PID>` and
    # `msg="suspended" pids=<PID>[,<PID>...]`.
    $frozen = Wait-For -Condition {
        (Test-LogContains -Path $svcLog -Pattern ('msg="detection" pid=' + $script:simProcess.Id + '\b')) -or
        (Test-LogContains -Path $svcLog -Pattern ('msg="suspended" pids=[0-9,]*\b' + $script:simProcess.Id + '\b'))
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
        # Issue #15: this is the call whose refusal (stderr + exit 128) used to end the run as an
        # exception. The helper returns that text and the code instead, so the assertions after
        # it - the thread handle probe and the clean shutdown - actually run.
        $killCaptured = Invoke-NativeCaptured -FilePath "taskkill.exe" -Arguments @("/F", "/PID", $script:svcProcess.Id)
        $killOutput = $killCaptured.Output
        $killCode = $killCaptured.ExitCode
        Start-Sleep -Milliseconds 700
        $stillAlive = $null -ne (Get-Process -Id $script:svcProcess.Id -ErrorAction SilentlyContinue)
        Add-Check -Name "taskkill /F blocked by ObRegisterCallbacks" -Condition (($killCode -ne 0) -and $stillAlive) `
            -Detail ("exit=" + $killCode + " alive=" + $stillAlive + " " + $killOutput.Trim() + " self_protected=" + (Get-LogFieldValue -Line $connectLine -Field "self_protected") + " self_protect_status=" + (Get-LogFieldValue -Line $connectLine -Field "self_protect_status")) | Out-Null
        if (-not $stillAlive) {
            $script:serviceKilled = $true
        }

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
        # Issue #9-6: when `taskkill /F` succeeded the service is gone, and the probe below
        # enumerated a process that no longer exists, then reported PASS from an empty sample
        # (the same run's acknowledgement said thread_protected=false). This assertion needs a
        # living service; without one it is not answerable, so it is skipped with the reason.
        if (-not $stillAlive) {
            Add-Skip -Name "thread handle rights stripped (THREAD_SUSPEND_RESUME)" -Detail ("the service is already gone (taskkill exit=" + $killCode + " alive=False), so there is no thread of it to open - this needs a running service, and thread_protected=" + (Get-LogFieldValue -Line $connectLine -Field "thread_protected") + " in the connection line")
        } elseif ($null -ne $probeType) {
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
    # Issue #9-7: a service that `taskkill /F` ended has stopped, but not "cleanly", and it
    # never wrote the `shutdown` summary line that carries `flt_blocked`. Reading that counter
    # as 0 then called a working pre-write block "0 blocked verdicts". The counter is asserted
    # only when the summary exists; what proves the driver's block is the `flt_canary_blocked`
    # line and the unchanged canary hash, which are asserted above.
    $exitCode = $null
    if ($exited -and $null -ne $script:svcProcess) {
        try { $exitCode = $script:svcProcess.ExitCode } catch { $exitCode = $null }
    }
    if ($script:serviceKilled) {
        Add-Skip -Name "service stopped cleanly" -Detail ("the service was terminated by taskkill /F because self-protection is off, so there is no clean shutdown to observe (taskkill exit=" + $killCode + ")")
    } elseif ($null -eq $exitCode) {
        # PowerShell 5.1 leaves ExitCode empty when the handle was never opened (KH-169); the
        # end of the process is still evidence, so that is what is judged here.
        Add-Check -Name "service stopped cleanly" -Condition $exited -Detail ("exited=" + $exited + " exit_code=unreadable") | Out-Null
    } else {
        Add-Check -Name "service stopped cleanly" -Condition ($exited -and ($exitCode -eq 0)) -Detail ("exited=" + $exited + " exit_code=" + $exitCode) | Out-Null
    }

    $blockedCount = 0
    $canaryBlockLines = 0
    $logText = ""
    if (Test-Path $svcLog) {
        $logText = [string](Get-Content -Path $svcLog -Raw -ErrorAction SilentlyContinue)
        $canaryBlockLines = [regex]::Matches($logText, 'msg="flt_canary_blocked"').Count
        $counterMatches = [regex]::Matches($logText, "flt_blocked=(\d+)")
        if ($counterMatches.Count -gt 0) {
            $blockedCount = [int]$counterMatches[$counterMatches.Count - 1].Groups[1].Value
        }
    }
    $summaryPresent = ($logText -match 'msg="shutdown"') -and ($logText -match "flt_blocked=")
    if (-not $summaryPresent) {
        Add-Skip -Name "driver reported blocked verdicts" -Detail ("the service did not write its shutdown summary, so flt_blocked cannot be read; the driver's block is visible as " + $canaryBlockLines + " flt_canary_blocked line(s) and the unchanged canary hash")
    } else {
        Add-Check -Name "driver reported blocked verdicts" -Condition ($blockedCount -ge 1) -Detail ("flt_blocked=" + $blockedCount + " (shutdown summary) canary_block_lines=" + $canaryBlockLines) | Out-Null
    }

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

        $deleteOutput = (Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @("delete", $serviceName)).Output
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
        Invoke-NativeCaptured -FilePath "sc.exe" -Arguments @("delete", $serviceName) | Out-Null
        Remove-ServiceKey
        if (Test-Path $systemDriver) {
            Remove-Item -Path $systemDriver -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Line "[driver-verify] RESULT: FAIL (exception)"
    exit 1
}
