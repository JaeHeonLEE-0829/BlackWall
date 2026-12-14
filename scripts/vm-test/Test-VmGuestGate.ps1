<#
.SYNOPSIS
    Checks the VM guest gate that three BlackWall scripts share (issue #4).

.DESCRIPTION
    The gate decides whether this computer is a throwaway Windows VM guest before a script
    copies a kernel driver, trusts a certificate machine-wide, installs an MSI or freezes
    processes. The same two functions live in three scripts:

      * driver/sign-driver.ps1            (test-signs a driver)
      * scripts/vm-test/driver-verify.ps1 (loads the minifilter)
      * scripts/vm-test/run-e2e.ps1       (installs the MSI, runs the freeze pipeline)

    They are deliberately **one text** rather than one shared file: `driver/` is published and
    run on its own (driver/README.md invokes it from the driver folder and the CI smoke calls
    `driver\sign-driver.ps1` directly), so it must not reach out to `scripts/`. This harness
    is what keeps the copies equal and proves the behaviour around them:

      1. `Get-CimInstanceSafe` and `Get-VirtualMachineEvidence` are character-identical in all
         three scripts (a comment trimming is a change; the comparison normalises line
         endings and trailing whitespace only),
      2. the firmware-identity detection answers guest / physical / unknown for nine
         identities - including a physical PC whose BIOS **serial number** and BIOS **version**
         carry VM tokens, and a custom PC named `KVMX1234`, which must not match `KVM`
         (issue #3-1),
      3. run-e2e.ps1's section A gate stops with **exit 4** on a non-guest and lets the run
         continue when `-ConfirmVmGuest` was given,
      4. run-e2e.ps1 forwards `-ConfirmVmGuest` to driver-verify.ps1 **only** when it was given
         to run-e2e.ps1, and never loses the named arguments doing it (KH-159, KH-160).

    Nothing here installs, registers, starts or loads anything: the gate block and the driver
    section are run against stubs in a temporary folder, and `driver-verify.ps1` is a fake
    script that only prints the arguments it received.

    Exit codes: 0 = every check passed, 1 = at least one check failed.

.PARAMETER RepoRoot
    Repository root. Default: two levels above this script (scripts/vm-test -> repository).
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = ""
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
}

$script:passes = 0
$script:failures = 0
$script:workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("BlackWallGateTest_" + (Get-Date -Format "yyyyMMdd_HHmmss"))

function Add-Result {
    param([bool]$Condition, [string]$Name, [string]$Detail = "")
    $suffix = ""
    if (-not [string]::IsNullOrWhiteSpace($Detail)) { $suffix = " - " + $Detail }
    if ($Condition) {
        $script:passes = $script:passes + 1
        Write-Host ("[gate-test] PASS " + $Name + $suffix)
        return
    }
    $script:failures = $script:failures + 1
    Write-Host ("[gate-test] FAIL " + $Name + $suffix)
}

function Get-ParsedScript {
    param([string]$Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        $first = $errors[0]
        throw ("does not parse: " + (Split-Path -Leaf $Path) + " line " + $first.Extent.StartLineNumber + ": " + $first.Message)
    }
    return $ast
}

function Get-FunctionText {
    # The function's own source, with line endings and trailing whitespace normalised: the
    # comparison is about code, not about which editor wrote the file last.
    param([string]$Path, [string]$Name)
    $ast = Get-ParsedScript -Path $Path
    $functions = @($ast.FindAll({
        param($node)
        return ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($node.Name -eq $Name)
    }, $true))
    if ($functions.Count -eq 0) {
        throw ("function " + $Name + " not found in " + (Split-Path -Leaf $Path))
    }
    $text = [string]$functions[0].Extent.Text
    $text = $text -replace "`r`n", "`n"
    $lines = @()
    foreach ($line in ($text -split "`n")) { $lines += $line.TrimEnd() }
    return (($lines -join "`n").Trim())
}

function Invoke-Harness {
    # Runs a generated script in this process (`&` keeps its `exit` inside it and reports the
    # code as $LASTEXITCODE) and returns its output and exit code. Named arguments are splatted
    # as a hashtable: an array would bind positionally (KH-160).
    #
    # $LASTEXITCODE is an automatic variable that a script only updates when it calls `exit`,
    # so it is cleared first: otherwise a harness that returned normally would report the
    # code of the previous one (``CONTINUED`` with exit 4 - found while writing this test).
    param([string]$Path, [hashtable]$Parameters = @{})
    $global:LASTEXITCODE = 0
    $output = @(& $Path @Parameters 2>&1)
    $code = $global:LASTEXITCODE
    $text = ""
    foreach ($line in $output) { $text = $text + [string]$line + "`n" }
    return @{ ExitCode = $code; Text = $text }
}

function Write-TextFile {
    param([string]$Path, [string]$Text)
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Set-Content -Path $Path -Value $Text -Encoding utf8
}

# ---------------------------------------------------------------- 1. one text, three scripts

$signPath = Join-Path $RepoRoot "driver/sign-driver.ps1"
$verifyPath = Join-Path $RepoRoot "scripts/vm-test/driver-verify.ps1"
$e2ePath = Join-Path $RepoRoot "scripts/vm-test/run-e2e.ps1"

$copies = @(
    @{ Label = "driver/sign-driver.ps1"; Path = $signPath },
    @{ Label = "scripts/vm-test/driver-verify.ps1"; Path = $verifyPath },
    @{ Label = "scripts/vm-test/run-e2e.ps1"; Path = $e2ePath }
)

$gateTexts = @{}
foreach ($copy in $copies) {
    if (-not (Test-Path $copy.Path)) {
        Add-Result -Condition $false -Name ("gate copies: " + $copy.Label + " exists")
        continue
    }
    $gateTexts[$copy.Label] = (Get-FunctionText -Path $copy.Path -Name "Get-VirtualMachineEvidence")
}

$referenceLabel = "driver/sign-driver.ps1"
foreach ($copy in $copies) {
    if (-not $gateTexts.ContainsKey($copy.Label)) { continue }
    if (-not $gateTexts.ContainsKey($referenceLabel)) { continue }
    $same = ($gateTexts[$copy.Label] -eq $gateTexts[$referenceLabel])
    $detail = ""
    if (-not $same) {
        $referenceLines = ($gateTexts[$referenceLabel] -split "`n")
        $otherLines = ($gateTexts[$copy.Label] -split "`n")
        $detail = ("reference " + $referenceLines.Count + " lines, this copy " + $otherLines.Count + " lines")
    }
    Add-Result -Condition $same -Name ("Get-VirtualMachineEvidence is the same text in " + $copy.Label) -Detail $detail
}

$cimTexts = @{}
foreach ($copy in $copies) {
    if (-not (Test-Path $copy.Path)) { continue }
    $cimTexts[$copy.Label] = (Get-FunctionText -Path $copy.Path -Name "Get-CimInstanceSafe")
}
foreach ($copy in $copies) {
    if (-not $cimTexts.ContainsKey($copy.Label)) { continue }
    if (-not $cimTexts.ContainsKey($referenceLabel)) { continue }
    Add-Result -Condition ($cimTexts[$copy.Label] -eq $cimTexts[$referenceLabel]) -Name ("Get-CimInstanceSafe is the same text in " + $copy.Label)
}

# ---------------------------------------------------------------- 2. what the detection answers

$detectionCases = @(
    @{
        Name = "GitHub Actions runner (Azure VM)"
        System = @{ Manufacturer = "Microsoft Corporation"; Model = "Virtual Machine" }
        Product = @{ Vendor = "Microsoft Corporation"; Name = "Virtual Machine"; Version = "Hyper-V" }
        Bios = @{ Manufacturer = "Microsoft Corporation" }
        ExpectGuest = $true
    },
    @{
        Name = "VMware guest"
        System = @{ Manufacturer = "VMware, Inc."; Model = "VMware Virtual Platform" }
        Product = @{ Vendor = "VMware, Inc."; Name = "VMware Virtual Platform"; Version = "None" }
        Bios = @{ Manufacturer = "VMware, Inc." }
        ExpectGuest = $true
    },
    @{
        Name = "VirtualBox guest (innotek)"
        System = @{ Manufacturer = "innotek GmbH"; Model = "VirtualBox" }
        Product = @{ Vendor = "innotek GmbH"; Name = "VirtualBox"; Version = "1.2" }
        Bios = @{ Manufacturer = "innotek GmbH" }
        ExpectGuest = $true
    },
    @{
        Name = "QEMU/KVM guest"
        System = @{ Manufacturer = "QEMU"; Model = "Standard PC (Q35 + ICH9, 2009)" }
        Product = @{ Vendor = "QEMU"; Name = "Standard PC (Q35 + ICH9, 2009)"; Version = "pc-q35-8.2" }
        Bios = @{ Manufacturer = "SeaBIOS" }
        ExpectGuest = $true
    },
    @{
        Name = "Xen guest (HVM domU)"
        System = @{ Manufacturer = "Xen"; Model = "HVM domU" }
        Product = @{ Vendor = "Xen"; Name = "HVM domU"; Version = "4.17" }
        Bios = @{ Manufacturer = "Xen" }
        ExpectGuest = $true
    },
    @{
        Name = "physical Dell XPS whose BIOS serial holds KVM and BIOS version holds VBOX"
        System = @{ Manufacturer = "Dell Inc."; Model = "XPS 13 9310" }
        Product = @{ Vendor = "Dell Inc."; Name = "XPS 13 9310"; Version = "1.0" }
        Bios = @{ Manufacturer = "Dell Inc."; SerialNumber = "KVM1234567"; SMBIOSBIOSVersion = "VBOX 1.0.42" }
        ExpectGuest = $false
    },
    @{
        Name = "custom PC named KVMX1234 (a token inside a longer word)"
        System = @{ Manufacturer = "KVMX1234"; Model = "Custom PC" }
        Product = @{ Vendor = "KVMX1234"; Name = "Custom PC"; Version = "" }
        Bios = @{ Manufacturer = "American Megatrends Inc." }
        ExpectGuest = $false
    },
    @{
        Name = "physical ASUS laptop"
        System = @{ Manufacturer = "ASUSTeK COMPUTER INC."; Model = "ASUS TUF Gaming A15" }
        Product = @{ Vendor = "ASUSTeK COMPUTER INC."; Name = "ASUS TUF Gaming A15"; Version = "1.0" }
        Bios = @{ Manufacturer = "American Megatrends Inc." }
        ExpectGuest = $false
    },
    @{
        Name = "identity cannot be read"
        System = $null
        Product = $null
        Bios = $null
        ExpectGuest = $false
        ExpectUnknown = $true
    }
)

$caseTable = @{}
$expectTable = @{}
foreach ($case in $detectionCases) {
    $caseTable[$case.Name] = @{ System = $case.System; Product = $case.Product; Bios = $case.Bios }
    $expect = @{ Guest = [bool]$case.ExpectGuest }
    if ($case.ContainsKey("ExpectUnknown")) { $expect["Unknown"] = [bool]$case.ExpectUnknown }
    $expectTable[$case.Name] = $expect
}

$caseJson = ($caseTable | ConvertTo-Json -Depth 6 -Compress)
$expectJson = ($expectTable | ConvertTo-Json -Depth 4 -Compress)

$detectionHarness = @'
param([string]$CasesJson, [string]$CaseName)

$script:cases = ($CasesJson | ConvertFrom-Json)
$case = $script:cases.PSObject.Properties[$CaseName].Value
$script:current = $case

function Get-CimInstanceSafe {
    param([string]$ClassName)
    if ($ClassName -eq "Win32_ComputerSystem") { return $script:current.System }
    if ($ClassName -eq "Win32_ComputerSystemProduct") { return $script:current.Product }
    if ($ClassName -eq "Win32_BIOS") { return $script:current.Bios }
    return $null
}

@@GATE@@

$vm = Get-VirtualMachineEvidence
Write-Output ("IsGuest=" + $vm.IsGuest)
Write-Output ("Detection=" + $vm.Detection)
Write-Output ("Fields=" + $vm.Vendor + "|" + $vm.Model + "|" + $vm.Product + "|" + $vm.Bios)
'@

if ($gateTexts.ContainsKey("scripts/vm-test/run-e2e.ps1")) {
    $detectionHarness = $detectionHarness.Replace("@@GATE@@", $gateTexts["scripts/vm-test/run-e2e.ps1"])
    $detectionHarnessPath = Join-Path $script:workDir "detect-gate.ps1"
    Write-TextFile -Path $detectionHarnessPath -Text $detectionHarness

    foreach ($case in $detectionCases) {
        $run = Invoke-Harness -Path $detectionHarnessPath -Parameters @{ CasesJson = $caseJson; CaseName = $case.Name }
        $isGuest = $null
        $detection = ""
        foreach ($line in ($run.Text -split "`n")) {
            $text = $line.Trim()
            if ($text.StartsWith("IsGuest=")) { $isGuest = ($text.Substring(8) -eq "True") }
            if ($text.StartsWith("Detection=")) { $detection = $text.Substring(10) }
        }
        $expected = $expectTable[$case.Name]
        $ok = ($null -ne $isGuest) -and ($isGuest -eq $expected["Guest"])
        if ($ok -and $expected.ContainsKey("Unknown") -and $expected["Unknown"]) {
            $ok = $detection.StartsWith("unknown")
        }
        Add-Result -Condition $ok -Name ("detection: " + $case.Name) -Detail ("guest=" + $isGuest + ", " + $detection)
    }
} else {
    Add-Result -Condition $false -Name "detection: run-e2e.ps1's gate was available to test"
}

# ---------------------------------------------------------------- 3. run-e2e's gate stops

$gateBlock = ""
$ast = Get-ParsedScript -Path $e2ePath
$ifStatements = @($ast.FindAll({
    param($node)
    return ($node -is [System.Management.Automation.Language.IfStatementAst])
}, $true))
foreach ($candidate in $ifStatements) {
    $conditionText = [string]$candidate.Clauses[0].Item1.Extent.Text
    $bodyText = [string]$candidate.Clauses[0].Item2.Extent.Text
    if (($conditionText.Contains("vm.IsGuest")) -and ($bodyText.Contains("exit 4"))) {
        $gateBlock = [string]$candidate.Extent.Text
        break
    }
}
Add-Result -Condition (-not [string]::IsNullOrWhiteSpace($gateBlock)) -Name "run-e2e.ps1 has one if-block that refuses a non-guest with exit 4"

if (-not [string]::IsNullOrWhiteSpace($gateBlock)) {
    $refusalHarness = @'
param([string]$IsGuest, [switch]$ConfirmVmGuest)

function Add-Info { param([string]$Message) Write-Output ("INFO " + $Message) }
function Add-Refused { param([string]$Section, [string]$Name, [string]$Detail = "") Write-Output ("REFUSED " + $Section + " " + $Name + " - " + $Detail) }
function Add-Check { param([string]$Section, [string]$Name, [bool]$Condition, [string]$Detail = "") Write-Output ("CHECK " + $Condition + " " + $Detail); return $Condition }

$script:refused = $false
$vm = New-Object psobject
$vm | Add-Member -MemberType NoteProperty -Name IsGuest -Value ([bool]::Parse($IsGuest))
$vm | Add-Member -MemberType NoteProperty -Name Detection -Value "test harness identity"

@@GATE@@

Write-Output "CONTINUED"
exit 0
'@
    $refusalHarness = $refusalHarness.Replace("@@GATE@@", $gateBlock)
    $refusalPath = Join-Path $script:workDir "refuse-gate.ps1"
    Write-TextFile -Path $refusalPath -Text $refusalHarness

    $nonGuest = Invoke-Harness -Path $refusalPath -Parameters @{ IsGuest = "false" }
    Add-Result -Condition ($nonGuest.ExitCode -eq 4) -Name "a non-guest stops the run with exit 4" -Detail ("exit=" + $nonGuest.ExitCode)
    Add-Result -Condition ($nonGuest.Text.Contains("REFUSED")) -Name "the refusal is recorded, not just printed" -Detail $nonGuest.Text.Trim().Replace("`n", " | ")
    Add-Result -Condition (-not $nonGuest.Text.Contains("CONTINUED")) -Name "nothing after the gate runs on a non-guest"

    $asserted = Invoke-Harness -Path $refusalPath -Parameters @{ IsGuest = "false"; ConfirmVmGuest = $true }
    Add-Result -Condition (($asserted.ExitCode -eq 0) -and $asserted.Text.Contains("CONTINUED")) -Name "-ConfirmVmGuest lets an unreadable identity continue" -Detail ("exit=" + $asserted.ExitCode)

    $guest = Invoke-Harness -Path $refusalPath -Parameters @{ IsGuest = "true" }
    Add-Result -Condition (($guest.ExitCode -eq 0) -and $guest.Text.Contains("CONTINUED")) -Name "a detected guest continues without the switch" -Detail ("exit=" + $guest.ExitCode)
}

# ---------------------------------------------------------------- 4. the switch is forwarded

$driverSectionText = ""
$functions = @($ast.FindAll({
    param($node)
    return ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($node.Name -eq "Invoke-DriverSection")
}, $true))
if ($functions.Count -gt 0) {
    $driverSectionText = [string]$functions[0].Extent.Text
}
Add-Result -Condition (-not [string]::IsNullOrWhiteSpace($driverSectionText)) -Name "run-e2e.ps1 has Invoke-DriverSection"

if (-not [string]::IsNullOrWhiteSpace($driverSectionText)) {
    $fakeRoot = Join-Path $script:workDir "fakeroot"
    $fakeVerify = @'
param(
    [string]$DriverDir,
    [string]$SandboxDir,
    [string]$Configuration,
    [string]$ReportPath,
    [switch]$ConfirmVmGuest
)
$switch = "off"
if ($ConfirmVmGuest) { $switch = "on" }
Write-Output ("fake driver-verify DriverDir=" + $DriverDir + " SandboxDir=" + $SandboxDir + " Configuration=" + $Configuration + " ReportPath=" + $ReportPath + " ConfirmVmGuest=" + $switch)
exit 0
'@
    Write-TextFile -Path (Join-Path $fakeRoot "driver-verify.ps1") -Text $fakeVerify

    $sectionHarness = @'
param([switch]$ConfirmVmGuest)

$scriptRoot = "__FAKE_ROOT__"
$SandboxDir = "__SANDBOX__"
$Configuration = "release"
$DriverDir = "__DRIVER_DIR__"
$artifactsDir = "__ARTIFACTS__"
$stamp = "gatetest"

function Add-Info { param([string]$Message) Write-Output ("INFO " + $Message) }
function Add-Check { param([string]$Section, [string]$Name, [bool]$Condition, [string]$Detail = "") Write-Output ("CHECK " + $Condition + " " + $Name + " - " + $Detail); return $Condition }
function Add-Skip { param([string]$Section, [string]$Name, [string]$Detail = "") Write-Output ("SKIP " + $Name) }
function Add-Failure { param([string]$Section, [string]$Message) Write-Output ("FAILURE " + $Message) }
function Show-LogTail { param([string]$Path, [int]$Lines = 40) Write-Output ("TAIL " + $Path) }

@@SECTION@@

Invoke-DriverSection
Write-Output "DONE"
exit 0
'@
    $sectionHarness = $sectionHarness.Replace("@@SECTION@@", $driverSectionText)
    $sectionHarness = $sectionHarness.Replace("__FAKE_ROOT__", $fakeRoot)
    $sectionHarness = $sectionHarness.Replace("__SANDBOX__", (Join-Path $script:workDir "BlackWallSandbox_gate"))
    $sectionHarness = $sectionHarness.Replace("__DRIVER_DIR__", (Join-Path $script:workDir "driver-release"))
    $sectionHarness = $sectionHarness.Replace("__ARTIFACTS__", (Join-Path $script:workDir "artifacts"))
    $sectionPath = Join-Path $script:workDir "driver-section.ps1"
    Write-TextFile -Path $sectionPath -Text $sectionHarness

    $without = Invoke-Harness -Path $sectionPath
    Add-Result -Condition (($without.ExitCode -eq 0) -and $without.Text.Contains("DONE")) -Name "the driver section completes against a fake driver-verify.ps1" -Detail ("exit=" + $without.ExitCode)
    Add-Result -Condition ($without.Text.Contains("ConfirmVmGuest=off")) -Name "no -ConfirmVmGuest reaches driver-verify.ps1 when run-e2e.ps1 was not given it"
    Add-Result -Condition ($without.Text.Contains("DriverDir=" + (Join-Path $script:workDir "driver-release"))) -Name "the named arguments keep their names and values (not shifted, KH-160)" -Detail ($without.Text -split "`n")[0]

    $with = Invoke-Harness -Path $sectionPath -Parameters @{ ConfirmVmGuest = $true }
    Add-Result -Condition ($with.Text.Contains("ConfirmVmGuest=on")) -Name "-ConfirmVmGuest is forwarded when run-e2e.ps1 was given it"
}

# ---------------------------------------------------------------- summary

try {
    if (Test-Path $script:workDir) { Remove-Item -Path $script:workDir -Recurse -Force -ErrorAction SilentlyContinue }
} catch {
    Write-Host ("[gate-test] could not remove " + $script:workDir + ": " + $_.Exception.Message)
}

Write-Host ("[gate-test] checks=" + ($script:passes + $script:failures) + " pass=" + $script:passes + " fail=" + $script:failures)
if ($script:failures -ne 0) {
    Write-Host "[gate-test] RESULT: FAIL"
    exit 1
}
Write-Host "[gate-test] RESULT: PASS"
exit 0
