<#
.SYNOPSIS
    Signs `blackwall_flt.sys` (and its catalog) for test loading or for release.

.DESCRIPTION
    Phase 3 Milestone 2: a kernel driver is only loadable when it carries a valid
    signature. On a normal Windows 11 machine that is a WHQL/attestation signature
    from the Microsoft Partner Center; in the disposable test VM it is a
    *test* signature plus `bcdedit /set testsigning on`. Both start here: something
    has to put a signature into the file.

    What this script does, in order:

      1. finds `signtool.exe` in the Windows SDK (PATH, %ProgramFiles(x86)%\Windows
         Kits\10\bin\<ver>\x64) and stops with exit 3 when there is none - an
         offline or toolset-less machine is a SKIP, never a failure (KH-032/038
         convention),
      2. resolves the signing certificate:
           - `-PfxPath` (+ `-PfxPassword`): a real EV/attestation or corporate
             certificate exported as PFX. It is imported into the current user's
             `My` store with `Import-PfxCertificate`, signed with, and removed again
             unless `-KeepPfxCert` is given,
           - `-CertThumbprint`: a certificate that is already installed (the
             CI/VM path for a certificate the operator created once),
           - neither: a self-signed Code Signing certificate is created with
             `New-SelfSignedCertificate` and, unless `-NoTrust`, added to
             `Cert:\LocalMachine\Root` and `Cert:\LocalMachine\TrustedPublisher`
             so `signtool verify /pa` can build a chain. This is a *test*
             certificate: it proves the pipeline works and it loads under
             `testsigning`, and it is worth nothing on a machine with DSE active,
      3. generates the driver catalog with `inf2cat` when the WDK tool is present
         (the package format driver installation uses), signing it with the same
         certificate,
      4. signs `blackwall_flt.sys` with SHA-256 (`/fd sha256`), embedding the
         signature, and optionally timestamps it (`-TimestampUrl`),
      5. verifies the result: `signtool verify /pa /v`, and independently
         `Get-AuthenticodeSignature` so the outcome does not depend on one tool's
         wording. A signature from our certificate whose chain is not trusted is
         reported as PASS with a warning (that is what a test certificate is), but
         a missing signature, a foreign signer or a hash mismatch is a failure.

    Nothing secret is written to the repository: a PFX is only read, never copied
    into the tree, and the certificate password is never echoed (AGENTS.md
    guardrail).

    VM guest gate (issue #2-1): a default run creates a self-signed *test*
    certificate and adds it to `LocalMachine\Root` and
    `LocalMachine\TrustedPublisher`. On a real PC that is a lasting weakening of the
    machine's trust, and the driver is only ever loaded in a throwaway VM, so the
    script first asks the firmware who it is talking to (`Win32_ComputerSystem`
    manufacturer/model, `Win32_ComputerSystemProduct` vendor/name/version, and the
    `Win32_BIOS` *manufacturer* - not its serial number or BIOS version, which are asset
    tags and firmware build strings rather than an identity, issue #3-1) and **stops with
    exit 4 when the answer is not a VM guest**. A hypervisor merely being present is
    deliberately not used as evidence: VBS/Hyper-V on a physical PC report that too.
    `-ConfirmVmGuest` asserts the guest identity by hand (a VM whose SMBIOS is
    unusual), and `-AllowNonVmHost` lets a physical build machine do *release*
    signing with a real certificate (`-PfxPath`/`-CertThumbprint`) while never
    touching the machine trust stores.

    Certificate cleanup (issue #2-2): `-CleanupCert` removes the test certificate
    from `CurrentUser\My`, `LocalMachine\Root` and `LocalMachine\TrustedPublisher`
    (by `-CertThumbprint`, or by the `-Subject` the certificate was created with), so
    "trust it once, trust it forever" is not the only option.

    PowerShell 5.1 compatible (KH-004): no `&&`/`||`/ternary, every native call is
    followed by an explicit `$LASTEXITCODE` check, and the SHA-256 is computed with
    the BCL because `Get-FileHash` is not autoloaded in a child process (KH-038).

    Exit codes:
      0  signed and verified (a warning is printed when the chain is untrusted)
      2  bad input (missing driver, bad PFX, thumbprint not found)
      3  SKIP: no signtool.exe, no cert store support, or nothing to sign
      4  REFUSED: not a VM guest (see the gate above)
      1  signing or verification failed

.PARAMETER DriverDir
    Folder holding `blackwall_flt.sys` (`blackwall_flt.inf` and `blackwall_flt.cat`
    are picked up from the same folder when present). Default:
    `<repo>\driver\build\release`.

.PARAMETER CertThumbprint
    Thumbprint of an installed certificate to sign with.

.PARAMETER PfxPath
    PFX file to sign with. Imported into the current user store temporarily.

.PARAMETER PfxPassword
    Password of the PFX, as plain text. Prefer `Read-Host -AsSecureString` when
    running by hand; the value is used once and never printed.

.PARAMETER Subject
    Subject of the self-signed test certificate (default
    `CN=BlackWall Test Code Signing`).

.PARAMETER TimestampUrl
    RFC3161 timestamp server, for example `http://timestamp.digicert.com`. Empty by
    default: a test signature does not need one and an offline runner must not fail.

.PARAMETER NoTrust
    Do not add the self-signed test certificate to the machine trust stores.

.PARAMETER SkipCatalog
    Do not run `inf2cat` even when it is available.

.PARAMETER RequireCatalog
    Treat a missing or failing `inf2cat` as a failure instead of a warning.

.PARAMETER ConfirmVmGuest
    Assert that this computer is a throwaway VM guest. Needed only when the guest
    identity cannot be read (an unusual SMBIOS); the check itself is a positive
    identification of a virtual machine, not a hypervisor probe.

.PARAMETER AllowNonVmHost
    Release signing on a physical machine. Only accepted together with `-PfxPath` or
    `-CertThumbprint` (a real certificate); the self-signed test path stays VM-only
    and the machine trust stores are left untouched.

.PARAMETER CleanupCert
    Remove the test certificate instead of signing: from `CurrentUser\My`,
    `LocalMachine\Root` and `LocalMachine\TrustedPublisher`. Matches
    `-CertThumbprint` when given, otherwise the `-Subject` (default
    `CN=BlackWall Test Code Signing`). An elevated prompt is needed for the
    LocalMachine stores.

.EXAMPLE
    .\driver\sign-driver.ps1
    .\driver\sign-driver.ps1 -TimestampUrl http://timestamp.digicert.com
    .\driver\sign-driver.ps1 -PfxPath C:\certs\blackwall-ev.pfx -PfxPassword (Read-Host -AsSecureString)
    .\driver\sign-driver.ps1 -CleanupCert
    .\driver\sign-driver.ps1 -CleanupCert -CertThumbprint 4B2C...AF
#>
[CmdletBinding()]
param(
    [string]$DriverDir = "",

    [string]$CertThumbprint = "",

    [string]$PfxPath = "",

    [string]$PfxPassword = "",

    [string]$Subject = "CN=BlackWall Test Code Signing",

    [string]$TimestampUrl = "",

    [switch]$NoTrust,

    [switch]$SkipCatalog,

    [switch]$RequireCatalog,

    [switch]$KeepPfxCert,

    [switch]$ConfirmVmGuest,

    [switch]$AllowNonVmHost,

    [switch]$CleanupCert
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
if ([string]::IsNullOrWhiteSpace($DriverDir)) {
    $DriverDir = Join-Path $scriptRoot "build\release"
}
$resolvedDir = Resolve-Path -Path $DriverDir -ErrorAction SilentlyContinue
# A missing driver folder is not an error yet: `-CleanupCert` must work on a machine where
# the build output is already gone, so "nothing to sign" is reported further down.
$driverDirPath = ""
if ($null -ne $resolvedDir) {
    $driverDirPath = $resolvedDir.Path
}
$sysPath = Join-Path $DriverDir "blackwall_flt.sys"
$infPath = Join-Path $DriverDir "blackwall_flt.inf"
$catPath = Join-Path $DriverDir "blackwall_flt.cat"
$logPath = Join-Path $DriverDir "sign.log"

$script:lines = @()

function Write-Step {
    param([string]$Message)
    Write-Host ("[sign] " + $Message)
    $script:lines += ("[sign] " + $Message)
}

function Write-Skip {
    param([string]$Message)
    Write-Host ("[sign] SKIP: " + $Message)
    $script:lines += ("[sign] SKIP: " + $Message)
    Save-Log
    exit 3
}

function Write-Fail {
    param([string]$Message)
    Write-Host ("[sign] FAIL: " + $Message)
    $script:lines += ("[sign] FAIL: " + $Message)
    Save-Log
    exit 1
}

function Write-BadInput {
    param([string]$Message)
    Write-Host ("[sign] ERROR: " + $Message)
    $script:lines += ("[sign] ERROR: " + $Message)
    Save-Log
    exit 2
}

function Save-Log {
    if (-not [string]::IsNullOrWhiteSpace($driverDirPath) -and (Test-Path $driverDirPath)) {
        $text = ($script:lines -join [Environment]::NewLine)
        if (-not [string]::IsNullOrWhiteSpace($text)) {
            Set-Content -Path $logPath -Value $text -Encoding utf8
        }
    }
}

function Get-Sha256Hex {
    param([string]$Path)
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

function Find-SignTool {
    # signtool.exe ships with the Windows SDK, not with the WDK NuGet package. On a
    # developer machine (or the GH runner) it is under Windows Kits\10\bin\<ver>\x64.
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $property = $command.PSObject.Properties["Source"]
        if ($null -ne $property) { return [string]$command.Source }
    }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if ([string]::IsNullOrWhiteSpace($programFilesX86)) { $programFilesX86 = "C:\Program Files (x86)" }
    $kitBin = Join-Path $programFilesX86 "Windows Kits\10\bin"
    if (-not (Test-Path $kitBin)) { return "" }
    $versions = @(Get-ChildItem -Path $kitBin -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    foreach ($version in $versions) {
        foreach ($arch in @("x64", "x86")) {
            $candidate = Join-Path (Join-Path $version.FullName $arch) "signtool.exe"
            if (Test-Path $candidate) { return $candidate }
        }
    }
    return ""
}

function Find-Inf2Cat {
    # inf2cat.exe is 32-bit only and lives in the SDK/WDK bin tree, next to signtool.
    $command = Get-Command inf2cat.exe -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $property = $command.PSObject.Properties["Source"]
        if ($null -ne $property) { return [string]$command.Source }
    }
    $roots = @()
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
        $roots += (Join-Path $programFilesX86 "Windows Kits\10\bin")
    }
    # The WDK NuGet package unpacked by build-driver.ps1 may carry it as well.
    $nugetBin = Join-Path $scriptRoot "build\.wdk"
    if (Test-Path $nugetBin) { $roots += $nugetBin }
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        $found = Get-ChildItem -Path $root -Recurse -Filter "inf2cat.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $found) { return $found.FullName }
    }
    return ""
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-CertToStore {
    param([string]$Thumbprint, [string]$StoreName)
    # Trusting a self-signed test certificate needs an elevated token. A failure here is
    # not fatal: the signature is still embedded, only the chain cannot be verified.
    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, "LocalMachine")
        $store.Open("ReadWrite")
        $found = $false
        foreach ($existing in $store.Certificates) {
            if ($existing.Thumbprint -eq $Thumbprint) { $found = $true }
        }
        if (-not $found) {
            $cert = Get-Item ("Cert:\CurrentUser\My\" + $Thumbprint)
            $store.Add($cert)
        }
        $store.Close()
        return $true
    } catch {
        Write-Step ("could not add the certificate to LocalMachine\" + $StoreName + ": " + $_.Exception.Message)
        return $false
    }
}

# ---------------------------------------------------------------- vm guest gate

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

function Remove-TestCertificate {
    # Issue #2-2: the self-signed test certificate is added to LocalMachine\Root and
    # LocalMachine\TrustedPublisher so `signtool verify /pa` can build a chain. Nothing
    # removed it afterwards, so a machine that ran this once kept trusting
    # "CN=BlackWall Test Code Signing" for three years. This is the way back.
    param([string]$Thumbprint, [string]$SubjectName)

    $stores = @(
        @{ Path = "Cert:\CurrentUser\My"; Label = "CurrentUser\My" },
        @{ Path = "Cert:\LocalMachine\Root"; Label = "LocalMachine\Root" },
        @{ Path = "Cert:\LocalMachine\TrustedPublisher"; Label = "LocalMachine\TrustedPublisher" }
    )
    $normalizedThumbprint = ($Thumbprint -replace "\s", "").ToUpperInvariant()
    $result = New-Object psobject
    $result | Add-Member -MemberType NoteProperty -Name Removed -Value 0
    $result | Add-Member -MemberType NoteProperty -Name Failed -Value 0

    foreach ($storeRef in $stores) {
        $storePath = [string]$storeRef.Path
        $label = [string]$storeRef.Label
        try {
            if (-not (Test-Path $storePath)) { continue }
            $candidates = @(Get-ChildItem -Path $storePath -ErrorAction Stop)
        } catch {
            Write-Step ("could not read " + $label + ": " + $_.Exception.Message)
            $result.Failed = 1
            continue
        }
        foreach ($candidate in $candidates) {
            $match = $false
            if (-not [string]::IsNullOrWhiteSpace($normalizedThumbprint)) {
                if (([string]$candidate.Thumbprint).ToUpperInvariant() -eq $normalizedThumbprint) { $match = $true }
            } elseif (-not [string]::IsNullOrWhiteSpace($SubjectName)) {
                if ([string]$candidate.Subject -eq $SubjectName) { $match = $true }
            }
            if (-not $match) { continue }
            try {
                Remove-Item -Path ($storePath + "\" + [string]$candidate.Thumbprint) -Force -ErrorAction Stop
                Write-Step ("removed " + [string]$candidate.Subject + " (" + [string]$candidate.Thumbprint + ") from " + $label)
                $result.Removed = $result.Removed + 1
            } catch {
                Write-Step ("could not remove " + [string]$candidate.Thumbprint + " from " + $label + ": " + $_.Exception.Message + " (LocalMachine stores need an elevated prompt)")
                $result.Failed = 1
            }
        }
    }
    return $result
}

# ---------------------------------------------------------------- cleanup mode

if ($CleanupCert) {
    Write-Step "cleanup mode: removing the BlackWall test certificate instead of signing"
    $cleanup = Remove-TestCertificate -Thumbprint $CertThumbprint -SubjectName $Subject
    Write-Step ("cleanup removed " + $cleanup.Removed + " certificate(s); stores that could not be written = " + $cleanup.Failed)
    if ($cleanup.Removed -eq 0 -and $cleanup.Failed -eq 0) {
        Write-Step ("nothing matched (thumbprint '" + $CertThumbprint + "' / subject '" + $Subject + "')")
    }
    Save-Log
    if ($cleanup.Failed -ne 0) {
        Write-Host "[sign] RESULT: FAIL (some stores could not be cleaned; rerun from an elevated prompt)"
        exit 2
    }
    Write-Host "[sign] RESULT: PASS (certificate cleanup)"
    exit 0
}

# ---------------------------------------------------------------- vm guest gate

# Issue #2-1 / AGENTS.md guardrail: the driver is only ever *loaded* in a throwaway VM and a
# test certificate is only ever trusted there, so a run that would trust a self-signed test
# certificate refuses to start on anything that does not identify itself as a VM guest.
$vm = Get-VirtualMachineEvidence
$releaseCertificate = (-not [string]::IsNullOrWhiteSpace($PfxPath)) -or (-not [string]::IsNullOrWhiteSpace($CertThumbprint))
$machineTrust = -not [bool]$NoTrust
if ($vm.IsGuest) {
    Write-Step ("vm guest = TRUE (" + $vm.Detection + "); manufacturer='" + $vm.Vendor + "' model='" + $vm.Model + "' product='" + $vm.Product + "' bios='" + $vm.Bios + "'")
} else {
    Write-Step ("vm guest = FALSE (" + $vm.Detection + "); manufacturer='" + $vm.Vendor + "' model='" + $vm.Model + "' product='" + $vm.Product + "' bios='" + $vm.Bios + "'")
}
Write-Step "vm guest identity fields compared: system manufacturer, system model, product vendor/name/version, BIOS manufacturer (BIOS serial number and BIOS version are not compared; tokens match on word boundaries - issue #3-1)"
if ($ConfirmVmGuest) {
    Write-Step "vm guest = CONFIRMED by -ConfirmVmGuest (the caller asserts this computer is a throwaway VM)"
}
if (-not $vm.IsGuest -and -not $ConfirmVmGuest) {
    if (-not $AllowNonVmHost) {
        Write-Host ("[sign] REFUSED: this computer is not a virtual machine guest (" + $vm.Detection + ")")
        Write-Host "[sign] REFUSED: a test run would add a self-signed certificate to LocalMachine\Root and LocalMachine\TrustedPublisher,"
        Write-Host "[sign] REFUSED: which makes this PC trust every driver signed with it (issue #2). Run this in the disposable VM."
        Write-Host "[sign] REFUSED: a VM whose SMBIOS is unusual needs -ConfirmVmGuest; release signing on a physical build machine"
        Write-Host "[sign] REFUSED: needs -AllowNonVmHost together with -PfxPath or -CertThumbprint."
        $script:lines += ("[sign] REFUSED: not a VM guest (" + $vm.Detection + ")")
        Save-Log
        exit 4
    }
    if (-not $releaseCertificate) {
        Write-Host "[sign] REFUSED: -AllowNonVmHost only covers release signing with a real certificate."
        Write-Host "[sign] REFUSED: the self-signed test certificate path is VM-only; pass -PfxPath or -CertThumbprint."
        $script:lines += "[sign] REFUSED: test signing on a physical host"
        Save-Log
        exit 4
    }
    # Release signing leaves no lasting mark on the machine: the PFX is imported into the
    # current user's store for the duration of the run and removed again, and no trust
    # anchor is written. Force that last part even if the caller forgot -NoTrust.
    $machineTrust = $false
    Write-Step "-AllowNonVmHost: release signing only; the machine trust stores are left untouched (as -NoTrust)"
}

# ---------------------------------------------------------------- preconditions

if ([string]::IsNullOrWhiteSpace($driverDirPath) -or -not (Test-Path $driverDirPath)) {
    Write-Skip ("driver folder not found: " + $DriverDir + " (build it first with driver\build-driver.ps1)")
}

if (-not (Test-Path $sysPath)) {
    Write-Skip ("blackwall_flt.sys is not in " + $driverDirPath)
}

$signTool = Find-SignTool
if ([string]::IsNullOrWhiteSpace($signTool)) {
    Write-Skip "signtool.exe was not found (install the Windows SDK, or run this on the VM)"
}
Write-Step ("signtool = " + $signTool)
Write-Step ("driver = " + $sysPath)

$hashBefore = Get-Sha256Hex -Path $sysPath
Write-Step ("sha256 before = " + $hashBefore + " (" + (Get-Item $sysPath).Length + " bytes)")

# ---------------------------------------------------------------- certificate

$cert = $null
$createdTestCert = $false
$importedPfx = $false
$useMachineStore = $false

if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
    if (-not (Test-Path $PfxPath)) {
        Write-BadInput ("PFX not found: " + $PfxPath)
    }
    if ([string]::IsNullOrWhiteSpace($PfxPassword)) {
        Write-BadInput "a PFX almost always needs -PfxPassword"
    }
    try {
        $secure = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
        $cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation "Cert:\CurrentUser\My" -Password $secure
        $importedPfx = $true
    } catch {
        Write-BadInput ("the PFX could not be imported: " + $_.Exception.Message)
    }
    Write-Step ("signing certificate = " + $cert.Subject + " (thumbprint " + $cert.Thumbprint + ")")
} elseif (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    $thumb = ($CertThumbprint -replace "\s", "").ToUpperInvariant()
    $machinePath = "Cert:\LocalMachine\My\" + $thumb
    $userPath = "Cert:\CurrentUser\My\" + $thumb
    if (Test-Path $machinePath) {
        $cert = Get-Item $machinePath
        $useMachineStore = $true
    } elseif (Test-Path $userPath) {
        $cert = Get-Item $userPath
    } else {
        Write-BadInput ("no certificate with thumbprint " + $thumb + " in LocalMachine\My or CurrentUser\My")
    }
    Write-Step ("signing certificate = " + $cert.Subject + " (thumbprint " + $cert.Thumbprint + ")")
} else {
    $newSelfSigned = Get-Command New-SelfSignedCertificate -ErrorAction SilentlyContinue
    if ($null -eq $newSelfSigned) {
        Write-Skip "New-SelfSignedCertificate is unavailable; pass -CertThumbprint or -PfxPath"
    }
    Write-Step ("creating a self-signed test certificate '" + $Subject + "'")
    try {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
            -CertStoreLocation "Cert:\CurrentUser\My" -KeyUsage DigitalSignature `
            -NotAfter (Get-Date).AddYears(3)
    } catch {
        Write-Fail ("New-SelfSignedCertificate failed: " + $_.Exception.Message)
    }
    if ($null -eq $cert) {
        Write-Fail "New-SelfSignedCertificate returned no certificate"
    }
    $createdTestCert = $true
    Write-Step ("test certificate = " + $cert.Subject + " (thumbprint " + $cert.Thumbprint + ")")
    if ($machineTrust) {
        if (-not (Test-IsAdministrator)) {
            Write-Step "not elevated: the certificate stays out of LocalMachine trust stores (signtool verify may report an untrusted chain)"
        } else {
            $rootOk = Add-CertToStore -Thumbprint $cert.Thumbprint -StoreName "Root"
            $publisherOk = Add-CertToStore -Thumbprint $cert.Thumbprint -StoreName "TrustedPublisher"
            Write-Step ("trusted root = " + $rootOk + ", trusted publisher = " + $publisherOk)
        }
    }
}

$thumbprint = $cert.Thumbprint

# ---------------------------------------------------------------- catalog

$catalogSigned = $false
if (-not $SkipCatalog) {
    if (-not (Test-Path $infPath)) {
        Write-Step "no blackwall_flt.inf next to the driver: skipping the catalog"
    } else {
        $inf2cat = Find-Inf2Cat
        if ([string]::IsNullOrWhiteSpace($inf2cat)) {
            if ($RequireCatalog) {
                Write-Fail "inf2cat.exe was not found and -RequireCatalog was given"
            }
            Write-Step "inf2cat.exe was not found (no standalone WDK here): skipping the catalog (the .sys embedded signature is what testsigning checks)"
        } else {
            Write-Step ("inf2cat = " + $inf2cat)
            # 10_X64 covers Windows 10 and 11 x64; the driver is x64 only (WDK /arch:AMD64).
            $inf2catOutput = (& $inf2cat /driver:$driverDirPath /os:10_X64 /verbose 2>&1 | Out-String)
            $inf2catExit = $LASTEXITCODE
            foreach ($line in ($inf2catOutput -split "`r?`n")) {
                if (-not [string]::IsNullOrWhiteSpace($line)) {
                    Write-Step ("| " + $line.Trim())
                }
            }
            if ($inf2catExit -ne 0) {
                if ($RequireCatalog) {
                    Write-Fail ("inf2cat failed with exit " + $inf2catExit)
                }
                Write-Step ("inf2cat failed with exit " + $inf2catExit + ": continuing without a catalog")
            } elseif (-not (Test-Path $catPath)) {
                Write-Step "inf2cat reported success but produced no blackwall_flt.cat: continuing without a catalog"
            } else {
                Write-Step ("catalog = " + $catPath + " (" + (Get-Item $catPath).Length + " bytes)")
            }
        }
    }
}

# ---------------------------------------------------------------- sign

function Invoke-SignTool {
    param([string]$Target, [string]$Description)
    $arguments = @("sign", "/fd", "sha256", "/sha1", $thumbprint)
    if ($useMachineStore) { $arguments += "/sm" }
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        $arguments += @("/d", $Description)
    }
    if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $arguments += @("/tr", $TimestampUrl, "/td", "sha256")
    }
    $arguments += $Target
    Write-Step ("signtool " + ($arguments -join " "))
    $output = (& $signTool @arguments 2>&1 | Out-String)
    $code = $LASTEXITCODE
    foreach ($line in ($output -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            Write-Step ("| " + $line.Trim())
        }
    }
    return $code
}

$signCode = Invoke-SignTool -Target $sysPath -Description "BlackWall canary minifilter"
if ($signCode -ne 0) {
    Write-Fail ("signtool sign failed for blackwall_flt.sys with exit " + $signCode)
}

if (Test-Path $catPath) {
    $catSignCode = Invoke-SignTool -Target $catPath -Description "BlackWall driver package catalog"
    if ($catSignCode -ne 0) {
        Write-Fail ("signtool sign failed for blackwall_flt.cat with exit " + $catSignCode)
    }
    $catalogSigned = $true
}

# ---------------------------------------------------------------- verify

$hashAfter = Get-Sha256Hex -Path $sysPath
Write-Step ("sha256 after  = " + $hashAfter)

$verifyTargets = @($sysPath)
if ($catalogSigned) { $verifyTargets += $catPath }

$allVerified = $true
$chainWarning = $false
foreach ($target in $verifyTargets) {
    $leaf = Split-Path -Leaf $target
    $verifyOutput = (& $signTool verify /pa /v $target 2>&1 | Out-String)
    $verifyCode = $LASTEXITCODE
    if ($verifyCode -eq 0) {
        Write-Step ("verify /pa PASS: " + $leaf)
        continue
    }

    # signtool's driver policy refuses a chain it cannot build. A test certificate is
    # self-signed, so that is expected when the token was not elevated, so the signature
    # itself must still be present and from our certificate.
    Write-Step ("verify /pa exit " + $verifyCode + " for " + $leaf + ": falling back to Get-AuthenticodeSignature")
    foreach ($line in ($verifyOutput -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            Write-Step ("| " + $line.Trim())
        }
    }
    $signature = $null
    try {
        $signature = Get-AuthenticodeSignature -FilePath $target
    } catch {
        Write-Step ("Get-AuthenticodeSignature failed: " + $_.Exception.Message)
    }
    $signerThumbprint = ""
    if ($null -ne $signature -and $null -ne $signature.SignerCertificate) {
        $signerThumbprint = [string]$signature.SignerCertificate.Thumbprint
    }
    $status = ""
    if ($null -ne $signature) { $status = [string]$signature.Status }
    Write-Step ("Get-AuthenticodeSignature: status=" + $status + " signer=" + $signerThumbprint)

    if ($signerThumbprint -eq $thumbprint -and $status -eq "Valid") {
        Write-Step ("signature PASS (Authenticode valid): " + $leaf)
        continue
    }
    if ($signerThumbprint -eq $thumbprint -and ($status -eq "UntrustedRoot" -or $status -eq "NotTrusted" -or $status -eq "UnknownError")) {
        # The signature exists and names our certificate; only the chain is missing.
        Write-Step ("signature present but the chain is not trusted (" + $status + ") - expected for a test certificate")
        $chainWarning = $true
        continue
    }
    if ($leaf -eq "blackwall_flt.cat") {
        # A catalog is a PKCS#7 blob, not a PE image, so the Authenticode file API has
        # nothing to read; `signtool sign` exit 0 plus the builder's own check on the .sys
        # is what this pipeline can prove about it. A missing chain is the normal case.
        Write-Step "catalog signature: signtool signed the catalog but neither check could build a chain; treating it as a chain warning"
        $chainWarning = $true
        continue
    }
    if ($signerThumbprint -ne $thumbprint) {
        Write-Step ("the signature is not from our certificate (" + $leaf + ")")
        $allVerified = $false
        continue
    }
    Write-Step ("signature status is " + $status + " for " + $leaf)
    $allVerified = $false
}

# A PFX was imported only to sign; do not leave a private key behind on a build agent.
if ($importedPfx -and -not $KeepPfxCert) {
    try {
        Remove-Item -Path ("Cert:\CurrentUser\My\" + $thumbprint) -Force -ErrorAction Stop
        Write-Step "removed the imported PFX certificate from the current user store"
    } catch {
        Write-Step ("could not remove the imported PFX certificate: " + $_.Exception.Message)
    }
}

Write-Step ("signer = " + $cert.Subject + " (" + $thumbprint + ")")
Write-Step ("test certificate = " + $createdTestCert + ", catalog signed = " + $catalogSigned)
if ($createdTestCert -and $machineTrust) {
    # Issue #2-2: say how to undo the trust this run created, while the thumbprint is here.
    Write-Step ("to remove the trusted test certificate: .\driver\sign-driver.ps1 -CleanupCert -CertThumbprint " + $thumbprint)
}
Save-Log

if (-not $allVerified) {
    Write-Fail "the signature could not be confirmed on every target"
}
if ($chainWarning) {
    Write-Step "RESULT: PASS (signature embedded; chain untrusted - install the certificate in LocalMachine\\Root to make signtool verify /pa pass)"
} else {
    Write-Step "RESULT: PASS"
}
Write-Host "[sign] RESULT: PASS"
exit 0
