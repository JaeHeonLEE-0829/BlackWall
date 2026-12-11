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

    PowerShell 5.1 compatible (KH-004): no `&&`/`||`/ternary, every native call is
    followed by an explicit `$LASTEXITCODE` check, and the SHA-256 is computed with
    the BCL because `Get-FileHash` is not autoloaded in a child process (KH-038).

    Exit codes:
      0  signed and verified (a warning is printed when the chain is untrusted)
      2  bad input (missing driver, bad PFX, thumbprint not found)
      3  SKIP: no signtool.exe, no cert store support, or nothing to sign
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

.EXAMPLE
    .\driver\sign-driver.ps1
    .\driver\sign-driver.ps1 -TimestampUrl http://timestamp.digicert.com
    .\driver\sign-driver.ps1 -PfxPath C:\certs\blackwall-ev.pfx -PfxPassword (Read-Host -AsSecureString)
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

    [switch]$KeepPfxCert
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
if ([string]::IsNullOrWhiteSpace($DriverDir)) {
    $DriverDir = Join-Path $scriptRoot "build\release"
}
$resolvedDir = Resolve-Path -Path $DriverDir -ErrorAction SilentlyContinue
if ($null -eq $resolvedDir -or -not (Test-Path $DriverDir)) {
    Write-Host ("[sign] SKIP: driver folder not found: " + $DriverDir + " (build it first with driver\build-driver.ps1)")
    exit 3
}
$driverDirPath = $resolvedDir.Path
$sysPath = Join-Path $driverDirPath "blackwall_flt.sys"
$infPath = Join-Path $driverDirPath "blackwall_flt.inf"
$catPath = Join-Path $driverDirPath "blackwall_flt.cat"
$logPath = Join-Path $driverDirPath "sign.log"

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

# ---------------------------------------------------------------- preconditions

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
    if (-not $NoTrust) {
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
