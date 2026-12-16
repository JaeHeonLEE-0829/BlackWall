<#
.SYNOPSIS
    Builds the BlackWall one-click installer (`BlackWall-Setup-x64.msi`) with WiX v4/v5.

.DESCRIPTION
    Validates the inputs and builds `installer\BlackWall.wxs` with the `wix` command line
    tool (WiX Toolset v4 or v5). Everything this script does is checked explicitly, because
    it is also run by hand on a Windows 11 VM:

      1. locates the release binaries (`blackwall-svc.exe`, `blackwall-tray.exe`) and builds
         them with cargo unless `-NoCargo` is given,
      1b. picks up the Phase 3 minifilter (`driver\build\<Configuration>`) and passes
         `-d DriverDir=...` (`-d DriverCat=...` when the signed catalog exists) so the MSI
         stages `blackwall_flt.sys`/`.inf`/`.cat` in `%ProgramFiles%\BlackWall\driver`,
      2. finds `wix.exe` (PATH or %USERPROFILE%\.dotnet\tools) and refuses anything older
         than v4,
      3. makes sure the `WixToolset.Util.wixext` extension is cached, because
         `<util:ServiceConfig>` (service crash recovery) lives in it,
      4. runs `wix build -arch x64 ...` and verifies the MSI exists, then prints its size and
         SHA-256 so the artifact can be recorded,
      5. optionally runs `wix msi validate` (ICE validation) with `-Validate`.

    PowerShell 5.1 compatible (KH-004): no `&&`, no `??`, no ternary, no `-Encoding utf8`
    surprises, and every native call is followed by an explicit `$LASTEXITCODE` check.

    The MSI is architecture x64: `-arch x64` is what makes the `ProgramFiles64Folder`
    component layout and the 64-bit binaries agree.

    Exit codes:
      0  MSI built
      2  bad input (missing binaries with -NoCargo, missing .wxs)
      3  WiX Toolset v4/v5 not found (or too old)
      4  `wix build` failed
      5  `wix build` reported success but produced no MSI
      6  `wix msi validate` failed (only when -Validate was passed)

.EXAMPLE
    & .\installer\build-msi.ps1

.EXAMPLE
    # Binaries already built, also run the ICE validation:
    & .\installer\build-msi.ps1 -NoCargo -Validate
#>
[CmdletBinding()]
param(
    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",

    # Directory holding blackwall-svc.exe / blackwall-tray.exe.
    [string]$SourceDir = "",

    # Destination MSI path (default: installer\dist\BlackWall-Setup-x64.msi).
    [string]$OutputPath = "",

    # Sets the MSI ProductVersion (major.minor.build.revision).
    [string]$ProductVersion = "0.1.0.0",

    # Do not run cargo; fail if the binaries are missing.
    [switch]$NoCargo,

    # Run `wix msi validate` after the build.
    [switch]$Validate,

    # Folder holding the built minifilter (blackwall_flt.sys/.inf/.cat), passed to the
    # authoring as -d DriverDir. Default: <repo>\driver\build\<Configuration>.
    [string]$DriverDir = "",

    # Never package the driver, even when a build exists.
    [switch]$WithoutDriver,

    # Path to wix.exe when it is not on PATH.
    [string]$WixExe = ""
)

$ErrorActionPreference = "Stop"

function Write-Step {
    param([string]$Message)
    Write-Host ("[msi] " + $Message)
}

function Fail {
    param([string]$Message, [int]$Code)
    Write-Host ("[msi] ERROR: " + $Message)
    exit $Code
}

# ---------------------------------------------------------------- inputs

$installerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $installerDir
$wxsPath = Join-Path $installerDir "BlackWall.wxs"
if (-not (Test-Path $wxsPath)) {
    Fail ("WiX source not found: " + $wxsPath) 2
}

if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Join-Path $repoRoot (Join-Path "target" $Configuration)
}
if (-not (Test-Path $SourceDir)) {
    Fail ("binary directory not found: " + $SourceDir + " (build the workspace first)") 2
}
$SourceDir = (Resolve-Path -Path $SourceDir).Path

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $installerDir "dist\BlackWall-Setup-x64.msi"
}
$outputDir = Split-Path -Parent $OutputPath
if (-not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
}

$svcExe = Join-Path $SourceDir "blackwall-svc.exe"
$trayExe = Join-Path $SourceDir "blackwall-tray.exe"
$missing = @()
if (-not (Test-Path $svcExe)) { $missing += $svcExe }
if (-not (Test-Path $trayExe)) { $missing += $trayExe }

if ($missing.Count -gt 0 -and $NoCargo) {
    Fail ("missing binaries (-NoCargo): " + ($missing -join ", ")) 2
}

Write-Step ("repository  : " + $repoRoot)
Write-Step ("binaries    : " + $SourceDir)
Write-Step ("output      : " + $OutputPath)
Write-Step ("version     : " + $ProductVersion)

# ---------------------------------------------------------------- binaries

if ($missing.Count -gt 0) {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if ($null -eq $cargo) {
        Fail ("cargo not found; build the workspace first or pass -SourceDir") 2
    }
    $buildArgs = @("build", "--workspace")
    if ($Configuration -eq "release") {
        $buildArgs += "--release"
    }
    Write-Step ("cargo " + ($buildArgs -join " "))
    & $cargo.Source @buildArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("cargo build failed with exit code " + $LASTEXITCODE) 2
    }
    if (-not (Test-Path $svcExe) -or -not (Test-Path $trayExe)) {
        Fail ("binaries still missing after cargo build: " + ($missing -join ", ")) 2
    }
}

# ---------------------------------------------------------------- driver

# The MSI stages the minifilter only when it was actually built: `wix build` fails on a
# missing $(var.DriverDir)\blackwall_flt.sys, and a runner without a C++ toolchain must
# still produce a valid MSI (KH-032/038 convention: absent toolchain = SKIP, not FAIL).
$driverDefines = @()
$driverSys = ""
$driverCat = ""
if ($WithoutDriver) {
    Write-Step "driver      : excluded (-WithoutDriver)"
} else {
    if ([string]::IsNullOrWhiteSpace($DriverDir)) {
        $DriverDir = Join-Path $repoRoot (Join-Path "driver\build" $Configuration)
    }
    $driverSys = Join-Path $DriverDir "blackwall_flt.sys"
    $driverInf = Join-Path $DriverDir "blackwall_flt.inf"
    if ((Test-Path $driverSys) -and (Test-Path $driverInf)) {
        $driverDefines += @("-d", ("DriverDir=" + $DriverDir))
        $driverCat = Join-Path $DriverDir "blackwall_flt.cat"
        if (Test-Path $driverCat) {
            $driverDefines += @("-d", ("DriverCat=" + $driverCat))
            Write-Step ("driver      : " + $DriverDir + " (+ catalog)")
        } else {
            Write-Step ("driver      : " + $DriverDir + " (no catalog; run driver\sign-driver.ps1 to create one)")
        }
    } else {
        Write-Step (("driver      : not packaged (no blackwall_flt.sys in " + $DriverDir + ")"))
    }
}

# ---------------------------------------------------------------- WiX toolset

if ([string]::IsNullOrWhiteSpace($WixExe)) {
    $wixCommand = Get-Command wix -ErrorAction SilentlyContinue
    if ($null -ne $wixCommand) {
        $WixExe = $wixCommand.Source
    } else {
        $candidate = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
        if (Test-Path $candidate) {
            $WixExe = $candidate
        }
    }
}

if ([string]::IsNullOrWhiteSpace($WixExe) -or -not (Test-Path $WixExe)) {
    Write-Host "[msi] WiX Toolset v4/v5 was not found."
    Write-Host "[msi] Install it once with:"
    Write-Host "        dotnet tool install --global wix"
    Write-Host "        wix extension add -g WixToolset.Util.wixext/<the version 'wix --version' prints>"
    Fail "wix.exe not found (tried PATH and %USERPROFILE%\.dotnet\tools)" 3
}

$versionText = (& $WixExe --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    Fail ("wix --version failed with exit code " + $LASTEXITCODE + ": " + $versionText) 3
}
Write-Step ("wix         : " + $WixExe + " (" + $versionText + ")")

$versionMatch = [regex]::Match($versionText, "^(\d+)\.")
$wixMajor = 0
if ($versionMatch.Success) {
    $wixMajor = [int]$versionMatch.Groups[1].Value
}
if ($wixMajor -lt 4) {
    Fail ("WiX v4 or newer is required (found '" + $versionText + "'); `wix` from v3 cannot build this source") 3
}

# ---------------------------------------------------------------- util extension

$extensionId = "WixToolset.Util.wixext"
# Pin the extension to the toolset's own version. An unversioned `wix extension add` fetches
# the newest major, which an older toolset cannot load: WiX 5.0.2 answered WIX6101 for
# WixToolset.Util.wixext/7.0.1 and then failed the build with WIX0144 (the first v0.1.0
# release run). scripts/ci-smoke-windows.ps1 pins it the same way.
$toolsetVersion = $versionText.Split("+")[0]
$extensionSpec = $extensionId + "/" + $toolsetVersion
$extensionList = (& $WixExe extension list -g 2>&1 | Out-String)
$extensionKnown = ($extensionList -match ([regex]::Escape($extensionId) + "\s+" + [regex]::Escape($toolsetVersion)))
if (-not $extensionKnown) {
    Write-Step ("adding extension " + $extensionSpec)
    & $WixExe extension add -g $extensionSpec
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[msi] WARNING: could not add the extension to the global cache."
        Write-Host "[msi]          `wix build -ext` may still restore it from nuget.org."
    }
}

# ---------------------------------------------------------------- build

$buildArgs = @(
    "build",
    "-arch", "x64",
    "-ext", $extensionId,
    "-d", ("SourceDir=" + $SourceDir),
    "-d", ("ProductVersion=" + $ProductVersion),
    "-o", $OutputPath,
    $wxsPath
)
if ($driverDefines.Count -gt 0) {
    # Injected before the source file so the defines are in scope for the authoring.
    $buildArgs = @(
        "build",
        "-arch", "x64",
        "-ext", $extensionId,
        "-d", ("SourceDir=" + $SourceDir),
        "-d", ("ProductVersion=" + $ProductVersion)
    )
    $buildArgs += $driverDefines
    $buildArgs += @("-o", $OutputPath, $wxsPath)
}
Write-Step ("wix " + ($buildArgs -join " "))

$buildOutput = (& $WixExe @buildArgs 2>&1 | Out-String)
$buildExit = $LASTEXITCODE
if (-not [string]::IsNullOrWhiteSpace($buildOutput)) {
    Write-Host $buildOutput.Trim()
}
if ($buildExit -ne 0) {
    Fail ("wix build failed with exit code " + $buildExit + " (see the output above)") 4
}
if (-not (Test-Path $OutputPath)) {
    Fail ("wix build reported success but no MSI was produced at " + $OutputPath) 5
}

$msiItem = Get-Item -Path $OutputPath
if ($msiItem.Length -le 0) {
    Fail ("the produced MSI is empty: " + $OutputPath) 5
}
$hash = (Get-FileHash -Path $OutputPath -Algorithm SHA256).Hash
Write-Step ("built       : " + $msiItem.FullName)
Write-Step ("size        : " + $msiItem.Length + " bytes")
Write-Step ("sha256      : " + $hash)

if ($Validate) {
    Write-Step "wix msi validate"
    & $WixExe msi validate $OutputPath
    if ($LASTEXITCODE -ne 0) {
        Fail ("wix msi validate failed with exit code " + $LASTEXITCODE) 6
    }
    Write-Step "ICE validation: PASS"
}

Write-Step "RESULT: PASS"
exit 0
