<#
.SYNOPSIS
    Builds `blackwall_flt.sys` (the BlackWall minifilter) without a WDK install.

.DESCRIPTION
    The GitHub-hosted `windows-latest` image (Windows Server 2025) ships the Visual
    Studio C++ toolset and the Windows SDK, but - by design, see
    actions/runner-images #13071 - not the standalone Windows Driver Kit and its
    `km` headers. Microsoft's recommended replacement is the WDK NuGet package,
    which is exactly what this script uses:

      1. find `vcvarsall.bat` through vswhere (the MSVC toolset),
      2. find the `km` headers: the installed WDK if a developer has one, otherwise
         download Microsoft.Windows.WDK.x64 from nuget.org and unpack it,
      3. take `shared` and `ucrt` from the installed Windows SDK (the WDK package
         only carries `km`; the SDK supplies the rest of the header tree),
      4. compile the four C files with `cl.exe` and link with `link.exe`
         (`/DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /INTEGRITYCHECK`,
         `ntoskrnl.lib` + `fltMgr.lib`),
      5. verify the produced PE header carries IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY
         (the flag ObRegisterCallbacks needs) and print the size and SHA-256 of
         `blackwall_flt.sys`.

    Exit codes, chosen so a pipeline can tell "cannot build here" from "broken":
      0 = built, 3 = toolchain or headers absent (SKIP), 1 = compilation failed.

    Everything is PowerShell 5.1 compatible (KH-004): no `&&`/`||`/ternaries,
    native calls are followed by `$LASTEXITCODE`, and text files are written with
    `-Encoding utf8`.

.PARAMETER Configuration
    `Release` (default) or `Debug`.

.PARAMETER OutDir
    Where `blackwall_flt.sys` and `blackwall_flt.inf` are placed. Defaults to
    `driver\build\<Configuration>`.

.PARAMETER WdkVersion
    Force a specific Microsoft.Windows.WDK.x64 version. Default: the newest
    published build whose major.minor.build matches the installed Windows SDK.

.PARAMETER SkipNuGet
    Never download anything: fail as SKIP when no installed WDK is found.

.EXAMPLE
    .\driver\build-driver.ps1
    .\driver\build-driver.ps1 -Configuration Debug -OutDir C:\temp\bwdriver
#>
[CmdletBinding()]
param(
    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",

    [string]$OutDir = "",

    [string]$WdkVersion = "",

    [switch]$SkipNuGet
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$sourceDir = Join-Path $scriptRoot "blackwall_flt"
$sources = @(
    (Join-Path $sourceDir "blackwall_flt.c"),
    (Join-Path $sourceDir "blackwall_policy.c"),
    (Join-Path $sourceDir "blackwall_comm.c"),
    (Join-Path $sourceDir "blackwall_selfprotect.c")
)
$infFile = Join-Path $sourceDir "blackwall_flt.inf"

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $scriptRoot ("build\" + $Configuration)
}
$objDir = Join-Path $OutDir "obj"
$logPath = Join-Path $OutDir "build.log"

$script:lines = @()

# IMPORTANT: progress must never go to the success stream. `Install-WdkNuGet`
# returns a path, and a `Write-Output` inside it would turn that return value into
# an array ("[driver] downloading https://…", "D:\…\c"), which then fails in
# Join-Path with "Cannot find drive. A drive with the name '[driver] downloading
# https' does not exist" - exactly what the third CI run reported. So: Write-Host
# for humans, $script:lines for the log file (written even on SKIP/FAIL), and only
# real return values on the pipeline.
function Write-Step {
    param([string]$Message)
    Write-Host ("[driver] " + $Message)
    $script:lines += ("[driver] " + $Message)
}

function Write-Skip {
    param([string]$Message)
    Write-Host ("[driver] SKIP: " + $Message)
    $script:lines += ("[driver] SKIP: " + $Message)
    Save-Log
    exit 3
}

function Write-Fail {
    param([string]$Message)
    Write-Host ("[driver] FAIL: " + $Message)
    $script:lines += ("[driver] FAIL: " + $Message)
    Save-Log
    exit 1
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

function Get-ImageDllCharacteristics {
    # Reads IMAGE_OPTIONAL_HEADER.DllCharacteristics straight out of a PE image, so the
    # build can prove the linker really applied a flag instead of trusting its command
    # line (issue #1-3: /INTEGRITYCHECK is what ObRegisterCallbacks requires).
    # Returns -1 when the file is not a PE image. No module cmdlet is used (KH-038).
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
        # 4-byte signature + 20-byte COFF header, then the optional header.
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

function Save-Log {
    # The log file is the only place a SKIP/FAIL reason survives a redirected child
    # process, so it is written even when the output directory does not exist yet.
    if (-not (Test-Path $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }
    $encoded = ($script:lines -join [Environment]::NewLine)
    if (-not [string]::IsNullOrWhiteSpace($encoded)) {
        Set-Content -Path $logPath -Value $encoded -Encoding utf8
    }
}

function Find-VsInstall {
    # Returns the Visual Studio installation path that has the C++ toolset.
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if ([string]::IsNullOrWhiteSpace($programFilesX86)) { $programFilesX86 = "C:\Program Files (x86)" }
    $vswhere = Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { return "" }
    $paths = @(& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null)
    foreach ($path in $paths) {
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path $path)) { return $path }
    }
    # Some images do not report that component id even though the toolset is there;
    # accept any installation that actually carries vcvarsall.bat.
    $fallback = @(& $vswhere -latest -products * -property installationPath 2>$null)
    foreach ($path in $fallback) {
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        if (Test-Path (Join-Path $path "VC\Auxiliary\Build\vcvarsall.bat")) { return $path }
    }
    return ""
}

function Find-KitInclude {
    # Returns installed "Windows Kits\10\Include" versions, newest first.
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if ([string]::IsNullOrWhiteSpace($programFilesX86)) { return @() }
    $includeRoot = Join-Path $programFilesX86 "Windows Kits\10\Include"
    if (-not (Test-Path $includeRoot)) { return @() }
    return @(Get-ChildItem -Path $includeRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | ForEach-Object { $_.FullName })
}

function Install-WdkNuGet {
    # Downloads and unpacks Microsoft.Windows.WDK.x64; returns its `c` folder.
    param([string]$PreferredVersion)

    $cacheRoot = Join-Path $scriptRoot "build\.wdk"
    $version = $PreferredVersion
    if ([string]::IsNullOrWhiteSpace($version)) {
        Write-Step "querying nuget.org for Microsoft.Windows.WDK.x64 versions"
        $indexUrl = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/index.json"
        try {
            $index = Invoke-RestMethod -Uri $indexUrl -UseBasicParsing -TimeoutSec 60
        } catch {
            Write-Skip ("nuget.org is unreachable: " + $_.Exception.Message)
        }
        $candidates = @($index.versions | Where-Object { $_ -notmatch "preview|rtm|ge-release" })
        if ($candidates.Count -eq 0) {
            Write-Skip "Microsoft.Windows.WDK.x64 has no stable version on nuget.org"
        }
        $version = $candidates[$candidates.Count - 1]
    }

    $packageDir = Join-Path $cacheRoot $version
    $wdkRoot = Join-Path $packageDir "c"
    if (Test-Path (Join-Path $wdkRoot "Include")) {
        Write-Step ("using cached WDK nuget " + $version)
        return $wdkRoot
    }

    $nupkg = Join-Path $cacheRoot ("microsoft.windows.wdk.x64." + $version + ".nupkg")
    $zip = Join-Path $cacheRoot ("microsoft.windows.wdk.x64." + $version + ".zip")
    if (-not (Test-Path $cacheRoot)) {
        New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null
    }
    if (-not (Test-Path $nupkg)) {
        $url = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/" + $version + "/microsoft.windows.wdk.x64." + $version + ".nupkg"
        Write-Step ("downloading " + $url)
        try {
            Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing -TimeoutSec 600
        } catch {
            Write-Skip ("WDK nuget download failed: " + $_.Exception.Message)
        }
    }
    Copy-Item -Path $nupkg -Destination $zip -Force
    Write-Step "unpacking the WDK nuget package"
    # Expand-Archive -Force is broken on PowerShell 5.1: it calls the three-argument
    # ExtractToDirectory overload, which only exists in .NET Core ("Cannot find an
    # overload for ExtractToDirectory and the argument count: 3", fourth CI run).
    # The .NET Framework 4.5 two-argument overload is what Windows has.
    if (Test-Path $packageDir) {
        Remove-Item -Path $packageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $packageDir)
    } catch {
        Write-Skip ("the WDK nuget package could not be unpacked: " + $_.Exception.Message)
    }
    if (-not (Test-Path (Join-Path $wdkRoot "Include"))) {
        Write-Skip "the WDK nuget package did not contain an Include folder"
    }
    return $wdkRoot
}

# ---------------------------------------------------------------- toolchain

if (-not (Test-Path $sources[0])) {
    Write-Fail ("missing source: " + $sources[0])
}

$programFilesX86 = ${env:ProgramFiles(x86)}
if ([string]::IsNullOrWhiteSpace($programFilesX86)) {
    $programFilesX86 = "C:\Program Files (x86)"
}
Write-Step ("program files x86 = " + $programFilesX86)
$vswherePath = Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe"
Write-Step ("vswhere present = " + (Test-Path $vswherePath) + " (" + $vswherePath + ")")

$vsPath = Find-VsInstall
if ([string]::IsNullOrWhiteSpace($vsPath)) {
    if (Test-Path $vswherePath) {
        $all = @(& $vswherePath -products * -property installationPath 2>$null)
        Write-Step ("vswhere installations = " + (@($all) -join " | "))
    }
    Write-Skip "Visual Studio with the C++ toolset (cl.exe) is not installed (vswhere found no VC.Tools.x86.x64)"
}
Write-Step ("visual studio = " + $vsPath)
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvarsall.bat"
if (-not (Test-Path $vcvars)) {
    Write-Skip ("vcvarsall.bat not found under " + $vsPath)
}
Write-Step ("vcvarsall = " + $vcvars)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
New-Item -ItemType Directory -Path $objDir -Force | Out-Null

# ---------------------------------------------------------------- headers

$kmDir = ""
$sharedDir = ""
$ucrtDir = ""
$sdkVersions = Find-KitInclude
Write-Step ("windows kits include versions = " + ($sdkVersions -join ", "))

# 1. A real WDK install (developer machine): km, shared and ucrt all from the kit.
foreach ($versionDir in $sdkVersions) {
    $candidate = Join-Path $versionDir "km\fltKernel.h"
    if (Test-Path $candidate) {
        $kmDir = Join-Path $versionDir "km"
        $sharedDir = Join-Path $versionDir "shared"
        $ucrtDir = Join-Path $versionDir "ucrt"
        Write-Step ("using installed WDK headers from " + $versionDir)
        break
    }
}

# 2. No WDK install: km from NuGet, shared/ucrt from the Windows SDK.
if ([string]::IsNullOrWhiteSpace($kmDir)) {
    if ($SkipNuGet) {
        Write-Skip "-SkipNuGet was set and no installed WDK headers were found"
    }
    # The WDK package carries only `km`; the kernel headers include ntdef.h,
    # guiddef.h and ntstatus.h from the SDK's `shared` tree, so that is the file to
    # probe (winnt.h lives in `um` and is deliberately not on a driver's path).
    $sdkVersionDir = ""
    foreach ($versionDir in $sdkVersions) {
        if (Test-Path (Join-Path $versionDir "shared\ntdef.h")) {
            $sdkVersionDir = $versionDir
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($sdkVersionDir)) {
        foreach ($versionDir in $sdkVersions) {
            Write-Step ("  include dir " + $versionDir + ": shared=" + (Test-Path (Join-Path $versionDir "shared")) + " ucrt=" + (Test-Path (Join-Path $versionDir "ucrt")) + " um=" + (Test-Path (Join-Path $versionDir "um")))
        }
        Write-Skip "no Windows SDK shared/ucrt headers found under Windows Kits\10\Include"
    }
    $sdkIncludeVersion = Split-Path -Leaf $sdkVersionDir
    Write-Step ("Windows SDK " + $sdkIncludeVersion + " found; WDK km headers come from nuget")

    $packageVersion = $WdkVersion
    if ([string]::IsNullOrWhiteSpace($packageVersion)) {
        # Same major.minor.build as the SDK, so `km` and `shared` belong together.
        $prefix = ($sdkIncludeVersion -replace "\.\d+$", "")
        $indexUrl = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/index.json"
        try {
            $index = Invoke-RestMethod -Uri $indexUrl -UseBasicParsing -TimeoutSec 60
            $matching = @($index.versions | Where-Object { $_ -like ($prefix + ".*") -and $_ -notmatch "preview|rtm|ge-release" })
            if ($matching.Count -gt 0) { $packageVersion = $matching[$matching.Count - 1] }
        } catch {
            Write-Step ("could not query nuget.org (" + $_.Exception.Message + "); using the default WDK version")
        }
    }
    if ([string]::IsNullOrWhiteSpace($packageVersion)) {
        $packageVersion = "10.0.26100.2454"
    }

    $wdkRoot = Install-WdkNuGet -PreferredVersion $packageVersion
    $kmCandidate = Join-Path $wdkRoot "Include\$sdkIncludeVersion\km\fltKernel.h"
    if (-not (Test-Path $kmCandidate)) {
        $kmCandidate = Get-ChildItem -Path (Join-Path $wdkRoot "Include") -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName "km\fltKernel.h" } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if ([string]::IsNullOrWhiteSpace($kmCandidate) -or -not (Test-Path $kmCandidate)) {
        Write-Skip "the WDK nuget package does not contain km\fltKernel.h"
    }
    $kmDir = Split-Path -Parent $kmCandidate
    $sharedDir = Join-Path $sdkVersionDir "shared"
    $ucrtDir = Join-Path $sdkVersionDir "ucrt"
}

if (-not (Test-Path (Join-Path $kmDir "fltKernel.h"))) {
    Write-Fail ("fltKernel.h not found in " + $kmDir)
}
# The kernel linker libraries live in a parallel "Lib" tree: either
#   <WDK nuget>\c\Lib\<version>\km\x64      or
#   <Windows Kits>\10\Lib\<version>\km\x64
$versionName = Split-Path -Leaf (Split-Path -Parent $kmDir)
# kmDir = <root>\Include\<version>\km  ->  three parents take us to <root>, whose
# sibling "Lib\<version>\km\x64" holds fltMgr.lib. Two parents landed on "Include",
# which has no Lib (sixth CI run).
$rootAboveInclude = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $kmDir))
$libRoot = Join-Path $rootAboveInclude "Lib"
Write-Step ("km headers = " + $kmDir)
Write-Step ("include version = " + $versionName)
Write-Step ("library root = " + $libRoot + " (exists=" + (Test-Path $libRoot) + ")")
$kmLibX64 = ""
if (Test-Path $libRoot) {
    foreach ($candidate in @((Join-Path $libRoot ($versionName + "\km\x64")), (Join-Path $libRoot "km\x64"))) {
        Write-Step ("  try lib " + $candidate + " (fltMgr=" + (Test-Path (Join-Path $candidate "fltMgr.lib")) + ")")
        if (Test-Path (Join-Path $candidate "fltMgr.lib")) {
            $kmLibX64 = $candidate
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($kmLibX64)) {
    # The version folder inside the package need not match the include folder, so the
    # last resort is a bounded search of the kit/package tree (a few thousand files).
    $searchRoot = $rootAboveInclude
    $found = Get-ChildItem -Path $searchRoot -Recurse -Filter "fltMgr.lib" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
    if ($null -ne $found) {
        $kmLibX64 = $found.DirectoryName
        Write-Step ("  found fltMgr.lib under " + $searchRoot + ": " + $kmLibX64)
    }
}
if ([string]::IsNullOrWhiteSpace($kmLibX64)) {
    Write-Step ("  no fltMgr.lib under " + $rootAboveInclude + "; directory listing:")
    foreach ($entry in @(Get-ChildItem -Path $rootAboveInclude -Directory -ErrorAction SilentlyContinue)) {
        Write-Step ("    " + $entry.Name)
    }
    Write-Skip "fltMgr.lib (x64) not found in the WDK library tree; cannot link"
}
Write-Step ("km=" + $kmDir)
Write-Step ("shared=" + $sharedDir)
Write-Step ("ucrt=" + $ucrtDir)
Write-Step ("lib=" + $kmLibX64)

# ---------------------------------------------------------------- build

# `shared\ntdef.h` selects the architecture with _M_IX86/_M_AMD64/_M_ARM64 and stops
# with #error "No Target Architecture" otherwise; the WDK project files therefore pass
# _M_AMD64/_AMD64_ explicitly instead of trusting the compiler defaults (seventh CI run).
$defines = @(
    "/D_WIN64",
    "/DAMD64",
    "/D_M_AMD64=100",
    "/D_AMD64_",
    "/DNTDDI_VERSION=0x0A00000C",
    "/D_WIN32_WINNT=0x0A00",
    "/D_KERNEL_MODE=1",
    "/DDBG=0"
)
$includes = @(
    ("/I" + '"' + $kmDir + '"'),
    ("/I" + '"' + $sharedDir + '"')
)
if (-not [string]::IsNullOrWhiteSpace($ucrtDir) -and (Test-Path $ucrtDir)) {
    $includes += ("/I" + '"' + $ucrtDir + '"')
}

# /wd4324: the WDK headers pad anonymous structs on purpose; 100+ warnings about it
# bury the warnings that come from our own code.
$clArgs = @("/nologo", "/c", "/W4", "/wd4324", "/GS-", "/Oi", "/O2")
$clArgs += $defines
$clArgs += $includes
$clArgs += ('/Fo"' + $objDir + '\\"')
foreach ($source in $sources) {
    $clArgs += ('"' + $source + '"')
}

$linkArgs = @(
    "/nologo",
    "/DRIVER",
    "/SUBSYSTEM:NATIVE",
    "/ENTRY:DriverEntry",
    "/MACHINE:X64",
    "/NODEFAULTLIB",
    "/OPT:REF",
    "/RELEASE",
    # ObRegisterCallbacks refuses to register from an image without the integrity flag
    # (STATUS_ACCESS_DENIED), so the same flag the .vcxproj sets is passed here and then
    # verified in the produced PE header below (BlackWall issue #1-3).
    "/INTEGRITYCHECK",
    ('/OUT:"' + (Join-Path $OutDir "blackwall_flt.sys") + '"'),
    ('/LIBPATH:"' + $kmLibX64 + '"'),
    "ntoskrnl.lib",
    "fltMgr.lib",
    "BufferOverflowK.lib"
)
foreach ($object in @("blackwall_flt.obj", "blackwall_policy.obj", "blackwall_comm.obj", "blackwall_selfprotect.obj")) {
    $linkArgs += ('"' + (Join-Path $objDir $object) + '"')
}

# The batch file carries the absolute path of the repository (and of the WDK), so its
# encoding is not cosmetic: `-Encoding ascii` would turn every Korean character in
# `C:\Users\이재헌\...` into `?`, and cmd.exe would then fail on a path that exists.
# cmd.exe reads a `.cmd` file in the OEM code page, so that is what is written (KH-093).
$commandFile = Join-Path $OutDir "build.cmd"
$clLine = "cl " + ($clArgs -join " ")
Write-Step ("cl: " + $clLine)
$linkLine = "link " + ($linkArgs -join " ")
Write-Step ("link: " + $linkLine)
# Each step's exit code is echoed with a marker instead of relying on the batch's own
# exit code: cmd reports 1 for a batch that "failed" somewhere, and the ninth CI run
# produced a linked blackwall_flt.sys while still reporting 1, which cannot be
# attributed to cl or link. The markers say exactly which step failed.
$commandLines = @(
    "@echo off",
    ("call `"" + $vcvars + "`" x64"),
    "echo BW_STEP_VCVARS=%ERRORLEVEL%",
    $clLine,
    "echo BW_STEP_CL=%ERRORLEVEL%",
    $linkLine,
    "echo BW_STEP_LINK=%ERRORLEVEL%",
    "exit /b 0"
)
Set-Content -Path $commandFile -Value $commandLines -Encoding Oem

Write-Step ("compiling 4 files with " + $Configuration)
$output = (& $commandFile 2>&1 | Out-String)
$buildExit = $LASTEXITCODE
foreach ($line in ($output -split "`r?`n")) {
    if (-not [string]::IsNullOrWhiteSpace($line)) {
        Write-Host ("[driver] | " + $line)
        $script:lines += $line
    }
}
$clCode = -1
$linkCode = -1
$clMatch = [regex]::Match($output, "BW_STEP_CL=(\d+)")
if ($clMatch.Success) { $clCode = [int]$clMatch.Groups[1].Value }
$linkMatch = [regex]::Match($output, "BW_STEP_LINK=(\d+)")
if ($linkMatch.Success) { $linkCode = [int]$linkMatch.Groups[1].Value }

$driverPath = Join-Path $OutDir "blackwall_flt.sys"
if ($clCode -ne 0) {
    Save-Log
    Write-Fail ("cl failed with exit " + $clCode + " (see " + $logPath + ")")
}
if ($linkCode -ne 0) {
    Save-Log
    Write-Fail ("link failed with exit " + $linkCode + " (see " + $logPath + ")")
}
if ($clCode -lt 0 -or $linkCode -lt 0) {
    Save-Log
    Write-Fail ("the build steps did not report their exit codes (markers missing; batch exit " + $buildExit + ")")
}
if (-not (Test-Path $driverPath)) {
    Save-Log
    Write-Fail "link succeeded but blackwall_flt.sys is missing"
}
Copy-Item -Path $infFile -Destination $OutDir -Force

$size = (Get-Item $driverPath).Length
# Get-FileHash is a module cmdlet and the CI child process did not autoload
# Microsoft.PowerShell.Utility (tenth CI run: "Get-FileHash is not recognized"), so the
# hash is computed with the BCL, which is always there.
$hash = Get-Sha256Hex -Path $driverPath
Write-Step ("blackwall_flt.sys " + $size + " bytes sha256=" + $hash)

# /INTEGRITYCHECK is a link option, not a #define: only the produced image says whether it
# was applied. IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY is 0x0080; without it
# ObRegisterCallbacks returns STATUS_ACCESS_DENIED and the service loses handle-level
# self-protection without any visible symptom (issue #1-3).
$dllCharacteristics = Get-ImageDllCharacteristics -Path $driverPath
if ($dllCharacteristics -lt 0) {
    Save-Log
    Write-Fail "blackwall_flt.sys is not a readable PE image, so its linker flags cannot be checked"
}
$forceIntegrity = (($dllCharacteristics -band 0x0080) -ne 0)
Write-Step ("dll_characteristics=0x" + $dllCharacteristics.ToString("X4") + " force_integrity=" + $forceIntegrity)
if (-not $forceIntegrity) {
    Save-Log
    Write-Fail "blackwall_flt.sys was linked without /INTEGRITYCHECK (IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY); ObRegisterCallbacks would fail with STATUS_ACCESS_DENIED"
}

Write-Step ("output " + $OutDir)
Save-Log
Write-Host "[driver] RESULT: PASS"
exit 0
