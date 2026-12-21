<#
.SYNOPSIS
    Builds the BlackWall one-click in-place installer (`BlackWall-Setup-x64.exe`).

.DESCRIPTION
    Packages the MSI into a single WinExe launcher (`installer\inplace-launcher.cs`) so that
    double-clicking ONE `.exe` swaps BlackWall for the new version WITHOUT a reboot, keeping
    every file under `%ProgramData%\BlackWall` (allowlist, config, intel, quarantine).

    The launcher is compiled with the csc.exe that ships with .NET Framework 4.x on Windows
    10/11 - no Visual Studio, no extra toolchain. The MSI is embedded as the resource
    `BlackWall.msi` (`/resource:`); the launcher extracts it to
    `%ProgramData%\BlackWall\Staging\inplace`, stops the tray, unloads the minifilter
    (`fltmc unload BlackWallFlt`), stops the `BlackWall` service, runs `msiexec /i ... /qn
    /norestart REBOOT=ReallySuppress REBOOTPROMPT=Suppress MSIRESTARTMANAGERCONTROL=Disable
    MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus`, starts the service again and
    relaunches the tray through `explorer.exe` (unelevated, in the user's session).

    Steps:
      1. locates the launcher source `installer\inplace-launcher.cs`,
      2. gets the MSI: `-MsiPath <existing.msi>` is used as-is; otherwise
         `installer\build-msi.ps1` is run in a child powershell (that script ends with
         `exit`, so it must not run in this process),
      3. finds `csc.exe` (%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe, or the
         32-bit Framework folder; `-CscExe` overrides),
      4. compiles with `/target:winexe /platform:anycpu /optimize+ /resource:<msi>,BlackWall.msi`,
      5. verifies the .exe exists and is non-empty, prints its size and SHA-256.

    PowerShell 5.1 compatible (KH-004): no `&&`, no `??`, no ternary, explicit `$LASTEXITCODE`
    checks.

    Exit codes:
      0  EXE built
      2  bad input (launcher source missing)
      3  `build-msi.ps1` failed
      4  csc.exe not found
      5  csc compile failed
      6  csc reported success but no EXE was produced
      7  MSI path was given but the file is missing or empty

.EXAMPLE
    & .\installer\build-exe.ps1

.EXAMPLE
    # Reuse the MSI built by CI and only wrap it:
    & .\installer\build-exe.ps1 -MsiPath .\BlackWall-Setup-x64.msi -OutputPath .\BlackWall-Setup-x64.exe
#>
[CmdletBinding()]
param(
    [ValidateSet("debug", "release")]
    [string]$Configuration = "release",

    # Directory holding blackwall-svc.exe / blackwall-tray.exe (passed to build-msi.ps1).
    [string]$SourceDir = "",

    # Existing MSI to embed. When empty, build-msi.ps1 is run first.
    [string]$MsiPath = "",

    # Destination .exe path (default: installer\dist\BlackWall-Setup-x64.exe).
    [string]$OutputPath = "",

    [string]$ProductVersion = "0.1.0.0",
    [switch]$NoCargo,
    [switch]$Validate,
    [string]$DriverDir = "",
    [switch]$WithoutDriver,
    [string]$WixExe = "",

    # Path to csc.exe when it is not in the default .NET Framework folder.
    [string]$CscExe = ""
)

$ErrorActionPreference = "Stop"

function Write-Step {
    param([string]$Message)
    Write-Host ("[exe] " + $Message)
}

function Fail {
    param([string]$Message, [int]$Code)
    Write-Host ("[exe] FAILED: " + $Message)
    exit $Code
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$launcherPath = Join-Path $PSScriptRoot "inplace-launcher.cs"
if (-not (Test-Path -LiteralPath $launcherPath)) {
    Fail ("launcher source not found: " + $launcherPath) 2
}

if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Join-Path (Join-Path $repoRoot "target") $Configuration
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path (Join-Path (Join-Path $repoRoot "installer") "dist") "BlackWall-Setup-x64.exe"
}

$outputDir = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
}

function Quote-Argument {
    param([string]$Value)
    if ($Value -match '[\s"]') {
        $escaped = $Value -replace '"', '\"'
        $trailing = [regex]::Match($Value, '\\+$').Value
        if ($trailing.Length -gt 0) {
            $escaped = $escaped.Substring(0, $escaped.Length - $trailing.Length) + ($trailing + $trailing)
        }
        return ('"' + $escaped + '"')
    }
    return $Value
}

function Invoke-ProcessCaptured {
    # Runs a child process and returns Output (stdout + stderr) and ExitCode.
    # System.Diagnostics.Process directly (no Start-Process, no `& ... 2>&1`): under
    # $ErrorActionPreference = "Stop" Windows PowerShell 5.1 turns a child's stderr into a
    # terminating error (issue #15), and the async readers keep large logs from deadlocking.
    param([string]$FilePath, [string[]]$Arguments, [int]$TimeoutMs = 1200000)
    $argLine = (($Arguments | ForEach-Object { Quote-Argument ([string]$_) }) -join " ")
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch { }
        $null = $proc.WaitForExit(5000)
    }
    $proc.WaitForExit()
    $stdout = [string]$stdoutTask.Result
    $stderr = [string]$stderrTask.Result
    $captured = New-Object psobject
    $captured | Add-Member -MemberType NoteProperty -Name Output -Value (($stdout + $stderr).Trim())
    $captured | Add-Member -MemberType NoteProperty -Name ExitCode -Value $proc.ExitCode
    return $captured
}

# 1. Get the MSI.
if ([string]::IsNullOrWhiteSpace($MsiPath)) {
    $buildMsi = Join-Path $PSScriptRoot "build-msi.ps1"
    if (-not (Test-Path -LiteralPath $buildMsi)) {
        Fail ("build-msi.ps1 not found next to this script: " + $buildMsi) 2
    }
    $msiDir = Join-Path (Join-Path $repoRoot "installer") "dist"
    $MsiPath = Join-Path $msiDir "BlackWall-Setup-x64.msi"
    $msiArgs = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $buildMsi,
        "-Configuration", $Configuration,
        "-SourceDir", $SourceDir,
        "-OutputPath", $MsiPath,
        "-ProductVersion", $ProductVersion
    )
    if ($NoCargo) { $msiArgs += "-NoCargo" }
    if ($Validate) { $msiArgs += "-Validate" }
    if (-not [string]::IsNullOrWhiteSpace($DriverDir)) { $msiArgs += @("-DriverDir", $DriverDir) }
    if ($WithoutDriver) { $msiArgs += "-WithoutDriver" }
    if (-not [string]::IsNullOrWhiteSpace($WixExe)) { $msiArgs += @("-WixExe", $WixExe) }
    Write-Step ("building the MSI first: powershell.exe " + ($msiArgs -join " "))
    $msiRun = Invoke-ProcessCaptured -FilePath "powershell.exe" -Arguments $msiArgs
    if (-not [string]::IsNullOrWhiteSpace($msiRun.Output)) {
        Write-Host $msiRun.Output
    }
    if ($msiRun.ExitCode -ne 0) {
        Fail ("build-msi.ps1 failed with exit code " + $msiRun.ExitCode) 3
    }
}

$msiFull = [System.IO.Path]::GetFullPath($MsiPath)
if (-not (Test-Path -LiteralPath $msiFull)) {
    Fail ("MSI not found: " + $msiFull) 7
}
$msiItem = Get-Item -LiteralPath $msiFull
if ($msiItem.Length -le 0) {
    Fail ("MSI is empty: " + $msiFull) 7
}
Write-Step ("msi         : " + $msiItem.FullName + " (" + $msiItem.Length + " bytes)")

# 2. Find csc.exe (ships with .NET Framework 4.x on Windows 10/11).
if ([string]::IsNullOrWhiteSpace($CscExe)) {
    $candidates = @(
        (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
        (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            $CscExe = $candidate
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($CscExe) -or -not (Test-Path -LiteralPath $CscExe)) {
    Fail ("csc.exe (.NET Framework 4.x) not found; pass -CscExe <path>") 4
}
Write-Step ("csc         : " + $CscExe)

# 3. Compile the launcher with the MSI as the embedded resource `BlackWall.msi`.
if (Test-Path -LiteralPath $OutputPath) {
    Remove-Item -LiteralPath $OutputPath -Force
}
$cscArgs = @(
    "/nologo",
    "/target:winexe",
    "/platform:anycpu",
    "/optimize+",
    "/warn:4",
    ("/out:" + $OutputPath),
    ("/resource:" + $msiFull + ",BlackWall.msi")
)
$iconPath = Join-Path $repoRoot "crates\blackwall-tray\assets\blackwall.ico"
if (Test-Path -LiteralPath $iconPath) {
    $cscArgs += ("/win32icon:" + $iconPath)
    Write-Step ("icon        : " + $iconPath)
}
$cscArgs += $launcherPath
Write-Step ("csc " + ($cscArgs -join " "))
$cscRun = Invoke-ProcessCaptured -FilePath $CscExe -Arguments $cscArgs -TimeoutMs 120000
if (-not [string]::IsNullOrWhiteSpace($cscRun.Output)) {
    Write-Host $cscRun.Output
}
if ($cscRun.ExitCode -ne 0) {
    Fail ("csc failed with exit code " + $cscRun.ExitCode) 5
}
if (-not (Test-Path -LiteralPath $OutputPath)) {
    Fail ("csc reported success but no EXE was produced at " + $OutputPath) 6
}

$exeItem = Get-Item -LiteralPath $OutputPath
if ($exeItem.Length -le 0) {
    Fail ("the produced EXE is empty: " + $OutputPath) 6
}
if ($exeItem.Length -le $msiItem.Length) {
    Fail ("the produced EXE (" + $exeItem.Length + " bytes) is not larger than the MSI (" + $msiItem.Length + " bytes): the resource was not embedded") 6
}
$hash = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
Write-Step ("exe         : " + $exeItem.FullName)
Write-Step ("size        : " + $exeItem.Length + " bytes")
Write-Step ("sha256      : " + $hash)
Write-Step "RESULT: PASS"
exit 0
