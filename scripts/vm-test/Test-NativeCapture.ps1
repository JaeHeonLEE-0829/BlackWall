<#
.SYNOPSIS
    Proves that a native program's standard error does not end the harness (BlackWall issue #15).

.DESCRIPTION
    `scripts/vm-test/driver-verify.ps1` runs on a throwaway Windows VM only, and the VM found what
    CI could not: the filter *refusing* `taskkill /F` - the assertion's whole point - arrives as
    the program's standard error, Windows PowerShell 5.1 turns that into an ErrorRecord, and under
    `$ErrorActionPreference = "Stop"` the `2>&1` merge makes it a terminating error. The run ended
    as `[driver-verify] RESULT: FAIL (exception)` at line 881 and the thread-handle and
    clean-shutdown assertions behind it never ran.

    `Invoke-NativeCaptured` is the fix: it lowers the preference for the length of one call,
    restores it in `finally`, and answers with `Output` and `ExitCode`. This harness

      1. takes that function out of each script that carries it (AST extraction - the function as
         written in the file, not a copy) and asserts the texts are identical, because one fix has
         to be every fix (the VM guest gate's rule, issue #4),
      2. runs the extracted text against real programs that write standard error and exit
         non-zero: `cmd.exe` writing to both streams, `cmd.exe` writing only to standard error, a
         silent `exit 0`, and `taskkill /F` on a PID that has already exited - the call the VM
         died on - checking the merged text, the exit code and that no exception escaped,
      3. asserts the preference really is back to `Stop` afterwards, so a genuine error still
         stops the script,
      4. passes an array argument to another PowerShell script through the helper, because the
         raw `-Names a b c` shape cannot travel through a `[string[]]` argument list (it would
         arrive as positional parameters) and `ci-smoke-windows.ps1` needs it intact,
      5. holds the call sites: no `& ... 2>&1` outside the helper in `driver-verify.ps1`,
         `run-e2e.ps1` or `ci-smoke-windows.ps1`, and the calls issue #15 named (`taskkill`,
         `sc create`, `sc qfailure`, `logman query`) go through it with their arguments intact.

    Run it under both hosts; the defect only exists in Windows PowerShell 5.1:

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\vm-test\Test-NativeCapture.ps1
        pwsh.exe       -NoProfile -File scripts\vm-test\Test-NativeCapture.ps1

    Nothing is installed, started or loaded: `cmd.exe`, `taskkill.exe` on a PID that has already
    exited, and a two-line throwaway script in `%TEMP%` are the only things that run. Exit codes:
    0 = every check passed, 1 = at least one check failed.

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
$script:workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("BlackWallNativeCapture_" + (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + $PID)

$hostLabel = "pwsh"
if ($PSVersionTable.PSEdition -eq "Desktop") { $hostLabel = "5.1" }
Write-Host ("[native-capture] host " + $hostLabel + " (" + $PSVersionTable.PSVersion.ToString() + ")")

function Add-Result {
    param([bool]$Condition, [string]$Name, [string]$Detail = "")
    $suffix = ""
    if (-not [string]::IsNullOrWhiteSpace($Detail)) { $suffix = " - " + $Detail }
    if ($Condition) {
        $script:passes = $script:passes + 1
        Write-Host ("[native-capture] PASS " + $Name + $suffix)
        return $true
    }
    $script:failures = $script:failures + 1
    Write-Host ("[native-capture] FAIL " + $Name + $suffix)
    return $false
}

function Write-Info {
    param([string]$Message)
    Write-Host ("[native-capture] INFO " + $Message)
}

function Get-ScriptAst {
    # Parses a script and refuses to continue on a parse error, naming where it is: a bare
    # "Missing closing '}'" message cost a CI run while issue #15 was being fixed (KH-170).
    param([string]$Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    $parseErrors = @($errors)
    if ($parseErrors.Count -gt 0) {
        # Every error, not just the first: PowerShell reports the outermost unclosed block first,
        # so the token that actually broke the parse is usually in the last few lines reported.
        $report = @()
        foreach ($parseError in $parseErrors) {
            $lineNumber = $parseError.Extent.StartLineNumber
            $lineText = [string]$parseError.Extent.StartLineNumber
            $report += ("line " + $lineNumber + ": " + $parseError.Message)
        }
        throw ("could not parse " + $Path + " (" + $parseErrors.Count + " error(s)): " + ($report -join " | "))
    }
    return $ast
}

function Get-FunctionText {
    # FunctionDefinitionAst.Extent.Text is the function as written, comments and all.
    param($Ast, [string]$Name)
    $found = @($Ast.FindAll({ param($node) ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($node.Name -eq $Name) }, $true))
    if ($found.Count -eq 0) { return "" }
    return [string]$found[0].Extent.Text
}

function Get-MatchCount {
    param([string]$Text, [string]$Pattern)
    return ([regex]::Matches($Text, $Pattern)).Count
}

function Get-FunctionTextByLines {
    # The same text the parser would hand out, found without a parser: from the `function <Name> {`
    # line to the first line that is exactly `}` (a nested block is indented, so the first such
    # line closes the function). Needed for a carrier the running host cannot parse at all - see
    # the note on ci-smoke-windows.ps1 in the carrier table.
    param([string]$Path, [string]$Name)
    $raw = Get-Content -Path $Path -Raw
    $newline = "`n"
    if ($raw -match "`r`n") { $newline = "`r`n" }
    $lines = @($raw -split "`r?`n")
    $opener = "function " + $Name + " {"
    $start = -1
    for ($index = 0; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -eq $opener) { $start = $index; break }
    }
    if ($start -lt 0) { return "" }
    $end = -1
    for ($index = $start + 1; $index -lt $lines.Count; $index++) {
        if ($lines[$index] -eq "}") { $end = $index; break }
    }
    if ($end -lt 0) { return "" }
    $block = @()
    for ($index = $start; $index -le $end; $index++) { $block += $lines[$index] }
    return ($block -join $newline)
}

function Invoke-Case {
    # One call through the helper, with the exception recorded instead of thrown.
    param([string]$FilePath, [object[]]$Arguments = @(), [hashtable]$NamedArguments = @{})
    $result = @{ Threw = $false; Output = ""; ExitCode = $null; Message = "" }
    try {
        if ($NamedArguments.Count -gt 0) {
            $captured = Invoke-NativeCaptured -FilePath $FilePath -NamedArguments $NamedArguments
        } else {
            $captured = Invoke-NativeCaptured -FilePath $FilePath -Arguments $Arguments
        }
        $result.Output = [string]$captured.Output
        $result.ExitCode = $captured.ExitCode
    } catch {
        $result.Threw = $true
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Describe-Case {
    param([hashtable]$Case)
    if ($Case.Threw) { return ("threw: " + $Case.Message) }
    return ("threw=False exit=" + $Case.ExitCode + " output=" + (($Case.Output -replace "\r?\n", " ").Trim()))
}

if (-not (Test-Path $script:workDir)) {
    New-Item -ItemType Directory -Path $script:workDir -Force | Out-Null
}

# ---------------------------------------------------------------- 1. one text in every script

# `Required` = this host must be able to parse the file. driver-verify.ps1 and run-e2e.ps1 are
# the two scripts a VM operator runs under Windows PowerShell 5.1, so a 5.1 parse failure there is
# a defect. ci-smoke-windows.ps1 runs under pwsh in CI only; its helper text still has to be the
# same text (it is read line by line when the host cannot parse it), but a 5.1 parse failure of
# that whole 6,600-line script is a separate finding, not a reason to doubt this fix.
$carriers = @(
    @{ Name = "driver-verify.ps1"; Path = (Join-Path $scriptRoot "driver-verify.ps1"); Required = $true },
    @{ Name = "run-e2e.ps1"; Path = (Join-Path $scriptRoot "run-e2e.ps1"); Required = $true },
    @{ Name = "ci-smoke-windows.ps1"; Path = (Join-Path (Join-Path $RepoRoot "scripts") "ci-smoke-windows.ps1"); Required = $false }
)

$texts = @()
foreach ($carrier in $carriers) {
    if (-not (Test-Path $carrier.Path)) {
        Add-Result $false ("carrier " + $carrier.Name + " carries the helper") ("missing " + $carrier.Path) | Out-Null
        continue
    }
    $ast = $null
    $parseError = ""
    try {
        $ast = Get-ScriptAst -Path $carrier.Path
    } catch {
        $parseError = $_.Exception.Message
    }
    $text = ""
    if ($null -ne $ast) {
        $text = Get-FunctionText -Ast $ast -Name "Invoke-NativeCaptured"
        Add-Result ($text.Length -gt 0) ("carrier " + $carrier.Name + " defines Invoke-NativeCaptured") ("chars=" + $text.Length) | Out-Null
    } elseif ($carrier.Required) {
        Add-Result $false ("carrier " + $carrier.Name + " parses under " + $hostLabel) $parseError | Out-Null
        continue
    } else {
        Write-Info ("carrier " + $carrier.Name + " does not parse under " + $hostLabel + "; its helper text is read line by line instead (" + $parseError + ")")
        # Follow-up probe: is the 5.1 parse failure about the file's characters outside ASCII?
        $asciiPath = Join-Path $script:workDir "carrier-ascii.ps1"
        $asciiText = [regex]::Replace((Get-Content -Path $carrier.Path -Raw), "[^\x00-\x7F]", "x")
        Set-Content -Path $asciiPath -Value $asciiText -Encoding utf8
        $asciiParses = $true
        try {
            $null = Get-ScriptAst -Path $asciiPath
        } catch {
            $asciiParses = $false
        }
        Write-Info ("the same file with every character outside ASCII replaced parses under " + $hostLabel + ": " + $asciiParses)
        Remove-Item -Path $asciiPath -Force -ErrorAction SilentlyContinue
        $text = Get-FunctionTextByLines -Path $carrier.Path -Name "Invoke-NativeCaptured"
        Add-Result ($text.Length -gt 0) ("carrier " + $carrier.Name + " carries the helper text") ("chars=" + $text.Length + " read without the parser") | Out-Null
    }
    $definitions = Get-MatchCount -Text (Get-Content -Path $carrier.Path -Raw) -Pattern '(?m)^function Invoke-NativeCaptured \{'
    Add-Result ($definitions -eq 1) ("carrier " + $carrier.Name + " defines Invoke-NativeCaptured once") ("definitions=" + $definitions) | Out-Null
    if ($text.Length -gt 0) { $texts += @{ Name = $carrier.Name; Text = ($text -replace "\r\n", "`n") } }
}

$identical = ($texts.Count -eq $carriers.Count)
if ($identical) {
    foreach ($entry in $texts) {
        if ($entry.Text -ne $texts[0].Text) { $identical = $false }
    }
}
Add-Result $identical "the helper is one text in every script that carries it" ("compared=" + $texts.Count + " of " + $carriers.Count) | Out-Null

if ($texts.Count -gt 0) {
    Invoke-Expression $texts[0].Text
    Write-Info ("the checks below run the copy from " + $texts[0].Name)
}
Add-Result ([bool](Get-Command "Invoke-NativeCaptured" -ErrorAction SilentlyContinue)) "the extracted text defines a callable Invoke-NativeCaptured" | Out-Null

# ---------------------------------------------------------------- 2. real programs that write stderr

$cmdExe = Join-Path $env:SystemRoot "System32\cmd.exe"
$taskkillExe = Join-Path $env:SystemRoot "System32\taskkill.exe"

if (-not (Test-Path $cmdExe)) {
    Add-Result $false "cmd.exe is available" $cmdExe | Out-Null
} else {
    $both = Invoke-Case -FilePath $cmdExe -Arguments @("/c", "echo stdout-line & echo stderr-line 1>&2 & exit 7")
    Add-Result (-not $both.Threw) "stderr plus a non-zero exit does not throw under `$ErrorActionPreference = Stop" (Describe-Case -Case $both) | Out-Null
    Add-Result ($both.ExitCode -eq 7) "the exit code of that call comes back as 7" ("exit=" + $both.ExitCode) | Out-Null
    Add-Result ($both.Output -match "stdout-line") "its standard output is in Output" | Out-Null
    Add-Result ($both.Output -match "stderr-line") "its standard error is in Output too" | Out-Null

    $onlyErr = Invoke-Case -FilePath $cmdExe -Arguments @("/c", "echo only-stderr 1>&2 & exit 3")
    Add-Result ((-not $onlyErr.Threw) -and ($onlyErr.ExitCode -eq 3)) "a program whose only output is stderr still returns exit 3" (Describe-Case -Case $onlyErr) | Out-Null
    Add-Result ($onlyErr.Output -match "only-stderr") "that standard error is in Output" | Out-Null

    $silent = Invoke-Case -FilePath $cmdExe -Arguments @("/c", "exit 0")
    Add-Result ((($silent.ExitCode) -eq 0) -and ([string]::IsNullOrWhiteSpace($silent.Output))) "a silent exit 0 comes back as exit 0 and an empty Output" (Describe-Case -Case $silent) | Out-Null

    $quiet = Invoke-Case -FilePath $cmdExe -Arguments @("/c", "echo quiet-line & exit 0")
    Add-Result ((($quiet.ExitCode) -eq 0) -and ($quiet.Output -match "quiet-line")) "the output of a successful call is not lost" (Describe-Case -Case $quiet) | Out-Null
}

if (-not (Test-Path $taskkillExe)) {
    Write-Info ("taskkill.exe not found at " + $taskkillExe + "; the issue #15 command itself is not re-run here")
} else {
    # The exact program the VM died on, aimed at a PID that has already exited: taskkill writes
    # "The process ... could not be terminated." to stderr and exits 128.
    $deadPid = 0
    $child = $null
    try {
        $child = Start-Process -FilePath $cmdExe -ArgumentList "/c", "exit 0" -PassThru -NoNewWindow
    } catch {
        $child = $null
    }
    if ($null -ne $child) {
        $child.WaitForExit(10000) | Out-Null
        $deadPid = $child.Id
    }
    if ($deadPid -eq 0) {
        Add-Result $false "a PID to aim taskkill at could be produced" | Out-Null
    } else {
        $kill = Invoke-Case -FilePath $taskkillExe -Arguments @("/F", "/PID", $deadPid)
        Add-Result (-not $kill.Threw) "taskkill /F on an exited PID does not throw" (Describe-Case -Case $kill) | Out-Null
        Add-Result ((($kill.ExitCode) -ne 0) -and ($kill.ExitCode -ne $null)) "its refusal is a non-zero exit code" ("exit=" + $kill.ExitCode) | Out-Null
        Add-Result (-not [string]::IsNullOrWhiteSpace($kill.Output)) "its refusal is in Output (the text the fix must keep)" | Out-Null
        Write-Info ("taskkill /F /PID " + $deadPid + " -> " + (Describe-Case -Case $kill))
    }
}

# ---------------------------------------------------------------- 3. the preference is restored

Add-Result ($ErrorActionPreference -eq "Stop") "`$ErrorActionPreference is Stop again after the captured calls" ("value=" + $ErrorActionPreference) | Out-Null
$probeThrew = $false
try {
    Write-Error "native-capture probe: this must be caught"
} catch {
    $probeThrew = $true
}
Add-Result $probeThrew "a genuine error still stops the script after the captured calls" | Out-Null

$missingProgram = Join-Path $script:workDir "no-such-program.exe"
$missing = Invoke-Case -FilePath $missingProgram -Arguments @()
Write-Info ("a program that cannot start: " + (Describe-Case -Case $missing))
Add-Result ($ErrorActionPreference -eq "Stop") "`$ErrorActionPreference is Stop after a program that could not start" | Out-Null

# ---------------------------------------------------------------- 4. an array argument survives

$probeScript = Join-Path $script:workDir "ArgumentProbe.ps1"
$probeSource = @'
param(
    [string[]]$Names = @(),
    [string]$Tag = ""
)
Write-Output ("tag=" + $Tag)
Write-Output ("count=" + $Names.Count)
Write-Output ("names=" + ($Names -join "|"))
exit 0
'@
Set-Content -Path $probeScript -Value $probeSource -Encoding utf8
$probe = Invoke-Case -FilePath $probeScript -NamedArguments @{ Tag = "probe"; Names = @("alpha", "beta", "gamma") }
Add-Result ((($probe.ExitCode) -eq 0) -and ($probe.Output -match "count=3") -and ($probe.Output -match "names=alpha\|beta\|gamma")) "an array argument reaches another PowerShell script intact (-NamedArguments)" (Describe-Case -Case $probe) | Out-Null

# ---------------------------------------------------------------- 5. the call sites

function Test-CallSites {
    # The trap came back once as a single line; this holds every site to the helper.
    param([string]$Name, [string]$Path, [bool]$Required = $true)
    if (-not (Test-Path $Path)) {
        Add-Result $false ($Name + " is readable") $Path | Out-Null
        return ""
    }
    $raw = Get-Content -Path $Path -Raw
    $ast = $null
    try {
        $ast = Get-ScriptAst -Path $Path
    } catch {
        if ($Required) {
            Add-Result $false ($Name + " parses") $_.Exception.Message | Out-Null
        }
        $ast = $null
    }
    $helperText = ""
    if ($null -ne $ast) {
        $helperText = Get-FunctionText -Ast $ast -Name "Invoke-NativeCaptured"
    } else {
        $helperText = Get-FunctionTextByLines -Path $Path -Name "Invoke-NativeCaptured"
    }
    $rest = $raw
    if ($helperText.Length -gt 0) { $rest = $raw.Replace($helperText, "") }
    $left = Get-MatchCount -Text $rest -Pattern '(?m)^[ \t]*[^#\r\n]*&\s[^\r\n]*2>&1'
    Add-Result ($left -eq 0) ($Name + ' runs no native call through & ... 2>&1 outside the helper') ("remaining=" + $left) | Out-Null
    return $raw
}

$driverText = Test-CallSites -Name "driver-verify.ps1" -Path (Join-Path $scriptRoot "driver-verify.ps1")
$e2eText = Test-CallSites -Name "run-e2e.ps1" -Path (Join-Path $scriptRoot "run-e2e.ps1")
$smokeText = Test-CallSites -Name "ci-smoke-windows.ps1" -Path (Join-Path (Join-Path $RepoRoot "scripts") "ci-smoke-windows.ps1") -Required $false

if (-not [string]::IsNullOrWhiteSpace($driverText)) {
    Add-Result ($driverText -match 'Invoke-NativeCaptured -FilePath "taskkill\.exe" -Arguments @\("/F", "/PID", \$script:svcProcess\.Id\)') "driver-verify.ps1 sends taskkill /F through the helper (issue #15 line 881)" | Out-Null
    Add-Result ($driverText -match '"create", \$serviceName, "type=", "filesys", "start=", "demand"') "sc create still passes the argv of issue #9-1 (type= filesys, start= demand)" | Out-Null
    Add-Result ($driverText -match 'Invoke-NativeCaptured -FilePath "bcdedit\.exe" -Arguments @\("/enum", "\{current\}"\)') "the testsigning read still asks bcdedit for {current}" | Out-Null
    Add-Result ($driverText -match '\$null = \$script:svcProcess\.Handle') "driver-verify.ps1 opens the service handle while it is alive (KH-169, so exit_code is a number)" | Out-Null
}
if (-not [string]::IsNullOrWhiteSpace($e2eText)) {
    Add-Result ($e2eText -match 'Invoke-NativeCaptured -FilePath "sc\.exe" -Arguments @\("qfailure", \$serviceName\)') "run-e2e.ps1 reads the failure actions through the helper" | Out-Null
}
if (-not [string]::IsNullOrWhiteSpace($smokeText)) {
    Add-Result ($smokeText -match 'Invoke-NativeCaptured -FilePath \$script:logmanExe -Arguments @\("query", \$script:staleEtwName, "-ets"\)') "ci-smoke-windows.ps1 queries the stale ETW session through the helper" | Out-Null
    Add-Result ($smokeText -match 'Invoke-NativeCaptured -FilePath \$script:logmanExe -Arguments @\("stop", \$script:staleEtwName, "-ets"\)') "ci-smoke-windows.ps1 stops it through the helper" | Out-Null
}

# ---------------------------------------------------------------- summary

if (Test-Path $script:workDir) {
    Remove-Item -Path $script:workDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("[native-capture] " + $script:passes + " passed, " + $script:failures + " failed on " + $hostLabel)
if ($script:failures -gt 0) {
    Write-Host "[native-capture] RESULT: FAIL"
    exit 1
}
Write-Host "[native-capture] RESULT: PASS"
exit 0
