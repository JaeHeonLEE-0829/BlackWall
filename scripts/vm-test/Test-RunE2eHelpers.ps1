<#
.SYNOPSIS
    Checks the two run-e2e.ps1 helpers that a VM is needed to notice (issue #8).

.DESCRIPTION
    `scripts/vm-test/run-e2e.ps1` only runs on a throwaway Windows VM guest, so a defect in one of
    its helpers is invisible until somebody runs the whole E2E by hand. Two such defects were
    reported from the VM, and this harness proves both are gone - on any Windows runner, without
    installing, starting or loading anything:

      1. **The array that became an object.** Windows PowerShell 5.1 unrolls a one-element array
         on the way out of a function, so `$products = Get-BlackWallProducts` handed back a bare
         psobject and `$products.Count` was `$null` even though one ARP entry existed (measured in
         the VM: `psobject` with `.Count` = `$null`). `return ,$found` keeps the array, and every
         call site also wraps the answer in `@(...)`. The function takes `-Roots` so the test can
         seed a throwaway key under HKCU instead of reading the machine's real ARP list.

      2. **The ACL check that said "no" and nothing else.** A failure has to name the entry that
         broke a promise - SID, permission value, `IsInherited`, inheritance flags - plus the
         folder's `AreAccessRulesProtected`, or the next VM run cannot tell "the DACL still
         inherits" from "the owner is wrong" (issue #8). `Get-DataFolderAclReport` is run against
         real folders: one that inherits a `Users` create right (the VM's defect), one hardened the
         way `blackwall-svc --harden-data-acl` hardens it, and one where `Users` holds an explicit
         Modify right.

    The functions are taken from run-e2e.ps1 itself (AST extraction), not copied: a helper that
    changes in the E2E script is the helper this test checks. Nothing here needs elevation - the
    folders live in the test user's `%TEMP%`, where the creator may change the ACL.

    Run it under both hosts; the first defect only exists in Windows PowerShell 5.1:

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\vm-test\Test-RunE2eHelpers.ps1
        pwsh.exe       -NoProfile -File scripts\vm-test\Test-RunE2eHelpers.ps1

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
$script:workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("BlackWallHelperTest_" + (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + $PID)

function Add-Result {
    param([bool]$Condition, [string]$Name, [string]$Detail = "")
    $suffix = ""
    if (-not [string]::IsNullOrWhiteSpace($Detail)) { $suffix = " - " + $Detail }
    if ($Condition) {
        $script:passes = $script:passes + 1
        Write-Host ("[helper-test] PASS " + $Name + $suffix)
        return
    }
    $script:failures = $script:failures + 1
    Write-Host ("[helper-test] FAIL " + $Name + $suffix)
}

function Get-RunE2eFunctionText {
    # `FunctionDefinitionAst.Extent.Text` is the function as written, comments and all: the harness
    # runs the one in the file rather than a paraphrase of it.
    param($Ast, [string]$Name)
    $found = @($Ast.FindAll({ param($node) ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($node.Name -eq $Name) }, $true))
    if ($found.Count -eq 0) {
        throw ("run-e2e.ps1 no longer defines " + $Name)
    }
    return $found[0].Extent.Text
}

function New-LooseParent {
    # A folder shaped like `C:\ProgramData` on a default install: SYSTEM and Administrators full,
    # Users read+execute, **and** an inheritable Users entry that may create files and folders.
    # Children created under it inherit that entry - the state the VM found on all six data
    # folders (AreAccessRulesProtected = False).
    param([string]$Path)
    $usersSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $container = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $none = [System.Security.AccessControl.PropagationFlags]"None"
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, "FullControl", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, "FullControl", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($usersSid, "ReadAndExecute", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($usersSid, "CreateFiles, CreateDirectories", $container, $none, "Allow")))
    Set-Acl -Path $Path -AclObject $acl
}

function Set-HardenedAcl {
    # What `blackwall-svc --harden-data-acl` applies (install_layout::DATA_FOLDER_SDDL): the DACL
    # protected from the parent, SYSTEM/Administrators full, Users read+execute and nothing else.
    param([string]$Path)
    $usersSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $container = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $none = [System.Security.AccessControl.PropagationFlags]"None"
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, "FullControl", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, "FullControl", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($usersSid, "ReadAndExecute", $container, $none, "Allow")))
    Set-Acl -Path $Path -AclObject $acl
}

function Set-ExplicitUsersModify {
    # A DACL that is protected but grants BUILTIN\Users Modify: the report must still call it
    # writable, otherwise "protected" would be mistaken for "safe".
    param([string]$Path)
    $usersSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $container = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $none = [System.Security.AccessControl.PropagationFlags]"None"
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, "FullControl", $container, $none, "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($usersSid, "Modify", $container, $none, "Allow")))
    Set-Acl -Path $Path -AclObject $acl
}

# ---------------------------------------------------------------- load the helpers from run-e2e.ps1

$runE2ePath = Join-Path $scriptRoot "run-e2e.ps1"
if (-not (Test-Path -LiteralPath $runE2ePath)) {
    Write-Host ("[helper-test] FAIL run-e2e.ps1 is missing at " + $runE2ePath)
    Write-Host "[helper-test] RESULT: FAIL"
    exit 1
}
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($runE2ePath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    $first = $parseErrors[0]
    Write-Host ("[helper-test] FAIL run-e2e.ps1 does not parse: line " + $first.Extent.StartLineNumber + ": " + $first.Message)
    Write-Host "[helper-test] RESULT: FAIL"
    exit 1
}

try {
    Invoke-Expression (Get-RunE2eFunctionText -Ast $ast -Name "Get-BlackWallProducts")
    Invoke-Expression (Get-RunE2eFunctionText -Ast $ast -Name "Describe-AclRule")
    Invoke-Expression (Get-RunE2eFunctionText -Ast $ast -Name "Get-DataFolderAclReport")
} catch {
    Write-Host ("[helper-test] FAIL " + $_.Exception.Message)
    Write-Host "[helper-test] RESULT: FAIL"
    exit 1
}

$runE2eText = [System.IO.File]::ReadAllText($runE2ePath)

Write-Host ("[helper-test] host=" + $PSVersionTable.PSVersion.ToString() + " run-e2e.ps1=" + $runE2ePath)

if (-not (Test-Path -LiteralPath $script:workDir)) {
    New-Item -ItemType Directory -Path $script:workDir -Force | Out-Null
}

# ---------------------------------------------------------------- 1. the ARP array (issue #8)

$registryRoot = "HKCU:\Software\BlackWallHelperTest_" + $PID + "_" + (Get-Date -Format "HHmmss")
try {
    New-Item -Path $registryRoot -Force | Out-Null

    # Zero entries: `@(...)` at the call site is what makes `.Count` 0 instead of $null.
    $empty = Get-BlackWallProducts -Roots @($registryRoot)
    Add-Result -Condition (@($empty).Count -eq 0) -Name "@(Get-BlackWallProducts) counts zero entries as 0" -Detail ("count=" + @($empty).Count)

    New-Item -Path (Join-Path $registryRoot "BlackWall.One") -Force | Out-Null
    Set-ItemProperty -Path (Join-Path $registryRoot "BlackWall.One") -Name "DisplayName" -Value "BlackWall 0.1.0.0"
    Set-ItemProperty -Path (Join-Path $registryRoot "BlackWall.One") -Name "DisplayVersion" -Value "0.1.0.0"
    Set-ItemProperty -Path (Join-Path $registryRoot "BlackWall.One") -Name "UninstallString" -Value "MsiExec.exe /X{A}"

    # One entry - the case the VM measured: with the unrolled array `.Count` was `$null`.
    $single = Get-BlackWallProducts -Roots @($registryRoot)
    $singleCount = "null"
    $singleType = "null"
    if ($null -ne $single) {
        $singleCount = "null"
        if ($null -ne $single.Count) { $singleCount = [string]$single.Count }
        $singleType = $single.GetType().Name
    }
    Add-Result -Condition ($singleCount -eq "1") -Name "Get-BlackWallProducts keeps a one-entry array (the 5.1 defect)" -Detail ("count=" + $singleCount + " type=" + $singleType)
    Add-Result -Condition (@($single).Count -eq 1) -Name "@(...) also sees one entry" -Detail ("count=" + @($single).Count)
    Add-Result -Condition ($single.DisplayName -eq "BlackWall 0.1.0.0") -Name "the single entry is still readable as an object (members do not need indexing)" -Detail ([string]$single.DisplayName)
    Add-Result -Condition ($single.ProductCode -eq "BlackWall.One") -Name "the entry carries the product code the uninstall path uses" -Detail ([string]$single.ProductCode)

    New-Item -Path (Join-Path $registryRoot "BlackWall.Two") -Force | Out-Null
    Set-ItemProperty -Path (Join-Path $registryRoot "BlackWall.Two") -Name "DisplayName" -Value "BlackWall 0.2.0.0"
    $two = Get-BlackWallProducts -Roots @($registryRoot)
    Add-Result -Condition ($two.Count -eq 2) -Name "two entries still count as two after the fix" -Detail ("count=" + $two.Count)

    # A key that is not BlackWall must not be picked up (the filter is `*BlackWall*`).
    New-Item -Path (Join-Path $registryRoot "OtherProduct") -Force | Out-Null
    Set-ItemProperty -Path (Join-Path $registryRoot "OtherProduct") -Name "DisplayName" -Value "Something Else 1.0"
    $filtered = Get-BlackWallProducts -Roots @($registryRoot)
    Add-Result -Condition ($filtered.Count -eq 2) -Name "a product that is not BlackWall stays out" -Detail ("count=" + $filtered.Count)

    # The default roots are the two real ARP keys: the helper must not have lost them while
    # gaining -Roots (a default that reads nothing would make the VM's check pass vacuously).
    Add-Result -Condition ($runE2eText.Contains('"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"') -and $runE2eText.Contains('"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"')) -Name "the default roots are still both ARP keys"
    Add-Result -Condition ($runE2eText.Contains('return ,$found')) -Name "the helper returns the array itself (return ,`$found)"
    Add-Result -Condition ($runE2eText.Contains('$products = @(Get-BlackWallProducts)')) -Name "the installed-layout check wraps the answer in @()"
    Add-Result -Condition ($runE2eText.Contains('$previousProducts = @(Get-BlackWallProducts)')) -Name "the previous-product check wraps the answer in @()"
    Add-Result -Condition ($runE2eText.Contains('$remaining = @(Get-BlackWallProducts)')) -Name "the uninstall check wraps the answer in @()"
} finally {
    Remove-Item -Path $registryRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- 2. the ACL report (issue #8)

try {
    $looseRoot = Join-Path $script:workDir "programdata"
    New-Item -ItemType Directory -Path $looseRoot -Force | Out-Null
    New-LooseParent -Path $looseRoot
    $inheriting = Join-Path $looseRoot "BlackWall"
    New-Item -ItemType Directory -Path $inheriting -Force | Out-Null

    $before = Get-DataFolderAclReport -Path $inheriting
    $beforeFindings = (@($before.Findings)) -join " ; "
    Add-Result -Condition ((-not $before.Protected) -and [string]::IsNullOrEmpty($before.Error)) -Name "an inheriting folder is reported as not protected" -Detail $before.Summary
    Add-Result -Condition ($before.UsersCanWrite) -Name "the inherited Users create right is reported as writable" -Detail $before.Summary
    Add-Result -Condition ($beforeFindings.Contains("isInherited=True")) -Name "the failing entry is named with IsInherited" -Detail $beforeFindings
    Add-Result -Condition ($beforeFindings.Contains("rights=0x")) -Name "the failing entry is named with its permission value" -Detail $beforeFindings
    Add-Result -Condition ($beforeFindings.Contains("SID=S-1-5-32-545")) -Name "the failing entry is named by SID (language-independent)" -Detail $beforeFindings
    Add-Result -Condition ($beforeFindings.Contains("inheritance=")) -Name "the failing entry carries its inheritance flags" -Detail $beforeFindings
    Add-Result -Condition ($before.Summary.Contains("protected=False")) -Name "the summary states AreAccessRulesProtected" -Detail $before.Summary
    Add-Result -Condition ($before.InheritedRules -ge 1) -Name "the count of inherited rules is reported" -Detail ("inherited=" + $before.InheritedRules)

    Set-HardenedAcl -Path $inheriting
    $after = Get-DataFolderAclReport -Path $inheriting
    Add-Result -Condition ($after.Protected -and [string]::IsNullOrEmpty($after.Error)) -Name "the hardened folder is reported as protected" -Detail $after.Summary
    Add-Result -Condition (-not $after.UsersCanWrite) -Name "the hardened folder gives Users no write right" -Detail $after.Summary
    Add-Result -Condition ($after.UsersRead) -Name "the hardened folder keeps Users read access (the tray needs it)" -Detail $after.Summary
    Add-Result -Condition ($after.SystemFull) -Name "the hardened folder gives SYSTEM full control" -Detail $after.Summary
    Add-Result -Condition (@($after.Findings).Count -eq 0) -Name "a hardened folder has nothing to report" -Detail ((@($after.Findings)) -join " ; ")
    Add-Result -Condition ($after.Summary.Contains("usersMask=0x")) -Name "the summary carries the Users access mask" -Detail $after.Summary
    Add-Result -Condition ($after.Owner.Length -gt 0) -Name "the summary names the owner" -Detail ("owner=" + $after.Owner)

    $modify = Join-Path $script:workDir "modify"
    New-Item -ItemType Directory -Path $modify -Force | Out-Null
    Set-ExplicitUsersModify -Path $modify
    $writable = Get-DataFolderAclReport -Path $modify
    Add-Result -Condition ($writable.Protected -and $writable.UsersCanWrite) -Name "a protected DACL that grants Users Modify is still called writable" -Detail ((@($writable.Findings)) -join " ; ")

    $missing = Get-DataFolderAclReport -Path (Join-Path $script:workDir "does-not-exist")
    Add-Result -Condition (-not [string]::IsNullOrEmpty($missing.Error)) -Name "an unreadable folder reports the error instead of a false PASS" -Detail $missing.Error

    # The check in run-e2e.ps1 must use these helpers and assert the protection flag, or the
    # diagnosis goes away the next time somebody edits the section.
    Add-Result -Condition ($runE2eText.Contains('$report = Get-DataFolderAclReport -Path $aclRoot')) -Name "the E2E loop reads every folder through the report"
    Add-Result -Condition ($runE2eText.Contains('data ACL: DACL protected (no inherited rules)')) -Name "the E2E asserts the DACL is protected (issue #8)"
    Add-Result -Condition ($runE2eText.Contains('$detail = $detail + " | " + ((@($report.Findings)) -join " ; ")')) -Name "the E2E appends the failing entries to the check detail"

} catch {
    Add-Result -Condition $false -Name "the ACL report ran" -Detail $_.Exception.Message
}

# ---------------------------------------------------------------- summary

try {
    if (Test-Path $script:workDir) { Remove-Item -Path $script:workDir -Recurse -Force -ErrorAction SilentlyContinue }
} catch {
    Write-Host ("[helper-test] could not remove " + $script:workDir + ": " + $_.Exception.Message)
}

Write-Host ("[helper-test] checks=" + ($script:passes + $script:failures) + " pass=" + $script:passes + " fail=" + $script:failures)
if ($script:failures -ne 0) {
    Write-Host "[helper-test] RESULT: FAIL"
    exit 1
}
Write-Host "[helper-test] RESULT: PASS"
exit 0
