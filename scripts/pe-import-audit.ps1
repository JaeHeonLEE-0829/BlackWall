<#
.SYNOPSIS
    Reads the PE import tables of the shipped BlackWall executables and fails if any of them
    depends on a redistributable Visual C++ runtime.

.DESCRIPTION
    The MSI installs `blackwall-svc.exe`, `blackwall-tray.exe` and `blackwall-sim.exe` and
    nothing else, so each of them has to start on a Windows installation that never had the
    Visual C++ redistributable installed. Issue #6 measured the opposite on a clean Windows 11
    IoT Enterprise LTSC 2024 guest: `blackwall-svc.exe --help` exited with 0xC0000135
    (STATUS_DLL_NOT_FOUND), the service never answered the SCM, and the install rolled back
    with Error 1920 -> 1603. The Rust MSVC target links the dynamic C runtime unless
    `+crt-static` is set, so the executables imported VCRUNTIME140.dll.

    Running the binaries in CI cannot catch this: the `windows-latest` image has the
    redistributable installed. So this script reads the **import directory of the built
    artifacts themselves** (both the normal import descriptors and the delay-load ones) and
    fails on anything a clean Windows does not ship:

      * `vc-runtime` - VCRUNTIME140.dll, VCRUNTIME140_1.dll, MSVCP140*.dll, CONCRT140.dll,
        VCCORLIB140.dll, VCOMP140.dll: the redistributable, absent from a clean install;
      * `dynamic-crt` - ucrtbase.dll and the `api-ms-win-crt-*` API set: these appear only
        when the C runtime is linked dynamically, so their presence says `+crt-static` did not
        take effect (an overriding `RUSTFLAGS` does exactly that).

    Everything else is reported as an OS component (`winsqlite3.dll` is the Windows inbox
    SQLite that `blackwall-intel` links against on purpose, KH-024) and an import that is on
    neither list is printed as a NOTE so the next person looks at it instead of trusting a
    hard-coded allowlist.

    The PE structures are read with `BinaryReader`-style byte access, exactly like the driver
    build's `/INTEGRITYCHECK` header check (KH-156): no `dumpbin`, no WDK, no external tool is
    required to decide the verdict. When `dumpbin.exe` can be found (Visual Studio is installed
    on the runner) its `/dependents` output is captured next to the verdict and both lists are
    judged together, so the artifact the issue asks for is the one CI actually used.

.PARAMETER BinDir
    Folder holding the built executables (normally `<repo>\target\release`).

.PARAMETER Names
    File names to audit. Defaults to the three executables the MSI ships.

.PARAMETER ArtifactsDir
    When given and it exists, the full listing is written to
    `pe-imports-<stamp>.txt` and `pe-imports-<stamp>.json` there, for the CI artifact.

.PARAMETER SelfTest
    Instead of auditing a build, writes small synthetic PE files to a temporary folder and
    asserts the verdicts this script must reach (clean, VC runtime, dynamic CRT, delay-load
    only, PE32, MSVCP140). It exits 0 only when every case behaved. Nothing real is executed.

.EXAMPLE
    & .\scripts\pe-import-audit.ps1 -BinDir .\target\release -ArtifactsDir .\ci-artifacts

.EXAMPLE
    & .\scripts\pe-import-audit.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [string]$BinDir = "",

    [string[]]$Names = @("blackwall-svc.exe", "blackwall-tray.exe", "blackwall-sim.exe"),

    [string]$ArtifactsDir = "",

    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- classification lists

# Names that only exist on a machine where the Visual C++ redistributable was installed.
$script:VcRuntimeNames = @(
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "vcruntime140d.dll",
    "vcruntime140_1d.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll",
    "msvcp140_codecvt_ids.dll",
    "concrt140.dll",
    "vccorlib140.dll",
    "vcomp140.dll"
)

# Names that prove the C runtime is still linked dynamically (so +crt-static did not apply).
$script:DynamicCrtNames = @(
    "ucrtbase.dll",
    "ucrtbased.dll"
)

# DLLs Windows itself ships that these binaries are allowed to name. This list is only used
# to label a line as an OS component; an import that is on neither list is reported as a NOTE
# and does not by itself fail the build (a hard allowlist would break on the next dependency).
$script:KnownOsNames = @(
    "advapi32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cabinet.dll",
    "combase.dll",
    "comctl32.dll",
    "crypt32.dll",
    "dwmapi.dll",
    "fltlib.dll",
    "fwpuclnt.dll",
    "gdi32.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "mswsock.dll",
    "netapi32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "powrprof.dll",
    "psapi.dll",
    "rstrtmgr.dll",
    "secur32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "tdh.dll",
    "user32.dll",
    "uxtheme.dll",
    "winhttp.dll",
    "winmm.dll",
    "winsqlite3.dll",
    "wintrust.dll",
    "ws2_32.dll"
)

# ---------------------------------------------------------------- byte helpers

function Get-UInt16At {
    param([byte[]]$Bytes, [int]$Offset)
    return [int]([System.BitConverter]::ToUInt16($Bytes, $Offset))
}

function Get-UInt32At {
    param([byte[]]$Bytes, [int]$Offset)
    return [long]([System.BitConverter]::ToUInt32($Bytes, $Offset))
}

function Get-AsciiZAt {
    # Reads a NUL-terminated ASCII string; returns "" when the offset is outside the file.
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) { return "" }
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) { $end = $end + 1 }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, ($end - $Offset))
}

function Convert-RvaToFileOffset {
    param($Sections, [long]$Rva)
    foreach ($section in $Sections) {
        $span = [long]$section.VirtualSize
        if ([long]$section.RawSize -gt $span) { $span = [long]$section.RawSize }
        if ($Rva -ge [long]$section.VirtualAddress -and $Rva -lt ([long]$section.VirtualAddress + $span)) {
            return [long]($section.RawPointer + ($Rva - [long]$section.VirtualAddress))
        }
    }
    return [long]-1
}

function Read-PeImportTable {
    <#
        Returns the import names of one PE file: the normal import descriptors and the
        delay-load descriptors. Throws when the file is not a readable PE image, so a
        truncated artifact fails the build instead of passing with an empty list.
    #>
    param([string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x100) { throw ("not a PE image (only " + $bytes.Length + " bytes)") }
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "missing the DOS 'MZ' signature" }

    $e_lfanew = [int](Get-UInt32At -Bytes $bytes -Offset 0x3C)
    if ($e_lfanew -le 0 -or ($e_lfanew + 24) -ge $bytes.Length) { throw ("e_lfanew " + $e_lfanew + " is outside the file") }
    if ($bytes[$e_lfanew] -ne 0x50 -or $bytes[$e_lfanew + 1] -ne 0x45 -or $bytes[$e_lfanew + 2] -ne 0 -or $bytes[$e_lfanew + 3] -ne 0) {
        throw "missing the 'PE\0\0' signature"
    }

    $coff = $e_lfanew + 4
    $machine = Get-UInt16At -Bytes $bytes -Offset $coff
    $sectionCount = Get-UInt16At -Bytes $bytes -Offset ($coff + 2)
    $optionalSize = Get-UInt16At -Bytes $bytes -Offset ($coff + 16)
    $optional = $coff + 20
    $magic = Get-UInt16At -Bytes $bytes -Offset $optional
    $pe32Plus = ($magic -eq 0x20B)
    if (-not $pe32Plus -and $magic -ne 0x10B) { throw ("unknown optional header magic 0x" + $magic.ToString("X")) }

    # PE32+ puts the data directories at 112, PE32 at 96 (24/28-byte base field difference
    # plus the 88/68-byte Windows-specific fields).
    if ($pe32Plus) { $directoryOffset = $optional + 112 } else { $directoryOffset = $optional + 96 }
    $imageBase = [long]0
    if ($pe32Plus) {
        $imageBase = [long]([System.BitConverter]::ToUInt64($bytes, $optional + 24))
    } else {
        $imageBase = [long](Get-UInt32At -Bytes $bytes -Offset ($optional + 28))
    }

    $sectionTable = $optional + $optionalSize
    $sections = @()
    for ($index = 0; $index -lt $sectionCount; $index++) {
        $entry = $sectionTable + ($index * 40)
        if (($entry + 40) -gt $bytes.Length) { throw "section table runs past the end of the file" }
        $sections += [pscustomobject]@{
            Name            = (Get-AsciiZAt -Bytes $bytes -Offset $entry)
            VirtualSize     = (Get-UInt32At -Bytes $bytes -Offset ($entry + 8))
            VirtualAddress  = (Get-UInt32At -Bytes $bytes -Offset ($entry + 12))
            RawSize         = (Get-UInt32At -Bytes $bytes -Offset ($entry + 16))
            RawPointer      = (Get-UInt32At -Bytes $bytes -Offset ($entry + 20))
        }
    }

    $importNames = @()
    $delayNames = @()

    # Data directory 1 = import table. Each descriptor is 20 bytes and the table ends with an
    # all-zero one. The directory size bounds the loop so a corrupt size cannot spin forever.
    $importRva = Get-UInt32At -Bytes $bytes -Offset ($directoryOffset + 8)
    $importSize = Get-UInt32At -Bytes $bytes -Offset ($directoryOffset + 12)
    if ($importRva -gt 0) {
        $start = Convert-RvaToFileOffset -Sections $sections -Rva $importRva
        if ($start -lt 0) { throw ("import directory RVA 0x" + $importRva.ToString("X") + " is in no section") }
        $limit = 1024
        if ($importSize -gt 0 -and ($importSize / 20) -lt $limit) { $limit = [int]([math]::Floor($importSize / 20)) + 1 }
        for ($index = 0; $index -lt $limit; $index++) {
            $entry = [int]$start + ($index * 20)
            if (($entry + 20) -gt $bytes.Length) { throw "import descriptor table runs past the end of the file" }
            $thunk = Get-UInt32At -Bytes $bytes -Offset $entry
            $stamp = Get-UInt32At -Bytes $bytes -Offset ($entry + 4)
            $chain = Get-UInt32At -Bytes $bytes -Offset ($entry + 8)
            $nameRva = Get-UInt32At -Bytes $bytes -Offset ($entry + 12)
            $firstThunk = Get-UInt32At -Bytes $bytes -Offset ($entry + 16)
            if ($thunk -eq 0 -and $stamp -eq 0 -and $chain -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) { break }
            $nameOffset = Convert-RvaToFileOffset -Sections $sections -Rva $nameRva
            if ($nameOffset -lt 0) { throw ("import name RVA 0x" + $nameRva.ToString("X") + " is in no section") }
            $importNames += (Get-AsciiZAt -Bytes $bytes -Offset ([int]$nameOffset))
        }
    }

    # Data directory 13 = delay-load import table. 32-byte descriptors, all-zero terminator.
    # Bit 0 of Attributes says whether the addresses are RVAs (1) or VAs (0, old-style).
    $delayRva = Get-UInt32At -Bytes $bytes -Offset ($directoryOffset + (8 * 13))
    $delaySize = Get-UInt32At -Bytes $bytes -Offset ($directoryOffset + (8 * 13) + 4)
    if ($delayRva -gt 0) {
        $start = Convert-RvaToFileOffset -Sections $sections -Rva $delayRva
        if ($start -lt 0) { throw ("delay import directory RVA 0x" + $delayRva.ToString("X") + " is in no section") }
        $limit = 1024
        if ($delaySize -gt 0 -and ($delaySize / 32) -lt $limit) { $limit = [int]([math]::Floor($delaySize / 32)) + 1 }
        for ($index = 0; $index -lt $limit; $index++) {
            $entry = [int]$start + ($index * 32)
            if (($entry + 32) -gt $bytes.Length) { throw "delay import descriptor table runs past the end of the file" }
            $attributes = Get-UInt32At -Bytes $bytes -Offset $entry
            $nameRva = Get-UInt32At -Bytes $bytes -Offset ($entry + 4)
            $zero = $true
            for ($field = 0; $field -lt 8; $field++) {
                if ((Get-UInt32At -Bytes $bytes -Offset ($entry + ($field * 4))) -ne 0) { $zero = $false }
            }
            if ($zero) { break }
            if (($attributes -band 1) -eq 0 -and $imageBase -gt 0 -and $nameRva -gt $imageBase) {
                $nameRva = $nameRva - $imageBase
            }
            $nameOffset = Convert-RvaToFileOffset -Sections $sections -Rva $nameRva
            if ($nameOffset -lt 0) { throw ("delay import name RVA 0x" + $nameRva.ToString("X") + " is in no section") }
            $delayNames += (Get-AsciiZAt -Bytes $bytes -Offset ([int]$nameOffset))
        }
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $sha.ComputeHash($bytes)
    $sha.Dispose()
    $hashText = ""
    foreach ($hashByte in $hashBytes) { $hashText = $hashText + $hashByte.ToString("x2") }

    return [pscustomobject]@{
        Path          = $Path
        Name          = (Split-Path -Leaf $Path)
        SizeBytes     = $bytes.Length
        Machine       = $machine
        Pe32Plus      = $pe32Plus
        Sha256        = $hashText
        Imports       = $importNames
        DelayImports  = $delayNames
    }
}

function Get-DumpbinDependents {
    <#
        Resolves `dumpbin.exe` through `vswhere.exe` (Visual Studio is installed on the runner
        but its tools are not on PATH) and returns its `/dependents` output, or "" when the
        tool is not available. Its verdict joins the parser's: the artifact the issue asks for
        is only worth quoting if CI used it.
    #>
    param([string]$Path)

    # Windows PowerShell 5.1 turns a native command's stderr into an error record, and this
    # script runs with $ErrorActionPreference = "Stop": a dumpbin that cannot start must not
    # end the audit, because it is only corroboration (the parser's verdict stands alone).
    try {
        $dumpbin = Find-DumpbinPath
    } catch {
        return ""
    }
    if ([string]::IsNullOrWhiteSpace($dumpbin)) { return "" }
    try {
        $output = (& $dumpbin /dependents $Path 2>&1 | Out-String)
    } catch {
        return ""
    }
    return $output
}

function Find-DumpbinPath {
    $dumpbin = ""
    $command = Get-Command "dumpbin.exe" -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $dumpbin = $command.Source
    } else {
        $vswhereRoot = ${env:ProgramFiles(x86)}
        if ([string]::IsNullOrWhiteSpace($vswhereRoot)) { $vswhereRoot = $env:ProgramFiles }
        if (-not [string]::IsNullOrWhiteSpace($vswhereRoot)) {
            $vswhere = Join-Path $vswhereRoot "Microsoft Visual Studio\Installer\vswhere.exe"
        } else {
            $vswhere = ""
        }
        if (-not [string]::IsNullOrWhiteSpace($vswhere) -and (Test-Path $vswhere)) {
            $found = (& $vswhere -latest -products "*" -find "VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe" 2>$null | Out-String)
            foreach ($line in ($found -split "`r?`n")) {
                if (-not [string]::IsNullOrWhiteSpace($line)) { $dumpbin = $line.Trim(); break }
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($dumpbin)) { return "" }
    if (-not (Test-Path $dumpbin)) { return "" }
    return $dumpbin
}

function Get-DependentsFromDumpbinText {
    param([string]$Text)
    $names = @()
    if ([string]::IsNullOrWhiteSpace($Text)) { return $names }
    $inList = $false
    foreach ($line in ($Text -split "`r?`n")) {
        $trimmed = $line.Trim()
        # `dumpbin /dependents` has printed both headers across MSVC releases.
        if ($trimmed -match '^(Dependents:|Image has the following dependencies:)') { $inList = $true; continue }
        if (-not $inList) { continue }
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^Summary') { break }
        if ($trimmed -match '\.(dll|DLL)$') { $names += $trimmed }
    }
    return $names
}

function Test-ImportList {
    <#
        Classifies one import list (normal + delay) and returns the violations it contains.
        Every name is judged case-insensitively; a wildcard `api-ms-win-crt-*` is dynamic CRT.
    #>
    param([string[]]$ImportNames)

    $vc = @()
    $crt = @()
    $sqlite = $false
    $unknown = @()
    foreach ($rawName in $ImportNames) {
        $name = [string]$rawName
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $lower = $name.ToLowerInvariant()
        $isVc = $false
        foreach ($candidate in $script:VcRuntimeNames) {
            if ($lower -eq $candidate) { $isVc = $true }
        }
        if ($isVc) { $vc += $name; continue }
        $isCrt = $false
        foreach ($candidate in $script:DynamicCrtNames) {
            if ($lower -eq $candidate) { $isCrt = $true }
        }
        if ($lower -like "api-ms-win-crt-*") { $isCrt = $true }
        if ($isCrt) { $crt += $name; continue }
        if ($lower -eq "winsqlite3.dll") { $sqlite = $true; continue }
        $known = $false
        foreach ($candidate in $script:KnownOsNames) {
            if ($lower -eq $candidate) { $known = $true }
        }
        if (-not $known -and $lower -like "api-ms-win-*") { $known = $true }
        if (-not $known) { $unknown += $name }
    }
    return [pscustomobject]@{
        VcRuntime  = $vc
        DynamicCrt = $crt
        Sqlite     = $sqlite
        Unknown    = $unknown
    }
}

function Invoke-Audit {
    <#
        Audits every requested executable and returns a result object. `-Quiet` hides the
        per-file listing (used by the self-test for the cases that must fail on purpose).
    #>
    param(
        [string]$BinDir,
        [string[]]$Names,
        [string]$ArtifactsDir,
        [switch]$Quiet
    )

    $lines = New-Object System.Collections.ArrayList
    $results = New-Object System.Collections.ArrayList
    $violations = New-Object System.Collections.ArrayList
    $notes = New-Object System.Collections.ArrayList
    $exitCode = 0

    foreach ($name in $Names) {
        $path = Join-Path $BinDir $name
        if (-not (Test-Path $path)) {
            [void]$violations.Add($name + ": not found in " + $BinDir)
            [void]$lines.Add("[pe-audit] FAIL " + $name + ": not found in " + $BinDir)
            continue
        }
        $table = $null
        try {
            $table = Read-PeImportTable -Path $path
        } catch {
            [void]$violations.Add($name + ": could not read its PE import table - " + $_.Exception.Message)
            [void]$lines.Add("[pe-audit] FAIL " + $name + ": could not read its PE import table - " + $_.Exception.Message)
            continue
        }

        $dumpbinText = Get-DumpbinDependents -Path $path
        $dumpbinNames = @(Get-DependentsFromDumpbinText -Text $dumpbinText)

        # Both lists are judged: a parser that missed a DLL must not hide it.
        $allNames = @($table.Imports) + @($table.DelayImports) + @($dumpbinNames)
        $verdict = Test-ImportList -ImportNames $allNames

        $arch = "x86-64"
        if ($table.Machine -eq 0x14C) { $arch = "x86" }
        if ($table.Machine -eq 0xAA64) { $arch = "arm64" }
        $format = "PE32"
        if ($table.Pe32Plus) { $format = "PE32+" }

        [void]$lines.Add("[pe-audit] " + $name + " (" + $table.SizeBytes + " bytes, " + $format + " " + $arch + ", sha256=" + $table.Sha256 + ")")
        [void]$lines.Add("[pe-audit]   imports (" + @($table.Imports).Count + "): " + ((@($table.Imports) | Sort-Object -Unique) -join ", "))
        $delayText = "-"
        if (@($table.DelayImports).Count -gt 0) {
            $delayText = ((@($table.DelayImports) | Sort-Object -Unique) -join ", ")
        }
        [void]$lines.Add("[pe-audit]   delay-load (" + @($table.DelayImports).Count + "): " + $delayText)
        if ($dumpbinNames.Count -gt 0) {
            [void]$lines.Add("[pe-audit]   dumpbin /dependents (" + $dumpbinNames.Count + "): " + (($dumpbinNames | Sort-Object -Unique) -join ", "))
            # The raw output is kept in the artifact (not only the parsed names): the issue that
            # started this check asked for `dumpbin /dependents` itself, and a reader should be
            # able to see the tool's own words without re-running the build (issue #6).
            [void]$lines.Add("[pe-audit]   dumpbin /dependents raw:")
            foreach ($rawLine in ($dumpbinText -split "`r?`n")) {
                if (-not [string]::IsNullOrWhiteSpace($rawLine)) { [void]$lines.Add("[pe-audit]     " + $rawLine.TrimEnd()) }
            }
        } else {
            [void]$lines.Add("[pe-audit]   dumpbin /dependents: not available on this machine (the parsed import table above is the evidence)")
        }

        if ($verdict.Sqlite) {
            [void]$lines.Add("[pe-audit]   winsqlite3.dll is imported - the Windows inbox SQLite that blackwall-intel links against on purpose (KH-024); Windows 10 1803+ and Windows 11 ship it in System32")
        }

        if (@($verdict.VcRuntime).Count -gt 0) {
            [void]$violations.Add($name + ": imports the Visual C++ redistributable - " + ((@($verdict.VcRuntime) | Sort-Object -Unique) -join ", "))
            [void]$lines.Add("[pe-audit] FAIL " + $name + ": imports the Visual C++ redistributable - " + ((@($verdict.VcRuntime) | Sort-Object -Unique) -join ", "))
        }
        if (@($verdict.DynamicCrt).Count -gt 0) {
            [void]$violations.Add($name + ": the C runtime is still linked dynamically - " + ((@($verdict.DynamicCrt) | Sort-Object -Unique) -join ", "))
            [void]$lines.Add("[pe-audit] FAIL " + $name + ": the C runtime is still linked dynamically (ucrtbase / api-ms-win-crt-*) - " + ((@($verdict.DynamicCrt) | Sort-Object -Unique) -join ", "))
        }
        if (@($verdict.VcRuntime).Count -eq 0 -and @($verdict.DynamicCrt).Count -eq 0) {
            [void]$lines.Add("[pe-audit] PASS " + $name + ": no redistributable VC++ runtime and no dynamic C runtime import")
        }
        foreach ($unknownName in @($verdict.Unknown)) {
            [void]$notes.Add($name + ": " + $unknownName)
            [void]$lines.Add("[pe-audit] NOTE " + $name + ": " + $unknownName + " is on neither the redistributable nor the known-OS list - confirm Windows ships it before shipping this build")
        }

        [void]$results.Add([pscustomobject]@{
            Name         = $table.Name
            Path         = $table.Path
            SizeBytes    = $table.SizeBytes
            Format       = $format
            Machine      = $arch
            Sha256       = $table.Sha256
            Imports      = @($table.Imports | Sort-Object -Unique)
            DelayImports = @($table.DelayImports | Sort-Object -Unique)
            Dumpbin      = @($dumpbinNames | Sort-Object -Unique)
            DumpbinRaw   = $dumpbinText
            VcRuntime    = @($verdict.VcRuntime | Sort-Object -Unique)
            DynamicCrt   = @($verdict.DynamicCrt | Sort-Object -Unique)
            Winsqlite3   = $verdict.Sqlite
        })
    }

    if ($violations.Count -gt 0) { $exitCode = 1 }

    $header = @()
    $header += "[pe-audit] audited " + $Names.Count + " executable(s) in " + $BinDir + " against a clean Windows host (issue #6)"
    foreach ($line in $header) { if (-not $Quiet) { Write-Host $line } }
    if (-not $Quiet) {
        foreach ($line in $lines) { Write-Host $line }
    }
    $verdictLine = "[pe-audit] RESULT: " + $(if ($exitCode -eq 0) { "PASS" } else { "FAIL" })
    $verdictLine = $verdictLine + " (" + $violations.Count + " violation(s), " + $notes.Count + " note(s))"
    if (-not $Quiet) {
        Write-Host $verdictLine
        if ($violations.Count -gt 0) {
            foreach ($violation in $violations) { Write-Host ("[pe-audit] violation: " + $violation) }
            Write-Host "[pe-audit] fix: the Windows binaries must be built with -C target-feature=+crt-static (see .cargo/config.toml); an environment RUSTFLAGS replaces that value, so check it was not set"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($ArtifactsDir) -and (Test-Path $ArtifactsDir)) {
        $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
        $textPath = Join-Path $ArtifactsDir ("pe-imports-" + $stamp + ".txt")
        $jsonPath = Join-Path $ArtifactsDir ("pe-imports-" + $stamp + ".json")
        $allLines = @($header) + @($lines) + @($verdictLine)
        if ($violations.Count -gt 0) {
            foreach ($violation in $violations) { $allLines += ("[pe-audit] violation: " + $violation) }
        }
        Add-Content -Path $textPath -Value ($allLines -join "`r`n") -Encoding utf8
        $document = [pscustomobject]@{
            generated_at = (Get-Date).ToString("o")
            bin_dir      = $BinDir
            verdict      = $(if ($exitCode -eq 0) { "PASS" } else { "FAIL" })
            violations   = @($violations)
            notes        = @($notes)
            binaries     = @($results)
        }
        ($document | ConvertTo-Json -Depth 6) | Out-File -FilePath $jsonPath -Encoding utf8
        if (-not $Quiet) { Write-Host ("[pe-audit] wrote " + $textPath) }
    }

    return [pscustomobject]@{
        ExitCode   = $exitCode
        Violations = @($violations)
        Notes      = @($notes)
        Binaries   = @($results)
    }
}

# ---------------------------------------------------------------- synthetic PE writer (self-test)

function Write-SyntheticPe {
    <#
        Writes a minimal, well-formed PE image whose import table names the given DLLs. It is
        never executed: it exists so `-SelfTest` can prove the parser really fails on a VC
        runtime import and really passes a clean binary.
    #>
    param(
        [string]$Path,
        [string[]]$ImportNames = @(),
        [string[]]$DelayNames = @(),
        [switch]$Pe32
    )

    $sectionRva = 0x1000
    $rawPointer = 0x400
    $totalSize = 0x800
    $bytes = New-Object byte[] $totalSize

    # DOS header
    $bytes[0] = 0x4D
    $bytes[1] = 0x5A
    $headerOffset = 0x80
    [System.BitConverter]::GetBytes([uint32]$headerOffset).CopyTo($bytes, 0x3C)

    # PE signature + COFF header
    $bytes[$headerOffset] = 0x50
    $bytes[$headerOffset + 1] = 0x45
    $coff = $headerOffset + 4
    if ($Pe32) {
        [System.BitConverter]::GetBytes([uint16]0x14C).CopyTo($bytes, $coff)      # i386
        [System.BitConverter]::GetBytes([uint16]0xE0).CopyTo($bytes, $coff + 16) # optional header size
    } else {
        [System.BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, $coff)    # x86-64
        [System.BitConverter]::GetBytes([uint16]0xF0).CopyTo($bytes, $coff + 16)
    }
    [System.BitConverter]::GetBytes([uint16]1).CopyTo($bytes, $coff + 2)         # one section
    [System.BitConverter]::GetBytes([uint16]0x22).CopyTo($bytes, $coff + 18)     # executable

    $optional = $coff + 20
    if ($Pe32) {
        [System.BitConverter]::GetBytes([uint16]0x10B).CopyTo($bytes, $optional)
        [System.BitConverter]::GetBytes([uint32]0x400000).CopyTo($bytes, $optional + 28)
    } else {
        [System.BitConverter]::GetBytes([uint16]0x20B).CopyTo($bytes, $optional)
        [System.BitConverter]::GetBytes([uint64]0x140000000).CopyTo($bytes, $optional + 24)
    }
    [System.BitConverter]::GetBytes([uint32]$sectionRva).CopyTo($bytes, $optional + 16)   # entry point
    [System.BitConverter]::GetBytes([uint32]$rawPointer).CopyTo($bytes, $optional + 4)    # SizeOfCode-ish slot, unused
    [System.BitConverter]::GetBytes([uint32]0x2000).CopyTo($bytes, $optional + 56)        # SizeOfImage
    [System.BitConverter]::GetBytes([uint32]$rawPointer).CopyTo($bytes, $optional + 60)   # SizeOfHeaders
    [System.BitConverter]::GetBytes([uint32]16).CopyTo($bytes, $optional + 108)           # NumberOfRvaAndSizes

    if ($Pe32) { $directoryOffset = $optional + 96 } else { $directoryOffset = $optional + 112 }

    # Section header
    $sectionTable = $optional + $(if ($Pe32) { 0xE0 } else { 0xF0 })
    $sectionName = [System.Text.Encoding]::ASCII.GetBytes(".idata")
    $sectionName.CopyTo($bytes, $sectionTable)
    [System.BitConverter]::GetBytes([uint32]0x400).CopyTo($bytes, $sectionTable + 8)   # VirtualSize
    [System.BitConverter]::GetBytes([uint32]$sectionRva).CopyTo($bytes, $sectionTable + 12)
    [System.BitConverter]::GetBytes([uint32]0x400).CopyTo($bytes, $sectionTable + 16)  # SizeOfRawData
    [System.BitConverter]::GetBytes([uint32]$rawPointer).CopyTo($bytes, $sectionTable + 20)
    [System.BitConverter]::GetBytes([uint32]3221225536).CopyTo($bytes, $sectionTable + 36)

    # Hand-made layout inside the section: import descriptors, delay descriptors, then names.
    $cursor = 0
    $importTableOffset = $cursor
    $importTableSize = 0
    if ($ImportNames.Count -gt 0) { $importTableSize = ($ImportNames.Count + 1) * 20 }
    $cursor = $cursor + $importTableSize
    $delayTableOffset = $cursor
    $delayTableSize = 0
    if ($DelayNames.Count -gt 0) { $delayTableSize = ($DelayNames.Count + 1) * 32 }
    $cursor = $cursor + $delayTableSize
    $stringOffset = $cursor
    $strings = New-Object System.Collections.ArrayList
    foreach ($importName in $ImportNames) {
        [void]$strings.Add([pscustomobject]@{ Offset = $cursor; Text = $importName })
        $cursor = $cursor + $importName.Length + 1
    }
    foreach ($delayName in $DelayNames) {
        [void]$strings.Add([pscustomobject]@{ Offset = $cursor; Text = $delayName })
        $cursor = $cursor + $delayName.Length + 1
    }

    if ($ImportNames.Count -gt 0) {
        for ($index = 0; $index -lt $ImportNames.Count; $index++) {
            $entry = $rawPointer + $importTableOffset + ($index * 20)
            $nameRva = $sectionRva + $strings[$index].Offset
            [System.BitConverter]::GetBytes([uint32]$nameRva).CopyTo($bytes, $entry + 12)
        }
        [System.BitConverter]::GetBytes([uint32]$importTableSize).CopyTo($bytes, $directoryOffset + 12)
        [System.BitConverter]::GetBytes([uint32]($sectionRva + $importTableOffset)).CopyTo($bytes, $directoryOffset + 8)
    }
    if ($DelayNames.Count -gt 0) {
        for ($index = 0; $index -lt $DelayNames.Count; $index++) {
            $entry = $rawPointer + $delayTableOffset + ($index * 32)
            $nameRva = $sectionRva + $strings[$ImportNames.Count + $index].Offset
            [System.BitConverter]::GetBytes([uint32]1).CopyTo($bytes, $entry)          # attributes: RVAs
            [System.BitConverter]::GetBytes([uint32]$nameRva).CopyTo($bytes, $entry + 4)
        }
        $delayDirectory = $directoryOffset + (8 * 13)
        [System.BitConverter]::GetBytes([uint32]($sectionRva + $delayTableOffset)).CopyTo($bytes, $delayDirectory)
        [System.BitConverter]::GetBytes([uint32]$delayTableSize).CopyTo($bytes, $delayDirectory + 4)
    }
    foreach ($stringEntry in $strings) {
        $encoded = [System.Text.Encoding]::ASCII.GetBytes($stringEntry.Text)
        $encoded.CopyTo($bytes, $rawPointer + $stringEntry.Offset)
    }

    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Invoke-SelfTest {
    $tempBase = $env:TEMP
    if ([string]::IsNullOrWhiteSpace($tempBase)) { $tempBase = [System.IO.Path]::GetTempPath() }
    $tempRoot = Join-Path $tempBase ("BlackWallPeAuditSelfTest_" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    $checks = 0
    $failures = 0

    function Write-Case {
        param([bool]$Condition, [string]$Message)
        $script:selfTestChecks = $script:selfTestChecks + 1
        if (-not $Condition) {
            $script:selfTestFailures = $script:selfTestFailures + 1
            Write-Host ("[pe-audit-selftest] FAIL: " + $Message)
        } else {
            Write-Host ("[pe-audit-selftest] PASS: " + $Message)
        }
    }

    try {
        # 1. A clean binary: an OS DLL and the inbox SQLite are fine.
        Write-SyntheticPe -Path (Join-Path $tempRoot "clean.exe") -ImportNames @("kernel32.dll", "winsqlite3.dll")
        $clean = Invoke-Audit -BinDir $tempRoot -Names @("clean.exe") -Quiet
        Write-Case -Condition ($clean.ExitCode -eq 0) -Message ("a binary that imports only OS DLLs passes (exit " + $clean.ExitCode + ")")
        Write-Case -Condition (@($clean.Violations).Count -eq 0) -Message ("no violation is recorded for it (" + @($clean.Violations).Count + ")")
        Write-Case -Condition ($clean.Binaries[0].Imports.Count -eq 2) -Message ("both import names were read (" + $clean.Binaries[0].Imports.Count + ")")
        Write-Case -Condition ($clean.Binaries[0].Winsqlite3) -Message "winsqlite3.dll is recognised as the inbox SQLite, not as a runtime"

        # 2. The exact failure of issue #6: VCRUNTIME140.dll.
        Write-SyntheticPe -Path (Join-Path $tempRoot "vcrt.exe") -ImportNames @("kernel32.dll", "VCRUNTIME140.dll")
        $vcrt = Invoke-Audit -BinDir $tempRoot -Names @("vcrt.exe") -Quiet
        Write-Case -Condition ($vcrt.ExitCode -eq 1) -Message ("a VCRUNTIME140.dll import fails the audit (exit " + $vcrt.ExitCode + ")")
        $vcrtText = (@($vcrt.Violations) -join " ")
        Write-Case -Condition ($vcrtText -like "*VCRUNTIME140.dll*") -Message ("the violation names the DLL it found (" + $vcrtText + ")")

        # 3. MSVCP140.dll (the C++ half of the redistributable).
        Write-SyntheticPe -Path (Join-Path $tempRoot "msvcp.exe") -ImportNames @("kernel32.dll", "MSVCP140.dll")
        $msvcp = Invoke-Audit -BinDir $tempRoot -Names @("msvcp.exe") -Quiet
        Write-Case -Condition ($msvcp.ExitCode -eq 1) -Message ("an MSVCP140.dll import fails the audit (exit " + $msvcp.ExitCode + ")")

        # 4. A dynamic C runtime left behind: api-ms-win-crt-*.
        Write-SyntheticPe -Path (Join-Path $tempRoot "crt.exe") -ImportNames @("kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll")
        $crt = Invoke-Audit -BinDir $tempRoot -Names @("crt.exe") -Quiet
        Write-Case -Condition ($crt.ExitCode -eq 1) -Message ("an api-ms-win-crt-* import fails the audit (exit " + $crt.ExitCode + ")")
        Write-SyntheticPe -Path (Join-Path $tempRoot "ucrt.exe") -ImportNames @("kernel32.dll", "ucrtbase.dll")
        $ucrt = Invoke-Audit -BinDir $tempRoot -Names @("ucrt.exe") -Quiet
        Write-Case -Condition ($ucrt.ExitCode -eq 1) -Message ("a ucrtbase.dll import fails the audit (exit " + $ucrt.ExitCode + ")")

        # 5. Delay-load only: `dumpbin /dependents` does not show these, so the parser must.
        Write-SyntheticPe -Path (Join-Path $tempRoot "delay.exe") -ImportNames @("kernel32.dll") -DelayNames @("VCRUNTIME140.dll")
        $delay = Invoke-Audit -BinDir $tempRoot -Names @("delay.exe") -Quiet
        Write-Case -Condition ($delay.ExitCode -eq 1) -Message ("a VC++ runtime that is only delay-loaded fails the audit (exit " + $delay.ExitCode + ")")
        Write-Case -Condition ($delay.Binaries[0].DelayImports.Count -eq 1) -Message ("the delay-load descriptor was parsed (" + $delay.Binaries[0].DelayImports.Count + ")")

        # 6. PE32: the data directories sit at 96, not 112.
        Write-SyntheticPe -Path (Join-Path $tempRoot "pe32.exe") -ImportNames @("kernel32.dll", "VCRUNTIME140.dll") -Pe32
        $pe32 = Invoke-Audit -BinDir $tempRoot -Names @("pe32.exe") -Quiet
        Write-Case -Condition ($pe32.ExitCode -eq 1) -Message ("a 32-bit PE image is parsed at the PE32 offsets and its VC++ import is found (exit " + $pe32.ExitCode + ")")
        Write-Case -Condition ($pe32.Binaries[0].Format -eq "PE32") -Message ("the format is reported as PE32 (" + $pe32.Binaries[0].Format + ")")

        # 7. A missing binary is a failure, not a silent pass.
        $missing = Invoke-Audit -BinDir $tempRoot -Names @("not-built.exe") -Quiet
        Write-Case -Condition ($missing.ExitCode -eq 1) -Message ("a requested executable that does not exist fails the audit (exit " + $missing.ExitCode + ")")

        # 8. A file that is not a PE image is a read error, not a pass.
        $garbagePath = Join-Path $tempRoot "garbage.exe"
        [System.IO.File]::WriteAllBytes($garbagePath, (New-Object byte[] 512))
        $garbage = Invoke-Audit -BinDir $tempRoot -Names @("garbage.exe") -Quiet
        Write-Case -Condition ($garbage.ExitCode -eq 1) -Message ("a file that is not a PE image fails the audit (exit " + $garbage.ExitCode + ")")
    } finally {
        try { Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }

    $verdict = "PASS"
    if ($script:selfTestFailures -gt 0) { $verdict = "FAIL" }
    Write-Host ("[pe-audit-selftest] RESULT: " + $verdict + " checks=" + $script:selfTestChecks + " fail=" + $script:selfTestFailures)
    if ($script:selfTestFailures -gt 0) { return 1 }
    return 0
}

# ---------------------------------------------------------------- main

if ($SelfTest) {
    $script:selfTestChecks = 0
    $script:selfTestFailures = 0
    $selfTestExit = Invoke-SelfTest
    exit $selfTestExit
}

if ([string]::IsNullOrWhiteSpace($BinDir)) {
    Write-Host "[pe-audit] FAIL: -BinDir is required (or use -SelfTest)"
    exit 2
}
if (-not (Test-Path $BinDir)) {
    Write-Host ("[pe-audit] FAIL: " + $BinDir + " does not exist (build the release binaries first)")
    exit 2
}

$audit = Invoke-Audit -BinDir $BinDir -Names $Names -ArtifactsDir $ArtifactsDir
exit $audit.ExitCode
