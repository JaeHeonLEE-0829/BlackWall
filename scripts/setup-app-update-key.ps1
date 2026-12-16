# BlackWall program-update signing key setup (run once, ~3 minutes)
#
#   powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1 -Rotate
#
# HOST SAFE BY DEFAULT. This script does not build or run any BlackWall binary: the owner's
# rule is that BlackWall is built and executed only inside the isolated VM, and that VM has
# no network, so the environment/secret half has to run on the host. A signing key is two
# numbers, so a general tool can make them: `openssl genpkey -algorithm ed25519` (OpenSSL
# 1.1.1+, shipped with Git for Windows).
#
# What it does (docs/RELEASE_SETUP.md, step 1):
#   1. generates an Ed25519 key pair         openssl (no BlackWall binary involved)
#   2. writes the public key into            crates/blackwall-intel/app_update_pubkey.txt
#   3. creates the GitHub environment        app-update-signing + a required reviewer,
#                                            deployable from v* tags only
#   4. stores the seed as the secret         APP_UPDATE_SIGNING_KEY (never printed; the
#                                            seed file is handed to `gh` byte for byte)
#
# The seed is the 32-byte private scalar; PKCS#8 DER for Ed25519 ends with exactly those 32
# bytes (the 16-byte prefix is fixed: 302e020100300506032b657004220420), and the SPKI DER
# public key ends with its 32 bytes (prefix 302a300506032b6570032100). That is the whole
# extraction below, and the seed is the same 64 hex characters `blackwall-svc
# --app-update-sign` reads.
#
# -UseBlackwallBinary keeps the old path (build `blackwall-svc`, call --app-update-keygen) for
# a development machine that already has one built; it is not needed for the owner's setup.

[CmdletBinding()]
param(
    # Replace the existing key pair (the old seed is kept beside the new one).
    [switch]$Rotate,
    # Where the key files live (default: %TEMP%\blackwall-app-update-key).
    [string]$KeyDir = "",
    # GitHub environment name; the release workflow uses the same name.
    [string]$Environment = "app-update-signing",
    # Required reviewer (default: the account `gh` is logged in as).
    [string]$Reviewer = "",
    # Build and run `blackwall-svc --app-update-keygen` instead of using openssl.
    # Not for the owner's machine: it builds and executes BlackWall there.
    [switch]$UseBlackwallBinary,
    # Explicit path to openssl.exe (Git for Windows ships one).
    [string]$OpensslPath = "",
    # Print what would happen; change nothing.
    [switch]$WhatIf
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($KeyDir)) {
    $KeyDir = Join-Path $env:TEMP "blackwall-app-update-key"
}
$pubkeyPath = Join-Path $repoRoot "crates\blackwall-intel\app_update_pubkey.txt"

function Write-Step([string]$message) {
    Write-Host ("[key] " + $message)
}

function Fail([string]$message) {
    Write-Host ("[key] ERROR: " + $message) -ForegroundColor Red
    exit 1
}

function Resolve-Openssl {
    if (-not [string]::IsNullOrWhiteSpace($OpensslPath)) {
        if (Test-Path $OpensslPath) { return $OpensslPath }
        Fail ("openssl not found at " + $OpensslPath)
    }
    $command = Get-Command openssl -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $property = $command.PSObject.Properties["Source"]
        if ($null -ne $property) { return [string]$property.Value }
        $property = $command.PSObject.Properties["FullName"]
        if ($null -ne $property) { return [string]$property.Value }
    }
    # Git for Windows is the usual place on a machine without OpenSSL on PATH.
    $candidates = @(
        (Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe"),
        (Join-Path $env:ProgramFiles "Git\mingw64\bin\openssl.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Git\usr\bin\openssl.exe"),
        "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
    )
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path $candidate)) {
            return $candidate
        }
    }
    return ""
}

function Resolve-SvcExe {
    foreach ($candidate in @("target\release\blackwall-svc.exe", "target\debug\blackwall-svc.exe")) {
        $path = Join-Path $repoRoot $candidate
        if (Test-Path $path) { return $path }
    }
    return ""
}

function ConvertTo-Hex([byte[]]$bytes) {
    return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

function Get-UserNumericId([string]$login) {
    $id = (& gh api ("users/" + $login) --jq ".id" 2>$null | Out-String).Trim()
    if ($id -match '^[0-9]+$') { return [int]$id }
    return 0
}

function Get-KeyPairWithOpenssl([string]$openssl, [string]$dir) {
    # Returns @{ Seed = "<64 hex>"; PublicKey = "<64 hex>" }.
    $pemPath = Join-Path $dir "app-update-signing-key.pem"
    $privateDer = Join-Path $dir "app-update-signing-key.priv.der"
    $publicDer = Join-Path $dir "app-update-signing-key.pub.der"

    $generated = (& $openssl genpkey -algorithm ED25519 -out $pemPath 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { Fail ("openssl genpkey failed: " + $generated) }
    (& $openssl pkey -in $pemPath -outform DER -out $privateDer 2>&1 | Out-Null)
    if ($LASTEXITCODE -ne 0) { Fail "openssl pkey (private DER) failed" }
    (& $openssl pkey -in $pemPath -pubout -outform DER -out $publicDer 2>&1 | Out-Null)
    if ($LASTEXITCODE -ne 0) { Fail "openssl pkey (public DER) failed" }

    $privateBytes = [System.IO.File]::ReadAllBytes($privateDer)
    $publicBytes = [System.IO.File]::ReadAllBytes($publicDer)
    # PKCS#8 v2 / SPKI wrappers around a 32-byte Ed25519 key: check the shape, do not trust it.
    if ($privateBytes.Length -lt 32 -or $publicBytes.Length -lt 32) {
        Fail "openssl produced a key that is shorter than an Ed25519 key"
    }
    $privatePrefix = ConvertTo-Hex ($privateBytes[0..15])
    $publicPrefix = ConvertTo-Hex ($publicBytes[0..11])
    if ($privatePrefix -ne "302e020100300506032b657004220420") {
        Fail ("PKCS#8 prefix is not an Ed25519 private key: " + $privatePrefix)
    }
    if ($publicPrefix -ne "302a300506032b6570032100") {
        Fail ("SPKI prefix is not an Ed25519 public key: " + $publicPrefix)
    }
    $seed = ConvertTo-Hex ($privateBytes[($privateBytes.Length - 32)..($privateBytes.Length - 1)])
    $publicKey = ConvertTo-Hex ($publicBytes[($publicBytes.Length - 32)..($publicBytes.Length - 1)])

    # The DER wrappers are intermediates: the seed and the PEM are what is kept.
    Remove-Item -LiteralPath $privateDer -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $publicDer -Force -ErrorAction SilentlyContinue
    return @{ Seed = $seed; PublicKey = $publicKey; Pem = $pemPath }
}

function Get-KeyPairWithBlackwall([string]$svcExe, [string]$dir) {
    if ([string]::IsNullOrWhiteSpace($svcExe)) {
        Write-Step "blackwall-svc.exe is not built; building it (-UseBlackwallBinary)"
        Push-Location $repoRoot
        try {
            & cargo build -p blackwall-svc --release
            if ($LASTEXITCODE -ne 0) { Fail ("cargo build failed with exit " + $LASTEXITCODE) }
        } finally { Pop-Location }
        $svcExe = Resolve-SvcExe
        if ([string]::IsNullOrWhiteSpace($svcExe)) { Fail "cargo build produced no blackwall-svc.exe" }
    }
    $output = (& $svcExe --app-update-keygen $dir 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { Fail ("keygen failed: " + $output) }
    $publicKey = ""
    foreach ($line in ($output -split "`r?`n")) {
        if ($line -match "public_key=([0-9a-fA-F]{64})") { $publicKey = $Matches[1] }
    }
    if ($publicKey.Length -ne 64) { Fail ("keygen printed no public key: " + $output) }
    $seedFile = Join-Path $dir "app-update-signing-key.seed"
    $seed = (Get-Content -LiteralPath $seedFile -Raw).Trim()
    return @{ Seed = $seed; PublicKey = $publicKey; Pem = "" }
}

# --- 0. Preconditions -------------------------------------------------------------------
if (-not (Test-Path $pubkeyPath)) {
    Fail ("public key file not found: " + $pubkeyPath + " (run this from the repository root)")
}
if (-not $WhatIf) {
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if ($null -eq $gh) {
        Fail "the GitHub CLI 'gh' is required (it stores the secret and creates the environment)"
    }
}

# The environment name goes into API paths and, in step 4, onto a cmd.exe command line, so
# it is held to the characters that need no quoting anywhere.
if ($Environment -notmatch '^[A-Za-z0-9._-]+$') {
    Fail ("-Environment may hold only letters, digits, '.', '_' and '-': " + $Environment)
}

$seedFileName = "app-update-signing-key.seed"
$seedFile = Join-Path $KeyDir $seedFileName
if ((Test-Path $seedFile) -and -not $Rotate) {
    Fail ("a key already exists at " + $seedFile + " - use -Rotate to replace it")
}

$openssl = ""
if (-not $UseBlackwallBinary) {
    $openssl = Resolve-Openssl
    if ([string]::IsNullOrWhiteSpace($openssl)) {
        Fail ("openssl not found. Install Git for Windows (it ships openssl.exe), pass -OpensslPath <path>, " +
              "or -UseBlackwallBinary on a machine where building BlackWall is allowed (never the owner's PC).")
    }
}

# --- 1. Key pair -------------------------------------------------------------------------
if ($UseBlackwallBinary) {
    Write-Step ("1/4 generating an Ed25519 key pair with blackwall-svc in " + $KeyDir)
} else {
    Write-Step ("1/4 generating an Ed25519 key pair with openssl (" + $openssl + ") in " + $KeyDir)
}

$publicKey = ""
$seed = ""
$pemPath = ""
if ($WhatIf) {
    Write-Step "would generate the pair without building or running any BlackWall binary"
} else {
    New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null
    if ($Rotate -and (Test-Path $seedFile)) {
        # Keep the previous seed: the last published release is still signed with it.
        $oldSeed = Join-Path $KeyDir ("app-update-signing-key.seed." + (Get-Date -Format "yyyyMMdd_HHmmss"))
        Move-Item -LiteralPath $seedFile -Destination $oldSeed -Force
        Write-Step ("previous seed kept beside the new one: " + $oldSeed)
    }
    if ($UseBlackwallBinary) {
        $material = Get-KeyPairWithBlackwall (Resolve-SvcExe) $KeyDir
    } else {
        $material = Get-KeyPairWithOpenssl $openssl $KeyDir
    }
    $publicKey = $material.PublicKey
    $seed = $material.Seed
    $pemPath = $material.Pem
    if ($seed.Length -ne 64) { Fail ("the private seed is not 64 hex characters (" + $seed.Length + ")") }
    if ($publicKey.Length -ne 64) { Fail ("the public key is not 64 hex characters (" + $publicKey.Length + ")") }
    # One line, no newline: a trailing newline is what makes the seed "not a 32-byte hex seed".
    Set-Content -LiteralPath $seedFile -Value $seed -NoNewline -Encoding ASCII
    Write-Step ("public key: " + $publicKey)
}

# --- 2. Public key into the repository ---------------------------------------------------
Write-Step "2/4 writing the public key into crates\blackwall-intel\app_update_pubkey.txt"
if ($WhatIf) {
    Write-Step "would replace the value line of the public key file"
} else {
    # Read and write the file as UTF-8 without a BOM and leave its line endings alone.
    # Windows PowerShell 5.1 reads a BOM-less file in the ANSI code page (on a Korean Windows
    # the comments of this file came back as mojibake), and its `Set-Content -Encoding UTF8`
    # writes a BOM and CRLF line ends. Only the value line may change.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $text = [System.IO.File]::ReadAllText($pubkeyPath, $utf8NoBom)
    $valueLine = New-Object System.Text.RegularExpressions.Regex('(?m)^[ \t]*[0-9a-fA-F]{64}[ \t]*(?=\r?$)')
    if ($valueLine.IsMatch($text)) {
        $text = $valueLine.Replace($text, $publicKey, 1)
    } else {
        # No placeholder line left (somebody removed it): append rather than fail.
        if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
        $text += $publicKey + "`n"
    }
    [System.IO.File]::WriteAllText($pubkeyPath, $text, $utf8NoBom)
    Write-Step "public key file updated (commit it)"
}

# --- 3. Environment with a required reviewer --------------------------------------------
Write-Step ("3/4 creating the GitHub environment '" + $Environment + "' with a required reviewer")
if ($WhatIf) {
    Write-Step "would create the environment, require a review before its secret is usable,"
    Write-Step "and allow it to deploy from tags matching v* only"
} else {
    if ([string]::IsNullOrWhiteSpace($Reviewer)) {
        $Reviewer = (& gh api user --jq ".login" 2>$null | Out-String).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($Reviewer)) {
        Fail "cannot determine the reviewer; pass -Reviewer <login>"
    }
    $reviewerId = Get-UserNumericId $Reviewer
    if ($reviewerId -eq 0) { Fail ("cannot resolve the user id of " + $Reviewer) }
    $repo = (& gh repo view --json nameWithOwner --jq ".nameWithOwner" 2>$null | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($repo)) {
        Fail "not inside a GitHub repository (gh repo view failed)"
    }

    $body = @{
        wait_timer               = 0
        prevent_self_review      = $false
        reviewers                = @(@{ type = "User"; id = $reviewerId })
        deployment_branch_policy = @{
            protected_branches     = $false
            custom_branch_policies = $true
        }
    } | ConvertTo-Json -Depth 6
    $bodyPath = Join-Path $env:TEMP ("bw-environment-" + [guid]::NewGuid().ToString("N") + ".json")
    # UTF-8 without a BOM: `Set-Content -Encoding UTF8` in Windows PowerShell 5.1 writes a BOM,
    # and the GitHub API answers a body that starts with one with HTTP 400 (Problems parsing
    # JSON).
    [System.IO.File]::WriteAllText($bodyPath, $body, (New-Object System.Text.UTF8Encoding($false)))
    try {
        & gh api --method PUT ("repos/" + $repo + "/environments/" + $Environment) --input $bodyPath | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "creating the environment failed" }
    } finally {
        Remove-Item -LiteralPath $bodyPath -Force -ErrorAction SilentlyContinue
    }
    Write-Step ("environment '" + $Environment + "' requires a review from " + $Reviewer)

    # With custom policies on, only a ref that matches a rule may deploy, and a new environment
    # has no rule. Allow exactly the release tags; a rerun (or -Rotate) finds the rule in place.
    $policiesPath = "repos/" + $repo + "/environments/" + $Environment + "/deployment-branch-policies"
    $hasTagRule = $false
    $listed = (& gh api $policiesPath | Out-String)
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($listed)) {
        foreach ($policy in @((ConvertFrom-Json $listed).branch_policies)) {
            if ($null -ne $policy -and $policy.name -eq "v*" -and $policy.type -eq "tag") { $hasTagRule = $true }
        }
    }
    if (-not $hasTagRule) {
        & gh api --method POST $policiesPath -f "name=v*" -f "type=tag" | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "adding the tag rule 'v*' to the environment failed" }
    }
    Write-Step ("environment '" + $Environment + "' deploys from tags matching v* only")
}

# --- 4. Secret ---------------------------------------------------------------------------
Write-Step "4/4 storing the seed as the environment secret APP_UPDATE_SIGNING_KEY"
if ($WhatIf) {
    Write-Step "would store the seed (never printed) in the environment secret"
} else {
    if ($seed.Length -ne 64) { Fail ("the seed is not 64 hex characters: " + $seedFile) }
    # The secret has to be exactly the 64 hex characters, byte for byte, so it is never piped
    # from PowerShell. `$seed | gh secret set ...` is what this script did until v0.1.0:
    # Windows PowerShell 5.1 encodes a string it pipes to a native program with
    # $OutputEncoding, and under console code page 65001 that puts a UTF-8 BOM in front of
    # it. The secret then held BOM + seed; neither the workflow's Trim() nor the signer's
    # trim() removes a BOM, and the release failed at "Sign the manifest" with "is not a
    # 32-byte hex Ed25519 seed" although the key on disk was right.
    #
    # cmd.exe's `<` gives `gh` the seed file itself as its standard input, so the bytes that
    # arrive are the bytes on disk, whatever the code page. The value still never appears on
    # a command line or in the process list.
    $seedBytes = [System.IO.File]::ReadAllBytes($seedFile)
    if ($seedBytes.Length -ne 64) {
        Fail ("the seed file is not exactly 64 bytes (" + $seedBytes.Length + "): " + $seedFile)
    }
    foreach ($byte in $seedBytes) {
        $isDigit = ($byte -ge 0x30 -and $byte -le 0x39)
        $isLower = ($byte -ge 0x61 -and $byte -le 0x66)
        $isUpper = ($byte -ge 0x41 -and $byte -le 0x46)
        if (-not ($isDigit -or $isLower -or $isUpper)) {
            Fail ("the seed file holds a byte that is not a hex digit: " + $seedFile)
        }
    }
    Remove-Variable seedBytes -ErrorAction SilentlyContinue
    # No quotes on the cmd.exe line (PowerShell 5.1 mangles nested quotes for native programs):
    # the repository and environment names are checked to need none, and the seed file is
    # named relative to its own folder. `--repo` is explicit because the folder changes.
    if ($repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        Fail ("unexpected repository name from gh: " + $repo)
    }
    $stored = 1
    Push-Location -LiteralPath $KeyDir
    try {
        & cmd.exe /d /c ("gh secret set APP_UPDATE_SIGNING_KEY --env " + $Environment + " --repo " + $repo + " < " + $seedFileName)
        $stored = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($stored -ne 0) { Fail "storing the secret failed" }
    Remove-Variable seed -ErrorAction SilentlyContinue
    Write-Step "secret stored"
}

# --- Done --------------------------------------------------------------------------------
Write-Host ""
Write-Host "[key] done. Remaining steps:" -ForegroundColor Green
Write-Host "  1) if .github/workflows/release.yml is not there yet, copy docs/release-workflow-template.yml to it"
Write-Host "     (the collaborator can open this as a pull request once the key is set up)"
Write-Host "  2) git add crates/blackwall-intel/app_update_pubkey.txt .github/workflows/release.yml"
Write-Host "  3) git commit -m 'chore(release): program-update signing key + release workflow (#5)'"
Write-Host "  4) set [workspace.package] version in Cargo.toml to <version>, commit and push"
Write-Host "     (the release workflow refuses a tag that is not the Cargo version)"
Write-Host "  5) git tag v<version>; git push origin v<version> (approve the deployment)"
Write-Host ""
Write-Host ("[key] the seed is at " + $seedFile)
if (-not [string]::IsNullOrWhiteSpace($pemPath)) {
    Write-Host ("[key] the same key as a PEM (openssl importable) is at " + $pemPath)
}
Write-Host "[key] move it to offline media (a password manager or an encrypted USB stick), then delete this copy:"
Write-Host ("      Remove-Item -LiteralPath '" + $seedFile + "'")
Write-Host "[key] losing it is recoverable: rerun with -Rotate (old releases stay installable;"
Write-Host "      only new tags need the new key)."
