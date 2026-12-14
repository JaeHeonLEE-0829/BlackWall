# BlackWall program-update signing key setup (run once, ~3 minutes)
#
#   powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1 -Rotate
#
# What it does (docs/RELEASE_SETUP.md, step 1):
#   1. generates an Ed25519 key pair       blackwall-svc --app-update-keygen
#   2. writes the public key into          crates/blackwall-intel/app_update_pubkey.txt
#   3. creates the GitHub environment      app-update-signing + a required reviewer
#   4. stores the seed as the secret       APP_UPDATE_SIGNING_KEY (never printed)
#
# The private key exists only as a file in the folder this script creates and as that
# environment secret. It is never echoed, never committed, never uploaded as an artifact.
# If it is lost, rerun with -Rotate: old releases stay installable, new tags need the new key.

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

function Resolve-SvcExe {
    # A freshly built binary first; target\debug covers a developer run.
    foreach ($candidate in @("target\release\blackwall-svc.exe", "target\debug\blackwall-svc.exe")) {
        $path = Join-Path $repoRoot $candidate
        if (Test-Path $path) { return $path }
    }
    return ""
}

function Get-UserNumericId([string]$login) {
    $id = (& gh api ("users/" + $login) --jq ".id" 2>$null | Out-String).Trim()
    if ($id -match '^[0-9]+$') { return [int]$id }
    return 0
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

$seedFile = Join-Path $KeyDir "app-update-signing-key.seed"
if ((Test-Path $seedFile) -and -not $Rotate) {
    Fail ("a key already exists at " + $seedFile + " - use -Rotate to replace it")
}

$svcExe = Resolve-SvcExe
if ([string]::IsNullOrWhiteSpace($svcExe) -and -not $WhatIf) {
    Write-Step "blackwall-svc.exe is not built yet; building it (cargo build -p blackwall-svc --release)"
    Push-Location $repoRoot
    try {
        & cargo build -p blackwall-svc --release
        if ($LASTEXITCODE -ne 0) { Fail ("cargo build failed with exit " + $LASTEXITCODE) }
    } finally { Pop-Location }
    $svcExe = Resolve-SvcExe
    if ([string]::IsNullOrWhiteSpace($svcExe)) { Fail "cargo build produced no blackwall-svc.exe" }
}

# --- 1. Key pair -------------------------------------------------------------------------
Write-Step ("1/4 generating an Ed25519 key pair in " + $KeyDir)
$publicKey = ""
if ($WhatIf) {
    Write-Step "would run: blackwall-svc --app-update-keygen"
} else {
    if ((Test-Path $KeyDir) -and $Rotate -and (Test-Path $seedFile)) {
        # Keep the previous key: the last published release is still signed with it.
        $oldSeed = Join-Path $KeyDir ("app-update-signing-key.seed." + (Get-Date -Format "yyyyMMdd_HHmmss"))
        Move-Item -LiteralPath $seedFile -Destination $oldSeed -Force
        Write-Step ("previous seed kept beside the new one: " + $oldSeed)
    }
    $keygenOutput = (& $svcExe --app-update-keygen $KeyDir 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { Fail ("keygen failed: " + $keygenOutput) }
    foreach ($line in ($keygenOutput -split "`r?`n")) {
        if ($line -match "public_key=([0-9a-fA-F]{64})") { $publicKey = $Matches[1] }
    }
    if ($publicKey.Length -ne 64) { Fail ("keygen printed no public key: " + $keygenOutput) }
    Write-Step ("public key: " + $publicKey)
}

# --- 2. Public key into the repository ---------------------------------------------------
Write-Step ("2/4 writing the public key into crates\blackwall-intel\app_update_pubkey.txt")
if ($WhatIf) {
    Write-Step "would replace the value line of the public key file"
} else {
    $lines = @(Get-Content -LiteralPath $pubkeyPath)
    $written = $false
    $out = @()
    foreach ($line in $lines) {
        if (-not $written -and $line -match '^\s*[0-9a-fA-F]{64}\s*$') {
            $written = $true
            $out += $publicKey
        } else {
            $out += $line
        }
    }
    if (-not $written) {
        # No placeholder line left (somebody removed it): append rather than fail.
        $out += $publicKey
    }
    Set-Content -LiteralPath $pubkeyPath -Value $out -Encoding UTF8
    Write-Step "public key file updated (commit it)"
}

# --- 3. Environment with a required reviewer --------------------------------------------
Write-Step ("3/4 creating the GitHub environment '" + $Environment + "' with a required reviewer")
if ($WhatIf) {
    Write-Step "would create the environment and require a review before its secret is usable"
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
        wait_timer              = 0
        prevent_self_review     = $false
        reviewers               = @(@{ type = "User"; id = $reviewerId })
        deployment_branch_policy = @{
            protected_branches     = $false
            custom_branch_policies = $true
        }
    } | ConvertTo-Json -Depth 6
    $bodyPath = Join-Path $env:TEMP ("bw-environment-" + [guid]::NewGuid().ToString("N") + ".json")
    Set-Content -LiteralPath $bodyPath -Value $body -Encoding UTF8
    try {
        & gh api --method PUT ("repos/" + $repo + "/environments/" + $Environment) --input $bodyPath | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "creating the environment failed" }
    } finally {
        Remove-Item -LiteralPath $bodyPath -Force -ErrorAction SilentlyContinue
    }
    Write-Step ("environment '" + $Environment + "' requires a review from " + $Reviewer)
}

# --- 4. Secret ---------------------------------------------------------------------------
Write-Step "4/4 storing the seed as the environment secret APP_UPDATE_SIGNING_KEY"
if ($WhatIf) {
    Write-Step "would store the seed (never printed) in the environment secret"
} else {
    $seed = (Get-Content -LiteralPath $seedFile -Raw).Trim()
    if ($seed.Length -ne 64) { Fail ("the seed file is not 64 hex characters: " + $seedFile) }
    # `gh secret set` reads the value from stdin, so it never appears in the process list.
    $seed | & gh secret set APP_UPDATE_SIGNING_KEY --env $Environment
    if ($LASTEXITCODE -ne 0) { Fail "storing the secret failed" }
    Remove-Variable seed -ErrorAction SilentlyContinue
    Write-Step "secret stored"
}

# --- Done --------------------------------------------------------------------------------
Write-Host ""
Write-Host "[key] done. Remaining steps:" -ForegroundColor Green
Write-Host "  1) copy docs/release-workflow-template.yml to .github/workflows/release.yml"
Write-Host "  2) git add crates/blackwall-intel/app_update_pubkey.txt .github/workflows/release.yml"
Write-Host "  3) git commit -m 'chore(release): program-update signing key + release workflow (#5)'"
Write-Host "  4) git push, then: git tag v<version>; git push origin v<version> (approve the deployment)"
Write-Host ""
Write-Host ("[key] the private key is at " + $seedFile)
Write-Host "[key] move it to offline media (a password manager or an encrypted USB stick), then delete this copy:"
Write-Host ("      Remove-Item -LiteralPath '" + $seedFile + "'")
Write-Host "[key] losing it is recoverable: rerun with -Rotate (old releases stay installable;"
Write-Host "      only new tags need the new key)."
