<#
.SYNOPSIS
    Bootstraps AIGuard Policy & Harness Hub on a Windows machine.
.DESCRIPTION
    1. Registers AIGUARD_HUB_DIR user environment variable pointing to this repository.
    2. Installs the `aiguard` CLI (via `uv tool install --editable` if uv is present, otherwise `pip install --user -e`).
    3. Verifies tool availability via `aiguard doctor`.
#>
[CmdletBinding()]
param(
    [switch]$InstallOptionalTools
)

$ErrorActionPreference = "Stop"
$HubRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CliDir = Join-Path $HubRoot "cli"

Write-Host "=== AIGuard Windows Bootstrap ===" -ForegroundColor Cyan
Write-Host "Hub root: $HubRoot"

# 1. Persist AIGUARD_HUB_DIR for current user and current session
[Environment]::SetEnvironmentVariable("AIGUARD_HUB_DIR", $HubRoot, "User")
$env:AIGUARD_HUB_DIR = $HubRoot
Write-Host "[OK] Set AIGUARD_HUB_DIR=$HubRoot" -ForegroundColor Green

# 2. Install aiguard CLI
if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "Installing aiguard via uv tool install --editable ..."
    uv tool install --force --editable $CliDir
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host "uv not found; installing aiguard via python -m pip install --user -e ..."
    python -m pip install --user --editable $CliDir
} else {
    throw "Neither 'uv' nor 'python' was found in PATH. Install Python 3.11+ or uv first."
}

# 3. Optional winget installations for recommended Tier 1/2 security & git hook tools
if ($InstallOptionalTools -and (Get-Command winget -ErrorAction SilentlyContinue)) {
    $packages = @(
        "astral-sh.uv",
        "astral-sh.ruff",
        "evilmartians.lefthook",
        "Gitleaks.Gitleaks",
        "AquaSecurity.Trivy"
    )
    foreach ($pkg in $packages) {
        Write-Host "Installing optional tool: $pkg"
        winget install --id $pkg --accept-source-agreements --accept-package-agreements --silent
    }
}

Write-Host ""
Write-Host "Running aiguard doctor..." -ForegroundColor Cyan
if (Get-Command aiguard -ErrorAction SilentlyContinue) {
    aiguard doctor
} else {
    python -m aiguard.main doctor
    Write-Host "Note: Add your Python Scripts directory to PATH to invoke 'aiguard' directly." -ForegroundColor Yellow
}
