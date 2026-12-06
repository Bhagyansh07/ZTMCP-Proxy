# install-wsl.ps1 - repair the broken WSL installation for Docker Desktop.
#
# Symptom this fixes: every `wsl.exe` invocation (including `wsl --version`)
# fails with "The system cannot find the path specified", LxssManager is absent
# and C:\Program Files\WSL does not exist. That means the inbox WSL stub is
# present but the WSL runtime package is not installed.
#
# Run elevated (UAC). Safe to re-run.

$ErrorActionPreference = "Continue"
$log = Join-Path $PSScriptRoot "wsl-repair.log"
function Log($m) {
    $line = "$(Get-Date -Format 'HH:mm:ss') $m"
    Write-Host $line
    Add-Content -Path $log -Value $line -Encoding UTF8
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Log "Not elevated - requesting UAC..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`""
    )
    exit
}

Log "=== Elevated WSL repair start ==="
$rebootNeeded = $false

# --- 1. Install the WSL runtime package (Store build) ----------------------
Log "--- Step 1: winget Microsoft.WSL ---"
$wg = & winget install --id Microsoft.WSL -e --silent `
        --accept-package-agreements --accept-source-agreements `
        --disable-interactivity 2>&1 | Out-String
Log $wg.Trim()
Log "winget exit code: $LASTEXITCODE"

if (-not (Test-Path "C:\Program Files\WSL\wsl.exe")) {
    Log "winget path did not install WSL; trying the GitHub release bundle..."
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/microsoft/WSL/releases/latest" -UseBasicParsing
        $asset = $rel.assets | Where-Object { $_.name -like "*.msixbundle" } | Select-Object -First 1
        if ($asset) {
            $tmp = Join-Path $env:TEMP $asset.name
            Log "Downloading $($asset.name) ($([math]::Round($asset.size/1MB,1)) MB)"
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmp -UseBasicParsing
            Add-AppxPackage -Path $tmp
            Log "Add-AppxPackage exit: $?"
        } else {
            Log "No .msixbundle asset found on the latest release."
        }
    } catch {
        Log "GitHub fallback failed: $($_.Exception.Message)"
    }
}

# --- 2. Required Windows features ------------------------------------------
Log "--- Step 2: optional features ---"
foreach ($name in @("Microsoft-Windows-Subsystem-Linux", "VirtualMachinePlatform")) {
    try {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop
        Log "$name state: $($f.State)"
        if ($f.State -ne "Enabled") {
            $r = Enable-WindowsOptionalFeature -Online -FeatureName $name -All -NoRestart -ErrorAction Stop
            Log "$name enabled. RestartNeeded=$($r.RestartNeeded)"
            $rebootNeeded = $true
        }
    } catch {
        Log "Feature $name failed: $($_.Exception.Message)"
    }
}

# --- 3. Verify -------------------------------------------------------------
Log "--- Step 3: verify ---"
$wslExe = "C:\Program Files\WSL\wsl.exe"
if (Test-Path $wslExe) {
    Log ("WSL package version: " + ((& $wslExe --version 2>&1 | Out-String).Trim()))
    Log ("WSL status: " + ((& $wslExe --status 2>&1 | Out-String).Trim()))
} else {
    Log "C:\Program Files\WSL\wsl.exe still missing."
}
Log ("System32 wsl --version: " + ((& C:\Windows\System32\wsl.exe --version 2>&1 | Out-String).Trim()))
Get-Service WSLService,LxssManager,vmcompute -ErrorAction SilentlyContinue |
    ForEach-Object { Log "service $($_.Name): $($_.Status)/$($_.StartType)" }

Log "Reboot required: $rebootNeeded"
Log "=== DONE. If a reboot was requested, reboot and then start Docker Desktop. ==="
