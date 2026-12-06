# install-docker.ps1 — enables WSL2 and installs Docker Desktop for the ZTMCP experiment.
# Run: right-click > Run with PowerShell, or let the harness launch it elevated.
# Requires admin (UAC) and possibly one reboot.

$ErrorActionPreference = "Continue"
$log = Join-Path $PSScriptRoot "docker-install.log"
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

Log "=== Elevated. Starting ZTMCP Docker setup ==="
Log "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) build $((Get-CimInstance Win32_OperatingSystem).BuildNumber)"

# --- 1. WSL2 (no distro needed; Docker Desktop brings its own) ---
Log "--- Step 1: WSL2 ---"
$wslOut = & wsl.exe --install --no-distribution 2>&1 | Out-String
Log $wslOut.Trim()
$updOut = & wsl.exe --update --web-download 2>&1 | Out-String
Log $updOut.Trim()
Log ("wsl --status: " + ((& wsl.exe --status 2>&1 | Out-String).Trim()))

# --- 2. Docker Desktop ---
Log "--- Step 2: Docker Desktop via winget ---"
$wg = & winget install --id Docker.DockerDesktop -e --silent `
        --accept-package-agreements --accept-source-agreements `
        --disable-interactivity 2>&1 | Out-String
Log $wg.Trim()
Log "winget exit code: $LASTEXITCODE"

$exe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
if (Test-Path $exe) {
    Log "Docker Desktop binary found."
} else {
    Log "Docker Desktop binary NOT found. Trying direct installer download..."
    $url = "https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe"
    $tmp = Join-Path $env:TEMP "DockerDesktopInstaller.exe"
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
        Log "Downloaded installer ($([math]::Round((Get-Item $tmp).Length/1MB,1)) MB)."
        $p = Start-Process -FilePath $tmp -ArgumentList @("install", "--quiet", "--accept-license", "--backend=wsl-2", "--always-run-service") -Wait -PassThru
        Log "Installer exit code: $($p.ExitCode)"
    } catch {
        Log "Direct install failed: $($_.Exception.Message)"
    }
}

# --- 3. Add current user to docker-users (so docker CLI works without admin) ---
$user = "$env:USERDOMAIN\$env:USERNAME"
try {
    $grp = Get-LocalGroup -Name "docker-users" -ErrorAction Stop
    Add-LocalGroupMember -Group $grp -Member $user -ErrorAction Stop
    Log "Added $user to docker-users."
} catch {
    Log "docker-users group step skipped: $($_.Exception.Message)"
}

# --- 4. Verify ---
Log "--- Step 3: Verify ---"
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if ($dockerCmd) { Log "docker CLI: $($dockerCmd.Source)" } else { Log "docker CLI not on PATH yet (normal before reboot/relaunch)." }
$rebootNeeded = $false
try {
    $pf = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux -ErrorAction Stop
    if ($pf.State -ne "Enabled") { $rebootNeeded = $true }
    $vp = Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -ErrorAction Stop
    if ($vp.State -ne "Enabled") { $rebootNeeded = $true }
    Log "WSL feature: $($pf.State); VirtualMachinePlatform: $($vp.State)"
} catch {
    Log "Feature query failed: $($_.Exception.Message)"
}
Log "Reboot recommended: $rebootNeeded"
Log "=== DONE. Next: reboot if Windows asks, then start 'Docker Desktop' once. ==="
