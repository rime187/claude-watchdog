param(
    [switch]$Install
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$releaseDir = Join-Path $repoRoot 'target\release'
$distDir = Join-Path $repoRoot 'dist\claude-watchdog-windows'

# Only stop existing packaged processes if opting into local host installation
if ($Install -and (Test-Path -LiteralPath $distDir)) {
    $existingCli = Join-Path $distDir 'claude-watchdog.exe'
    $existingDaemon = Join-Path $distDir 'claude-watchdog-daemon.exe'
    $existingGui = Join-Path $distDir 'claude-watchdog-gui.exe'
    if (Test-Path -LiteralPath $existingCli) {
        $env:CLAUDE_WATCHDOG_HOME = $distDir
        & $existingCli stop | Out-Null
    }
    Get-Process -Name 'claude-watchdog-daemon' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $existingDaemon } |
        Stop-Process -Force
    Get-Process -Name 'claude-watchdog-gui' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $existingGui } |
        Stop-Process -Force
    Start-Sleep -Milliseconds 250
}

# Clean staging directory completely so stale logs/alerts/state/baseline never leak into bundles
if (Test-Path -LiteralPath $distDir) {
    Remove-Item -LiteralPath $distDir -Recurse -Force
}

New-Item -ItemType Directory -Path $distDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $distDir 'alerts') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $distDir 'logs') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $distDir 'state') -Force | Out-Null

# Copy compiled native binaries (unified kebab-case)
foreach ($bin in @('claude-watchdog-gui.exe', 'claude-watchdog-daemon.exe', 'claude-watchdog.exe')) {
    $src = Join-Path $releaseDir $bin
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Missing release binary: $src. Run 'cargo build --release --locked' first."
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $distDir $bin) -Force
}

# Copy default config, autostart management scripts, README, and MIT LICENSE (never copy baseline.json)
Copy-Item -LiteralPath (Join-Path $repoRoot 'config.json') -Destination (Join-Path $distDir 'config.json') -Force
Copy-Item -LiteralPath (Join-Path $scriptDir 'install-autostart.ps1') -Destination (Join-Path $distDir 'install-autostart.ps1') -Force
Copy-Item -LiteralPath (Join-Path $scriptDir 'uninstall-autostart.ps1') -Destination (Join-Path $distDir 'uninstall-autostart.ps1') -Force
Copy-Item -LiteralPath (Join-Path $repoRoot 'README.md') -Destination (Join-Path $distDir 'README.md') -Force
Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination (Join-Path $distDir 'LICENSE') -Force

# Generate crisp shield .ico inside dist/
$icoPath = Join-Path $distDir 'claude-watchdog.ico'
& (Join-Path $distDir 'claude-watchdog.exe') generate-icon $icoPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $icoPath)) {
    throw "Failed to generate application icon: $icoPath"
}

Write-Output "Packaged standalone app to: $distDir"

if ($Install) {
    & (Join-Path $distDir 'install-autostart.ps1')
} else {
    Write-Output "Run '$distDir\install-autostart.ps1' (or pass -Install) to register Start Menu shortcut and login auto-start."
}
