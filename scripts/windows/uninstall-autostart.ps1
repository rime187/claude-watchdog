$ErrorActionPreference = 'SilentlyContinue'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$appRoot = $scriptDir
if (-not (Test-Path -LiteralPath (Join-Path $appRoot 'claude-watchdog.exe'))) {
    $repoCandidate = Split-Path -Parent (Split-Path -Parent $scriptDir)
    if (Test-Path -LiteralPath (Join-Path $repoCandidate 'target\release\claude-watchdog.exe')) {
        $appRoot = $repoCandidate
    }
}

$cliExe = Join-Path $appRoot 'claude-watchdog.exe'
if (-not (Test-Path -LiteralPath $cliExe)) {
    $cliExe = Join-Path $appRoot 'target\release\claude-watchdog.exe'
}
$daemonExe = Join-Path $appRoot 'claude-watchdog-daemon.exe'
if (-not (Test-Path -LiteralPath $daemonExe)) {
    $daemonExe = Join-Path $appRoot 'target\release\claude-watchdog-daemon.exe'
}

$taskName = 'ClaudeWatchdog'
$startupLnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'ClaudeWatchdog.lnk'
$startMenuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Claude Watchdog.lnk'

if (Test-Path -LiteralPath $cliExe) {
    $env:CLAUDE_WATCHDOG_HOME = $appRoot
    & $cliExe stop
}
Get-Process -Name 'claude-watchdog-daemon' -ErrorAction SilentlyContinue |
    Where-Object { (-not (Test-Path -LiteralPath $daemonExe)) -or ($_.Path -eq $daemonExe) } |
    Stop-Process -Force

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Output "Removed Scheduled Task: $taskName"
}
if ($startupLnk -and (Test-Path -LiteralPath $startupLnk)) {
    Remove-Item -LiteralPath $startupLnk -Force
    Write-Output "Removed Startup shortcut: $startupLnk"
}
if ($startMenuLnk -and (Test-Path -LiteralPath $startMenuLnk)) {
    Remove-Item -LiteralPath $startMenuLnk -Force
    Write-Output "Removed Start Menu shortcut: $startMenuLnk"
}
Write-Output 'Claude Watchdog auto-start and shortcuts removed.'
