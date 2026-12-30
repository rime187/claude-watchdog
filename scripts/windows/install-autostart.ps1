$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Support both packaged dist/claude-watchdog-windows/ and scripts/windows/ inside repo
$appRoot = $scriptDir
if (-not (Test-Path -LiteralPath (Join-Path $appRoot 'claude-watchdog-daemon.exe'))) {
    $repoCandidate = Split-Path -Parent (Split-Path -Parent $scriptDir)
    if (Test-Path -LiteralPath (Join-Path $repoCandidate 'target\release\claude-watchdog-daemon.exe')) {
        $appRoot = $repoCandidate
    }
}

$daemonExe = Join-Path $appRoot 'claude-watchdog-daemon.exe'
if (-not (Test-Path -LiteralPath $daemonExe)) {
    $daemonExe = Join-Path $appRoot 'target\release\claude-watchdog-daemon.exe'
}
$cliExe = Join-Path $appRoot 'claude-watchdog.exe'
if (-not (Test-Path -LiteralPath $cliExe)) {
    $cliExe = Join-Path $appRoot 'target\release\claude-watchdog.exe'
}
$guiExe = Join-Path $appRoot 'claude-watchdog-gui.exe'
if (-not (Test-Path -LiteralPath $guiExe)) {
    $guiExe = Join-Path $appRoot 'target\release\claude-watchdog-gui.exe'
}

if (-not (Test-Path -LiteralPath $daemonExe)) {
    throw "Daemon binary not found: $daemonExe"
}

# Stop existing daemon for this installation cleanly so state/daemon.pid is updated
if (Test-Path -LiteralPath $cliExe) {
    $env:CLAUDE_WATCHDOG_HOME = $appRoot
    & $cliExe stop | Out-Null
}
Get-Process -Name 'claude-watchdog-daemon' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $daemonExe } |
    Stop-Process -Force

# Ensure icon exists and register Start Menu shortcut when GUI binary is present
$icoPath = Join-Path $appRoot 'claude-watchdog.ico'
if (-not (Test-Path -LiteralPath $icoPath) -and (Test-Path -LiteralPath $cliExe)) {
    & $cliExe generate-icon $icoPath | Out-Null
}
if (Test-Path -LiteralPath $guiExe) {
    $startMenuPrograms = [Environment]::GetFolderPath('Programs')
    if ($startMenuPrograms -and (Test-Path -LiteralPath $startMenuPrograms)) {
        $shortcutPath = Join-Path $startMenuPrograms 'Claude Watchdog.lnk'
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($shortcutPath)
        $sc.TargetPath = $guiExe
        $sc.WorkingDirectory = $appRoot
        if (Test-Path -LiteralPath $icoPath) {
            $sc.IconLocation = "$icoPath,0"
        }
        $sc.Description = 'Claude Watchdog — Claude Desktop 反隐蔽监测本地哨兵'
        $sc.Save()
        Write-Output "Registered Start Menu app shortcut: $shortcutPath"
    }
}

$taskName = 'ClaudeWatchdog'
$startupDir = [Environment]::GetFolderPath('Startup')
$startupLnk = Join-Path $startupDir 'ClaudeWatchdog.lnk'
$currentUser = try {
    [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
} catch {
    "$env:USERDOMAIN\$env:USERNAME"
}

$registeredViaTask = $false
try {
    $action = New-ScheduledTaskAction -Execute $daemonExe -WorkingDirectory $appRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description 'Native Rust anti-surveillance watchdog for Claude Desktop' -Force | Out-Null
    $registeredViaTask = $true
    Write-Output "Registered Windows Scheduled Task: $taskName -> $daemonExe (AtLogOn)"
    if (Test-Path -LiteralPath $startupLnk) { Remove-Item -LiteralPath $startupLnk -Force }
} catch {
    Write-Warning "Scheduled Task registration failed ($($_.Exception.Message)); falling back to Startup folder shortcut."
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($startupLnk)
    $sc.TargetPath = $daemonExe
    $sc.WorkingDirectory = $appRoot
    $sc.Description = 'Claude Watchdog Background Daemon (Rust)'
    $sc.Save()
    Write-Output "Created Startup shortcut: $startupLnk"
}

if ($registeredViaTask) {
    Start-ScheduledTask -TaskName $taskName
    Write-Output "Started Scheduled Task: $taskName"
} else {
    $env:CLAUDE_WATCHDOG_HOME = $appRoot
    Start-Process -FilePath $daemonExe -WorkingDirectory $appRoot
    Write-Output "Started background daemon: $daemonExe"
}
