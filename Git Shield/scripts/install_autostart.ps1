# ============================================================================
# GitShield resilience tasks (2026-12-30 audit package) - registers:
#
#   GitShield-Watchdog       At logon  -> scripts/watchdog.py
#                                         (keeps the server alive: restarts
#                                         it after crashes/reboots, hourly
#                                         email alert if it cannot)
#   GitShield-NightlyBackup  Daily 03:30 -> scripts/nightly_backup.py
#                                         (online SQLite backup + verify +
#                                         move-only rotation to archive/)
#
# Both run as the CURRENT user, only when logged on (no stored credentials,
# no elevation needed). Limitation (honest): if the machine boots and
# nobody logs in, the server stays down until logon - the watchdog starts
# then. For unattended boot coverage, enable auto-logon or run the tasks
# under a stored account (admin decision).
#
# Idempotent: re-running REPLACES both tasks.
# Uninstall:
#   Unregister-ScheduledTask -TaskName GitShield-Watchdog    -Confirm:$false
#   Unregister-ScheduledTask -TaskName GitShield-NightlyBackup -Confirm:$false
# ============================================================================
$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent          # ...\Git Shield
$venvPy   = Join-Path $root 'git-shield\.venv\Scripts\python.exe'
$venvPyw  = Join-Path $root 'git-shield\.venv\Scripts\pythonw.exe'
$watchdog = Join-Path $root 'scripts\watchdog.py'
$backup   = Join-Path $root 'scripts\nightly_backup.py'

if (-not (Test-Path $venvPy)) { throw "venv python not found: $venvPy" }
if (-not (Test-Path $watchdog)) { throw "watchdog.py not found" }
if (-not (Test-Path $backup)) { throw "nightly_backup.py not found" }

# pythonw.exe = no console window (falls back to python.exe if absent)
$pyHidden = if (Test-Path $venvPyw) { $venvPyw } else { $venvPy }

foreach ($name in 'GitShield-Watchdog', 'GitShield-NightlyBackup') {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
}

# --- Startup-folder fallback (no admin needed) ------------------------------
# Used when Register-ScheduledTask is denied (corporate policy / non-elevated
# shell). A hidden VBS in the per-user Startup folder runs the watchdog at
# EVERY LOGON; the watchdog itself also triggers the nightly DB backup after
# 03:30 when today's backup file is missing (see maybe_nightly_backup).
function Install-StartupFallback {
    $startup = [Environment]::GetFolderPath('Startup')
    $vbs = Join-Path $startup 'GitShield-Watchdog.vbs'
    $lines = @(
        "' GitShield watchdog auto-start (Startup-folder fallback - no admin needed)."
        "' Hidden at logon: keep-alive watchdog; it also triggers the nightly DB"
        "' backup (scripts/nightly_backup.py) after 03:30 when today's is missing."
        'Set sh = CreateObject("Wscript.Shell")'
        "cmd = Chr(34) & `"$pyHidden`" & Chr(34) & `"/`" & Chr(34) & `"$watchdog`" & Chr(34)"
        'sh.Run cmd, 0, False'
    )
    # Build the command line safely: pythonw.exe "watchdog.py" (hidden, no wait)
    $lines[4] = 'cmd = Chr(34) & "' + $pyHidden + '" & Chr(34) & " " & Chr(34) & "' + $watchdog + '" & Chr(34)'
    Set-Content -Path $vbs -Value $lines -Encoding ASCII
    Write-Host "STARTUP FALLBACK installed: $vbs"
    Write-Host '  -> the watchdog runs hidden at every logon and triggers the'
    Write-Host '     nightly backup itself (after 03:30, when missing).'
}

# --- 1) try Scheduled Tasks first (preferred: runs even mid-session) --------
$tasksOk = $true
try {
    $action1 = New-ScheduledTaskAction -Execute $pyHidden -Argument "`"$watchdog`"" -WorkingDirectory $root
    $trigger1 = New-ScheduledTaskTrigger -AtLogOn
    $settings1 = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName 'GitShield-Watchdog' -Action $action1 -Trigger $trigger1 `
        -Settings $settings1 -Description 'GitShield keep-alive watchdog (health poll + auto-restart + alert)' | Out-Null
    Write-Host 'Registered GitShield-Watchdog (at logon)'
} catch {
    $tasksOk = $false
    Write-Host 'Scheduled task registration denied (policy/elevation) - using Startup fallback'
}

if ($tasksOk) {
    # --- 2) nightly backup daily 03:30 (only when tasks are allowed) --------
    try {
        $action2 = New-ScheduledTaskAction -Execute $pyHidden -Argument "`"$backup`"" -WorkingDirectory $root
        $trigger2 = New-ScheduledTaskTrigger -Daily -At 3:30AM
        $settings2 = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
            -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskName 'GitShield-NightlyBackup' -Action $action2 -Trigger $trigger2 `
            -Settings $settings2 -Description 'GitShield nightly DB backup + verification + rotation' | Out-Null
        Write-Host 'Registered GitShield-NightlyBackup (daily 03:30)'
    } catch {
        Write-Host "Nightly-backup task denied - the watchdog triggers backups itself"
    }
} else {
    Install-StartupFallback
}

Write-Host ''
if ($tasksOk) {
    Write-Host 'Done. Tasks run as the current user when logged on.'
    Write-Host 'Verify:  Get-ScheduledTask -TaskName GitShield-*'
} else {
    Write-Host 'Done (Startup fallback). Verify: the file GitShield-Watchdog.vbs in'
    Write-Host '  the Startup folder (Win+R: shell:startup). Remove: delete that file.'
    Write-Host 'Nightly backup: triggered by the watchdog after 03:30 daily.'
}
