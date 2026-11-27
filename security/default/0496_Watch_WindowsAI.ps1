<#
.SYNOPSIS
    Watchdog that stops WorkloadsSessionHost.exe (Windows AI workload host) whenever it appears.

.DESCRIPTION
    Companion to 0495_Block_windows_AI.ps1. 0495 blocks WorkloadsSessionHost.exe with an
    IFEO entry and policies, but Windows updates can reset them, and an instance can keep
    running until the next reboot. This watchdog is the safety net: it stops any instance
    it finds and logs what it did.

    Interactive (default):
      1. Shows what is watched and the current state: running instances (PID, RAM),
         whether the 0495 IFEO block is present, elevation, and the log file.
      2. Asks: "Do you want to run a watchdog for WorkloadsSessionHost.exe?"
      3. If yes, checks every -IntervalMinutes (default 10) and prints one timestamped
         line per check until you press Ctrl+C:
           - "not running"                 (console only, not logged)
           - "stopped N instance(s): PID"  (console + log)
           - "FAILED - PID x: reason"      (console + log)

    -Once (scheduled task / unattended): one silent check, no prompt, then exits.
      Exit code 0 = nothing running or all stopped, 1 = at least one stop failed.

    No UAC prompt is raised. Run elevated (or as SYSTEM) so stopping the process is allowed;
    interactive mode warns when the session is not elevated.

.PARAMETER IntervalMinutes
    Minutes between checks in interactive watchdog mode. Default: 10.

.PARAMETER Once
    Run a single check without prompting. Use this for scheduled tasks.

.EXAMPLE
    .\0496_Watch_WindowsAI.ps1
    Shows the current state, asks for confirmation, then watches every 10 minutes.

.EXAMPLE
    .\0496_Watch_WindowsAI.ps1 -IntervalMinutes 2
    Same, checking every 2 minutes.

.EXAMPLE
    Register a scheduled task that runs a single check as SYSTEM every 10 minutes:

    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\0496_Watch_WindowsAI.ps1" -Once'
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
        -RepetitionInterval (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName 'Watch WindowsAI' -Action $action -Trigger $trigger `
        -User 'SYSTEM' -RunLevel Highest

.NOTES
    Process : WorkloadsSessionHost.exe (can use ~2 GB RAM for Windows AI workloads)
    IFEO    : HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\
              WorkloadsSessionHost.exe!Debugger = systray.exe (set by 0495)
    Log     : C:\Scripts\BlockWindowsAI.log (shared with 0495_Block_windows_AI.ps1)
    Source  : https://medium.com/@PublisherOne/windows-11-is-silently-running-ai-that-uses-2gb-of-your-ram-heres-how-to-stop-it-346d975004ce
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 1440)]
    [int]$IntervalMinutes = 10,
    [switch]$Once
)

$scriptName = '0496_Watch_WindowsAI'
$processName = 'WorkloadsSessionHost'
$logPath = 'C:\Scripts\BlockWindowsAI.log'
$ifeoPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\WorkloadsSessionHost.exe'

function Write-WatcherLog {
    param([string]$Message)
    try {
        New-Item -Path (Split-Path -Parent $logPath) -ItemType Directory -Force -ErrorAction Stop | Out-Null
        "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$scriptName] $Message" |
            Out-File -LiteralPath $logPath -Append -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        Write-Warning "[$scriptName] Unable to write log '$logPath': $($_.Exception.Message)"
    }
}

# One check: stop every running instance. Returns $true when no stop failed.
function Invoke-WatchCheck {
    param([string]$Prefix)

    $running = @(Get-Process -Name $processName -ErrorAction SilentlyContinue)
    if ($running.Count -eq 0) {
        Write-Host "$Prefix$processName.exe not running"
        return $true
    }

    $stopped = @()
    $failed = @()
    foreach ($process in $running) {
        try {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            $stopped += $process.Id
        }
        catch {
            $failed += "PID $($process.Id): $($_.Exception.Message)"
        }
    }

    if ($stopped.Count -gt 0) {
        $message = "$processName process : stopped $($stopped.Count) instance(s): PID $($stopped -join ', ')"
        Write-Host "$Prefix$message"
        Write-WatcherLog $message
    }
    if ($failed.Count -gt 0) {
        $message = "$processName process : FAILED - $($failed -join '; ')"
        Write-Host "$Prefix$message"
        Write-WatcherLog $message
        return $false
    }
    return $true
}

if ($Once) {
    if (Invoke-WatchCheck -Prefix "[$scriptName] ") { exit 0 }
    exit 1
}

# Interactive: show context, then ask.
$principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$running = @(Get-Process -Name $processName -ErrorAction SilentlyContinue)
$runningText = if ($running.Count -eq 0) { 'not running' } else {
    ($running | ForEach-Object { "PID $($_.Id) ($([math]::Round($_.WorkingSet64 / 1MB)) MB)" }) -join ', '
}
$ifeo = Get-ItemProperty -LiteralPath $ifeoPath -Name 'Debugger' -ErrorAction SilentlyContinue
$ifeoText = if ($ifeo -and $ifeo.Debugger -eq 'systray.exe') { 'present (Debugger = systray.exe)' }
            elseif ($ifeo) { "unexpected (Debugger = $($ifeo.Debugger))" }
            else { 'missing - run 0495_Block_windows_AI.ps1 to block launches' }

Write-Host ''
Write-Host "[$scriptName] Windows AI watchdog"
Write-Host "  Target    : $processName.exe (Windows AI workload host, can use ~2 GB RAM)"
Write-Host "  Running   : $runningText"
Write-Host "  IFEO block: $ifeoText"
Write-Host "  Elevated  : $(if ($isAdmin) { 'yes' } else { 'NO - stopping the process may be denied' })"
Write-Host "  Log       : $logPath"
Write-Host "  Interval  : every $IntervalMinutes minute(s), Ctrl+C to stop"
Write-Host ''

$answer = Read-Host "Do you want to run a watchdog for $processName.exe? [y/N]"
if ($answer -notmatch '^(y|yes)$') {
    Write-Host "[$scriptName] Watchdog not started."
    exit 0
}

Write-WatcherLog "Watchdog started (every $IntervalMinutes minute(s))."
$check = 0
try {
    while ($true) {
        $check++
        $null = Invoke-WatchCheck -Prefix "[$scriptName] $(Get-Date -Format 'HH:mm:ss') check #${check}: "
        $next = (Get-Date).AddMinutes($IntervalMinutes).ToString('HH:mm:ss')
        Write-Host "[$scriptName]   next check at $next (Ctrl+C to stop)"
        Start-Sleep -Seconds ($IntervalMinutes * 60)
    }
}
finally {
    Write-Host "[$scriptName] Watchdog stopped after $check check(s)."
    Write-WatcherLog "Watchdog stopped after $check check(s)."
}
