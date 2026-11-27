<#
.SYNOPSIS
    Tests for 0496_Watch_WindowsAI.ps1 (WorkloadsSessionHost watchdog).

.DESCRIPTION
    Runs the watchdog against mocked Get-Process, Stop-Process, Get-ItemProperty,
    New-Object (principal), Read-Host, Start-Sleep, New-Item, Out-File, Write-Host and
    Write-Warning, so no real process is stopped, nothing waits, and no log is written.

    Static checks:
    - The script parses without errors.
    - No #Requires -RunAsAdministrator and no "RunAs" UAC relaunch.

    -Once scenarios (scheduled task mode, no prompt):
    1. Nothing running  -> exit 0, nothing stopped, no log line, no prompt.
    2. Two instances    -> both stopped, one timestamped "stopped 2 instance(s): PID 101, 202"
                           log line, exit 0.
    3. One stop denied  -> the other instance is still stopped, FAILED logged, exit 1.
    4. Log unavailable  -> the instance is still stopped, warning emitted, exit 0.

    Interactive scenarios:
    5. Status + decline -> shows running PIDs/RAM, IFEO state, elevation, then asks
                           "Do you want to run a watchdog ..."; "n" stops nothing, exit 0.
    6. Accept + loop    -> checks repeatedly at -IntervalMinutes (Start-Sleep mocked),
                           stops instances that appear, logs start/stop of the watchdog.
    7. Not elevated     -> status warns that stopping may be denied; IFEO missing hints 0495.

.EXAMPLE
    .\security\tests\0496_Watch_WindowsAI.Tests.ps1
    Prints one [PASS] line per scenario. Throws with a message on the first failure.

.NOTES
    Does not require elevation. Mocks are defined inside Invoke-Watcher; PowerShell's
    dynamic scoping makes them shadow the real cmdlets when the script is invoked.
    The interactive loop is ended by a mocked Start-Sleep that throws after N checks.
#>

$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\default\0496_Watch_WindowsAI.ps1')).Path

function Assert-Test {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Test ($parseErrors.Count -eq 0) 'Script contains syntax errors.'
Assert-Test (-not $ast.ScriptRequirements.IsElevationRequired) 'Watchdog must not require elevation.'
Assert-Test ($null -eq ($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -eq 'RunAs' }, $true) | Select-Object -First 1)) 'Watchdog must not prompt for UAC.'

function Invoke-Watcher {
    param([hashtable]$State, [hashtable]$Arguments = @{})

    function Get-Process {
        param($Name, $ErrorAction)
        Assert-Test ($Name -eq 'WorkloadsSessionHost') 'Unexpected process name.'
        $State.GetProcessCalls++
        if ($State.ProcessQueue.Count -gt 0) { return $State.ProcessQueue.Dequeue() }
        return @()
    }
    function Stop-Process {
        param($Id, [switch]$Force, $ErrorAction)
        Assert-Test ($Force -and $ErrorAction -eq 'Stop') 'Unexpected Stop-Process options.'
        if ($State.DenyIds -contains $Id) { throw 'Access is denied.' }
        $State.Stopped += $Id
    }
    function Get-ItemProperty {
        param($LiteralPath, $Name, $ErrorAction)
        if ($State.Ifeo) { return [pscustomobject]@{ Debugger = $State.Ifeo } }
    }
    function New-Object {
        param($TypeName, $ArgumentList)
        $principal = [pscustomobject]@{ Elevated = $State.Elevated }
        $principal | Add-Member -MemberType ScriptMethod -Name IsInRole -Value { param($Role) return $this.Elevated }
        $principal
    }
    function Read-Host {
        param($Prompt)
        $State.Prompts += $Prompt
        $State.Answer
    }
    function Start-Sleep {
        param($Seconds)
        $State.Sleeps += $Seconds
        if ($State.Sleeps.Count -ge $State.MaxChecks) { throw 'END-OF-TEST' }
    }
    function New-Item {
        param($Path, $ItemType, [switch]$Force, $ErrorAction)
        Assert-Test ($Path -eq 'C:\Scripts' -and $ItemType -eq 'Directory') 'Unexpected log folder creation.'
        if ($State.LogFailure) { throw 'Log folder denied.' }
    }
    function Out-File {
        param($LiteralPath, [switch]$Append, $Encoding, $ErrorAction)
        Assert-Test ($LiteralPath -eq 'C:\Scripts\BlockWindowsAI.log' -and $Append) 'Unexpected log write.'
        foreach ($line in $input) { [void]$State.Log.Add("$line") }
    }
    function Write-Host { param($Object) [void]$State.Messages.Add("$Object") }
    function Write-Warning { param($Message) [void]$State.Warnings.Add("$Message") }

    try { & $scriptPath @Arguments; $State.ExitCode = $LASTEXITCODE }
    catch { if ($_.Exception.Message -ne 'END-OF-TEST') { throw }; $State.LoopEnded = $true }
}

function New-Proc { param([int]$Id, [long]$Bytes = 2GB) [pscustomobject]@{ Id = $Id; WorkingSet64 = $Bytes } }

function New-State {
    param([object[]]$Snapshots = @(), [int[]]$DenyIds = @(), [bool]$LogFailure = $false)
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($s in $Snapshots) { $queue.Enqueue(@($s)) }
    @{
        ProcessQueue = $queue; GetProcessCalls = 0
        DenyIds = $DenyIds; LogFailure = $LogFailure
        Elevated = $true; Ifeo = 'systray.exe'
        Answer = 'n'; Prompts = @(); Sleeps = @(); MaxChecks = 1; LoopEnded = $false
        Stopped = @(); ExitCode = $null
        Log = [System.Collections.Generic.List[string]]::new()
        Messages = [System.Collections.Generic.List[string]]::new()
        Warnings = [System.Collections.Generic.List[string]]::new()
    }
}

# 1. -Once, nothing running
$state = New-State
Invoke-Watcher -State $state -Arguments @{ Once = $true }
Assert-Test ($state.ExitCode -eq 0 -and $state.Prompts.Count -eq 0) '-Once must not prompt.'
Assert-Test ($state.Stopped.Count -eq 0 -and $state.Log.Count -eq 0) 'Idle -Once must not stop or log.'
Write-Host '[PASS] -Once: nothing running.'

# 2. -Once, two instances
$state = New-State -Snapshots @(, @((New-Proc 101), (New-Proc 202)))
Invoke-Watcher -State $state -Arguments @{ Once = $true }
Assert-Test ($state.ExitCode -eq 0 -and ($state.Stopped -join ',') -eq '101,202') 'Not every instance was stopped.'
Assert-Test ($state.Log.Count -eq 1 -and $state.Log[0] -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[0496_Watch_WindowsAI\] .*stopped 2 instance\(s\): PID 101, 202$') "Unexpected log line: $($state.Log[0])"
Write-Host '[PASS] -Once: instances stopped and logged.'

# 3. -Once, one stop denied
$state = New-State -Snapshots @(, @((New-Proc 101), (New-Proc 202))) -DenyIds 101
Invoke-Watcher -State $state -Arguments @{ Once = $true }
Assert-Test ($state.ExitCode -eq 1 -and ($state.Stopped -join ',') -eq '202') 'A denied instance must not block the others.'
Assert-Test ($state.Log[-1] -match 'FAILED - PID 101: Access is denied\.') 'Failure not logged.'
Write-Host '[PASS] -Once: partial failure reported.'

# 4. -Once, log unavailable
$state = New-State -Snapshots @(, @((New-Proc 7))) -LogFailure $true
Invoke-Watcher -State $state -Arguments @{ Once = $true }
Assert-Test ($state.ExitCode -eq 0 -and $state.Stopped -contains 7) 'Log failure must not block the kill.'
Assert-Test ($state.Warnings.Count -eq 1 -and $state.Warnings[0] -match 'Unable to write log') 'Log failure not warned.'
Write-Host '[PASS] -Once: log failure tolerated.'

# 5. Interactive: status shown, user declines
$state = New-State -Snapshots @(, @((New-Proc 55 (512MB))))
Invoke-Watcher -State $state
$out = $state.Messages -join "`n"
Assert-Test ($state.Prompts.Count -eq 1 -and $state.Prompts[0] -match 'Do you want to run a watchdog for WorkloadsSessionHost\.exe') 'Watchdog question not asked.'
Assert-Test ($out -match 'Running\s+: PID 55 \(512 MB\)' -and $out -match 'IFEO block: present' -and $out -match 'Interval\s+: every 10 minute') 'Status not shown before the question.'
Assert-Test ($state.ExitCode -eq 0 -and $state.Stopped.Count -eq 0 -and $state.Sleeps.Count -eq 0 -and $state.Log.Count -eq 0) 'Declining must change nothing.'
Assert-Test ($out -match 'Watchdog not started') 'Decline not reported.'
Write-Host '[PASS] Interactive: status shown, decline respected.'

# 6. Interactive: accept, loop stops instances as they appear
$state = New-State -Snapshots @(@(), @(), @((New-Proc 9)), @())
$state.Answer = 'y'
$state.MaxChecks = 3
Invoke-Watcher -State $state -Arguments @{ IntervalMinutes = 2 }
$out = $state.Messages -join "`n"
Assert-Test ($state.LoopEnded -and $state.Sleeps.Count -eq 3 -and @($state.Sleeps | Where-Object { $_ -ne 120 }).Count -eq 0) 'Loop must sleep IntervalMinutes between checks.'
Assert-Test ($out -match 'check #1: WorkloadsSessionHost\.exe not running' -and $out -match 'check #2: .*stopped 1 instance\(s\): PID 9') 'Per-check lines missing.'
Assert-Test (($state.Stopped -join ',') -eq '9') 'Instance appearing during watch was not stopped.'
Assert-Test ($state.Log[0] -match 'Watchdog started \(every 2 minute' -and $state.Log[-1] -match 'Watchdog stopped after 3 check') 'Watchdog start/stop not logged.'
Write-Host '[PASS] Interactive: watchdog loop.'

# 7. Interactive: not elevated, IFEO missing
$state = New-State
$state.Elevated = $false
$state.Ifeo = $null
Invoke-Watcher -State $state
$out = $state.Messages -join "`n"
Assert-Test ($out -match 'Elevated\s+: NO' -and $out -match 'IFEO block: missing - run 0495') 'Missing elevation/IFEO not reported.'
Write-Host '[PASS] Interactive: elevation and IFEO warnings.'
