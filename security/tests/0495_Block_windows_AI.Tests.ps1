$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\default\0495_Block_windows_AI.ps1')).Path

function Assert-Test {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$tokens = $null
$parseErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Test ($parseErrors.Count -eq 0) 'Script contains syntax errors.'
$code = ($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' '
Assert-Test ($code -notmatch 'AllowRecallEnablement|DisableAIDataAnalysis') '0495 must delegate Recall policies to 0438.'
Assert-Test ($code -match '0438_Check_Disable_recall\.ps1') '0495 must call 0438.'

function Invoke-BlockScript {
    param([hashtable]$State)

    function New-Object {
        param($TypeName, $ArgumentList)
        $principal = [pscustomobject]@{ Elevated = $State.Elevated }
        $principal | Add-Member -MemberType ScriptMethod -Name IsInRole -Value { param($Role) return $this.Elevated }
        $principal
    }
    function Start-Process {
        param($FilePath, $ArgumentList, $Verb, [switch]$Wait, [switch]$PassThru, $ErrorAction)
        Assert-Test ($Verb -eq 'RunAs' -and $Wait -and $PassThru) 'Unexpected elevation options.'
        $State.Launches++
        [pscustomobject]@{ ExitCode = 0 }
    }
    function Get-WindowsOptionalFeature {
        param([switch]$Online, $FeatureName, $ErrorAction)
        [pscustomobject]@{ State = 'Disabled' }
    }
    function Test-Path {
        param($LiteralPath, $ErrorAction)
        if ($LiteralPath -like '*.log') { return $false }
        return $State.Keys.ContainsKey($LiteralPath)
    }
    function New-Item {
        param($Path, [switch]$Force, $ItemType, $ErrorAction)
        if (-not $ItemType -and -not $State.Keys.ContainsKey($Path)) { $State.Keys[$Path] = @{} }
    }
    function Get-Item {
        param($LiteralPath, $ErrorAction)
        $key = [pscustomobject]@{ Values = $State.Keys[$LiteralPath] }
        $key | Add-Member ScriptMethod GetValueNames { @($this.Values.Keys) }
        $key | Add-Member ScriptMethod GetValue { param($Name) $this.Values[$Name].Value }
        $key | Add-Member ScriptMethod GetValueKind { param($Name) $this.Values[$Name].Kind }
        $key
    }
    function New-ItemProperty {
        param($Path, $Name, $Value, $PropertyType, [switch]$Force, $ErrorAction)
        $State.Writes.Add("$Path!$Name")
        $State.Keys[$Path][$Name] = @{ Value = $Value; Kind = [Microsoft.Win32.RegistryValueKind]$PropertyType }
    }
    function Get-Process {
        param($Name, $ErrorAction)
        $State.Processes
    }
    function Stop-Process {
        param([switch]$Force, $ErrorAction)
        foreach ($p in $input) { $State.Stopped++ }
    }
    function Out-File { param($LiteralPath, [switch]$Append, $Encoding, $ErrorAction) }
    function Set-Content { param($LiteralPath, $Value, $Encoding) }
    function Write-Host { param($Object) [void]$State.Messages.Add("$Object") }

    & $scriptPath
}

function New-State {
    $dword = [Microsoft.Win32.RegistryValueKind]::DWord
    @{
        Elevated = $true; Launches = 0; Stopped = 0
        Processes = @()
        Writes = [System.Collections.Generic.List[string]]::new()
        Messages = [System.Collections.Generic.List[string]]::new()
        Keys = @{
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' = @{
                AllowRecallEnablement = @{ Value = 0; Kind = $dword }
                DisableAIDataAnalysis = @{ Value = 1; Kind = $dword }
                TurnOffSavingSnapshots = @{ Value = 1; Kind = $dword }
            }
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\WorkloadsSessionHost.exe' = @{
                Debugger = @{ Value = 'systray.exe'; Kind = [Microsoft.Win32.RegistryValueKind]::String }
            }
        }
    }
}

# Everything already targeted: no writes, no kills, every line says so
$state = New-State
Invoke-BlockScript -State $state
$lines = @($state.Messages | Where-Object { $_ -match ' : ' })
Assert-Test ($lines.Count -eq 6) "Expected 6 setting lines, got $($lines.Count)."
Assert-Test (@($lines | Where-Object { $_ -notmatch 'Already as targeted' }).Count -eq 0) 'All settings should be already targeted.'
Assert-Test ($state.Writes.Count -eq 0 -and $state.Stopped -eq 0) 'Already-targeted run changed something.'
Write-Host '[PASS] Already targeted.'

# Fresh machine: 0438 policies + IFEO + TurnOffSavingSnapshots written, process stopped
$state = New-State
$state.Keys = @{}
$state.Processes = @([pscustomobject]@{ Id = 42 })
Invoke-BlockScript -State $state
$out = $state.Messages -join "`n"
Assert-Test ($state.Writes.Count -eq 4) "Expected 4 registry writes, got $($state.Writes.Count)."
Assert-Test ($out -match 'IFEO WorkloadsSessionHost.exe Debugger : Updated \[Not configured -> systray.exe \(String\)\]') 'IFEO update not reported.'
Assert-Test ($out -match 'TurnOffSavingSnapshots : Updated \[Not configured -> 1 \(DWord\)\]') 'TurnOffSavingSnapshots update not reported.'
Assert-Test ($out -match 'AllowRecallEnablement : Updated \[Not configured -> 0 \(DWord\)\]') '0438 policy update not relayed.'
Assert-Test ($out -match 'stopped 1 instance\(s\): PID 42' -and $state.Stopped -eq 1) 'Process kill not reported.'
Write-Host '[PASS] Fresh machine updated.'

# Unelevated: single UAC request, no local changes
$state = New-State
$state.Elevated = $false
Invoke-BlockScript -State $state
Assert-Test ($state.Launches -eq 1 -and $state.Writes.Count -eq 0) 'Unelevated run must only request UAC.'
Write-Host '[PASS] Unelevated requests UAC once.'
