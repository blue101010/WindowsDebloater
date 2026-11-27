$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\default\0438_Check_Disable_recall.ps1')).Path

function Assert-Test {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Test ($parseErrors.Count -eq 0) 'Script contains syntax errors.'
Assert-Test (-not $ast.ScriptRequirements.IsElevationRequired) 'Elevation requirement would prevent the UAC prompt.'

function New-State {
    return @{
        Elevated = $true; Launches = 0; ExitCode = 0; LaunchFailure = $false
        ResultExists = $true; ResultContent = ''; Removals = 0; WrittenContent = $null
        FeatureState = 'Disabled'; FeatureFailure = $false; DisableFailure = $false
        NextFeatureState = 'Disabled'; RestartNeeded = $false; Disables = 0
        KeyExists = $true; RegistryFailure = $false; Writes = 0; VerifyFailure = $false
        Values = @{ AllowRecallEnablement = 0; DisableAIDataAnalysis = 1 }
        Kinds = @{ AllowRecallEnablement = [Microsoft.Win32.RegistryValueKind]::DWord; DisableAIDataAnalysis = [Microsoft.Win32.RegistryValueKind]::DWord }
        Warnings = [System.Collections.Generic.List[string]]::new()
    }
}

function Invoke-RecallScript {
    param([hashtable]$State, [string]$OutputPath)

    function New-Object {
        param($TypeName, $ArgumentList)
        Assert-Test ($TypeName -eq 'Security.Principal.WindowsPrincipal') 'Unexpected object construction.'
        $principal = [pscustomobject]@{ Elevated = $State.Elevated }
        $principal | Add-Member -MemberType ScriptMethod -Name IsInRole -Value { param($Role) return $this.Elevated }
        $principal
    }
    function Start-Process {
        param($FilePath, $ArgumentList, $Verb, [switch]$Wait, [switch]$PassThru, $ErrorAction)
        $expected = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
        Assert-Test ($FilePath -eq (Join-Path $PSHOME $expected)) 'Unexpected PowerShell executable.'
        Assert-Test ($ArgumentList -like "*-File `"$scriptPath`" -OutputPath `"*.json`"") 'Unexpected elevation arguments.'
        Assert-Test ($Verb -eq 'RunAs' -and $Wait -and $PassThru -and $ErrorAction -eq 'Stop') 'Unexpected elevation options.'
        $State.Launches++
        if ($State.LaunchFailure) { throw 'UAC cancelled.' }
        [pscustomobject]@{ ExitCode = $State.ExitCode }
    }
    function Test-Path {
        param($LiteralPath, $ErrorAction)
        if ($LiteralPath -like '*.json') { return $State.ResultExists }
        if ($State.RegistryFailure) { throw 'Registry access denied.' }
        return $State.KeyExists
    }
    function New-Item {
        param($Path, [switch]$Force, $ErrorAction)
        $State.KeyExists = $true
    }
    function Get-Item {
        param($LiteralPath, $ErrorAction)
        if ($State.RegistryFailure) { throw 'Registry access denied.' }
        $key = [pscustomobject]@{ State = $State }
        $key | Add-Member ScriptMethod GetValueNames { @($this.State.Values.Keys) }
        $key | Add-Member ScriptMethod GetValue { param($Name) $this.State.Values[$Name] }
        $key | Add-Member ScriptMethod GetValueKind { param($Name) $this.State.Kinds[$Name] }
        return $key
    }
    function New-ItemProperty {
        param($Path, $Name, $Value, $PropertyType, [switch]$Force, $ErrorAction)
        Assert-Test ($PropertyType -eq 'DWord' -and $Force -and $ErrorAction -eq 'Stop') 'Unexpected policy write.'
        $State.Writes++
        if (-not $State.VerifyFailure) {
            $State.Values[$Name] = $Value
            $State.Kinds[$Name] = [Microsoft.Win32.RegistryValueKind]::DWord
        }
    }
    function Get-WindowsOptionalFeature {
        param([switch]$Online, $FeatureName, $ErrorAction)
        Assert-Test ($Online -and $FeatureName -eq 'Recall' -and $ErrorAction -eq 'Stop') 'Unexpected feature query.'
        if ($State.FeatureFailure) { throw 'DISM unavailable.' }
        [pscustomobject]@{ State = $State.FeatureState }
    }
    function Disable-WindowsOptionalFeature {
        param([switch]$Online, $FeatureName, [switch]$NoRestart, $ErrorAction)
        Assert-Test ($Online -and $FeatureName -eq 'Recall' -and $NoRestart -and $ErrorAction -eq 'Stop') 'Unexpected feature update.'
        $State.Disables++
        if ($State.DisableFailure) { throw 'Feature update denied.' }
        $State.FeatureState = $State.NextFeatureState
        [pscustomobject]@{ RestartNeeded = $State.RestartNeeded }
    }
    function Get-Content {
        param($LiteralPath, [switch]$Raw, $ErrorAction)
        return $State.ResultContent
    }
    function Remove-Item {
        param($LiteralPath, [switch]$Force, $ErrorAction)
        $State.Removals++
    }
    function Set-Content {
        param($LiteralPath, $Value, $Encoding, $ErrorAction)
        Assert-Test ($LiteralPath -eq $OutputPath -and $ErrorAction -eq 'Stop') 'Unexpected report write.'
        $State.WrittenContent = $Value
    }
    function Write-Host { param($Object) }
    function Write-Warning { param($Message) [void]$State.Warnings.Add($Message) }

    if ($OutputPath) { & $scriptPath -OutputPath $OutputPath } else { & $scriptPath }
}

$state = New-State
$json = Invoke-RecallScript -State $state -OutputPath 'C:\temp\relay.json'
$report = $json | ConvertFrom-Json
Assert-Test ($state.WrittenContent -eq $json -and $state.Launches -eq 0) 'Elevated report was not relayed.'
foreach ($entry in $report.PSObject.Properties) {
    Assert-Test ($entry.Value.Status -eq 'Already as targeted') "Expected already targeted: $($entry.Name)."
}
Assert-Test ($state.Writes -eq 0 -and $state.Disables -eq 0) 'Already-targeted configuration was changed.'

$state = New-State
$state.FeatureState = 'Enabled'
$state.NextFeatureState = 'DisablePending'
$state.Values = @{ AllowRecallEnablement = 1 }
$state.Kinds = @{ AllowRecallEnablement = [Microsoft.Win32.RegistryValueKind]::String }
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
$feature = $report.'Windows Recall Feature'
$allow = $report.'Windows Recall AllowRecallEnablement'
$analysis = $report.'Windows Recall DisableAIDataAnalysis'
Assert-Test ($feature.Previous -eq 'Enabled' -and $feature.Current -eq 'DisablePending' -and $feature.Status -eq 'Updated; restart required') 'Feature update was not reported accurately.'
Assert-Test ($allow.Previous -eq '1 (String)' -and $allow.Current -eq '0 (DWord)' -and $allow.Status -eq 'Updated') 'Changed policy was not reported accurately.'
Assert-Test ($analysis.Previous -eq 'Not configured' -and $analysis.Current -eq '1 (DWord)' -and $analysis.Status -eq 'Updated') 'Missing policy update was not reported accurately.'
Assert-Test ($state.Disables -eq 1 -and $state.Writes -eq 2) 'Expected feature and policy updates.'

$state = New-State
$state.KeyExists = $false
$state.Values = @{}
$state.Kinds = @{}
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($state.KeyExists -and $state.Writes -eq 2 -and $report.'Windows Recall DisableAIDataAnalysis'.Previous -eq 'Not configured') 'Missing policy key was not created and reported.'

$state = New-State
$state.FeatureState = 'DisablePending'
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($report.'Windows Recall Feature'.Status -eq 'Restart required' -and $state.Disables -eq 0) 'Pending disable must not be repeated.'

$state = New-State
$state.FeatureState = 'Enabled'
$state.RestartNeeded = $true
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($report.'Windows Recall Feature'.Status -eq 'Updated; restart required') 'Restart flag was not reported.'

$state = New-State
$state.FeatureState = 'Enabled'
$state.DisableFailure = $true
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($report.'Windows Recall Feature'.Status -eq 'Failed' -and $report.'Windows Recall Feature'.Current -eq 'Unknown' -and $report.'Windows Recall Feature'.Error -eq 'Feature update denied.') 'Feature update failure was not reported.'

$state = New-State
$state.FeatureFailure = $true
$state.RegistryFailure = $true
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($report.'Windows Recall Feature'.Error -eq 'DISM unavailable.') 'Feature error was lost.'
Assert-Test ($report.'Windows Recall AllowRecallEnablement'.Error -eq 'Registry access denied.') 'Registry error was lost.'
Assert-Test ($state.Warnings.Count -eq 3 -and $state.Writes -eq 0) 'Failures must be reported without claiming success.'

$state.Elevated = $false
$state.ResultContent = $report | ConvertTo-Json -Depth 4
$state.Warnings.Clear()
$null = Invoke-RecallScript -State $state
Assert-Test ($state.Warnings.Count -eq 3) 'Elevated failures must reach the original session.'

$state = New-State
$state.Values.AllowRecallEnablement = 1
$state.VerifyFailure = $true
$report = (Invoke-RecallScript -State $state) | ConvertFrom-Json
Assert-Test ($report.'Windows Recall AllowRecallEnablement'.Status -eq 'Failed' -and $report.'Windows Recall AllowRecallEnablement'.Error -like '*Verification failed*') 'Failed verification was reported as success.'

$state = New-State
$state.Elevated = $false
$state.ResultContent = $json
$relayed = Invoke-RecallScript -State $state
Assert-Test ($state.Launches -eq 1 -and $state.Removals -eq 1 -and $relayed -eq $json) 'Elevated report was not relayed and cleaned up.'
Assert-Test ($state.Writes -eq 0 -and $state.Disables -eq 0) 'Unelevated process modified settings.'

$state = New-State
$state.Elevated = $false
$state.LaunchFailure = $true
$failure = $null
try { Invoke-RecallScript -State $state | Out-Null } catch { $failure = $_.Exception.Message }
Assert-Test ($failure -like '*elevation failed or was cancelled*') 'UAC cancellation was not reported.'

$state = New-State
$state.Elevated = $false
$state.ResultExists = $false
$failure = $null
try { Invoke-RecallScript -State $state | Out-Null } catch { $failure = $_.Exception.Message }
Assert-Test ($failure -like '*did not return a result*' -and $state.Removals -eq 1) 'Missing relay result was not reported.'

Write-Host '[PASS] Recall enforcement and elevation tests.'
