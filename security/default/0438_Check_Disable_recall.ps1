<#
.SYNOPSIS
    Disables Windows Recall and its related AI data analysis policies.

.DESCRIPTION
    Checks and, when necessary, disables the Recall optional feature and sets
    AllowRecallEnablement to 0 and DisableAIDataAnalysis to 1 (DWORD).
    The report includes previous and current values, the target, and whether
    each setting was already targeted, updated, pending a restart, or failed.
    Setting DisableAIDataAnalysis to 1 can delete existing Recall snapshots.

.PARAMETER OutputPath
    Internal use only. Set automatically when the script relaunches itself elevated so the
    JSON result can be relayed back to the original (non-elevated) session.

.INPUTS
    None. You cannot pipe objects to this script.

.OUTPUTS
    System.String
    Returns a JSON report with Previous, Target, Current, Status, and Error
    fields for the Recall feature and both policy values.

.NOTES
    - Requires administrative privileges to read registry keys and Windows Optional Features
    - If the session is not elevated, the script requests UAC consent and relaunches itself
      as Administrator, then relays the elevated JSON result back to the caller
    - Registry keys checked:
      * HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement
      * HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\DisableAIDataAnalysis
    - The report verifies registry values, not effective policy. A restart may
      be required for policy changes or for the Recall feature update.

.EXAMPLE
    PS C:\> .\0438_Check_Disable_recall.ps1
    Checks and enforces the targets, then prints a JSON report.

.EXAMPLE
    PS C:\> .\0438_Check_Disable_recall.ps1 | ConvertFrom-Json

    Converts the JSON report into a PowerShell object.

.LINK
    https://support.microsoft.com/en-us/windows/retrace-your-steps-with-recall-aa03f8a0-a78b-4b3e-b0a1-2eb8ac48701c
#>

[CmdletBinding()]
param(
    [Parameter(DontShow)]
    [string]$OutputPath
)

function Test-IsAdministrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-RecallReport {
    param([string]$Json)

    $report = $Json | ConvertFrom-Json -ErrorAction Stop
    foreach ($entry in $report.PSObject.Properties) {
        if ($entry.Value.Status -eq 'Failed') {
            Write-Warning "$($entry.Name): $($entry.Value.Error)"
        }
    }
    $Json
}

function Invoke-ElevatedSelf {
    Write-Host '[0438_Check_Disable_recall] Administrative privileges are required. Requesting elevation through UAC...'

    $executableName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    $powerShellExecutable = Join-Path $PSHOME $executableName
    $resultFile = Join-Path ([IO.Path]::GetTempPath()) ('0438_Check_Disable_recall_{0}.json' -f [guid]::NewGuid().ToString('N'))

    try {
        $elevatedProcess = Start-Process -FilePath $powerShellExecutable `
            -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -OutputPath `"$resultFile`"" `
            -Verb RunAs -Wait -PassThru -ErrorAction Stop
    }
    catch {
        Write-Error "Administrator elevation failed or was cancelled: $($_.Exception.Message)"
        return
    }

    try {
        if ($elevatedProcess.ExitCode -ne 0) {
            Write-Error "The elevated check failed with exit code $($elevatedProcess.ExitCode)."
            return
        }
        if (-not (Test-Path -LiteralPath $resultFile)) {
            Write-Error 'The elevated check did not return a result.'
            return
        }
        $json = Get-Content -LiteralPath $resultFile -Raw -ErrorAction Stop
        Write-RecallReport -Json $json
    }
    finally {
        Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-IsAdministrator)) {
    Invoke-ElevatedSelf
    return
}

$featureReport = [ordered]@{
    Previous = 'Unknown'
    Target = 'Disabled'
    Current = 'Unknown'
    Status = 'Failed'
    Error = $null
}
try {
    $featureState = (Get-WindowsOptionalFeature -Online -FeatureName 'Recall' -ErrorAction Stop).State.ToString()
    $featureReport.Previous = $featureState
    $featureReport.Current = $featureState
    if ($featureState -in @('Disabled', 'DisabledWithPayloadRemoved')) {
        $featureReport.Status = 'Already as targeted'
    }
    elseif ($featureState -eq 'DisablePending') {
        $featureReport.Status = 'Restart required'
    }
    elseif ($featureState -eq 'Enabled') {
        $featureReport.Current = 'Unknown'
        $result = Disable-WindowsOptionalFeature -Online -FeatureName 'Recall' -NoRestart -ErrorAction Stop
        $featureReport.Current = (Get-WindowsOptionalFeature -Online -FeatureName 'Recall' -ErrorAction Stop).State.ToString()
        if ($featureReport.Current -eq 'DisablePending' -or
            ($result.RestartNeeded -and $featureReport.Current -in @('Disabled', 'DisabledWithPayloadRemoved'))) {
            $featureReport.Status = 'Updated; restart required'
        }
        elseif ($featureReport.Current -in @('Disabled', 'DisabledWithPayloadRemoved')) {
            $featureReport.Status = 'Updated'
        }
        else {
            throw "Verification failed: Recall is $($featureReport.Current), not Disabled."
        }
    }
    else {
        throw "Cannot safely disable Recall while its feature state is '$featureState'."
    }
}
catch {
    $featureReport.Error = $_.Exception.Message
}

function Set-RecallPolicy {
    param([string]$Name, [int]$Target)

    $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'
    $policy = [ordered]@{
        Previous = 'Unknown'
        Target = "$Target (DWORD)"
        Current = 'Unknown'
        Status = 'Failed'
        Error = $null
    }
    try {
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
            New-Item -Path $path -Force -ErrorAction Stop | Out-Null
        }
        $key = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($key.GetValueNames() -contains $Name) {
            $value = $key.GetValue($Name)
            $kind = $key.GetValueKind($Name)
            $policy.Previous = "$value ($kind)"
        }
        else {
            $value = $null
            $kind = $null
            $policy.Previous = 'Not configured'
        }
        $policy.Current = $policy.Previous
        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $value -eq $Target) {
            $policy.Status = 'Already as targeted'
        }
        else {
            $policy.Current = 'Unknown'
            New-ItemProperty -Path $path -Name $Name -Value $Target -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            $key = Get-Item -LiteralPath $path -ErrorAction Stop
            $value = $key.GetValue($Name)
            $kind = $key.GetValueKind($Name)
            $policy.Current = "$value ($kind)"
            if ($kind -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $value -ne $Target) {
                throw "Verification failed: expected $Target (DWORD), got $($policy.Current)."
            }
            $policy.Status = 'Updated'
        }
    }
    catch {
        $policy.Error = $_.Exception.Message
    }
    [pscustomobject]$policy
}

$report = [ordered]@{
    'Windows Recall Feature' = [pscustomobject]$featureReport
    'Windows Recall AllowRecallEnablement' = Set-RecallPolicy -Name 'AllowRecallEnablement' -Target 0
    'Windows Recall DisableAIDataAnalysis' = Set-RecallPolicy -Name 'DisableAIDataAnalysis' -Target 1
}
$json = $report | ConvertTo-Json -Depth 4

if ($OutputPath) {
    Set-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8 -ErrorAction Stop
}

Write-RecallReport -Json $json
