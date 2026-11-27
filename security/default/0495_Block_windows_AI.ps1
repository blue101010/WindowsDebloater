<#
.SYNOPSIS
    Blocks Windows AI background workloads (WorkloadsSessionHost) and enforces Recall policies.

.DESCRIPTION
    1. Runs 0438_Check_Disable_recall.ps1 for the Recall feature,
       AllowRecallEnablement = 0 and DisableAIDataAnalysis = 1.
    2. Adds only what 0438 does not cover:
       - IFEO block: WorkloadsSessionHost.exe Debugger = systray.exe (REG_SZ)
       - HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI!TurnOffSavingSnapshots = 1 (DWORD)
       - Stops running WorkloadsSessionHost processes
    Each setting reports "Already as targeted" or "Updated: <previous> -> <current>".
    If not elevated, requests UAC once and relays the elevated report to this session.
    The report is also appended to C:\Scripts\BlockWindowsAI.log.

    Background (MSI guidance): turning off Recall / Click to Do and disabling the
    Windows AI Fabric Service (WSAIFabricSvc) also reduces WorkloadsSessionHost.exe.
    Restart Windows so lingering background instances clear.
    https://medium.com/@PublisherOne/windows-11-is-silently-running-ai-that-uses-2gb-of-your-ram-heres-how-to-stop-it-346d975004ce

.PARAMETER OutputPath
    Internal use only. Set when the script relaunches itself elevated so the
    report can be relayed back to the original session.
#>

[CmdletBinding()]
param(
    [Parameter(DontShow)]
    [string]$OutputPath
)

$scriptName = '0495_Block_windows_AI'
$logPath = 'C:\Scripts\BlockWindowsAI.log'

$principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[$scriptName] Administrative privileges are required. Requesting elevation through UAC..."
    $executableName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    $powerShellExecutable = Join-Path $PSHOME $executableName
    $resultFile = Join-Path ([IO.Path]::GetTempPath()) ("${scriptName}_{0}.log" -f [guid]::NewGuid().ToString('N'))
    try {
        $elevatedProcess = Start-Process -FilePath $powerShellExecutable `
            -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -OutputPath `"$resultFile`"" `
            -Verb RunAs -Wait -PassThru -ErrorAction Stop
    }
    catch {
        throw "Administrator elevation failed or was cancelled: $($_.Exception.Message)"
    }
    try {
        if (Test-Path -LiteralPath $resultFile) {
            Get-Content -LiteralPath $resultFile -Encoding UTF8 | ForEach-Object { Write-Host $_ }
        }
        else {
            Write-Warning "[$scriptName] The elevated run did not return a report."
        }
        if ($elevatedProcess.ExitCode -ne 0) {
            throw "The elevated run reported failures (exit code $($elevatedProcess.ExitCode))."
        }
    }
    finally {
        Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue
    }
    return
}

$reportLines = [System.Collections.Generic.List[string]]::new()
$failures = 0

function Write-Report {
    param([string]$Message)
    $line = "[$scriptName] $Message"
    Write-Host $line
    $reportLines.Add($line)
}

function Set-TargetRegistryValue {
    param([string]$Label, [string]$Path, [string]$Name, $Target, [Microsoft.Win32.RegistryValueKind]$Kind)
    try {
        if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        $previous = if ($key.GetValueNames() -contains $Name) { "$($key.GetValue($Name)) ($($key.GetValueKind($Name)))" } else { 'Not configured' }
        if ($key.GetValueNames() -contains $Name -and $key.GetValueKind($Name) -eq $Kind -and "$($key.GetValue($Name))" -eq "$Target") {
            Write-Report "$Label : Already as targeted [$previous]"
            return
        }
        New-ItemProperty -Path $Path -Name $Name -Value $Target -PropertyType $Kind -Force -ErrorAction Stop | Out-Null
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        $current = "$($key.GetValue($Name)) ($($key.GetValueKind($Name)))"
        if ($key.GetValueKind($Name) -ne $Kind -or "$($key.GetValue($Name))" -ne "$Target") {
            throw "Verification failed: expected $Target ($Kind), got $current."
        }
        Write-Report "$Label : Updated [$previous -> $current]"
    }
    catch {
        $script:failures++
        Write-Report "$Label : FAILED - $($_.Exception.Message)"
    }
}

# 1. Recall feature + AllowRecallEnablement + DisableAIDataAnalysis (delegated to 0438)
$recallScript = Join-Path $PSScriptRoot '0438_Check_Disable_recall.ps1'
try {
    $recallJson = & $recallScript 3>$null
    $recall = ($recallJson | Out-String) | ConvertFrom-Json -ErrorAction Stop
    foreach ($entry in $recall.PSObject.Properties) {
        $r = $entry.Value
        switch -Wildcard ($r.Status) {
            'Already as targeted' { Write-Report "$($entry.Name) : Already as targeted [$($r.Current)]" }
            'Updated*' { Write-Report "$($entry.Name) : $($r.Status) [$($r.Previous) -> $($r.Current)]" }
            'Failed' { $failures++; Write-Report "$($entry.Name) : FAILED - $($r.Error)" }
            default { Write-Report "$($entry.Name) : $($r.Status) [$($r.Current)]" }
        }
    }
}
catch {
    $failures++
    Write-Report "0438_Check_Disable_recall : FAILED - $($_.Exception.Message)"
}

# 2. IFEO block - prevents WorkloadsSessionHost from launching
Set-TargetRegistryValue -Label 'IFEO WorkloadsSessionHost.exe Debugger' `
    -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\WorkloadsSessionHost.exe' `
    -Name 'Debugger' -Target 'systray.exe' -Kind String

# 3. Policy not covered by 0438
Set-TargetRegistryValue -Label 'WindowsAI TurnOffSavingSnapshots' `
    -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' `
    -Name 'TurnOffSavingSnapshots' -Target 1 -Kind DWord

# 4. Kill any running instances
$running = @(Get-Process -Name 'WorkloadsSessionHost' -ErrorAction SilentlyContinue)
if ($running.Count -eq 0) {
    Write-Report 'WorkloadsSessionHost process : Already as targeted [not running]'
}
else {
    try {
        $running | Stop-Process -Force -ErrorAction Stop
        Write-Report "WorkloadsSessionHost process : Updated [stopped $($running.Count) instance(s): PID $($running.Id -join ', ')]"
    }
    catch {
        $failures++
        Write-Report "WorkloadsSessionHost process : FAILED - $($_.Exception.Message)"
    }
}

Write-Report $(if ($failures -eq 0) { 'Completed. Restart Windows to apply policy changes.' } else { "Completed with $failures failure(s)." })

$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
try {
    New-Item -Path (Split-Path -Parent $logPath) -ItemType Directory -Force -ErrorAction Stop | Out-Null
    $reportLines | ForEach-Object { "$stamp $_" } | Out-File -LiteralPath $logPath -Append -Encoding UTF8 -ErrorAction Stop
}
catch {
    Write-Warning "[$scriptName] Unable to write log '$logPath': $($_.Exception.Message)"
}

if ($OutputPath) {
    Set-Content -LiteralPath $OutputPath -Value $reportLines -Encoding UTF8
}

if ($failures -gt 0) { exit 1 }
exit 0

# ---------------------------------------------------------------------------
# Reference notes
# AllowRecallEnablement / DisableAIDataAnalysis are enforced by 0438_Check_Disable_recall.ps1.
# 28. `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI!AllowRecallEnablement = 0 (DWORD)` - [R] prevent Recall enablement; serviced 24H2+, Copilot+ hardware; 0438 also enforces this setting. [Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai#allowrecallenablement)
# 29. `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI!DisableAIDataAnalysis = 1 (DWORD)` - [R] disable Recall snapshot saving and delete existing snapshots; Copilot+ devices, restart; separate from component availability. [Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai#disableaidataanalysis)
# 30. `./Device/Vendor/MSFT/Policy/Config/WindowsAI/SetDenyAppListForRecall = <semicolon-separated sensitive app EXEs/AUMIDs> (string)` - exclude sensitive apps if Recall is permitted; Enterprise/Education, 24H2 build 26100.3915+, restart. [Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai#setdenyapplistforrecall)
# 31. `./Device/Vendor/MSFT/Policy/Config/WindowsAI/SetDenyUriListForRecall = <semicolon-separated sensitive HTTPS sites> (string)` - exclude sites in supported browsers if Recall is permitted; Enterprise/Education, 26100.3915+, restart. [Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai#setdenyurilistforrecall)
# 32. `./Device/Vendor/MSFT/Policy/Config/WindowsAI/SetMaximumStorageDurationForRecallSnapshots = 30 (int days)` - bound retention if Recall is permitted; Enterprise/Education, 26100.3915+, shortest documented policy duration. [Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai#setmaximumstoragedurationforrecallsnapshots)

# # [https://medium.com/@PublisherOne/windows-11-is-silently-running-ai-that-uses-2gb-of-your-ram-heres-how-to-stop-it-346d975004ce](https://medium.com/@PublisherOne/windows-11-is-silently-running-ai-that-uses-2gb-of-your-ram-heres-how-to-stop-it-346d975004ce) HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI is not visible bu default in Windows 11 25H2 ?

# Yes — **that is normal**. On Windows 11 25H2, `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI`
# is not created by default; it is a policy key that appears only after you create it manually,
# deploy it through Group Policy/Intune, or apply a security baseline.
# Microsoft’s policy maps to that exact registry path and value.[^1_1][^1_2]

# ## What the key controls

# The value is:

# ```text
# HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI
#   DisableAIDataAnalysis : REG_DWORD = 1
# ```

# It disables saving Recall screen snapshots for AI analysis; 
#it is **not** a general “turn off all Windows AI” switch. Microsoft documents it for Windows 11 24H2 with the specified update and later, including 25H2.[^1_3][^1_1]

# ## Why it is absent

# `Policies` keys are intentionally empty until a policy is configured.
# Windows does not pre-create every possible policy path, so if you look in Registry Editor
# and do not see `WindowsAI`, that does not mean the feature is unavailable or that the article is wrong.[^1_4][^1_1]

# You can create it with PowerShell:

# ```powershell
# New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -Force | Out-Null
# New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" `
#   -Name "DisableAIDataAnalysis" -PropertyType DWord -Value 1 -Force
# ```

# A value of `1` prevents new Recall snapshots from being saved; `0` 
#allows the policy to be disabled/not enforced.[^1_5][^1_6]

# ## Important caveats

# - The policy is primarily for **Recall snapshots**, so it will not necessarily stop every AI-related
# background process or eliminate a process using around 2 GB of RAM.[^1_2][^1_1]
# - Microsoft also exposes a separate `AllowRecallEnablement` policy that controls whether 
#Recall can be enabled at all; it is distinct from `DisableAIDataAnalysis`.[^1_7][^1_8]
# - The equivalent Group Policy setting is **Computer Configuration → Administrative Templates → Windows Components → Windows AI → Turn off saving snapshots for use with Recall**; using Group Policy will create/manage the registry policy for you.[^1_2]
# - If you want to verify the policy took effect, check the effective policy location as well: `HKLM\SOFTWARE\Microsoft\PolicyManager\default\WindowsAI\DisableAIDataAnalysis`.[^1_9]

# So: **not visible by default = expected**; create the key and DWORD only if you want to enforce the Recall-snapshot policy.

# <span style="display:none">[^1_10][^1_11][^1_12][^1_13][^1_14][^1_15]</span>

# <div align="center">⁂</div>

# [^1_1]: https://learn.microsoft.com/fr-ca/windows/client-management/mdm/policy-csp-windowsai

# [^1_2]: https://learn.microsoft.com/fr-ca/windows/client-management/manage-recall

# [^1_3]: https://www.setupfoundry.com/en/documentation/richtlinien-anhang/hilfe-ab4500c6f6f3-disableaidataanalysis

# [^1_4]: https://gpsearch.extrememanual.net/en/computer/WindowsComponents/WindowsAI/DisableAIDataAnalysis

# [^1_5]: https://gpsearch.extrememanual.net/en/reg/hklm/software/policies/microsoft/windows/windowsai/@DisableAIDataAnalysis

# [^1_6]: https://techietory.com/windows-11-ai-features-useful-hype-disable/

# [^1_7]: https://www.flamingo.run/blog/how-to-disable-windows-recall

# [^1_8]: https://howtoharden.com/guides/windows-11/

# [^1_9]: https://www.ninjaone.com/blog/enable-or-disable-recall-snapshots-in-windows-11/

# [^1_10]: https://win11debloat.dev/tweaks/ai/

# [^1_11]: https://aibreaker.org/turn-off-ai-windows-11

# [^1_12]: https://pctweaker.app/fixes/turn-off-windows-11-ai-features/

# [^1_13]: https://github.com/toshithh/Disable-WindowsAI

# [^1_14]: https://gist.github.com/hed0rah/3f12cfd9e8e397b83770ad1b9631be75

# [^1_15]: https://www.ninjaone.com/fr/blog/comment-activer-ou-desactiver-les-instantanes-recall-dans-windows-11/
