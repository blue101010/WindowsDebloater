<#
.SYNOPSIS
    Checks and analyses the PowerShell PSReadLine command history of the current (default) user.

.DESCRIPTION
    Read-only check of:
        %APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt

    PSReadLine writes every interactive command to this plain-text file. It is not
    encrypted, survives reboots and is a common place for attackers (and auditors) to
    find credentials, tokens, and traces of suspicious activity.

    The script:
      1. Shows the PSReadLine history settings (HistorySavePath, HistorySaveStyle,
         MaximumHistoryCount) when PSReadLine is available.
      2. Lists every *_history.txt file in the PSReadLine folder (ConsoleHost,
         Visual Studio Code Host, ...) with size, line count and last write time.
      3. Scans each file for:
           - possible secrets (passwords, API keys, tokens, connection strings,
             ConvertTo-SecureString -AsPlainText, credentials in URLs, ...)
           - suspicious commands (download cradles, encoded commands, execution
             policy bypass, Defender tampering, account creation, log clearing,
             LSASS dumping, ...)
         Matches are printed with their line number; secret values are masked.

    Use -AllUsers (elevated) to analyse the history of every local profile under
    C:\Users instead of only the current user.

    This script does not modify the system or the history files.

.PARAMETER AllUsers
    Analyse the PSReadLine history of every profile under the system profile folder.
    Requires an elevated session to read other users' profiles.

.PARAMETER Path
    Analyse a specific history file instead of the default location.

.PARAMETER MaxMatchesPerRule
    Maximum number of matching lines printed per rule and file. Default: 10.

.EXAMPLE
    .\0496_Check_powershell_console_history.ps1

.EXAMPLE
    .\0496_Check_powershell_console_history.ps1 -AllUsers

.NOTES
    Clearing the history (after review): Remove-Item (Get-PSReadLineOption).HistorySavePath
    Disable saving   : Set-PSReadLineOption -HistorySaveStyle SaveNothing (add to $PROFILE)
    Reference        : https://learn.microsoft.com/powershell/module/psreadline/about/about_psreadline
#>

[CmdletBinding(DefaultParameterSetName = 'CurrentUser')]
param(
    [Parameter(ParameterSetName = 'AllUsers')]
    [switch]$AllUsers,

    [Parameter(ParameterSetName = 'Path', Mandatory = $true)]
    [string]$Path,

    [ValidateRange(1, 1000)]
    [int]$MaxMatchesPerRule = 10
)

$scriptName = '0496_Check_powershell_console_history'
$relativeFolder = 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'

# Name, regex, and whether the match is a secret that must be masked in the output.
$rules = @(
    @{ Category = 'Secret'; Name = 'Password assignment/argument'; Mask = $true
       Pattern = '(?i)(pass(word)?|pwd|passwd)\s*[=:]\s*\S+|-(Password|Pass|Pwd)\s+\S+|/p(assword)?:\S+' }
    @{ Category = 'Secret'; Name = 'ConvertTo-SecureString -AsPlainText'; Mask = $true
       Pattern = '(?i)ConvertTo-SecureString\b.*-AsPlainText' }
    @{ Category = 'Secret'; Name = 'API key / token / secret'; Mask = $true
       Pattern = '(?i)(api[_-]?key|apikey|access[_-]?key|secret|token|bearer|client[_-]?secret)\s*[=:]\s*\S+|Authorization["'']?\s*[=:]\s*["'']?(Bearer|Basic)\s+\S+|-Token\s+\S+' }
    @{ Category = 'Secret'; Name = 'Well-known token format'; Mask = $true
       Pattern = '\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9]{20,})' }
    @{ Category = 'Secret'; Name = 'Connection string / credentials in URL'; Mask = $true
       Pattern = '(?i)(Password|Pwd)=[^;\s]+;|[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@' }
    @{ Category = 'Secret'; Name = 'net use / net user / cmdkey with credentials'; Mask = $true
       Pattern = '(?i)\bnet\s+use\b.*\s/user:\S+\s+\S+|\bnet\s+user\s+\S+\s+[^/\s]\S*|\bcmdkey\b.*/pass:\S+' }

    @{ Category = 'Suspicious'; Name = 'Download cradle'; Mask = $false
       Pattern = '(?i)(Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Start-BitsTransfer|certutil.*-urlcache|bitsadmin\s+/transfer)' }
    @{ Category = 'Suspicious'; Name = 'Dynamic execution (IEX)'; Mask = $false
       Pattern = '(?i)(Invoke-Expression|\biex\b|\|\s*iex|\[ScriptBlock\]::Create)' }
    @{ Category = 'Suspicious'; Name = 'Encoded / hidden PowerShell'; Mask = $false
       Pattern = '(?i)\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden|FromBase64String' }
    @{ Category = 'Suspicious'; Name = 'Execution policy bypass'; Mask = $false
       Pattern = '(?i)-ExecutionPolicy\s+(Bypass|Unrestricted)|-ep\s+bypass|Set-ExecutionPolicy\s+(Bypass|Unrestricted)' }
    @{ Category = 'Suspicious'; Name = 'Defender tampering'; Mask = $false
       Pattern = '(?i)(Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion)' }
    @{ Category = 'Suspicious'; Name = 'Account / group changes'; Mask = $false
       Pattern = '(?i)(\bnet\s+(user|localgroup)\b.*\s/add|New-LocalUser|Add-LocalGroupMember)' }
    @{ Category = 'Suspicious'; Name = 'Log / history clearing'; Mask = $false
       Pattern = '(?i)(wevtutil\s+(cl|clear-log)|Clear-EventLog|Remove-EventLog|Clear-History|HistorySaveStyle\s+SaveNothing|ConsoleHost_history)' }
    # Kept generic on purpose: literal tool signatures make AMSI block this script.
    @{ Category = 'Suspicious'; Name = 'LSASS access / memory dump'; Mask = $false
       Pattern = '(?i)(\blsass\b|MiniDump)' }
)

function Get-MaskedLine {
    param([string]$Line)
    foreach ($secretRule in ($rules | Where-Object { $_.Mask })) {
        $Line = [regex]::Replace($Line, $secretRule.Pattern, {
                param($m)
                $value = $m.Value
                if ($value.Length -le 6) { return '******' }
                return $value.Substring(0, [math]::Min(6, [math]::Floor($value.Length / 3))) + '******'
            })
    }
    return $Line
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return '{0:N2} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N1} KB' -f ($Bytes / 1KB) }
    return "$Bytes bytes"
}

# Returns the number of matches found in the file.
function Invoke-HistoryAnalysis {
    param([System.IO.FileInfo]$File)

    Write-Host ''
    Write-Host "[$scriptName] File: $($File.FullName)"

    try {
        $lines = @(Get-Content -LiteralPath $File.FullName -ErrorAction Stop)
    }
    catch {
        Write-Host "[$scriptName] [Status] Unable to read file: $($_.Exception.Message)" -ForegroundColor Yellow
        return 0
    }

    $nonEmpty = @($lines | Where-Object { $_.Trim() -ne '' })
    $unique = @($nonEmpty | Sort-Object -Unique)
    $ageDays = [math]::Round(((Get-Date) - $File.LastWriteTime).TotalDays, 1)

    Write-Host "[$scriptName] [Status] Size        : $(Format-Size $File.Length)"
    Write-Host "[$scriptName] [Status] Lines       : $($lines.Count) ($($nonEmpty.Count) non-empty, $($unique.Count) unique)"
    Write-Host "[$scriptName] [Status] Created     : $($File.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Host "[$scriptName] [Status] Last write  : $($File.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) ($ageDays day(s) ago)"

    if ($nonEmpty.Count -gt 0) {
        $top = $nonEmpty |
            ForEach-Object { ($_.Trim() -split '\s+', 2)[0] } |
            Group-Object -NoElement |
            Sort-Object -Property Count -Descending |
            Select-Object -First 5
        Write-Host "[$scriptName] [Status] Top commands: $(($top | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', ')"
    }

    $flaggedLines = @{}
    foreach ($rule in $rules) {
        $hits = @()
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match $rule.Pattern) {
                $hits += [pscustomobject]@{ LineNumber = $i + 1; Text = $lines[$i] }
                $flaggedLines[$i + 1] = $true
            }
        }
        if ($hits.Count -eq 0) { continue }

        $color = if ($rule.Category -eq 'Secret') { 'Red' } else { 'Yellow' }
        Write-Host "[$scriptName] [$($rule.Category)] $($rule.Name): $($hits.Count) line(s)" -ForegroundColor $color
        foreach ($hit in ($hits | Select-Object -First $MaxMatchesPerRule)) {
            $text = Get-MaskedLine -Line $hit.Text.Trim()
            if ($text.Length -gt 200) { $text = $text.Substring(0, 200) + ' ...' }
            Write-Host ("    line {0,5}: {1}" -f $hit.LineNumber, $text)
        }
        if ($hits.Count -gt $MaxMatchesPerRule) {
            Write-Host "    ... $($hits.Count - $MaxMatchesPerRule) more line(s) not shown (-MaxMatchesPerRule)"
        }
    }

    $total = $flaggedLines.Count
    if ($total -eq 0) {
        Write-Host "[$scriptName] [Result] No secrets or suspicious commands detected." -ForegroundColor Green
    }
    else {
        Write-Host "[$scriptName] [Result] $total matching line(s); review the history and remove sensitive entries." -ForegroundColor Red
    }
    return $total
}

# PSReadLine settings for the current session/user.
$psrl = $null
if (Get-Command -Name Get-PSReadLineOption -ErrorAction SilentlyContinue) {
    $psrl = Get-PSReadLineOption
}
elseif (Get-Module -ListAvailable -Name PSReadLine) {
    Import-Module PSReadLine -ErrorAction SilentlyContinue
    if (Get-Command -Name Get-PSReadLineOption -ErrorAction SilentlyContinue) { $psrl = Get-PSReadLineOption }
}

Write-Host "[$scriptName] PowerShell console history check"
Write-Host "[$scriptName] [Status] User            : $env:USERDOMAIN\$env:USERNAME"
if ($psrl) {
    Write-Host "[$scriptName] [Status] HistorySavePath : $($psrl.HistorySavePath)"
    Write-Host "[$scriptName] [Status] HistorySaveStyle: $($psrl.HistorySaveStyle)"
    Write-Host "[$scriptName] [Status] MaxHistoryCount : $($psrl.MaximumHistoryCount)"
    if ($psrl.HistorySaveStyle -ne 'SaveNothing') {
        Write-Host "[$scriptName] [Status] Commands typed in this host are saved to disk in plain text."
    }
}
else {
    Write-Host "[$scriptName] [Status] PSReadLine is not available in this host; using default history path."
}

# Build the list of history files to analyse.
$files = @()
switch ($PSCmdlet.ParameterSetName) {
    'Path' {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            Write-Host "[$scriptName] [Result] History file not found: $Path" -ForegroundColor Yellow
            return
        }
        $files = @(Get-Item -LiteralPath $Path)
    }
    'AllUsers' {
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            Write-Host "[$scriptName] [Status] Not elevated: other users' profiles may be unreadable." -ForegroundColor Yellow
        }
        $profilesRoot = Split-Path -Parent $env:USERPROFILE
        foreach ($userProfile in Get-ChildItem -LiteralPath $profilesRoot -Directory -Force -ErrorAction SilentlyContinue) {
            $folder = Join-Path $userProfile.FullName $relativeFolder
            $files += @(Get-ChildItem -LiteralPath $folder -Filter '*_history.txt' -File -Force -ErrorAction SilentlyContinue)
        }
    }
    default {
        $folders = @(Join-Path $env:USERPROFILE $relativeFolder)
        if ($psrl -and $psrl.HistorySavePath) { $folders += Split-Path -Parent $psrl.HistorySavePath }
        foreach ($folder in ($folders | Sort-Object -Unique)) {
            $files += @(Get-ChildItem -LiteralPath $folder -Filter '*_history.txt' -File -Force -ErrorAction SilentlyContinue)
        }
    }
}
$files = @($files | Sort-Object -Property FullName -Unique)

if ($files.Count -eq 0) {
    Write-Host "[$scriptName] [Result] No PSReadLine history file found (expected: %USERPROFILE%\$relativeFolder\ConsoleHost_history.txt)." -ForegroundColor Green
    return
}

Write-Host "[$scriptName] [Status] $($files.Count) history file(s) found."

$grandTotal = 0
foreach ($file in $files) {
    $grandTotal += Invoke-HistoryAnalysis -File $file
}

Write-Host ''
if ($grandTotal -eq 0) {
    Write-Host "[$scriptName] [Result] Summary: $($files.Count) file(s) analysed, nothing to review." -ForegroundColor Green
}
else {
    Write-Host "[$scriptName] [Result] Summary: $($files.Count) file(s) analysed, $grandTotal matching line(s) to review." -ForegroundColor Red
    Write-Host "[$scriptName] [Result] Rotate any exposed secret, then clean the history file (see .NOTES)."
}
