$scriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\default\0498_detect_remote_cert_ecdsa_p256.ps1')).Path
$powerShell = (Get-Process -Id $PID).Path

function Assert-Test {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Test ($parseErrors.Count -eq 0) 'Script contains syntax errors.'

$output = & $powerShell -NoProfile -NonInteractive -File $scriptPath 2>&1
$outputText = ($output | ForEach-Object { $_.ToString() }) -join "`n"
Assert-Test ($LASTEXITCODE -ne 0) 'A missing URL must fail.'
Assert-Test ($outputText -match 'Usage:.*https-url') 'A missing URL must show usage.'
Assert-Test ($outputText -notmatch 'CategoryInfo|FullyQualifiedErrorId|At line:') 'A missing URL must not show a PowerShell error record.'

foreach ($invalidUrl in @('example.com', 'http://example.com', 'https://')) {
    $output = & $powerShell -NoProfile -NonInteractive -File $scriptPath $invalidUrl 2>&1
    $outputText = ($output | ForEach-Object { $_.ToString() }) -join "`n"
    Assert-Test ($LASTEXITCODE -ne 0) "Invalid URL must fail: $invalidUrl"
    Assert-Test ($outputText -match 'valid\s+absolute\s+HTTPS\s+URL') "Invalid URL must explain the requirement: $invalidUrl"
    Assert-Test ($outputText -notmatch 'CategoryInfo|FullyQualifiedErrorId|At line:') "Invalid URL must not show a PowerShell error record: $invalidUrl"
}

function Assert-ConnectionTarget {
    param([string]$Url, [string]$ExpectedHost, [int]$ExpectedPort)

    function New-Object {
        param($TypeName, $ArgumentList)
        if ($TypeName -ne 'System.Net.Sockets.TcpClient') { throw "Unexpected type: $TypeName" }
        throw "Connection target: $($ArgumentList[0]):$($ArgumentList[1])"
    }

    try {
        & $scriptPath $Url
        throw 'Expected the mocked connection to stop the script.'
    } catch {
        Assert-Test ($_.Exception.Message -eq "Connection target: ${ExpectedHost}:$ExpectedPort") "Incorrect connection target for $Url`: $($_.Exception.Message)"
    }
}

Assert-ConnectionTarget 'https://example.com/path?query=value' 'example.com' 443
Assert-ConnectionTarget 'https://example.org:8443/path' 'example.org' 8443

$help = Get-Help $scriptPath -Full | Out-String
Assert-Test ($help -match '-Url' -and $help -match 'https://example.com') 'Help must document the URL parameter and an example.'
Write-Host '[PASS] URL argument and help'
