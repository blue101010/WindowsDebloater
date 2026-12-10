
<#
.SYNOPSIS
    Displays the certificate chain and identifies CA certificates with 256-bit ECDSA keys.

.DESCRIPTION
    Connects to the host and port of an HTTPS URL and displays certificate key details.
    The URL path is not requested. The TLS connection accepts the remote certificate;
    this script does not verify that the certificate is trusted.

.PARAMETER Url
    An absolute HTTPS URL. The default HTTPS port is used when no port is specified.

.EXAMPLE
    .\0498_detect_remote_cert_ecdsa_p256.ps1 https://example.com

.EXAMPLE
    .\0498_detect_remote_cert_ecdsa_p256.ps1 -Url https://example.com:8443/path

.NOTES
    https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [AllowEmptyString()]
    [string]$Url
)

if ([string]::IsNullOrWhiteSpace($Url)) {
    [Console]::Error.WriteLine("An HTTPS URL is required.")
    [Console]::Error.WriteLine("Usage: .\0498_detect_remote_cert_ecdsa_p256.ps1 <https-url>")
    [Console]::Error.WriteLine("For help: Get-Help .\0498_detect_remote_cert_ecdsa_p256.ps1 -Full")
    exit 1
}

$uri = $null
if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -ne 'https' -or [string]::IsNullOrEmpty($uri.Host)) {
    [Console]::Error.WriteLine("Provide a valid absolute HTTPS URL, such as https://example.com.")
    exit 1
}

$hostName = $uri.DnsSafeHost
$tcp = New-Object System.Net.Sockets.TcpClient($hostName, $uri.Port)
$ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { $true })
$ssl.AuthenticateAsClient($hostName)

$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$chain.Build($cert) | Out-Null

foreach ($el in $chain.ChainElements) {
    $c = $el.Certificate
    $bc = $c.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.19" }
    $isCA = [bool]($bc -and $bc.CertificateAuthority)

    $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c)
    $rsa   = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c)

    if ($ecdsa) {
        $curve = $ecdsa.ExportParameters($false).Curve.Oid.FriendlyName
        $keyInfo = "ECDSA $($ecdsa.KeySize) ($curve)"
    } elseif ($rsa) {
        $keyInfo = "RSA $($rsa.KeySize)"
    } else {
        $keyInfo = $c.PublicKey.Oid.FriendlyName
    }

    [PSCustomObject]@{
        IsCA       = $isCA
        P256_CA    = ($isCA -and $ecdsa -and $ecdsa.KeySize -eq 256)
        Key        = $keyInfo
        Subject    = $c.Subject
    }
}

$ssl.Dispose()
$tcp.Dispose()