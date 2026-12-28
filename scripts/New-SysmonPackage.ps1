#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('workstation','server')][string]$Role,
    [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$Version,
    [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$Role = $Role.ToLowerInvariant()
$source = Join-Path $PSScriptRoot "..\base\sysmon\sysmonconfig-$Role.xml"
$bytes = [IO.File]::ReadAllBytes($source)
if ($bytes.Length -gt 131072 -or ([xml](Get-Content -LiteralPath $source -Raw -Encoding UTF8)).DocumentElement.Name -cne 'Sysmon') {
    throw 'Invalid Sysmon XML or profile over 128 KiB.'
}
$key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
if (!$key -or $key.KeySize -lt 2048) { throw 'RSA signing key required (2048 bits minimum).' }
try {
    $payload = "MSP1|$Role|$Version|" + [Convert]::ToBase64String($bytes)
    $signature = $key.SignData([Text.Encoding]::ASCII.GetBytes($payload), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $packet = $payload + '|' + [Convert]::ToBase64String($signature)
    $target = Join-Path (Resolve-Path -LiteralPath $OutputDirectory).Path "msp-$Role.txt"
    [IO.File]::WriteAllText($target, ($packet -replace '(.{120})', ('$1' + [Environment]::NewLine)) + [Environment]::NewLine, [Text.Encoding]::ASCII)
    Get-FileHash -LiteralPath $target
} finally { $key.Dispose() }
