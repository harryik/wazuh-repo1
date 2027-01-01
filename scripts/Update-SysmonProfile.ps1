#Requires -Version 5.1
[CmdletBinding()]
param([switch]$VerifyOnly, [switch]$Initialize)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Read-SignedProfile([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 200000) { throw 'Oversized package' }
    $packet = [IO.File]::ReadAllText($Path) -replace '[\r\n]', ''
    $parts = $packet.Split('|')
    if ($parts.Length -ne 5 -or $parts[0] -cne 'MSP1' -or $parts[1] -cne $role -or
        $parts[2] -notmatch '^[1-9][0-9]{0,9}$') { throw 'Invalid package or role' }
    $data = [Text.Encoding]::ASCII.GetBytes(($parts[0..3] -join '|'))
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
    try {
        if ($key.KeySize -lt 2048 -or !$key.VerifyData($data, [Convert]::FromBase64String($parts[4]), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
            throw 'Invalid signature'
        }
    } finally { $key.Dispose() }
    $raw = [Convert]::FromBase64String($parts[3])
    $doc = [Xml.XmlDocument]::new()
    $doc.XmlResolver = $null
    $stream = [IO.MemoryStream]::new($raw)
    $reader = [Xml.XmlReader]::Create($stream, [Xml.XmlReaderSettings]::new())
    try { $doc.Load($reader) } finally { $reader.Dispose(); $stream.Dispose() }
    if ($doc.DocumentElement.Name -cne 'Sysmon' -or !$doc.SelectSingleNode('/Sysmon/EventFiltering/RuleGroup')) {
        throw 'Invalid profile'
    }
    [pscustomobject]@{Version=[int]$parts[2]; Bytes=$raw; Packet=$packet}
}

function Set-LocalProfile($Profile) {
    $xmlPath = Join-Path $PSScriptRoot 'candidate.xml'
    [IO.File]::WriteAllBytes($xmlPath, $Profile.Bytes)
    # Sysmon can write informational messages to stderr even when it succeeds.
    $process = Start-Process -FilePath $exe -ArgumentList ('-c "{0}"' -f $xmlPath) -NoNewWindow -Wait -PassThru
    if ($process.ExitCode -ne 0 -or (Get-Service Sysmon64).Status -ne 'Running') {
        throw 'Sysmon rejected profile or service unavailable'
    }
}

$role = [IO.File]::ReadAllText("$PSScriptRoot\role.txt").Trim()
if ($role -cnotin @('server','workstation')) { throw 'Invalid local role' }
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new("$PSScriptRoot\publisher.cer")
$current = "$PSScriptRoot\current.txt"
$incoming = [IO.File]::ReadAllText("$PSScriptRoot\source.txt").Trim()
try {
    $next = Read-SignedProfile $incoming
    $old = $null
    if (Test-Path -LiteralPath $current) {
        $old = Read-SignedProfile $current
        if ($next.Packet -ceq $old.Packet) { return }
        if ($next.Version -le $old.Version) { throw 'Stale or reused version' }
    }
    if ($VerifyOnly) { return $next.Version }
    if (!$old -and !$Initialize) { throw 'Missing local version state. Reconcile manually.' }
    $exe = "$env:SystemRoot\Sysmon64.exe"
    $sig = Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|,\s*)(CN|O)=Microsoft Corporation(,|$)') {
        throw 'Untrusted Sysmon binary'
    }
    if ((Get-Date) -lt $cert.NotBefore -or (Get-Date) -gt $cert.NotAfter) { throw 'Publisher certificate expired or not valid yet' }
    $stage = "$PSScriptRoot\pending.txt"
    [IO.File]::WriteAllText($stage, $next.Packet)
    try {
        Set-LocalProfile $next
        if ($old) {
            [IO.File]::Replace($stage, $current, "$PSScriptRoot\previous.txt")
        } else { [IO.File]::Move($stage, $current) }
    } catch {
        if ($old) {
            try { Set-LocalProfile $old } catch { throw 'Update and rollback failed. Inspect Sysmon locally.' }
            throw 'Update failed. Previous signed profile reapplied.'
        }
        throw 'Initial update failed. Check baseline manually.'
    }
    Write-EventLog -LogName Application -Source MSP-Sysmon -EventId 9100 -EntryType Information -Message "Applied $role version $($next.Version)"
} catch {
    if (!$VerifyOnly) {
        Write-EventLog -LogName Application -Source MSP-Sysmon -EventId 9101 -EntryType Error -Message "Profile $role update failed. $($_.Exception.Message)"
    }
    throw
}
