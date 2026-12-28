#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = New-Item -Path $root -ItemType Directory
$cert = $null
try {
    $cert = New-SelfSignedCertificate -Subject 'CN=MSP-package-test' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage DigitalSignature
    [IO.File]::WriteAllBytes("$root\publisher.cer", $cert.RawData)
    $runner = "$root\Update-SysmonProfile.ps1"
    Copy-Item "$PSScriptRoot\..\scripts\Update-SysmonProfile.ps1" $runner
    foreach ($role in 'workstation','server') {
        $path = "$root\msp-$role.txt"
        [IO.File]::WriteAllText("$root\role.txt", $role)
        [IO.File]::WriteAllText("$root\source.txt", $path)
        & "$PSScriptRoot\..\scripts\New-SysmonPackage.ps1" -Role $role -Version 2 -Certificate $cert -OutputDirectory $root
        if ((& $runner -VerifyOnly) -ne 2) { throw 'valid package rejected' }
        $packet = [IO.File]::ReadAllText($path)
        [IO.File]::WriteAllText($path, $packet.Replace('|2|','|3|'))
        try { & $runner -VerifyOnly; throw 'tamper accepted' } catch { if ($_.Exception.Message -ne 'Invalid signature') { throw } }
        [IO.File]::WriteAllText($path, $packet)
        Copy-Item $path "$root\current.txt"
        if ($null -ne (& $runner -VerifyOnly)) { throw 'not idempotent' }
        & "$PSScriptRoot\..\scripts\New-SysmonPackage.ps1" -Role $role -Version 1 -Certificate $cert -OutputDirectory $root
        try { & $runner -VerifyOnly; throw 'downgrade accepted' } catch { if ($_.Exception.Message -ne 'Stale or reused version') { throw } }
        Remove-Item "$root\current.txt"
        [IO.File]::WriteAllText("$root\role.txt", $(if ($role -eq 'server') { 'workstation' } else { 'server' }))
        try { & $runner -VerifyOnly; throw 'wrong role accepted' } catch { if ($_.Exception.Message -ne 'Invalid package or role') { throw } }
    }
} finally {
    if ($cert) { Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey }
    Remove-Item -LiteralPath $root -Recurse -Force
}
