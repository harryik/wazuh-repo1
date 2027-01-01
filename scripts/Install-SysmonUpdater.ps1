#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('workstation','server')][string]$Role,
    [Parameter(Mandatory)][string]$PublisherCertificate,
    [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$InitialVersion,
    [string]$SharedDirectory = 'C:\Program Files (x86)\ossec-agent\shared',
    [switch]$UseRemoteSignedForTask
)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$Role = $Role.ToLowerInvariant()
$root = Join-Path $env:ProgramFiles 'MSP-Sysmon'
$task = 'MSP-Sysmon-Profile'
if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) {
    throw 'Existing installation. Preserve the version state and inspect the task.'
}
$source = (Resolve-Path -LiteralPath (Join-Path $SharedDirectory "msp-$Role.txt")).Path
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path -LiteralPath $PublisherCertificate).Path)
if ($cert.HasPrivateKey) { throw 'Only the public CER belongs on the endpoint.' }
$null = New-Item -ItemType Directory -Path $root
& "$env:SystemRoot\System32\icacls.exe" $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to protect updater directory' }
[IO.File]::WriteAllBytes("$root\publisher.cer", $cert.RawData)
[IO.File]::WriteAllText("$root\role.txt", $Role)
[IO.File]::WriteAllText("$root\source.txt", $source)
$script = "$root\Update-SysmonProfile.ps1"
Copy-Item -LiteralPath "$PSScriptRoot\Update-SysmonProfile.ps1" -Destination $script
if ((& $script -VerifyOnly) -ne $InitialVersion) { throw 'Unexpected first version' }
if (![Diagnostics.EventLog]::SourceExists('MSP-Sysmon')) {
    New-EventLog -LogName Application -Source MSP-Sysmon
}
& $script -Initialize
$powerShellOptions = '-NoProfile -NonInteractive'
if ($UseRemoteSignedForTask) { $powerShellOptions += ' -ExecutionPolicy RemoteSigned' }
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('{0} -File "{1}"' -f $powerShellOptions, $script)
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 30)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $task -User 'SYSTEM' -Action $action -Trigger $trigger -Settings $settings -Description 'Apply only locally pinned, signed Sysmon XML delivered by Wazuh.'
