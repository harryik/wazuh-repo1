#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Scan')]
param([Parameter(Mandatory, ParameterSetName='Install')][switch]$Install)
$ErrorActionPreference = 'Stop'
$source = 'MSP-WindowsUpdate'
$directory = Join-Path $env:ProgramData 'WazuhWindowsUpdate'
$scriptPath = Join-Path $directory 'WindowsUpdateInventory.ps1'
$taskName = 'Wazuh Windows Update Inventory'

if ($Install) {
    $directoryItem = New-Item -ItemType Directory -Force -Path $directory
    if ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The installation directory must not be a reparse point.'
    }
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $directory -AclObject $security

    if (Test-Path -LiteralPath $scriptPath) {
        $item = Get-Item -LiteralPath $scriptPath -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'The installed script must be a regular file.'
        }
    }
    if ($PSCommandPath -ne $scriptPath) {
        Copy-Item -LiteralPath $PSCommandPath -Destination $scriptPath -Force
        Unblock-File -LiteralPath $scriptPath
    }

    if (-not [Diagnostics.EventLog]::SourceExists($source)) {
        [Diagnostics.EventLog]::CreateEventSource($source, $source)
    }
    if ([Diagnostics.EventLog]::LogNameFromSourceName($source, '.') -ne $source) {
        throw 'The event source is already registered for another log.'
    }
    $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') -Argument (
        '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}"' -f $scriptPath)
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:30'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 20) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $task = @{
        TaskName = $taskName
        Action = $action
        Trigger = $trigger
        Settings = $settings
        User = 'SYSTEM'
        RunLevel = 'Highest'
        Description = 'Searches Windows Update and reports status to Wazuh.'
        Force = $true
    }
    Register-ScheduledTask @task | Out-Null
    Get-ScheduledTask -TaskName $taskName | Select-Object TaskName, State
    return
}

$report = [ordered]@{
    schema = 1
    checked_at = $null
    result = 'error'
    pending_count = $null
    restart_required = $null
    listed_updates = @()
    details_truncated = $false
    error_code = $null
}
try {
    $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $report.restart_required = [bool]$systemInfo.RebootRequired
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Wazuh Windows Update Inventory'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $true
    $result = $searcher.Search('IsInstalled=0 and IsHidden=0')
    if ([int]$result.ResultCode -ne 2) {
        throw "Windows Update search did not complete successfully. Result code: $($result.ResultCode)"
    }
    $report.pending_count = [int]$result.Updates.Count
    for ($i = 0; $i -lt [Math]::Min(20, $report.pending_count); $i++) {
        $update = $result.Updates.Item($i)
        $kb = @($update.KBArticleIDs | ForEach-Object { 'KB' + $_ })
        $title = [string]$update.Title
        if ($title.Length -gt 140) {
            $title = $title.Substring(0, 140)
        }
        $report.listed_updates += @{
            kb = $kb
            title = $title
            type = [string]$update.Type
        }
        if (($report | ConvertTo-Json -Compress -Depth 6).Length -gt 2500) {
            $report.listed_updates = @($report.listed_updates | Select-Object -First $i)
            break
        }
    }
    $report.details_truncated = $report.listed_updates.Count -lt $report.pending_count
    $report.result = 'ok'
} catch {
    $report.pending_count = $null
    $report.listed_updates = @()
    $report.details_truncated = $false
    $report.error_code = ('0x{0:X8}' -f $_.Exception.HResult)
} finally {
    $report.checked_at = [DateTime]::UtcNow.ToString('o')
    [Diagnostics.EventLog]::WriteEntry($source, ($report | ConvertTo-Json -Compress -Depth 6),
        [Diagnostics.EventLogEntryType]::Information, 20900)
}
