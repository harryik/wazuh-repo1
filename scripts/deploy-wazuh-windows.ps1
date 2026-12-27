#Requires -Version 5.1
<#
.SYNOPSIS
Instaluje podpisany MSI agenta Wazuh 5.0.0 i opcjonalnie podpisanego Sysmona.
.DESCRIPTION
Pobierz pakiety zgodnie z docs/02-wdrozenie-pierwszego-klienta.md i uruchom skrypt z katalogu repozytorium.
ManagerHost ma odpowiadać adresowi zapisanemu w tokenie. MSI używa adresu z tokena.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,47}$')]
    [string]$ClientId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$')]
    [string]$ManagerHost,

    [Parameter(Mandatory)]
    [securestring]$EnrollmentToken,

    [ValidateSet('Workstation', 'Server', 'DomainController')]
    [string]$DeviceRole = 'Workstation',

    [switch]$InstallSysmon
)

$ErrorActionPreference = 'Stop'

try {
    if ($InstallSysmon -and $DeviceRole -ne 'Workstation') {
        throw 'Profil instalatora Sysmon jest przeznaczony dla stacji roboczych.'
    }
    $profileGroup = @{
        Workstation = 'windows-workstation'
        Server = 'windows-server'
        DomainController = 'windows-domain-controller'
    }[$DeviceRole]
    $agentGroups = "windows-base,client-$ClientId,$profileGroup"

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Uruchom Windows PowerShell jako administrator.'
    }
    if (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue) {
        throw 'Agent Wazuh jest juz zainstalowany. Sprawdz jego stan i grupy w Dashboardzie.'
    }
    if (-not (Test-NetConnection -ComputerName $ManagerHost -Port 1517 -InformationLevel Quiet)) {
        throw "Brak polaczenia z ${ManagerHost}:1517/TCP. Sprawdz DNS, VPN i zapore."
    }

    $msi = (Resolve-Path -LiteralPath '.\wazuh-agent-5.0.0.msi').Path
    $signature = Get-AuthenticodeSignature -LiteralPath $msi
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)(CN|O)=[^,]*\bWazuh\b') {
        throw 'Brak waznego podpisu Wazuh na pliku MSI. Pobierz pakiet jeszcze raz z oficjalnej strony.'
    }

    if ($InstallSysmon) {
        if (Get-Service -Name Sysmon, Sysmon64, Sysmon64a -ErrorAction SilentlyContinue) {
            Write-Information '[WSKAZÓWKA] Sysmon jest już zainstalowany. Zachowano jego konfigurację.' -InformationAction Continue
            $InstallSysmon = $false
        } else {
            $sysmon = (Resolve-Path -LiteralPath '.\Sysmon64.exe').Path
            $sysmonConfig = (Resolve-Path -LiteralPath "$PSScriptRoot\..\base\sysmon\sysmonconfig-workstation.xml").Path
            $signature = Get-AuthenticodeSignature -LiteralPath $sysmon
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)(CN|O)=Microsoft Corporation(,|$)') {
                throw 'Brak waznego podpisu Microsoft na Sysmon64.exe.'
            }
        }
    }

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install Wazuh agent in $agentGroups")) {
        return
    }

    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($EnrollmentToken)
    try {
        $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        if ($token -notmatch '\A[A-Za-z0-9._+/=-]+\z') {
            throw 'Token powinien byc pojedynczym ciagiem znakow bez spacji i cudzyslowow.'
        }
        $msiArgs = '/i "{0}" /qn /norestart WAZUH_AGENT_GROUP="{1}" WAZUH_ENROLLMENT_TOKEN="{2}"' -f $msi, $agentGroups, $token
        $install = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        $token = $null
        $msiArgs = $null
    }

    if ($install.ExitCode -eq 3010) {
        throw 'MSI wymaga restartu (3010). Po restarcie uruchom Start-Service WazuhSvc i sprawdz Dashboard.'
    }
    if ($install.ExitCode -ne 0) {
        throw "MSI zakonczyl prace z kodem $($install.ExitCode)."
    }
    Start-Service -Name WazuhSvc
    (Get-Service -Name WazuhSvc).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Write-Information '[OK] Usługa WazuhSvc działa. Status rejestracji sprawdź w Agents management > Summary.' -InformationAction Continue

    if ($InstallSysmon -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Install Sysmon and accept its license')) {
        $result = Start-Process -FilePath $sysmon -ArgumentList "-accepteula -i `"$sysmonConfig`"" -Wait -PassThru
        if ($result.ExitCode -ne 0 -or (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue).Status -ne 'Running') {
            throw "Wazuh dziala. Sysmon nie wystartowal (kod $($result.ExitCode))."
        }
        Restart-Service -Name WazuhSvc
        Write-Information '[OK] Usługa Sysmon64 działa. Uruchomiono ponownie agenta Wazuh.' -InformationAction Continue
    }
} catch {
    # Nie wypisuj pełnych obiektów wyjątków ani argumentów instalatora.
    Write-Error "[BŁĄD] $($_.Exception.Message)" -ErrorAction Continue
    Write-Information '[WSKAZÓWKA] Sprawdź docs/05-testy-i-troubleshooting.md. Użyj świeżego, jednorazowego tokena na pilota.' -InformationAction Continue
    exit 1
}
