# 09. Podpisane aktualizacje konfiguracji Sysmon

Wazuh 5 rozsyła tekstowy pakiet w plikach grupy. Zadanie Windows co 30 minut lokalnie weryfikuje podpis RSA-SHA256 względem przypiętego certyfikatu, rolę i rosnący numer wydania. Uruchamia wyłącznie lokalny Sysmon64 z XML. Zostaw zdalne komendy wyłączone. CCS, GPO i RMM nie są potrzebne. Skrypty i certyfikat instaluje administrator jednorazowo poza katalogiem shared. Mechanizm nie aktualizuje binariów ani własnego kodu.

## 1. Przygotowanie

Wymagany jest Windows PowerShell 5.1 x64, Wazuh Agent i Sysinternals Sysmon64 w C:\Windows\Sysmon64.exe (usługa Sysmon64). Wbudowany Sysmon Windows wymaga osobnego dostosowania. Przed pierwszym zastosowaniem zachowaj poprzedni XML poza katalogiem aktualizatora. Instalacja świadomie zastępuje aktywny profil. Sprawdź podpis Microsoft, obsługę schematu 4.90 i zgodność polityki wykonywania skryptów. Przy AllSigned podpisz też lokalne skrypty zatwierdzonym certyfikatem kodu.

| Rola | Grupa telemetrii | Pakiet |
| --- | --- | --- |
| Workstation | windows-sysmon | msp-workstation.txt |
| Server lub DomainController | windows-sysmon-server | msp-server.txt |

Wrapper deploy-wazuh-windows.ps1 z -InstallSysmon dobiera XML do DeviceRole na nowych instalacjach. Istniejący Sysmon pozostaje bez zmian do uruchomienia instalatora aktualizacji. Dla każdej grupy wgraj odpowiedni base/agent/NAZWA/agent.conf i sprawdź przez verify-agent-conf. Przypisz jedną grupę telemetrii po potwierdzeniu pracy Sysmona. Serwer/DC zachowuje Security 4688, bez ID 1 i 15 w grupie Sysmon. ID 11 ograniczono tam do Startup i zadań, ID 6 zbierają oba profile. Na DC sprawdź osobno obciążenie ID 10. Profil serwera zacznij od testu na serwerze członkowskim.

## 2. Podpisywanie na zaufanym stanowisku

Jeden klucz na klienta. Poniższy przykład tworzy nowy klucz pilota tylko raz. W produkcji zaplanuj odnowienie, kopię i dostęp do klucza zgodnie z polityką firmy. Nie umieszczaj klucza prywatnego na Managerze, w repo ani na agentach. Uruchamiaj z katalogu zatwierdzonego wydania repo.

```powershell
$cert = New-SelfSignedCertificate -Subject 'CN=Pilot Sysmon' -Type Custom -KeyAlgorithm RSA -KeyLength 3072 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2)
$cert.Thumbprint
$out = New-Item -ItemType Directory -Path "$env:TEMP\sysmon-release-1"
Export-Certificate -Cert $cert -FilePath "$out\publisher.cer"
Get-FileHash "$out\publisher.cer"
.\scripts\New-SysmonPackage.ps1 -Role workstation -Version 1 -Certificate $cert -OutputDirectory $out.FullName
.\scripts\New-SysmonPackage.ps1 -Role server -Version 1 -Certificate $cert -OutputDirectory $out.FullName
```

Kolejne wydania podpisuj tym samym kluczem, pobierając go przez Get-Item Cert:\CurrentUser\My\ODCISK. Zwiększaj Version osobno dla każdej roli. Przechowuj historię XML i numerów. Podpis obejmuje rolę, wersję i dokładne bajty XML. Limit XML wynosi 128 KiB. Certyfikat jest lokalnym źródłem zaufania, bez walidacji łańcucha PKI ani list odwołań. Zmiana klucza wymaga ponownego zaufanego wdrożenia CER na stacjach.

## 3. Publikacja przez Manager

Utwórz oddzielne grupy dystrybucyjne, np. sysmon-pilot i sysmon-prod. Przypisz urządzenie do jednej z nich. Nie powielaj nazwy pakietu w innych grupach tego agenta. Prześlij tylko podpisany TXT do prywatnego katalogu administracyjnego na Managerze. Przykład publikacji dla stacji w grupie pilota:

```bash
set -eu
group=/etc/wazuh-manager/shared/sysmon-pilot
file=msp-workstation.txt
sudo install -o wazuh-manager -g wazuh-manager -m 0640 "$file" "$group/.$file.tmp"
sudo mv -f "$group/.$file.tmp" "$group/$file"
```

Dla serwera podstaw msp-server.txt. Po synchronizacji sprawdź obecność pliku w katalogu shared agenta. Nigdy nie publikuj skryptów aktualizatora w grupie. Zmiany listy ID wymagają osobnej aktualizacji odpowiedniego agent.conf.

## 4. Jednorazowe uruchomienie na stacji

Dostarcz skrypty z zaufanego wydania i publiczny CER niezależnie od grupy Wazuha. Porównaj SHA256 certyfikatu z wartością otrzymaną z zaufanego źródła. W podniesionym Windows PowerShell:

```powershell
Get-FileHash C:\Install\publisher.cer
Get-Item 'C:\Program Files (x86)\ossec-agent\shared\msp-workstation.txt'
.\scripts\Install-SysmonUpdater.ps1 -Role workstation -PublisherCertificate C:\Install\publisher.cer -InitialVersion 1
Get-ScheduledTaskInfo -TaskName MSP-Sysmon-Profile
Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='MSP-Sysmon'} -MaxEvents 5
```

Dla serwera/DC użyj -Role server. Przy innej lokalizacji plików użyj -SharedDirectory. Instalator sprawdza dokładny numer pierwszego wydania, stosuje XML i rejestruje zadanie SYSTEM. Pliki w Program Files\MSP-Sysmon są przeznaczone dla SYSTEM i administratorów. Nie uruchamiaj instalatora ponownie przy zwykłej zmianie profilu.

Na stacji pilota z domyślną polityką `Restricted` dodaj `-UseRemoteSignedForTask` do polecenia instalacji, jeśli zasady wdrożenia dopuszczają lokalne skrypty. Opcja ustawia `RemoteSigned` tylko dla procesu PowerShell uruchamianego przez zadanie. Instalator uruchom w sesji, której polityka pozwala wykonać oba skrypty. Na stacjach wymagających `AllSigned` pomiń tę opcję i użyj skryptów podpisanych zaufanym certyfikatem kodu. Polityka grupowa ma pierwszeństwo. W każdym wariancie instalator wymaga `publisher.cer` do weryfikacji podpisanych profili XML.

Aby zaktualizować istniejącą instalację, wstrzymaj zadanie i poczekaj na zakończenie bieżącego przebiegu. Podmień `Update-SysmonProfile.ps1` w katalogu instalacji na plik z zaufanego wydania. Jeśli dla tej stacji dopuszczono `RemoteSigned`, w akcji zadania dodaj `-ExecutionPolicy RemoteSigned` przed argumentem `-File`. Zachowaj pliki stanu i włącz zadanie ponownie. Sprawdź jego ostatni wynik po ręcznym uruchomieniu.

## 5. Odbiór i wycofanie

- Zdarzenie Application 9100 oznacza przyjęcie konfiguracji przez CLI i działającą usługę. Sprawdź również Sysmon 16, wynik Sysmon64.exe -c i właściwe zdarzenia w Discover. Błędy aktualizacji trafiają do Application jako 9101. Samo zbieranie logów nie wysyła powiadomień. Monitoruj też ostatni wynik zadania, bo awaria przed startem skryptu może nie utworzyć zdarzenia.
- Opublikuj wersję 2 tylko w pilocie. Wywołaj Start-ScheduledTask -TaskName MSP-Sysmon-Profile. Sprawdź wynik, poprzedni pakiet previous.txt i brak ponownego zastosowania tej samej wersji. Zmierz wolumen i obciążenie. Po odbiorze opublikuj ten sam TXT w grupie produkcyjnej.
- Przy błędzie zastosowania po pierwszej instalacji aktualizator próbuje przywrócić ostatni podpisany profil. Nieudana próba będzie powtarzana do zmiany pakietu. Jeśli poprawny XML daje złe wyniki, podpisz poprzedni XML z wyższym numerem i opublikuj. Aktualizator porównuje pakiety, nie wykrywa ręcznych zmian aktywnego profilu poza nim.
- Przy przerwanym wdrożeniu wstrzymaj zadanie, sprawdź usługę, aktywny XML oraz current.txt. Nie kasuj historii wersji. Jeżeli nie ma zadania i stan nie został jeszcze zainicjalizowany, przenieś pozostałości do chronionego archiwum i powtórz instalację. Przy istniejącym stanie zachowaj najwyższy numer, zweryfikuj źródło i użyj zatwierdzonego pakietu co najmniej tej wersji przy ponownym wdrożeniu.
- Aby zatrzymać automatyzację, użyj Disable-ScheduledTask -TaskName MSP-Sysmon-Profile. Po zakończeniu bieżącego przebiegu można usunąć zadanie przez Unregister-ScheduledTask. Zachowaj kopię stanu. Ostatni profil pozostaje aktywny.

Test bez instalowania Sysmona: tests/Test-SysmonPackage.ps1. Odbiór systemowy wymaga agenta i usługi na Windows.

[Dystrybucja grupowa](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html) · [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
