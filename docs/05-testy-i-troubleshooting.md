# 05. Testy i troubleshooting

Wykonuj te testy na laptopie pilotażowym. Jeśli pilot ma wysyłać powiadomienia, używaj kanału testowego. Użyj własnych plików testowych pozbawionych danych klientów. Zacznij od potwierdzenia połączenia, a dopiero potem sprawdzaj reguły i powiadomienia.

## Testy akceptacyjne

1. **Agent i grupy.** W Windows PowerShell uruchom poniższe polecenia i sprawdź **Agents management → Summary**. Oczekuj `TcpTestSucceeded: True`, usługi `Running`, aktywnego agenta i grup `windows-base`, `client-example-client` oraz `windows-workstation`.

   ```powershell
   Test-NetConnection -ComputerName 'siem.example.net' -Port 1517
   Get-Service WazuhSvc, Sysmon64 -ErrorAction SilentlyContinue
   Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 80
   ```

2. **Pamięć USB.** Podłącz zwykły pusty pendrive testowy. Otwórz **Event Viewer → Windows Logs → Security → Filter Current Log**, wpisz `6416`. Sprawdź, czy szczegóły zdarzenia identyfikują `USBSTOR` lub `UASPSTOR`. W PowerShell możesz sprawdzić to samo.

   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=6416} -MaxEvents 5 |
     Select-Object TimeCreated, Id, ProviderName, Message
   ```

   W **Explore → Discover** sprawdź `event.dataset: "security"` i `event.code: "6416"`. W **Threat intelligence → Findings** lub w widoku `wazuh-findings-v5-*` poszukaj `wazuh.rule.tags: "msp.usb"`. Subskrypcja `Security` w `windows-base` przepuszcza rekordy 6416 z klasy `DiskDrive`, więc obejmuje też inne dyski z tej klasy. Podłącz klawiaturę USB jako próbę ujemną. Filtr działa na laptopie, przed normalizacją. Wklejenie surowego rekordu do **Log test** omija filtr subskrypcji.
3. **Zmiana dokumentu.** Zaczekaj na pierwszy skan FIM. Uruchom próbę w sesji testowego użytkownika. Utwórz plik w rzeczywistym folderze Dokumenty, zaczekaj na zdarzenie utworzenia i dopisz tekst. Po modyfikacji lub usunięciu pliku szukaj znaleziska `informational` z tagiem `msp.sensitive-fim`. Samo znalezisko nie powinno uruchomić monitora `high`. Dodaj osobny plik z rozszerzeniem `.locked`, aby potwierdzić regułę `high` i alert w **Explore → Alerting → Alerts**. To zwykły tekst z inną końcówką nazwy. Powtórz próbę zwykłej edycji na Pulpicie z użyciem `DesktopDirectory`.

   ```powershell
   $documents = [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
   if (-not $documents) { throw 'Nie znaleziono folderu Dokumenty dla tego konta.' }
   $testDir = Join-Path $documents 'WazuhPilot'
   New-Item -ItemType Directory -Path $testDir -Force
   $testDocument = Join-Path $testDir 'test-fim.txt'
   New-Item -ItemType File -Path $testDocument -Value 'Pilot Wazuh'
   ```

   Po znalezieniu pierwszego zdarzenia wykonaj:

   ```powershell
   Add-Content -LiteralPath $testDocument -Value 'Zmiana testowa'
   New-Item -ItemType File -Path (Join-Path $testDir 'wazuh-pilot.locked') -Value 'Test bez zmiany zawartosci innych plikow'
   ```

4. **Logowanie i Defender.** Użyj przygotowanego, testowego rekordu Security 4625 albo pojedynczej nieudanej próby logowania do własnego konta pilotażowego. Sprawdź **Event Viewer → Windows Logs → Security**. Zdarzenia Defendera sprawdzisz przez **Applications and Services Logs → Microsoft → Windows → Windows Defender → Operational**. Przykładowe zdarzenia stanu ochrony wystarczą do potwierdzenia przepływu.

   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5
   Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 5
   ```

5. **Log test i źródło procesów.** Sprawdź [przykłady Windows](#przykłady-windows-do-log-test) po promocji **Draft → Test**, przed promocją do **Custom**. Uruchom zwykłą aplikację testową na laptopie. W indeksie pilota, po przypisaniu `windows-sysmon`, potwierdź Sysmon ID 1 i brak kopii Security 4688 dla tego uruchomienia. Na laptopie bez tej grupy sprawdź Security 4688, jeśli lokalny audyt procesów jest włączony. Dopiero potem sprawdź aktywny detektor z użyciem zdarzenia testowego.
6. **Korelacja i kanał.** W **Explore → Alerting → Monitors → monitor → Edit** uruchom **Extraction query → Run**. Korelacja FIM wymaga progów dla tego samego agenta. Monitor logowań liczy wspólny adres `source.ip` w obrębie grupy klienta. W izolowanym środowisku przetestuj też znalezisko `critical` bez sprawy, a potem otwórz i zaktualizuj jego sprawę. Liczba alertów monitora **Per document** powinna wzrosnąć o jeden przy nowym znalezisku i pozostać bez zmian przy edycji sprawy. W **Explore → Notifications → Channels** potwierdź dostarczenie wiadomości, a w **Alerting → Alerts** sprawdź właściwy monitor.
7. **SCA.** Otwórz **Endpoint security → Configuration assessment**, wybierz laptop i sprawdź wyniki polityki. W widoku **MSP — przegląd klienta** wyniki pojawią się po synchronizacji `wazuh-states-sca`. Ustal z administratorem, które odstępstwa wymagają poprawy.

## Odbiór rozszerzonego profilu Sysmon

1. Na stacji testowej sprawdź wersję i schemat przez `Sysmon64.exe -s`. Jeśli Sysmon już działa, zachowaj poprzedni plik XML i uzgodnij aktualizację z właścicielem jego konfiguracji. W PowerShellu uruchomionym jako administrator użyj podpisanego pliku `Sysmon64.exe` i polecenia `.\Sysmon64.exe -c .\base\sysmon\sysmonconfig-workstation.xml`. W kanale Sysmon potwierdź zmianę konfiguracji (ID 16) i sprawdź błędy (ID 255). Wgraj też aktualny `agent.conf` do grupy `windows-sysmon` i sprawdź synchronizację.
2. Porównaj liczbę zdarzeń według ID na tym samym laptopie przed aktualizacją i po niej, w porównywalnych oknach zwykłej pracy. Uwzględnij aktualizacje aplikacji. Porównaj też dziennik Windows i Discover w tym samym oknie, by sprawdzić, ile zdarzeń trafia do Indexera. W Wazuh użyj m.in. `event.dataset: "sysmon"`, `event.code` oraz identyfikatora urządzenia. Poniższe polecenie zlicza dzisiejsze zdarzenia z profilu lokalnie.

   ```powershell
   Get-WinEvent -FilterHashtable @{
       LogName = 'Microsoft-Windows-Sysmon/Operational'
       Id = 1,3,4,6,8,10,11,12,13,14,15,16,19,20,21,22,25,255
       StartTime = (Get-Date).Date
   } | Group-Object Id | Sort-Object Name | Select-Object Name, Count
   ```

3. Uruchom `cmd.exe /c "echo test Sysmona"` i sprawdź ID 1 oraz wiersz poleceń w Wazuh. Sprawdź dozwolone połączenie testowe wykonane przez `curl.exe` oraz powiązane DNS (ID 3 i 22, o ile powstało zapytanie). Utwórz testowy plik `.ps1` z samym komentarzem w katalogu Temp i porównaj go z testowym plikiem `.txt` w tym samym miejscu. ID 11 powinno objąć skrypt. Na pliku z testowym Mark of the Web sprawdź ID 15 oraz dostępność szczegółów po normalizacji. Używaj plików testowych bez danych klientów.
4. Dla ID 8, 10 i 12–14 użyj zatwierdzonych próbek lub zdarzeń z normalnej pracy. Porównaj w miarę dostępności źródło, cel, maskę dostępu lub ścieżkę rejestru. Oceniaj liczbę zdarzeń osobno dla każdego ID. Brak tych zdarzeń przy zwykłej pracy sam w sobie nie potwierdza ani nie wyklucza działania filtra.
5. Przy nadmiernym wolumenie przywróć poprzedni plik Sysmon oraz poprzednią konfigurację grupy i sprawdź ID 16 oraz stan usługi. Jeśli wyłączasz Sysmon całkowicie, najpierw zdejmij grupę `windows-sysmon`, aby agent powrócił do subskrypcji Security 4688.

## Przykłady Windows do Log test

Po wklejeniu reguł do **Draft** i promocji do **Test** otwórz **Ruleset management → Log test**. Ustaw przestrzeń **Test**, **Location** na `EventChannel` i **Detection → Integration** na `windows`. Wklej jeden cały wiersz XML do **Log event** i uruchom test. Są to przykładowe rekordy EventChannel z nazwami i adresami testowymi. Wklejaj je tylko jako tekst.

W tym szablonie panel używa **Standard** do normalizacji i wybranej integracji z **Test** do detekcji. Jeżeli instalacja ma własny dekoder główny w **Test**, wykonaj normalizację w **Standard** i przekaż `output` jako `input` do natywnego `POST /_plugins/_content_manager/logtest/detection` w **Dev Tools**. Podaj `space: "test"` i ID integracji `windows` z tej przestrzeni. [API Log test Wazuh 5.0](https://github.com/wazuh/wazuh-indexer-plugins/blob/80468da7966d4cd2620182b47f64949831408a4b/docs/dev/plugins/content-manager-logtest.md#split-endpoints)

### Security 4625

W **Normalization** sprawdź `event.dataset = "security"`, `event.code = "4625"` i `event.action = "authentication-failure"`. W **Detection** oczekuj reguły **Nieudane logowanie na urządzeniu Windows** (`rdp-and-auth-anomalies.yml`).

```xml
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/><EventID>4625</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-12-15T10:00:00.0000000Z'/><EventRecordID>4125</EventRecordID><Execution ProcessID='760' ThreadID='1420'/><Channel>Security</Channel><Computer>pilot-windows.example.test</Computer></System><EventData><Data Name='SubjectUserSid'>S-1-0-0</Data><Data Name='SubjectUserName'>-</Data><Data Name='SubjectDomainName'>-</Data><Data Name='SubjectLogonId'>0x0</Data><Data Name='TargetUserSid'>S-1-0-0</Data><Data Name='TargetUserName'>pilot</Data><Data Name='TargetDomainName'>EXAMPLE</Data><Data Name='Status'>0xc000006d</Data><Data Name='FailureReason'>%%2313</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>3</Data><Data Name='LogonProcessName'>NtLmSsp</Data><Data Name='AuthenticationPackageName'>NTLM</Data><Data Name='WorkstationName'>PILOT-WINDOWS</Data><Data Name='TransmittedServices'>-</Data><Data Name='LmPackageName'>-</Data><Data Name='KeyLength'>0</Data><Data Name='ProcessId'>0x0</Data><Data Name='ProcessName'>-</Data><Data Name='IpAddress'>192.0.2.10</Data><Data Name='IpPort'>50412</Data></EventData></Event>
```

### Sysmon 1 z argumentem `-enc`

W **Normalization** oczekuj `event.dataset = "sysmon"`, `event.action = "started"` i `process.name = "powershell.exe"`. W **Detection** powinna pojawić się reguła **Podejrzane uruchomienie PowerShell lub narzędzia systemowego** (`suspicious-powershell-lolbins.yml`). Dla próby ujemnej w tym samym rekordzie zamień `-enc JABuAHUAbABsAA==` na `-NoProfile` i sprawdź, że ta reguła się nie dopasowuje.

```xml
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-15T10:05:00.0000000Z'/><EventRecordID>4126</EventRecordID><Execution ProcessID='812' ThreadID='4410'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>pilot-windows.example.test</Computer><Security UserID='S-1-5-18'/></System><EventData><Data Name='RuleName'>-</Data><Data Name='UtcTime'>2026-12-15 10:05:00.000</Data><Data Name='ProcessGuid'>{12345678-1000-4000-8000-000000000001}</Data><Data Name='ProcessId'>6700</Data><Data Name='Image'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name='OriginalFileName'>PowerShell.EXE</Data><Data Name='CommandLine'>powershell.exe -enc JABuAHUAbABsAA==</Data><Data Name='CurrentDirectory'>C:\Users\pilot\Documents\</Data><Data Name='User'>EXAMPLE\pilot</Data><Data Name='LogonGuid'>{12345678-1000-4000-8000-000000000002}</Data><Data Name='LogonId'>0x197e2</Data><Data Name='TerminalSessionId'>1</Data><Data Name='IntegrityLevel'>Medium</Data><Data Name='ParentProcessGuid'>{12345678-1000-4000-8000-000000000003}</Data><Data Name='ParentProcessId'>4340</Data><Data Name='ParentImage'>C:\Windows\explorer.exe</Data><Data Name='ParentCommandLine'>C:\Windows\explorer.exe</Data><Data Name='ParentUser'>EXAMPLE\pilot</Data></EventData></Event>
```

Po udanym Log test promuj **Test → Custom** i przypnij reguły do aktywnego detektora tak, jak opisano w [instrukcji wdrożenia](02-wdrozenie-pierwszego-klienta.md#3-utwórz-reguły-i-detektory). Sprawdź osobno nowe zdarzenie w indeksie i odpowiadające mu znalezisko. Log test nie zapisuje znaleziska ani alertu.

## Co zrobić, gdy nie działa

| Objaw | Gdzie sprawdzić | Co zrobić |
| --- | --- | --- |
| `1517/TCP` niedostępny | `Test-NetConnection`; na Managerze `sudo ss -ltn 'sport = :1517'` | Sprawdź nazwę DNS, VPN, reguły zapory i `sudo systemctl status wazuh-manager`. |
| Błąd certyfikatu lub rejestracji | `ossec.log`; **Agents management → Enrollment tokens** | Upewnij się, że certyfikat listenera zawiera używaną nazwę, token ma wolne użycie i nie wygasł, a zegary są ustawione poprawnie. Wygeneruj nowy token, jeśli poprzedni wygasł lub został zużyty. |
| Grupy puste mimo statusu Active | **Agents management → Summary → agent** | Utwórz grupy przed rejestracją i przypisz już zarejestrowanemu agentowi obie grupy w Dashboardzie. |
| MSI wymaga restartu lub jest już zainstalowany | `Get-Service WazuhSvc`, komunikat wrappera | Po restarcie użyj `Start-Service WazuhSvc`. Sprawdź rejestrację i grupy przed podejmowaniem decyzji o ponownej instalacji. |
| Windows nie uruchamia pliku `.ps1` | `Get-ExecutionPolicy -List` | Jeżeli Windows oznaczył plik jako pobrany i polityka organizacji na to pozwala, po weryfikacji pochodzenia użyj `Unblock-File -LiteralPath .\scripts\deploy-wazuh-windows.ps1`. Politykę domeny uzgodnij z administratorem. |
| Brak Sysmonu lub błędy profilu | `Get-Service Sysmon64`; `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5` | Użyj bieżącego Sysmon Microsoft i polecenia `.\Sysmon64.exe -s` do sprawdzenia wersji schematu. Przy istniejącej instalacji poproś właściciela polityki o decyzję w sprawie scalenia filtrów. |
| Za dużo lub za mało rekordów z Windows | **Event Viewer** oraz `%ProgramFiles(x86)%\ossec-agent\ossec.log` | Sprawdź polityki audytu i kolejność grup. Jeśli kanał Sysmon nie działa, zdejmij grupę `windows-sysmon`, aby przywrócić subskrypcję Security 4688. Sprawdź, czy konfiguracja lokalna lub inna grupa nie nadpisuje filtrów. |
| FIM pomija folder | **Agents management → Groups → Edit group configuration**, rzeczywista ścieżka na laptopie | Sprawdź przekierowanie OneDrive i czy pierwszy skan się zakończył. Nowe katalogi pasujące do wzorca zostaną zauważone podczas kolejnego skanu. Ustal, czy plik nie pasuje do wykluczenia `.tmp` lub `~`. |
| Event jest, ale brak znaleziska | **Ruleset management → Detectors** oraz **Log test** | Sprawdź aktywność detektora, indeks zdarzeń, przestrzeń **Custom** i listę przypiętych reguł. Zweryfikuj dopasowanie na `event.original` oraz czas nowego zdarzenia względem cyklu detektora. |
| Pusty dashboard albo brak grupy w selektorze | **Explore → Discover**, pasek czasu i **Dashboard management → Index patterns** | Odśwież pola widoku danych po pojawieniu się pierwszego dokumentu, poszerz czas i wpisz `wazuh.agent.groups` na pasku filtrów. Pusty panel agentów może oznaczać brak ruchu w okresie, więc zweryfikuj stan także w **Agents management → Summary**. |
| Monitor zgłasza błąd lub nie wysyła | **Explore → Alerting → Monitors → History** oraz **Notifications → Channels** | Sprawdź ID kanału, uprawnienia do indeksu, egress Indexera i ustawienia dostawcy. Ponownie wyślij wiadomość testową. Stan podłączonego laptopa sprawdzisz w **Agents management → Summary**. |
| Suricata nie przekazuje danych | `sudo systemctl status suricata`; `sudo journalctl -u suricata -n 40` | Sprawdź port mirroring, wskazany interfejs, plik EVE i uprawnienia odczytu po rotacji. Zacznij od syntetycznego rekordu z poradnika Suricaty. |

## Walidacja plików

Po zmianach wejdź na GitHub w **Actions → Walidacja Wazuh 5.0 → odpowiedni przebieg**. Walidator monitorów sprawdza `composite`, strony co najmniej `1000`, jawne strumienie oraz wykluczanie spraw. Zadanie `alerting` uruchamia monitory w testowym OpenSearch 3.6.0 i sprawdza progi, izolację klienta, okno czasowe i brak kolejnego alertu po edycji sprawy. Przykłady Windows uruchom w natywnym Log test Wazuh. Dla centralnej konfiguracji na Managerze dodatkowo uruchom poniższe polecenia.

```bash
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-base/agent.conf"
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-sysmon/agent.conf"
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-workstation/agent.conf"
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-server/agent.conf"
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-domain-controller/agent.conf"
```

## Skalowanie MSP

Domyślne ustawienia Managera wystarczają do małych wdrożeń. Jeżeli pomiary obciążenia uzasadnią strojenie, sprawdź przygotowany `wazuh-manager-internal-options.conf` poleceniem `python3 wazuh5-tuner.py --check wazuh-manager-internal-options.conf` przed zastosowaniem zmian. Tryb `--check` odczytuje plik i raportuje błędy konfiguracji. [adampielak/wazuh5-tuner](https://github.com/adampielak/wazuh5-tuner)

## Checklista Go-Live

- [ ] Na fizycznym laptopie Windows uruchom `deploy-wazuh-windows.ps1`. Potwierdź status **Active**, obie grupy i pierwsze zdarzenia w Wazuh. [Instalacja laptopa](02-wdrozenie-pierwszego-klienta.md#2-przygotuj-token-i-laptop)
- [ ] Porównaj obciążenie i liczbę zdarzeń przed aktualizacją i po niej. Na stanowisku z Sysmonem potwierdź grupę `windows-sysmon` oraz pojedyncze źródło uruchomień procesów w Indexerze. [Pomiar pilotażu](06-audyt-wazuh-5.md#pilotaż-na-windows)
- [ ] Zaimportuj `msp-client-overview.ndjson` do Dashboardu. W widoku **MSP — przegląd klienta** wybierz `client-example-client` i potwierdź, że widzisz dane tylko tej grupy. [Import dashboardu](02-wdrozenie-pierwszego-klienta.md#4-zaimportuj-dashboard)
- [ ] Wywołaj testowe znalezisko, np. przez utworzenie pliku `.locked` w pilotażowym folderze FIM. Potwierdź wpis w **Explore → Alerting → Alerts**. Jeśli klient używa wysyłki, potwierdź dostarczenie na jego kanał. [Testy akceptacyjne](#testy-akceptacyjne)
