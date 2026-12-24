# 05. Testy i troubleshooting

Wykonuj te testy na laptopie pilotażowym i w testowym kanale powiadomień. Użyj własnych plików testowych pozbawionych danych klientów. Zacznij od potwierdzenia połączenia, a dopiero potem sprawdzaj reguły i powiadomienia.

## Testy akceptacyjne

1. **Agent i grupy.** W Windows PowerShell uruchom poniższe polecenia i sprawdź **Agents management → Summary**. Oczekuj `TcpTestSucceeded: True`, usługi `Running`, aktywnego agenta i grup `windows-base` oraz `client-kancelaria`.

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

   W **Explore → Discover** wybierz widok zdarzeń WCS i sprawdź, czy są dostępne `event.code: "6416"` oraz odpowiednia treść `message`. Następnie w **Threat intelligence → Findings** lub **Explore → Discover** na widoku `wazuh-findings-v5-*` poszukaj `wazuh.rule.tags: "msp.usb"`. Reguła wymaga, aby dekoder umieścił identyfikator urządzenia w przeszukiwalnym polu `message`. Gdy 6416 jest widoczne bez identyfikatora w tym polu, sprawdź surowy rekord w **Log test** i dopasuj mapowanie przed wdrożeniem reguły.
3. **Zmiana dokumentu.** Zaczekaj na pierwszy skan FIM. Utwórz plik w folderze Documents testowego profilu, zaczekaj na rejestrację utworzenia i dopisz tekst. Znalezisko reguły średniej ważności powinno pojawić się po modyfikacji lub usunięciu pliku. Dodaj osobny plik z rozszerzeniem `.locked`, aby potwierdzić regułę `high` i dostarczenie powiadomienia o syntetycznym zdarzeniu. To zwykły tekst z inną końcówką nazwy.

   ```powershell
   $testDir = Join-Path $env:USERPROFILE 'Documents\WazuhPilot'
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

5. **Log test.** Przejdź do **Ruleset management → Log test**. W **Standard** wklej zanonimizowaną treść surowego zdarzenia z pola `event.original` w Discover, podając jego źródło jako **Location** (np. `EventChannel` lub ścieżkę EVE). Przy Windows i FIM zweryfikuj najpierw **Normalization**, szczególnie pola użyte w regule. W **Test** wybierz integrację w sekcji **Detection** i uruchom test dla treści z pasującym dekoderem. Gdy Draft zawiera jedynie reguły dla standardowego dekodera, akceptację dopasowania wykonaj na indeksie zdarzeń z detektorem **Custom**. Sprawdź dodatni przykład i przykład bez warunku, np. rekord 6416 bez identyfikatora pamięci masowej.
6. **Korelacja i kanał.** W **Explore → Alerting → Monitors → monitor → Edit** sprawdź wynik zapytania w edytorze **Extraction query → Run** po pojawieniu się danych pilotażowych. Sprawdź kubełek testowego agenta i wartości `fim.files` oraz `auth.doc_count`. Aby sprawdzić cały próg bez generowania prób logowania, użyj testowego indeksu z fabrycznymi znaleziskami lub odtwarzania zanonimizowanych rekordów w odizolowanym środowisku testowym. W teście pozytywnym rekordy spełniają progi, mają tę samą grupę i tego samego agenta. W testach negatywnych przesuń czasy poza okno oraz użyj dwóch różnych agentów i grup. W **Explore → Notifications → Channels** potwierdź dostarczenie wiadomości testowej, a w **Alerting → Alerts** sprawdź, czy syntetyczne zdarzenie `high` z laptopa trafiło tylko do kanału kancelarii.
7. **SCA.** Otwórz **Endpoint security → Configuration assessment**, wybierz laptop i sprawdź wyniki polityki. W widoku **MSP — przegląd klienta** wyniki pojawią się po synchronizacji `wazuh-states-sca`. Ustal z administratorem, które odstępstwa wymagają poprawy.

## Co zrobić, gdy nie działa

| Objaw | Gdzie sprawdzić | Co zrobić |
| --- | --- | --- |
| `1517/TCP` niedostępny | `Test-NetConnection`; na Managerze `sudo ss -ltn 'sport = :1517'` | Sprawdź nazwę DNS, VPN, reguły zapory i `sudo systemctl status wazuh-manager`. |
| Błąd certyfikatu lub rejestracji | `ossec.log`; **Agents management → Enrollment tokens** | Upewnij się, że certyfikat listenera zawiera używaną nazwę, token ma wolne użycie i nie wygasł, a zegary są ustawione poprawnie. Wygeneruj nowy token, jeśli poprzedni wygasł lub został zużyty. |
| Grupy puste mimo statusu Active | **Agents management → Summary → agent** | Utwórz grupy przed rejestracją i przypisz już zarejestrowanemu agentowi obie grupy w Dashboardzie. |
| MSI wymaga restartu lub jest już zainstalowany | `Get-Service WazuhSvc`, komunikat wrappera | Po restarcie użyj `Start-Service WazuhSvc`. Sprawdź rejestrację i grupy przed podejmowaniem decyzji o ponownej instalacji. |
| Windows nie uruchamia pliku `.ps1` | `Get-ExecutionPolicy -List` | Jeżeli Windows oznaczył plik jako pobrany i polityka organizacji na to pozwala, po weryfikacji pochodzenia użyj `Unblock-File -LiteralPath .\scripts\deploy-wazuh-windows.ps1`. Politykę domeny uzgodnij z administratorem. |
| Brak Sysmonu lub błędy profilu | `Get-Service Sysmon64`; `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5` | Użyj bieżącego Sysmon Microsoft i polecenia `.\Sysmon64.exe -s` do sprawdzenia wersji schematu. Przy istniejącej instalacji poproś właściciela polityki o decyzję w sprawie scalenia filtrów. |
| Za dużo lub za mało rekordów z Windows | **Event Viewer** oraz `%ProgramFiles(x86)%\ossec-agent\ossec.log` | Sprawdź efektywne polityki audytu. Jeśli nie ma kanału Sysmon, doinstaluj go lub usuń ten `localfile` z odpowiedniej grupy bazowej. Przy powielonych rekordach porównaj lokalne subskrypcje z centralnymi. |
| FIM pomija folder | **Agents management → Groups → Edit group configuration**, rzeczywista ścieżka na laptopie | Sprawdź przekierowanie OneDrive i czy pierwszy skan się zakończył. Nowe katalogi pasujące do wzorca zostaną zauważone podczas kolejnego skanu. Ustal, czy plik nie pasuje do wykluczenia `.tmp` lub `~`. |
| Event jest, ale brak znaleziska | **Ruleset management → Detectors** oraz **Log test** | Sprawdź, czy detektor jest aktywny, czy wskazuje właściwy indeks, oraz czy znormalizowane pola odpowiadają regule. Diagnostykę zacznij od jednego zdarzenia i bezpośrednio sprawdź `event.original`. |
| Pusty dashboard albo brak grupy w selektorze | **Explore → Discover**, pasek czasu i **Dashboard management → Index patterns** | Odśwież pola widoku danych po pojawieniu się pierwszego dokumentu, poszerz czas i wpisz `wazuh.agent.groups` na pasku filtrów. Pusty panel agentów może oznaczać brak ruchu w okresie, więc zweryfikuj stan także w **Agents management → Summary**. |
| Monitor zgłasza błąd lub nie wysyła | **Explore → Alerting → Monitors → History** oraz **Notifications → Channels** | Sprawdź ID kanału, uprawnienia do indeksu, egress Indexera i ustawienia dostawcy. Ponownie wyślij wiadomość testową. Stan podłączonego laptopa sprawdzisz w **Agents management → Summary**. |
| Suricata nie przekazuje danych | `sudo systemctl status suricata`; `sudo journalctl -u suricata -n 40` | Sprawdź port mirroring, wskazany interfejs, plik EVE i uprawnienia odczytu po rotacji. Zacznij od syntetycznego rekordu z poradnika Suricaty. |

## Walidacja plików

Po zmianach wejdź na GitHub w **Actions → Walidacja Wazuh 5.0 → odpowiedni przebieg**. Sprawdź etapy XML, SigmaHQ i WCS, JSON/NDJSON, PowerShell oraz gitleaks. Zadanie `alerting` uruchamia wszystkie trzy monitory w testowym OpenSearch 3.6.0 i sprawdza próg, filtr klienta i wygasanie okna. Import reguł przez Content Manager i działanie Sysmona zweryfikuj na pilocie. Dla centralnej konfiguracji na Managerze dodatkowo uruchom:

```bash
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-base/agent.conf"
sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/clients/kancelaria/agent.conf"
```
