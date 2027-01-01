# 02. Wdrożenie pierwszego klienta

Wykonaj [wymagania i architekturę](01-wymagania-i-architektura.md). W przykładach `siem.example.net` to nazwa Managera z Twojego certyfikatu i tokena. Zacznij pracę na stanowisku testowym bez dokumentów klientów. Etap obejmuje wyłącznie lokalny stos Wazuh 5.0.0.

## 1. Utwórz grupy i wgraj konfigurację

1. W Dashboardzie otwórz **Menu → Agents management → Groups → Add new group**. Utwórz `windows-base`, `client-example-client`, `windows-workstation` i opcjonalnie `windows-sysmon`. Grupa `client-example-client` może pozostać bez własnej konfiguracji agenta.
2. Pobierz repozytorium i zweryfikuj profile na Managerze.

   ```bash
   git clone https://github.com/harryik/wazuh-repo1.git
   cd wazuh-repo1
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-base/agent.conf"
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-workstation/agent.conf"
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-sysmon/agent.conf"
   ```

3. W **Agents management → Groups → Edit group configuration** wklej do każdej używanej grupy Windows odpowiedni plik `base/agent/<grupa>/agent.conf`. Dla serwerów, kontrolerów domeny i wcześniejszej instalacji z FIM w grupie klienta skorzystaj z [instrukcji profili i migracji](08-profile-windows.md).
4. W zwykłej sesji PowerShell konta używanego na laptopie testowym odczytaj faktyczne ścieżki Dokumentów i Pulpitu. Polecenia działają także przy przekierowaniu do OneDrive. Wynik jest zależny od zalogowanego użytkownika.

   ```powershell
   [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
   [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
   ```

   Jeśli wzorce w `base/agent/windows-workstation/agent.conf` nie obejmują tych katalogów, wpisz w profilu pilota rzeczywiste ścieżki obu folderów. Sprawdź też warunki `file.path` w regułach `fim-sensitive-docs-activity.yml` i `fim-ransomware-extension.yml`, zwłaszcza gdy katalogi są poza `C:\Users\` lub mają inne nazwy. Zachowaj `report_changes="no"`, żeby FIM nie przekazywał różnic treści dokumentów. Przy włączonym Files On-Demand rozpocznij od lokalnie dostępnych plików testowych i sprawdź, czy pierwszy skan powoduje dodatkową synchronizację. [Przenoszenie folderów Windows do OneDrive](https://learn.microsoft.com/en-us/sharepoint/redirect-known-folders)

## 2. Przygotuj token i laptop

1. Wybierz **Menu → Agents management → Enrollment tokens → Create token**. W **Address** podaj nazwę Managera. Ustaw **Lifetime** na `1h`, **Enrollments allowed** na `1` i opis `example-client-pilot`. Zostaw standardowy port `1517` i domyślną ścieżkę. Przełącznik **Without credential** ma być wyłączony. Kliknij **Create**, skopiuj token do sejfu i zamknij okno. Token pojawia się tylko raz.
2. Na laptopie w **Windows PowerShell → Uruchom jako administrator** pobierz repozytorium. Zakładamy zainstalowany Git for Windows i dostęp do oficjalnych adresów pobierania.

   ```powershell
   git clone https://github.com/harryik/wazuh-repo1.git
   Set-Location .\wazuh-repo1
   Invoke-WebRequest -UseBasicParsing `
     -Uri 'https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi' `
     -OutFile .\wazuh-agent-5.0.0.msi
   Test-NetConnection -ComputerName 'siem.example.net' -Port 1517
   ```

3. Sprawdź skuteczną politykę audytu w Windows. Jeżeli laptopy podlegają zasadom domeny, przygotuj ustawienia dla jednostki organizacyjnej stacji testowych. Lokalnie poniższe polecenia włączają rejestrowanie sukcesów PnP oraz sukcesów i porażek logowania. Rozszerzenie audytu procesów o pełne argumenty uzgodnij z osobą odpowiedzialną za prywatność. Sysmon zapisuje argumenty dla objętych profilem uruchomień procesów.

   ```powershell
   auditpol /set '/subcategory:{0CCE9248-69AE-11D9-BED3-505054503030}' /success:enable
   auditpol /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable
   auditpol /get /category:*
   ```

   Ścieżka w edytorze GPO to **Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies**. Ustaw podkategorie z tabeli, żeby Windows generował zdarzenia potrzebne profilowi. Filtry Wazuh wybierają zdarzenia już zapisane przez Windows.

   | Podkategoria | Ustawienie pilota | Oczekiwane zdarzenia |
   | --- | --- | --- |
   | Audit Logon | Success i Failure | 4624, 4625 i 4648. Do Wazuh trafiają sukcesy 4624 tylko dla typów 2 i 10. |
   | Audit PNP Activity | Success | 6416 dla rozpoznania dysku. |
   | Audit Audit Policy Change | Success | 4719. |
   | Audit Other Object Access Events | Success | 4698 i 4702 dla zadań harmonogramu. |
   | Audit User Account Management | Success | 4720 dla utworzenia konta. |
   | Audit Security Group Management | Success | 4732 i 4733 dla zmian członkostwa grup lokalnych z włączonym zabezpieczeniem. |
   | Audit Process Creation | Success dla stacji bez Sysmona | 4688 jako źródło procesów w profilu bazowym. |

   [Zalecane ustawienia audytu Windows](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)

4. Jeżeli wybierasz Sysmona na Windows x64, zapoznaj się z jego licencją i pobierz podpisany `Sysmon64.exe`. Przełącznik `-InstallSysmon` akceptuje licencję podczas instalacji. [Microsoft Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)

   ```powershell
   Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile .\Sysmon.zip
   Expand-Archive -LiteralPath .\Sysmon.zip -DestinationPath .\sysmon.local
   Copy-Item -LiteralPath .\sysmon.local\Sysmon64.exe -Destination .\Sysmon64.exe
   ```

   Profil zbiera uruchomienia procesów, wybraną aktywność sieciową, operacje między procesami, wybrane pliki i zmiany w rejestrze. Grupa `windows-sysmon` przesyła też stan usługi, zmiany konfiguracji i błędy Sysmona (ID 4, 16 i 255). Sysmon ID 1 zastępuje w tej grupie zbieranie Security 4688. Na stacjach bez Sysmona reguła procesowa może wykorzystać 4688, jeśli audyt zapisuje potrzebne pola. [Zakres i odbiór profilu Sysmon](06-audyt-wazuh-5.md#zakres-sysmon)

5. W tej samej sesji wklej token dopiero w odpowiedzi na pytanie `Read-Host`. Dodaj `-InstallSysmon` do wywołania, jeśli wykonałeś poprzedni krok. Wrapper sprawdza podpis pakietu, uprawnienia, port, kod instalatora i usługę. W czasie pracy MSI argument z tokenem może być widoczny dla uprzywilejowanych narzędzi na laptopie. Użyj krótkiego tokena o jednym użyciu, a po instalacji usuń zmienną sesji poleceniem `Remove-Variable`.

   ```powershell
   $pilotToken = Read-Host 'Wklej jednorazowy token Wazuh' -AsSecureString
   .\scripts\deploy-wazuh-windows.ps1 -ClientId example-client -DeviceRole Workstation -ManagerHost 'siem.example.net' -EnrollmentToken $pilotToken
   Remove-Variable pilotToken
   Get-Service WazuhSvc
   Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'enrollment succeeded'
   ```

6. Wybierz **Agents management → Summary**. Otwórz laptop, potwierdź status **Active** i członkostwo kolejno w `windows-base`, `client-example-client` i `windows-workstation`. Jeśli Sysmon działa i ma uzgodniony profil, przypisz `windows-sysmon` jako ostatnią grupę z ustawieniami kanałów Windows. Przypisanie tej grupy zastępuje zbieranie 4688, więc przed usunięciem lub wyłączeniem Sysmona zdejmij tę grupę. Daj kilka minut na synchronizację. Na Managerze możesz potwierdzić przypisanie również z terminala.

   ```bash
   sudo /var/wazuh-manager/bin/agent_groups -l -g client-example-client
   ```

## 3. Utwórz reguły i detektory

Cykl zmian to **Draft → Test → Custom → Security Analytics Detector**. Dopasowanie w Log test jest próbą. Znalezisko zapisze dopiero aktywny detektor, gdy dopasuje regułę do zdarzenia w indeksie wskazanym w jego konfiguracji.

1. Wejdź w **Ruleset management → Overview**, wybierz przestrzeń **Standard**, sprawdź, czy integracje Windows i FIM są włączone i czy zdarzenia trafiają do `wazuh-events-v5-system-activity`. W **Explore → Discover** wybierz indeks zdarzeń i dodaj filtr `wazuh.agent.groups is client-example-client`. Podejrzyj `event.code`, `event.dataset`, `event.action` i `file.path` w zależności od źródła.
2. Przełącz przestrzeń na **Draft**. W **Overview → Integrations → Actions → Create** utwórz lub wybierz integracje `windows` i `wazuh-fim` z kategorią **System Activity**. Tytuł musi dokładnie odpowiadać `logsource.product` w pliku. W podstawowym wdrożeniu Windows i FIM korzystają z dekoderów przestrzeni **Standard**.
3. W **Ruleset management → Rules → Actions → Create → YAML Editor** wklej kolejno pliki bezpośrednio z [base/rules/windows/](../base/rules/windows/). Dla `fim-*` wybierz `wazuh-fim`, a dla pozostałych reguł `windows`. Przy aktualizacji odszukaj regułę w **Draft** po jej `sigma_id` i edytuj istniejący wpis, aby zachować identyfikator nadany przez Wazuh. Opcjonalne reguły z [modules/suricata/rules/](../modules/suricata/rules/) importuj zgodnie z [instrukcją Suricaty](04-modul-suricata.md#3-znormalizuj-i-wykrywaj-zdarzenia-eve).
4. W **Ruleset management → Overview → Space actions → Promote** sprawdź zakres zmian i promuj **Draft → Test**, wpisując `promote`. W **Ruleset management → Log test** wybierz **Test** oraz integrację `windows` w sekcji **Detection**. Przejdź przez [przykłady Windows](05-testy-i-troubleshooting.md#przykłady-windows-do-log-test). Po udanych testach wróć do **Overview**, przełącz przestrzeń na **Test** i ponownie użyj **Space actions → Promote**, tym razem do **Custom**.
5. W **Ruleset management → Detectors → Create detector** utwórz detektory Security Analytics `msp-windows` i `msp-fim`. Dla obu ustaw **Data source → Select indexes/aliases → `wazuh-events-v5-system-activity`**. W sekcji **Rules** wybierz **Space → Custom**, odpowiednio `windows` albo `wazuh-fim` oraz konkretne reguły z repozytorium. Ustaw **Run every → 2 minutes**, zapisz i potwierdź, że detektory są aktywne. Przy aktualizacji sprawdź też wybór reguł w istniejących detektorach.
6. Poczekaj na nowe zdarzenie z laptopa i cykl detektora. W **Threat intelligence → Threat Hunting → Findings** potwierdź tytuł reguły i grupę `client-example-client`. [Oficjalny przepływ Security Analytics](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html)

## 4. Zaimportuj dashboard

1. Pobierz plik [msp-client-overview.ndjson](../base/dashboards/msp-client-overview.ndjson).
2. Wybierz **Menu → Dashboard management → Saved Objects → Import**. Wskaż plik i kliknij **Import**. Zaimportuj wszystkie powiązane obiekty razem w docelowej przestrzeni Dashboardu.
3. W **Explore → Dashboards** otwórz **MSP — przegląd klienta**. Ustaw ostatnie 24 godziny. W polu **Grupa klienta** wybierz `client-example-client`. Równoważny filtr z paska Dashboardu to **Add filter → `wazuh.agent.groups` → is → `client-example-client` → Save**. Panel agentów pokazuje czas ostatniego zdarzenia. Pełny stan połączenia, także agentów bez zdarzeń, sprawdzisz przez **Agents management → Summary**. SCA wyświetla ostatni stan kontroli.

## 5. Uruchom natywne powiadomienia

1. Otwórz **Explore → Notifications → Channels → Create channel**. Nazwij kanał `example-client-soc`. Wybierz Slack, Microsoft Teams lub Email. Dla Slack/Teams wklej prywatny adres webhooka przeznaczony dla zespołu. Dla Email najpierw przygotuj **Email senders** i **Email recipient groups**, a następnie wybierz konto i grupę odbiorców w kanale. W **Channels** wyślij wiadomość testową. Hasło SMTP przechowuj w natywnym keystore Indexera. [Notifications](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/modules/notifications.html)
2. Pobierz identyfikator kanału przez natywne API z terminala na zaufanym hoście z `curl` i `jq`. Ustaw adres, plik CA Indexera i własną nazwę konta. `curl` poprosi o hasło. Wypisywane są tylko ID pasującego kanału. Zachowaj certyfikat CA poza repozytorium.

   ```bash
   INDEXER_URL='https://indexer.example.net:9200'
   INDEXER_CA='/etc/wazuh-indexer/certs/root-ca.pem'
   INDEXER_USER='admin'
   curl --fail-with-body --silent --show-error --cacert "$INDEXER_CA" --user "$INDEXER_USER" \
     "$INDEXER_URL/_plugins/_notifications/configs?max_items=100" \
     | jq -r '.config_list[] | select(.config.name == "example-client-soc") | .config_id'
   ```

3. Przed importem sprawdź w **Dev Tools** strumienie przez `GET _data_stream/wazuh-findings-v5-*`. Pole `indices` w `new-critical-finding.json` ma zawierać pełne nazwy istniejących strumieni. Jeżeli w Twoim Indexerze brakuje któregoś z nich, użyj lokalnej kopii szablonu z dopasowaną listą. Przy pierwszym wdrożeniu uruchom poniższe polecenie z katalogu repozytorium. Przy aktualizacji przejdź do kroku 4. Wklej uzyskane ID w `CHANNEL_ID`. Szablony importują się jako wyłączone. Zapisz zwrócone identyfikatory monitorów.

   ```bash
   CLIENT_ID='example-client'
   CHANNEL_ID='WKLEJ_ID_KANALU'
   CRITICAL_TEMPLATE='base/alerting/new-critical-finding.json'
   for monitor in base/alerting/*.json; do
     if [ "$monitor" = 'base/alerting/new-critical-finding.json' ]; then
       monitor="$CRITICAL_TEMPLATE"
     fi
     jq --arg client "$CLIENT_ID" --arg channel "$CHANNEL_ID" \
       'walk(if type == "string" then gsub("\\{\\{CLIENT_ID\\}\\}"; $client) |
       gsub("\\{\\{CHANNEL_ID\\}\\}"; $channel) else . end)' "$monitor" \
       | curl --fail-with-body --silent --show-error --cacert "$INDEXER_CA" \
           --user "$INDEXER_USER" -H 'Content-Type: application/json' --request POST \
           --data-binary @- "$INDEXER_URL/_plugins/_alerting/monitors" \
       || break
   done
   ```

4. Przy aktualizacji tego wdrożenia zastąp dotychczasowe definicje **Znaleziska high i critical** oraz **Powtarzające się błędy logowania** plikami odpowiednio `high-findings.json` i `auth-failures-per-source.json`. Użyj `PUT /_plugins/_alerting/monitors/<ID>` z przygotowanym JSON. Pozostałe istniejące monitory aktualizuj również po ID, a do utworzenia nowego monitora `new-critical-finding.json` użyj `POST`. Przed włączeniem nowego monitora krytycznego sprawdź, czy stary monitor raportuje już wyłącznie poziom `high`.
5. W **Explore → Alerting → Monitors** otwórz monitory `example-client | …` i sprawdź indeksy oraz filtr `client-example-client`. Jeśli monitor ma wysyłać powiadomienia, sprawdź też akcję i odbiorcę. Po akceptacji włącz harmonogram przez edycję i **Enable monitor → Update**. Zachowaj typy **Per query**, **Per bucket** lub **Per document** wskazane w szablonach.

| Monitor | Kiedy reaguje |
| --- | --- |
| Znaleziska high | Co minutę sprawdza ostatnie 5 minut. Powiadomienia mają odstęp co najmniej 15 minut. |
| Nowe znalezisko critical bez sprawy | Co minutę ocenia nowe lub zaktualizowane dokumenty z jawnie wskazanych strumieni. Warunek `NOT _exists_:wazuh.case.status` wyłącza alert dla dokumentu po otwarciu lub edycji sprawy. Po usunięciu sprawy znalezisko może się ponownie dopasować. |
| Masowe FIM i błędy logowania | W ciągu 10 minut ten sam agent ma ok. 25 lub więcej różnych zmienionych ścieżek i co najmniej 5 błędów logowania. Licznik unikalnych ścieżek jest przybliżony. |
| Powtarzające się błędy logowania z jednego IP | Co najmniej 8 znalezisk `msp.auth-failure` z jednego adresu IP w ciągu 10 minut, również na kilku laptopach tego samego klienta. Korelacja FIM nadal uwzględnia błędy bez `source.ip`. |
| Brak kontaktu z agentem przez 14 dni | Co 15 minut sprawdza metryki agentów klienta z ostatniej godziny. Tworzy jeden alert na agenta, którego ostatni kontakt z Managerem był co najmniej 14 dni temu. Agent bez zapisanego kontaktu pozostaje poza zakresem. Alert jest widoczny w Wazuh bez konfiguracji kanału powiadomień. |

Przy aktualizacji istniejącej instalacji podstaw `CLIENT_ID` w `base/alerting/agent-offline-14d.json`. Jeśli monitor już istnieje, zaktualizuj go po ID. Po imporcie włącz harmonogram. Aby dodać panel **Urządzenia bez kontaktu od co najmniej 14 dni**, zaimportuj aktualny `msp-client-overview.ndjson`. Wybór grupy klienta zawęża listę. Panel pokazuje bieżący stan niezależnie od zakresu czasu dashboardu.
| Stan ochrony Microsoft Defender | Każde zdarzenie Defendera `5001` (wyłączenie ochrony w czasie rzeczywistym), `5008` (awaria silnika) lub `5013` (zablokowana zmiana ustawień). |
| Czyszczenie dziennika i zmiana audytu Windows | Każde zdarzenie Security `1102` (wyczyszczenie dziennika) lub `4719` (zmiana polityki audytu). |

Dwa monitory Windows czytają znormalizowane zdarzenia z `wazuh-events-v5-system-activity` i działają w trybie **Per document**. Szablony mają pustą listę akcji. Po włączeniu alerty pojawią się w **Explore → Alerting → Alerts**. Aby uruchomić pozostałe monitory bez wysyłki, ustaw `actions: []` dla każdego wyzwalacza przed importem lub usuń akcje z istniejących monitorów przed włączeniem. Testuj zdarzenia Windows na syntetycznych rekordach zamiast wyłączać ochronę lub czyścić dzienniki na stacji.

Na istniejącym Indexerze sprawdź w **Dev Tools** poleceniem `GET .opendistro-alerting-alerts/_mapping/field/agg_alert_content.bucket.key*`, czy inne monitory nie utrwaliły klucza kubełka jako `text`. Zachowaj wyłącznie grupowanie `composite` i rozmiar strony co najmniej `1000`. Jeżeli klucz ma typ `text`, wstrzymaj aktywację monitorów kubełkowych i uzgodnij migrację indeksu Alerting z administratorem. [Konwencja monitorów Wazuh 5.0](https://github.com/adampielak/wazuh5-homelab-ruleset/blob/77c21ea7329b5aead020866a389606978a1ad194/README.md#monitors)

Zakończ [testami pilota](05-testy-i-troubleshooting.md) przed rozszerzeniem wdrożenia na pozostałe stacje. Po odbiorze lokalnego Wazuh przejdź do [uruchomienia CCS](07-cross-cluster-search.md) przed wdrożeniem kolejnej firmy.
