# 02. Wdrożenie kancelarii na pierwszym laptopie

Wykonaj [wymagania i architekturę](01-wymagania-i-architektura.md). W przykładach `siem.example.net` to nazwa Managera z Twojego certyfikatu i tokena. Zacznij pracę na stanowisku testowym bez dokumentów klientów.

## 1. Utwórz grupy i wgraj konfigurację

1. W Dashboardzie otwórz **Menu → Agents management → Groups → Add new group**. Wpisz `windows-base` i kliknij **Save new group**. Powtórz dla `client-kancelaria`.
2. Pobierz repozytorium na Managerze lub stacji administracyjnej z dostępem do niego.

   ```bash
   git clone https://github.com/harryik/wazuh-repo1.git
   cd wazuh-repo1
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/base/agent/windows-base/agent.conf"
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/clients/kancelaria/agent.conf"
   ```

3. W **Agents management → Groups → Edit group configuration** wklej odpowiedni cały plik i kliknij **Save**. Dla `windows-base` użyj `base/agent/windows-base/agent.conf`, dla `client-kancelaria` użyj `clients/kancelaria/agent.conf`. Po zapisaniu pliki są w `/etc/wazuh-manager/shared/windows-base/agent.conf` i `/etc/wazuh-manager/shared/client-kancelaria/agent.conf`.
4. Sprawdź, czy foldery `Documents` i `Desktop` są pod `C:\Users\NAZWA`. Windows może przekierować te foldery do OneDrive. W takim przypadku dodaj rzeczywiste ścieżki do `clients/kancelaria/agent.conf` i warunków obu reguł FIM przed objęciem tych stacji monitoringiem. Zachowaj `report_changes="no"`, żeby agent nie przekazywał różnic treści dokumentu.

## 2. Przygotuj token i laptop

1. Wybierz **Menu → Agents management → Enrollment tokens → Create token**. W **Address** podaj nazwę Managera. Ustaw **Lifetime** na `1h`, **Enrollments allowed** na `1` i opis `kancelaria-pilot`. Zostaw standardowy port `1517` i domyślną ścieżkę. Przełącznik **Without credential** ma być wyłączony. Kliknij **Create**, skopiuj token do sejfu i zamknij okno. Token pojawia się tylko raz.
2. Na laptopie w **Windows PowerShell → Uruchom jako administrator** pobierz repozytorium. Zakładamy zainstalowany Git for Windows i dostęp do oficjalnych adresów pobierania.

   ```powershell
   git clone https://github.com/harryik/wazuh-repo1.git
   Set-Location .\wazuh-repo1
   Invoke-WebRequest -UseBasicParsing `
     -Uri 'https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi' `
     -OutFile .\wazuh-agent-5.0.0.msi
   Test-NetConnection -ComputerName 'siem.example.net' -Port 1517
   ```

3. Włącz rejestrowanie udanego rozpoznania zewnętrznych urządzeń (Plug and Play, PnP) i nieudanych logowań. Jeżeli laptopy podlegają zasadom domeny, skonfiguruj te ustawienia w zasadach grupy (GPO). Lokalnie uruchom polecenia poniżej i sprawdź skuteczną konfigurację. Rozszerzenie audytu procesów o pełne argumenty uzgodnij z osobą odpowiedzialną za prywatność. Sysmon w następnym kroku zapisuje argumenty procesów zgodnie z jego profilem.

   ```powershell
   auditpol /set '/subcategory:{0CCE9248-69AE-11D9-BED3-505054503030}' /success:enable
   auditpol /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable
   auditpol /get /category:*
   wevtutil sl Microsoft-Windows-PowerShell/Operational /e:true
   ```

   Ścieżka w edytorze GPO to **Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies**. W **Detailed Tracking → Audit PNP Activity** zaznacz **Success**, a w **Logon/Logoff → Audit Logon** zaznacz **Failure**.

4. Jeżeli wybierasz Sysmona na Windows x64, zapoznaj się z jego licencją i pobierz podpisany `Sysmon64.exe`. Przełącznik `-InstallSysmon` akceptuje licencję podczas instalacji. [Microsoft Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)

   ```powershell
   Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile .\Sysmon.zip
   Expand-Archive -LiteralPath .\Sysmon.zip -DestinationPath .\sysmon.local
   Copy-Item -LiteralPath .\sysmon.local\Sysmon64.exe -Destination .\Sysmon64.exe
   ```

5. W tej samej sesji wklej token dopiero w odpowiedzi na pytanie `Read-Host`. Dodaj `-InstallSysmon` do wywołania, jeśli wykonałeś poprzedni krok. Wrapper sprawdza podpis pakietu, uprawnienia, port, kod instalatora i usługę. W czasie pracy MSI argument z tokenem może być widoczny dla uprzywilejowanych narzędzi na laptopie. Użyj krótkiego tokena o jednym użyciu, a po instalacji usuń zmienną sesji poleceniem `Remove-Variable`.

   ```powershell
   $pilotToken = Read-Host 'Wklej jednorazowy token Wazuh' -AsSecureString
   .\scripts\deploy-wazuh-windows.ps1 -ClientId kancelaria -ManagerHost 'siem.example.net' -EnrollmentToken $pilotToken
   Remove-Variable pilotToken
   Get-Service WazuhSvc
   Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'enrollment succeeded'
   ```

6. Wybierz **Agents management → Summary**. Otwórz laptop, potwierdź status **Active** i członkostwo w `windows-base` oraz `client-kancelaria`. Daj kilka minut na synchronizację grup. Na Managerze możesz potwierdzić przypisanie również z terminala.

   ```bash
   sudo /var/wazuh-manager/bin/agent_groups -l -g client-kancelaria
   ```

## 3. Utwórz reguły i detektory

1. Wejdź w **Ruleset management → Overview**, wybierz przestrzeń **Standard**, sprawdź, czy integracje Windows i FIM są włączone i czy zdarzenia trafiają do `wazuh-events-v5-system-activity`. W **Explore → Discover** wybierz indeks zdarzeń i dodaj filtr `wazuh.agent.groups is client-kancelaria`. Podejrzyj przykładowe `event.code`, `event.provider`, `event.dataset` i `file.path` przed wdrożeniem reguł. Nazwy dostawców i pola zależą od źródła i treści zsynchronizowanej z Wazuh.
2. Przełącz przestrzeń na **Draft**. W **Overview → Integrations → Actions → Create** utwórz lub wybierz integracje `windows` i `wazuh-fim` z kategorią **System Activity**. Wyboru dokonaj w Draft. Tytuł musi dokładnie odpowiadać `logsource.product` w pliku.
3. W **Ruleset management → Rules → Actions → Create → YAML Editor** wybierz właściwą integrację i wklej kolejno pliki importowe z `base/rules/windows/wazuh/`. Reguły `fim-*` należą do `wazuh-fim`, pozostałe do `windows`. Przy pierwszym wdrożeniu wybierz **Create rule**. Przy aktualizacji edytuj istniejącą regułę o tej samej nazwie w **Draft**, aby zachować identyfikator nadany przez Wazuh.
4. W **Ruleset management → Overview → Space actions → Promote** promuj z **Draft** do **Test**. Potwierdź wpisując `promote`. Użyj **Ruleset management → Log test** według przewodnika testów. Współdzielony Draft może zawierać inne zmiany, więc przed promocją sprawdź jego zawartość. Powtórz promocję z **Test** do **Custom** po sprawdzeniu.
5. W **Ruleset management → Detectors → Create detector** utwórz `msp-windows` i `msp-fim`. Dla obu wybierz **Data source → Select indexes/aliases → `wazuh-events-v5-system-activity`**, a w **Rules** wybierz **Space → Custom** oraz odpowiednio `windows` i `wazuh-fim`. Wybierz reguły repozytorium i kliknij **Create detector**. Detektory stosują własne reguły do zdarzeń znormalizowanych przez standardowe dekodery.

## 4. Zaimportuj dashboard

1. Pobierz plik [msp-client-overview.ndjson](../base/dashboards/msp-client-overview.ndjson).
2. Wybierz **Menu → Dashboard management → Saved Objects → Import**. Wskaż plik i kliknij **Import**. Zaimportuj wszystkie powiązane obiekty razem w docelowej przestrzeni Dashboardu.
3. W **Explore → Dashboards** otwórz **MSP — przegląd klienta**. Ustaw ostatnie 24 godziny. W polu **Grupa klienta** wybierz `client-kancelaria`. Równoważny filtr z paska Dashboardu to **Add filter → `wazuh.agent.groups` → is → `client-kancelaria` → Save**. Panel agentów pokazuje czas ostatniego zdarzenia. Pełny stan połączenia, także agentów bez zdarzeń, sprawdzisz przez **Agents management → Summary**. SCA wyświetla ostatni stan kontroli.

## 5. Uruchom natywne powiadomienia

1. Otwórz **Explore → Notifications → Channels → Create channel**. Nazwij kanał `kancelaria-soc`. Wybierz Slack, Microsoft Teams lub Email. Dla Slack/Teams wklej prywatny adres webhooka przeznaczony dla zespołu. Dla Email najpierw przygotuj **Email senders** i **Email recipient groups**, a następnie wybierz konto i grupę odbiorców w kanale. W **Channels** wyślij wiadomość testową. Hasło SMTP przechowuj w natywnym keystore Indexera. [Notifications](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/modules/notifications.html)
2. Pobierz identyfikator kanału przez natywne API z terminala na zaufanym hoście z `curl` i `jq`. Ustaw adres, plik CA Indexera i własną nazwę konta. `curl` poprosi o hasło. Wypisywane są tylko ID pasującego kanału. Zachowaj certyfikat CA poza repozytorium.

   ```bash
   INDEXER_URL='https://indexer.example.net:9200'
   INDEXER_CA='/etc/wazuh-indexer/certs/root-ca.pem'
   INDEXER_USER='admin'
   curl --fail-with-body --silent --show-error --cacert "$INDEXER_CA" --user "$INDEXER_USER" \
     "$INDEXER_URL/_plugins/_notifications/configs?max_items=100" \
     | jq -r '.config_list[] | select(.config.name == "kancelaria-soc") | .config_id'
   ```

3. Z katalogu repozytorium utwórz monitory w natywnym API Alerting Indexera. Wklej uzyskane ID w `CHANNEL_ID`. Polecenie podmienia wyłącznie dwa placeholdery. Szablony importują się jako wyłączone. Zapisz zwrócone identyfikatory monitorów, żeby móc je później aktualizować zamiast tworzyć duplikaty.

   ```bash
   CLIENT_ID='kancelaria'
   CHANNEL_ID='WKLEJ_ID_KANALU'
   for monitor in base/alerting/*.json; do
     jq --arg client "$CLIENT_ID" --arg channel "$CHANNEL_ID" \
       'walk(if type == "string" then gsub("\\{\\{CLIENT_ID\\}\\}"; $client) |
       gsub("\\{\\{CHANNEL_ID\\}\\}"; $channel) else . end)' "$monitor" \
       | curl --fail-with-body --silent --show-error --cacert "$INDEXER_CA" \
           --user "$INDEXER_USER" -H 'Content-Type: application/json' --request POST \
           --data-binary @- "$INDEXER_URL/_plugins/_alerting/monitors" \
       || break
   done
   ```

4. Wybierz **Explore → Alerting → Monitors**, otwórz monitory `kancelaria | …` i sprawdź indeks, filtr `client-kancelaria`, akcję i odbiorcę. Przejdź do edycji monitora i włącz harmonogram **Enable monitor → Update** po akceptacji. Zostaw typy **Per query monitor** i **Per bucket monitor**. Profil laptopów wyłącza Active Response i monitory wykonują tylko powiadomienia.

| Monitor | Kiedy reaguje |
| --- | --- |
| Znaleziska high i critical | Co minutę sprawdza ostatnie 5 minut. Powiadomienia mają odstęp co najmniej 15 minut. |
| Masowe FIM i błędy logowania | W ciągu 10 minut ten sam agent ma ok. 25 lub więcej różnych zmienionych ścieżek i co najmniej 5 błędów logowania. Licznik unikalnych ścieżek jest przybliżony. |
| Powtarzające się błędy logowania | W ciągu 10 minut jeden agent widzi co najmniej 8 błędów z tego samego adresu IP. Zdarzenia bez `source.ip` pozostają w znaleziskach i są uwzględniane przez monitor korelacyjny. |

Na istniejącym Indexerze sprawdź w **Dev Tools** poleceniem `GET .opendistro-alerting-alerts/_mapping/field/agg_alert_content.bucket.key*`, czy inne monitory nie utrwaliły klucza kubełka jako `text`. Monitory `composite` zapisują klucz jako obiekt i taki konflikt wymaga uzgodnionej migracji indeksu Alerting z administratorem. [Konwencja monitorów Wazuh 5.0](https://github.com/adampielak/wazuh5-homelab-ruleset/blob/77c21ea7329b5aead020866a389606978a1ad194/README.md#monitors)

Zakończ [testami pilota](05-testy-i-troubleshooting.md) przed wdrożeniem na pozostałe laptopy.
