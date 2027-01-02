# Inwentaryzacja stacji i stan Windows Update

Dashboard **MSP — inwentaryzacja stacji** pokazuje bieżący spis systemu, sprzętu, aplikacji, zainstalowanych poprawek, usług, interfejsów oraz adresów IP. Filtr grupy klienta i stacji zawęża widok. Tabele stanu działają niezależnie od zakresu czasu zdarzeń.

Panel **Stan aktualizacji Windows** korzysta z osobnego raportu Windows Update Agent. Pokazuje czas skanu i przetworzenia w Wazuh, liczbę oferowanych i niezainstalowanych aktualizacji, dostępne numery KB oraz informację o wymaganym restarcie. Wynik zależy od źródła i polityki Windows Update urządzenia. Skan tylko wyszukuje aktualizacje. Brak raportu, błąd lub skan starszy niż 36 godzin daje stan **Brak aktualnych danych**. Jeśli usługa przetwarzania nie zaktualizowała rekordu od ponad 30 minut, urządzenie trafia do tabeli **Windows Update — brak aktualnych danych z usługi raportującej**. Pełny licznik nie zależy od limitu długości listy KB i tytułów w raporcie.

## Przygotowanie Indexera

1. W Dev Tools wykonaj `PUT msp-windows-update-state` z treścią [state-index.json](../modules/windows-update/indexer/state-index.json). Indeks przechowuje jeden rekord na agenta, aktualizowany przez usługę poniżej. Szablon jest przeznaczony dla pilota z jednym węzłem Indexera.
2. Utwórz rolę `msp_windows_update_reporter` przez `PUT _plugins/_security/api/roles/msp_windows_update_reporter` z treścią [reporter-role.json](../modules/windows-update/indexer/reporter-role.json). Utwórz dedykowane konto wewnętrzne `msp-windows-update` i przypisz mu tę rolę. Rola czyta wymagane indeksy Wazuh i może zapisywać rekordy w indeksie stanu aktualizacji.
3. Na hoście Indexera utwórz `/etc/wazuh-windows-update/indexer.json` z polami `user` i `password`. Wpisz poświadczenia dedykowanego konta, ustaw właściciela `root:root` i tryb `0600`. Plik pozostaje na serwerze. Usługa systemd otrzymuje go przez `LoadCredential`.

Przy aktualizacji istniejącej instalacji, przed podmianą skryptu usługi, dodaj pole przez `PUT msp-windows-update-state/_mapping` z treścią `{"properties":{"projected_at":{"type":"date"}}}`. Po uruchomieniu nowej wersji usługa uzupełni datę przetworzenia przy kolejnym zapisie każdego urządzenia z grupy.

## Włączenie zbierania danych

1. Do aktywnego pliku `/etc/wazuh-manager/shared/<GRUPA_KLIENTA>/agent.conf` dodaj blok z [agent.conf](../modules/windows-update/agent.conf), zachowując istniejące bloki. Przed zastosowaniem sprawdź pełny plik przez `/var/wazuh-manager/bin/verify-agent-conf -f <PLIK>`. Konfiguracja odczytuje zdarzenie `20900` z kanału `MSP-WindowsUpdate` na agentach Windows.
2. Na każdej objętej wdrożeniem stacji w podniesionym PowerShellu uruchom [WindowsUpdateInventory.ps1](../modules/windows-update/WindowsUpdateInventory.ps1) z parametrem `-Install`. Skrypt zakłada kanał dziennika i zadanie **Wazuh Windows Update Inventory**, uruchamiane codziennie o **03:30 czasu lokalnego** jako SYSTEM. Po odebraniu konfiguracji grupy przez agenta pierwszy skan uruchom poleceniem:

   ```powershell
   Start-ScheduledTask -TaskName 'Wazuh Windows Update Inventory'
   Get-WinEvent -FilterHashtable @{LogName='MSP-WindowsUpdate'; Id=20900} -MaxEvents 1
   ```

3. Na hoście Indexera zainstaluj usługę i timer. Poniższe polecenia uruchom z katalogu repozytorium jako root. Jeśli Indexer korzysta z innego certyfikatu CA, wskaż właściwy plik CA do połączenia z lokalnym adresem Indexera.

   ```bash
   install -d -m 0755 /etc/wazuh-windows-update /usr/local/libexec
   install -m 0644 /etc/wazuh-indexer/export/ca.pem /etc/wazuh-windows-update/indexer-ca.pem
   install -m 0644 modules/windows-update/projector.env.example /etc/wazuh-windows-update/projector.env
   install -m 0755 modules/windows-update/project_state.py /usr/local/libexec/wazuh-windows-update-state
   install -m 0644 modules/windows-update/systemd/wazuh-windows-update-state.* /etc/systemd/system/
   ```

   W `/etc/wazuh-windows-update/projector.env` ustaw rzeczywistą grupę klienta w `WAZUH_UPDATE_GROUP`. Gdy plik lokalnych poświadczeń jest gotowy, uruchom usługę i timer:

   ```bash
   systemctl daemon-reload
   systemctl start wazuh-windows-update-state.service
   systemctl enable --now wazuh-windows-update-state.timer
   ```

4. W **Dashboard management → Saved Objects** zaimportuj [msp-device-inventory.ndjson](../base/dashboards/msp-device-inventory.ndjson). Otwórz **Explore → Dashboards → MSP — inwentaryzacja stacji**, wybierz klienta i stację. Sprawdź, czy data ostatniego skanu i stan restartu odpowiadają najnowszemu raportowi w kanale Windows. Timer odświeża widok co pięć minut.

[Inwentarz Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/index.html) · [Windows Update Agent](https://learn.microsoft.com/en-us/windows/desktop/api/Wuapi/nf-wuapi-iupdatesearcher-search)
