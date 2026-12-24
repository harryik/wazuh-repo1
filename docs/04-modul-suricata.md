# 04. Opcjonalny czujnik Suricata

Suricata analizuje ruch widoczny z miejsca podłączenia. W tym szablonie pracuje pasywnie jako IDS (Intrusion Detection System), czyli zgłasza podejrzane wzorce. Tryb IPS (Intrusion Prevention System) oznacza pracę w torze ruchu z możliwością blokowania. Zaplanuj osobny projekt IPS, jeśli firma go potrzebuje. Laptop poza podsiecią czujnika pojawi się w jego danych tylko wtedy, gdy monitorowany ruch przejdzie przez obserwowaną sieć.

## 1. Przygotuj źródło ruchu i czujnik

1. W przełączniku zarządzalnym wybierz **Traffic mirroring / Port mirroring / SPAN → Add session**. Ustaw **Source** na port lub sieć VLAN klienta w obu kierunkach, **Destination** na port nasłuchujący czujnika. Zapisz konfigurację. Nazwy przycisków zależą od modelu przełącznika. W czujniku użyj oddzielnego interfejsu do administracji i interfejsu nasłuchowego bez adresu IP. Każdy czujnik przypisuj do ruchu jednej firmy.
2. Na czujniku Ubuntu z zainstalowanym agentem Wazuh 5.0.0 pobierz Suricatę z repozytorium systemu. W **Agents management → Summary → Deploy new agent** możesz uzyskać polecenia instalacji agenta Linux dla własnej dystrybucji. Podczas rejestracji użyj osobnego tokena czujnika.

   ```bash
   sudo apt-get update
   sudo apt-get install -y suricata
   ip -brief link
   sudoedit /etc/suricata/suricata.yaml
   ```

3. W istniejącej sekcji `af-packet` ustaw `interface` na nazwę interfejsu nasłuchowego zwróconą przez `ip -brief link`. W `outputs → eve-log` ustaw `enabled: yes`, `filetype: regular`, `filename: eve.json` i pozostaw `alert` w `types`. Domyślny katalog logów to `/var/log/suricata/`. Ustaw tryb `0660` i grupę, która pozwala procesowi lokalnego agenta czytać plik, również po rotacji. Przetestuj konfigurację przed uruchomieniem.

   ```bash
   sudo suricata-update
   sudo suricata -T -c /etc/suricata/suricata.yaml
   sudo systemctl enable --now suricata
   sudo systemctl restart suricata
   sudo systemctl is-active suricata
   sudo stat /var/log/suricata/eve.json
   ```

   Sprawdź `sudo systemctl cat suricata`. Jeżeli pakiet uruchamia usługę z własnym interfejsem wskazanym w argumentach, ustaw tam ten sam interfejs zgodnie z instrukcją pakietu. [Suricata EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)

## 2. Przypisz czujnik i włącz natywne zbieranie

1. W **Agents management → Groups → Add new group** dodaj `sensor-kancelaria`. Przypisz agentowi czujnika `client-kancelaria` i `sensor-kancelaria`, np. z **Agents management → Summary**. Konfiguracja Windows ma filtr `os="Windows"`, a konfiguracja Suricaty ma `os="Linux"`.
2. Na Managerze przygotuj zweryfikowaną treść `agent.conf`. `msp_client` trafia do surowego rekordu JSON EVE jako oznaczenie źródła. Filtr dashboardu i monitorów korzysta z członkostwa w grupie `client-kancelaria` zapisanego w WCS.

   ```bash
   suricata_conf=$(mktemp)
   sed 's/{{CLIENT_ID}}/kancelaria/g' modules/suricata/agent.conf > "$suricata_conf"
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$suricata_conf"
   cat "$suricata_conf"
   ```

3. Wklej wynik w **Groups → sensor-kancelaria → Edit group configuration → Save**. Na czujniku po kilku minutach sprawdź stan agenta i rejestrowanie źródła.

   ```bash
   sudo systemctl is-active wazuh-agent
   sudo rg -i 'suricata|eve\.json|permission denied' /var/ossec/logs/ossec.log
   ```

   Jeżeli `rg` nie występuje na czujniku, użyj `sudo grep -Ei 'suricata|eve\.json|permission denied' /var/ossec/logs/ossec.log`.

## 3. Znormalizuj i wykrywaj zdarzenia EVE

1. W **Ruleset management → Overview → Draft → Integrations → Actions → Create** utwórz integrację `msp-suricata-eve`, kategoria **Security**. W **Ruleset management → Decoders** sprawdź, czy Draft ma już `decoder/core-wazuh-message/0`. Jeżeli nie ma, utwórz dodatkową integrację `msp-core`, kategoria **Other**, i dodaj do niej `modules/suricata/decoders/core-wazuh-message.yml` przez **Decoders → Actions → Create → YAML Editor**. Jeśli istniejący dekoder zapisuje surowy JSON pod inną nazwą pola tymczasowego, zaktualizuj odwołania w `eve-alert.yml` do tej nazwy.
2. W integracji `msp-suricata-eve` dodaj dekoder `eve-alert.yml` i zaimportuj `trojan-c2.yml` oraz `exfiltration.yml` z `modules/suricata/rules/wazuh/` przez **Rules → Actions → Create → YAML Editor**. Przy aktualizacji użyj edycji istniejących reguł w **Draft**. Przejdź do **Overview → Space actions → Promote** i promuj do **Test**.
3. W **Ruleset management → Log test** wybierz **Test**, **Integration → msp-suricata-eve**, w **Location** użyj `/var/log/suricata/eve.json` i wklej poniższy syntetyczny rekord. Oczekuj `rule.category` i dopasowania reguły trojana. Adresy należą do zakresów dokumentacyjnych.

   ```json
   {"event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"MSP synthetic C2 indicator","category":"A Network Trojan was detected"},"msp_client":"kancelaria"}
   ```

4. Promuj do **Custom** i w **Ruleset management → Detectors → Create detector** wybierz indeks `wazuh-events-v5-security`, przestrzeń **Custom** i integrację `msp-suricata-eve`. Zaznacz obie reguły i utwórz detektor. Dopasowania otrzymują poziom `high`. W **Explore → Discover** sprawdź `event.dataset: "suricata.eve"` oraz `wazuh.agent.groups: "client-kancelaria"`. Jeżeli standardowa integracja Suricaty jest także włączona, zweryfikuj `wazuh.integration.decoders` i `wazuh.space.name`, żeby rozpoznać oba strumienie przetwarzania.
5. W **Dashboard management → Saved Objects → Import** dodaj [msp-network-overview.ndjson](../modules/suricata/dashboards/msp-network-overview.ndjson). Otwórz **Explore → Dashboards → MSP — Suricata** i wybierz `client-kancelaria`. Monitor `high/critical` uwzględni znaleziska tego czujnika po przypisaniu grupy i włączeniu monitora klienta.
