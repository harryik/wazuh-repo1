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

3. W istniejącej sekcji `af-packet` ustaw `interface` na nazwę interfejsu nasłuchowego zwróconą przez `ip -brief link`. W `outputs → eve-log` ustaw `enabled: yes`, `filetype: regular` i `filename: eve.json`. Jeśli plik jest przeznaczony dla tego pilota, w `types` ustaw tylko `alert`, którego używają obie reguły. Dodatkowe typy, takie jak `flow`, `dns` lub `http`, uzgodnij po pomiarze wolumenu i sprawdzeniu potrzeb innych odbiorców. Domyślny katalog logów to `/var/log/suricata/`. Ustaw tryb `0660` i grupę, która pozwala procesowi lokalnego agenta czytać plik, również po rotacji. Przetestuj konfigurację przed uruchomieniem.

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

1. W **Agents management → Groups → Add new group** dodaj `sensor-example-client`. Przypisz agentowi czujnika `client-example-client` i `sensor-example-client`, np. z **Agents management → Summary**. Konfiguracja Windows ma filtr `os="Windows"`, a konfiguracja Suricaty ma `os="Linux"`.
2. Na Managerze przygotuj zweryfikowaną treść `agent.conf`. Etykieta `client=example-client` zostanie dopisana do surowego JSON EVE. Dashboard i monitory korzystają z członkostwa w grupie `client-example-client` zapisanego w WCS.

   ```bash
   suricata_conf=$(mktemp)
   sed 's/{{CLIENT_ID}}/example-client/g' modules/suricata/agent.conf > "$suricata_conf"
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$suricata_conf"
   cat "$suricata_conf"
   ```

3. Wklej wynik w **Groups → sensor-example-client → Edit group configuration → Save**. Na czujniku po kilku minutach sprawdź stan agenta i rejestrowanie źródła.

   ```bash
   sudo systemctl is-active wazuh-agent
   sudo rg -i 'suricata|eve\.json|permission denied' /var/ossec/logs/ossec.log
   ```

   Jeżeli `rg` nie występuje na czujniku, użyj `sudo grep -Ei 'suricata|eve\.json|permission denied' /var/ossec/logs/ossec.log`.

## 3. Znormalizuj i wykrywaj zdarzenia EVE

1. W **Ruleset management → Overview → Standard → Integrations** włącz `suricata`. Wbudowany dekoder Wazuh 5.0.0 odczytuje EVE i mapuje sygnaturę oraz kategorię alertu do `rule.name` i `rule.category`.
2. W **Draft → Integrations** utwórz lub wybierz integrację `suricata` z kategorią **Security** dla własnych reguł. W **Rules → Actions → Create → YAML Editor** wklej `trojan-c2.yml` i `exfiltration.yml` z [modules/suricata/rules/](../modules/suricata/rules/). Przy aktualizacji edytuj istniejące reguły o tych samych `sigma_id`. W **Overview → Space actions → Promote** promuj z **Draft** do **Test**.
3. W **Ruleset management → Log test** wybierz **Test**, ustaw **Integration** na `suricata`, a **Location** na `/var/log/suricata/eve.json`. Wklej poniższy rekord. W **Normalization** sprawdź `wazuh.integration.name: suricata`, `event.kind: alert` i `rule.category`. W **Detection** oczekuj reguły **Suricata — oznaki trojana lub kanału sterowania**. Adresy w przykładzie pochodzą z zakresów dokumentacyjnych.

   ```json
   {"timestamp":"2026-12-24T20:06:00.000000+0000","flow_id":1234,"event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","src_port":52300,"dest_port":443,"proto":"TCP","alert":{"signature":"MSP synthetic C2 indicator","signature_id":1000001,"category":"A Network Trojan was detected","severity":1,"action":"allowed"},"client":"example-client"}
   ```

4. Promuj z **Test** do **Custom**. W **Ruleset management → Detectors → Create detector** wybierz indeks `wazuh-events-v5-security`, przestrzeń **Custom** i integrację `suricata`. Zaznacz obie reguły i włącz detektor. W **Explore → Discover** sprawdź `wazuh.integration.name: "suricata"` oraz `wazuh.agent.groups: "client-example-client"`. Dopasowania obu reguł otrzymują poziom `high`.
5. W **Dashboard management → Saved Objects → Import** dodaj [msp-network-overview.ndjson](../modules/suricata/dashboards/msp-network-overview.ndjson). Otwórz **Explore → Dashboards → MSP — Suricata** i wybierz `client-example-client`. Monitor `high/critical` uwzględni znaleziska tego czujnika po przypisaniu grupy i włączeniu monitora klienta.
