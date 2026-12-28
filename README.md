# Wazuh 5.0 dla wielu klientów

[![Walidacja Wazuh 5.0](https://github.com/harryik/wazuh-repo1/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/harryik/wazuh-repo1/actions/workflows/validate.yml)

Szablon dla dostawcy usług zarządzanych (MSP). Wazuh 5.0.0 działa jako samodzielny stos u pierwszego klienta. Zacznij od laptopa lub komputera testowego. Dostępne są trzy profile Windows dla stacji roboczej, serwera i kontrolera domeny. Telemetrię można rozszerzyć o Sysmon na stacjach roboczych, serwerach i DC oraz osobny czujnik Suricata.

Po odbiorze lokalnego wdrożenia podłącz centralny Indexer przez **Cross-Cluster Search** i przejdź testy odbioru przed wdrożeniem kolejnej firmy. Konfigurację z `central/` stosuje się dopiero na tym etapie.

```text
Agenci ── 1517/TCP HTTPS ──► lokalny Manager ──► lokalny Indexer ──► Dashboard i Alerting
```

1. [Wymagania i architektura](docs/01-wymagania-i-architektura.md) — przygotuj środowisko i dostęp.
2. [Pierwszy laptop klienta](docs/02-wdrozenie-pierwszego-klienta.md) — grupy, token, MSI, dashboard i monitory.
3. [Nowy klient](docs/03-dodawanie-nowego-klienta.md) — utwórz profil kolejnej firmy.
4. [Suricata](docs/04-modul-suricata.md) — uruchom opcjonalny czujnik sieciowy.
5. [Testy i troubleshooting](docs/05-testy-i-troubleshooting.md) — sprawdź każdy etap i znajdź przyczynę błędów.
6. [Audyt Wazuh 5.0](docs/06-audyt-wazuh-5.md) — telemetria, źródła i wyniki walidacji pilota.
7. [Cross-Cluster Search](docs/07-cross-cluster-search.md) — szablon połączenia, testy dostępu i wycofanie zmian.
8. [Profile Windows](docs/08-profile-windows.md) — grupy, audyt Windows i odbiór każdego profilu.
9. [Podpisane aktualizacje Sysmona](docs/09-aktualizacje-sysmona.md) — instalacja i dystrybucja przez grupy Wazuha.

`base/` zawiera ustawienia wspólne, `clients/` karty wdrożeń, `modules/` dodatki, a `scripts/` wrapper oficjalnego instalatora Windows. GitHub Actions sprawdza poprawność plików i skanuje historię pod kątem sekretów. Akceptację konfiguracji, import i poprawne dopasowanie reguł sprawdza się na pilotażowej instalacji Wazuh 5.0.0.

## Wzorce open source

- Wybrane filtry procesów, autostartu i DNS w profilu Sysmon pochodzą z profilu 74 na licencji CC BY 4.0. Zasady dostosowano do laptopów biurowych. [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config/tree/1836897f12fbd6a0a473665ef6abc34a6b497e31)
- Gotowe reguły Wazuh 5.0 znajdziesz bezpośrednio w [`base/rules/windows/`](base/rules/windows/) i [`modules/suricata/rules/`](modules/suricata/rules/). Wklejaj te pliki do edytora YAML w **Draft**. `sigma_id` przechowuje stabilny UUID reguły, a `logsource.product` wskazuje nazwę integracji. CI sprawdza składnię SigmaHQ i pola Wazuh Common Schema (WCS) z tych samych plików. [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) · [Format reguł Wazuh](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-sigma-rules.html)
- Wzorce Alerting i cyklu Wazuh 5.0 pochodzą z `adampielak/wazuh5-homelab-ruleset`. Monitory kubełkowe używają `composite`, a monitor krytycznych znalezisk wskazuje jawne strumienie i pomija dokumenty ze sprawą. CI sprawdza progi, izolację klientów i edycję sprawy na OpenSearch 3.6.0. Przepływ **Draft → Test → Custom → Security Analytics Detector** opisano w instrukcji wdrożenia. [Projekt referencyjny](https://github.com/adampielak/wazuh5-homelab-ruleset/tree/77c21ea7329b5aead020866a389606978a1ad194) · [Przykłady Windows w Log test](docs/05-testy-i-troubleshooting.md#przykłady-windows-do-log-test)

Po zmianie reguły uruchom walidację z katalogu repozytorium.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install PyYAML==6.0.5 jsonschema==4.26.0 pySigma==2.5.0
.venv/bin/python .github/validate_assets.py
```
