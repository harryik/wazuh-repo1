# Wazuh 5.0 dla wielu klientów

[![Walidacja Wazuh 5.0](https://github.com/harryik/wazuh-repo1/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/harryik/wazuh-repo1/actions/workflows/validate.yml)

Szablon dla dostawcy usług zarządzanych (MSP), z pierwszym profilem `kancelaria` dla laptopów Windows. Zawiera wspólną konfigurację stacji, monitorowanie integralności plików (FIM) w folderach dokumentów, reguły detekcji i natywne powiadomienia. Opcjonalny czujnik Suricata dodaje widoczność sieciową.

```text
Laptopy Windows ─┐   1517/TCP HTTPS, TLS 1.3    bezpośrednio
Czujnik Linux ───┴─────────────────────► Manager ─────► Indexer ──► Dashboard
                                                           └──────► Powiadomienia
```

Zacznij na jednym laptopie testowym. Agent ma grupę wspólną `windows-base` i grupę klienta `client-kancelaria`. Widoki, detektory i monitory korzystają z indeksów Wazuh 5.0 i Wazuh Common Schema (WCS), czyli wspólnego formatu pól zdarzeń. Kancelaria jest pierwszą konfiguracją w modelu wieloklientowym. Zasady izolacji danych znajdziesz w poradniku architektury.

1. [Wymagania i architektura](docs/01-wymagania-i-architektura.md) — przygotuj środowisko i dostęp.
2. [Pierwszy laptop kancelarii](docs/02-wdrozenie-kancelaria.md) — grupy, token, MSI, dashboard i monitory.
3. [Nowy klient](docs/03-dodawanie-nowego-klienta.md) — utwórz profil kolejnej firmy.
4. [Suricata](docs/04-modul-suricata.md) — uruchom opcjonalny czujnik sieciowy.
5. [Testy i troubleshooting](docs/05-testy-i-troubleshooting.md) — sprawdź każdy etap i znajdź przyczynę błędów.

`base/` zawiera ustawienia wspólne, `clients/` profile firm, `modules/` dodatki, a `scripts/` wrapper oficjalnego instalatora Windows. GitHub Actions sprawdza poprawność plików i skanuje historię pod kątem sekretów. Akceptację konfiguracji, import i poprawne dopasowanie reguł sprawdza się na pilotażowej instalacji Wazuh 5.0.0.

## Wzorce open source

- Wybrane filtry procesów, autostartu i DNS w profilu Sysmon pochodzą z profilu 74 na licencji CC BY 4.0. Zasady dostosowano do laptopów biurowych. [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config/tree/1836897f12fbd6a0a473665ef6abc34a6b497e31)
- Reguły źródłowe używają składni Sigma z taksonomią WCS i stabilnym `id`. Wazuh 5.0 importuje pliki z podkatalogów `wazuh/`, gdzie ten sam UUID zapisany jest w `sigma_id`, a `logsource.product` wskazuje integrację. CI sprawdza schemat SigmaHQ i pola względem WCS 5.0.0. [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) · [Format reguł Wazuh](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-sigma-rules.html)
- Wzorce Alerting i cyklu Wazuh 5.0 pochodzą z `adampielak/wazuh5-homelab-ruleset`. Monitory kubełkowe używają `composite`, a monitor krytycznych znalezisk wskazuje jawne strumienie i pomija dokumenty ze sprawą. CI sprawdza progi, izolację klientów i edycję sprawy na OpenSearch 3.6.0. Przepływ **Draft → Test → Custom → Security Analytics Detector** opisano w instrukcji wdrożenia. [Projekt referencyjny](https://github.com/adampielak/wazuh5-homelab-ruleset/tree/77c21ea7329b5aead020866a389606978a1ad194) · [Przykłady Windows w Log test](docs/05-testy-i-troubleshooting.md#przykłady-windows-do-log-test)

Po zmianie źródłowej reguły odtwórz pliki importowe z katalogu repozytorium i zapisz obie wersje w tym samym commicie.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install PyYAML==6.0.5 jsonschema==4.26.0 pySigma==2.5.0
.venv/bin/python .github/validate_assets.py --write-wazuh
```
