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
