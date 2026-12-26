# 01. Wymagania i architektura

## Przygotuj środowisko

- Manager, Indexer, Dashboard i agent w wersji **5.0.0**. Dla pilota użyj świeżej, wspieranej maszyny Linux i aktualnego Windows 11 x64. W przypadku innej wersji Windows sprawdź tabelę wymagań producenta.
- Przygotuj nazwę DNS Managera rozwiązywaną zarówno w biurze, jak i przez firmowy VPN, np. `siem.example.net`. Nazwa musi pojawić się na certyfikacie HTTPS listenera jako SAN (Subject Alternative Name, lista nazw, dla których certyfikat jest ważny).
- Otwórz `1517/TCP` do Managera z sieci agentów, a `443/TCP` do Dashboardu dla operatorów. Połączenia do Indexera i porty usług klastra zostaw w sieci administracyjnej. Dla laptopów poza biurem używaj istniejącego firmowego VPN lub zatwierdzonego dostępu do listenera.
- Przygotuj konto administracyjne Wazuh, Windows i Linux, zaufane certyfikaty oraz kanał testowy w poczcie, Slacku albo Teams. Przydziel zwykłym operatorom osobne konta po uruchomieniu.

Na **nowym hoście pilotażowym** zainstaluj oficjalny wariant all-in-one. Dobierz rozmiar hosta według tabeli Quickstart. Zachowaj podane przez instalator dane dostępowe w firmowym sejfie i zabezpiecz archiwum instalacyjne, które również zawiera hasła. [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html)

```bash
curl --fail --show-error --location --remote-name \
  https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh
sudo bash ./wazuh-install-5.0.0.sh -a -id
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
sudo ss -ltn 'sport = :1517'
```

Wejdź na `https://NAZWA-DASHBOARDU`, zaufaj właściwemu certyfikatowi zgodnie z polityką firmy, a następnie zaloguj się danymi z instalacji. W produkcji zaplanuj osobno pojemność, retencję, kopie zapasowe i odtwarzanie. Jeśli certyfikat listenera zawiera tylko adres instalacyjny, skonfiguruj certyfikat obejmujący docelową nazwę DNS przed wystawieniem tokena. Domyślna ścieżka certyfikatu listenera to `/etc/wazuh-manager/certs/remoted.pem`. [Ustawienia listenera](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/remote.html)

## Jak płyną dane

Agent czyta źródła systemowe i wysyła zdarzenia do Managera po HTTPS na `1517/TCP` z TLS 1.3. Token rejestracji zawiera adres Managera, informację potrzebną do zaufania jego certyfikatowi i poświadczenie rejestracji. Instalator wypełnia natywną konfigurację `<agent>` w `C:\Program Files (x86)\ossec-agent\ossec.conf`. Manager przetwarza logi i wysyła dane bezpośrednio do Indexera, gdzie detektory tworzą znaleziska, a monitory uruchamiają powiadomienia. Programy Managera znajdują się w `/var/wazuh-manager/bin/`, a konfiguracja pakietowa w `/etc/wazuh-manager/`. [Wazuh 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)

## Instalacja u klienta i przyszła centrala

Każdy klient ma własny Manager, Indexer i Dashboard, a jego agenci rejestrują się lokalnie. Instalacja klienta samodzielnie zbiera dane, wykrywa zdarzenia i obsługuje alerty. Docelowo uzgodniony zakres danych trafia z instalacji klienta do Technopartnera. Każda instalacja ma własną rejestrację agentów, certyfikaty i politykę retencji. Pierwszy pilotaż sprawdza lokalny przepływ na jednym laptopie testowym. [Plan przepływu do Technopartnera](06-audyt-wazuh-5.md#przepływ-danych-do-technopartnera)

## Dostęp dla wielu firm

- Przypisz każdy agent do dokładnie jednej grupy `client-*`. Windows dostaje również `windows-base` i opcjonalnie `windows-sysmon`, przypisywane po grupach bazowych. Czujnik sieciowy dostaje własną grupę `sensor-*`. Do identyfikacji klienta używaj `wazuh.agent.groups` w WCS.
- Wspólny dashboard jest dla operatorów MSP. Jeżeli klienci mają się logować, skonfiguruj izolację dokumentów (DLS) w Indexerze, dostęp do odpowiedniej przestrzeni Dashboardu i ograniczenia ról API Managera. Dla `example-client` filtr DLS na dozwolonych indeksach WCS ma postać `{"term":{"wazuh.agent.groups":"client-example-client"}}`. Sprawdź każdy indeks i każdą rolę na oddzielnym koncie testowym. Filtr na dashboardzie służy wyłącznie do nawigacji. [Role Wazuh](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html)
- Jeżeli klient wymaga odrębnej administracji, retencji lub granicy bezpieczeństwa obejmującej wszystkie dane, użyj oddzielnego stosu dla tej firmy. Ten sam szablon pasuje do obu modeli.
- Ustal podstawę prawną i retencję z osobą odpowiedzialną za ochronę danych. Nazwy plików, ścieżki, argumenty procesów i zapytania DNS mogą zawierać dane osobowe. Profil przykładowego klienta ma wyłączone przesyłanie różnic treści dokumentów. Powiadomienia zawierają nazwę klienta i monitora, a szczegóły pozostają w panelu.

## Słowniczek

| Pojęcie | Co to jest i po co je włączamy |
| --- | --- |
| FIM (File Integrity Monitoring) | Zapisuje utworzenie, zmianę lub usunięcie monitorowanego pliku, żeby zauważyć nietypową aktywność. |
| SCA (Security Configuration Assessment) | Sprawdza ustawienia systemu według polityki bezpieczeństwa, żeby znaleźć odstępstwa do przeglądu. Sama kontrola nie potwierdza zgodności z RODO. |
| Syscollector | Wbudowany spis systemu, sprzętu, aplikacji i poprawek, przydatny do utrzymania stacji. |
| Sysmon (System Monitor) | Narzędzie Microsoft Sysinternals zapisujące m.in. uruchomienia programów, wybrane połączenia i zmiany w rejestrze. |
| WCS (Wazuh Common Schema) | Wspólne nazwy pól zdarzeń, np. `event.code`, używane przy filtrowaniu i detekcji. |
| Sigma | Format YAML do zapisu reguł, które dopasowują znormalizowane zdarzenia do warunków detekcji. |
| Detektor i znalezisko | Detektor cyklicznie stosuje reguły do zdarzeń. Każde dopasowanie generuje znalezisko do analizy. |
| Monitor i kanał | Monitor sprawdza próg lub filtr. Kanał dostarcza wiadomość po uruchomieniu wyzwalacza monitora. |
| SPAN (Switched Port Analyzer) | Funkcja przełącznika kopiująca ruch z wybranych portów lub sieci na port czujnika, aby Suricata mogła go analizować. |
| Active Response | Automatyczne działanie na urządzeniu, np. blokada połączenia. Profil laptopów wyłącza wykonywanie takich działań. |
