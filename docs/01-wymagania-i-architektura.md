# 01. Wymagania i architektura

## Przygotuj środowisko

- Manager, Indexer, Dashboard i agent w wersji **5.0.0**. Dla pilota użyj świeżej, wspieranej maszyny Linux i aktualnego Windows 11 x64. W przypadku innej wersji Windows sprawdź tabelę wymagań producenta.
- Przygotuj nazwę DNS Managera rozwiązywaną zarówno w biurze, jak i przez firmowy VPN, np. `siem.example.net`. Nazwa musi pojawić się na certyfikacie HTTPS listenera jako SAN (Subject Alternative Name, lista nazw, dla których certyfikat jest ważny).
- Otwórz `1517/TCP` do Managera z sieci agentów, a `443/TCP` do Dashboardu dla operatorów. Połączenia do Indexera i porty usług klastra zostaw w sieci administracyjnej. Dla laptopów poza biurem używaj istniejącego firmowego VPN lub zatwierdzonego dostępu do listenera.
- Przygotuj konta administracyjne Wazuh, Windows i Linux oraz zaufane certyfikaty. Kanał testowy w poczcie, Slacku albo Teams jest potrzebny, jeśli pilot ma wysyłać powiadomienia. Przydziel zwykłym operatorom osobne konta po uruchomieniu.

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

Każdy klient ma własny Manager, Indexer i Dashboard, a jego agenci rejestrują się lokalnie. Instalacja samodzielnie zbiera dane, wykrywa zdarzenia i obsługuje alerty. Pierwsze wdrożenie działa bez zdalnych połączeń CCS. Po jego odbiorze podłącz centralny Indexer i wykonaj testy przed wdrożeniem drugiej firmy. [Cross-Cluster Search](07-cross-cluster-search.md)

## Dostęp dla wielu firm

- Każdy agent należy do jednej grupy `client-*`. Windows dostaje też `windows-base` i jedną grupę roli. Na stacjach roboczych można dodać `windows-sysmon` jako ostatnią grupę. Czujnik sieciowy dostaje własną grupę `sensor-*`. [Profile Windows](08-profile-windows.md)
- Grupa klienta w `wazuh.agent.groups` obsługuje lokalne filtry dashboardu i monitorów. Każdy klient używa własnego Dashboardu i ról. Dostęp centrali do danych zdalnego klastra egzekwują role Indexera. [Role Wazuh](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html)
- Ustal zakres danych i retencję z klientem. Nazwy plików, ścieżki, argumenty procesów i zapytania DNS mogą zawierać dane osobowe. Profil stacji roboczej ma wyłączone przesyłanie różnic treści dokumentów. Powiadomienia z szablonów przekazują podsumowanie, a dostęp do szczegółów podlega uprawnieniom w panelu.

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
| Active Response | Automatyczne działanie na urządzeniu, np. blokada połączenia. Jeśli wyłączasz tę funkcję, ustaw `disabled=yes` w lokalnej sekcji `active-response` pliku `ossec.conf`. Agent ignoruje tę sekcję w grupowym `agent.conf`. |
