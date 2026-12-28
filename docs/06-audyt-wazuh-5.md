# Audyt Wazuh 5.0.0 i plan pilotażu

## Zgodność konfiguracji

Projekt odpowiada architekturze Wazuh 5.0.0. Agent korzysta z rejestracji tokenem i komunikacji HTTPS z Managerem. Manager normalizuje dane do WCS i wysyła je bezpośrednio do Indexera, a detektory uruchamiają reguły w formacie Sigma Wazuh. Powiadomienia korzystają z Alerting. Nie znaleziono zależności od Filebeat ani starszych reguł XML Wazuh 4.x. [Informacje o wydaniu 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)

| Obszar | Wynik |
| --- | --- |
| Profile agentów | `verify-agent-conf` z oficjalnego obrazu Wazuh Manager 5.0.0 zaakceptował pierwotne profile pilota oraz połączony profil stacji roboczej. Linuksowy walidator zgłosił oczekiwane ostrzeżenie dotyczące opcji `hotfixes`, która jest potrzebna do oceny podatności na Windows. |
| Reguły i dashboardy | Przeszła kontrola formatu Sigma, pól WCS oraz struktury i referencji plików zapisanych obiektów. Test działania wymaga importu w Dashboardzie, normalizacji zdarzeń i aktywnych detektorów. |
| Alerting | Przeszły cztery testy na OpenSearch 3.6.0 z syntetycznymi danymi. Obejmują progi, okna czasowe, filtrowanie grup i aktualizację spraw. Dostarczenie wiadomości, import do Indexera Wazuh i uprawnienia rzeczywistych kont sprawdź na instalacji pilotażowej. |
| Windows i Sysmon | Przeszły kontrola składni XML i statyczna analiza PowerShell. Na Windows pozostają do sprawdzenia instalacja MSI, rejestracja, zastosowanie filtrów Event Log i przyjęcie profilu przez Sysmon. |

## Zmiany ograniczające obciążenie i szum

- **Dzienniki Windows.** `System` zbiera zdarzenia krytyczne, błędy, czyszczenie dziennika i zmiany usług. `Application` zbiera zdarzenia krytyczne i błędy. Security, Defender i RDP mają listy przyjmowanych zdarzeń opisane poniżej. [Konfiguracja zbierania dzienników](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- **Jedno źródło zdarzeń procesów.** Profil bazowy pobiera Security 4688, jeśli generuje je polityka audytu Windows. Ostatnia grupa `windows-sysmon` zastępuje filtr Security wersją bez 4688 i zbiera Sysmon ID 1. Ten wariant wymaga działającego profilu Sysmona na stacji. [Konfiguracja grup](https://documentation.wazuh.com/current/user-manual/agent/agent-management/grouping-agents.html)
- **Sysmon.** Filtry na stacji ograniczają zdarzenia przed przesłaniem do Managera. Wazuh subskrybuje wybrane ID, a poziom telemetrii pilota oceniaj na podstawie pomiarów według typu zdarzenia. [Zakres Sysmon](#zakres-sysmon)
- **Skanowanie.** Syscollector ma interwał 6 godzin, z zachowaniem skanu przy starcie i inwentaryzacji poprawek. Profil FIM stacji roboczej ma pełny skan co 12 godzin, limit 200 plików/s oraz zachowuje obserwację w czasie rzeczywistym i `report_changes="no"`. Wazuh 5.0 zawsze buduje bazę FIM przy starcie. Limit jest wartością początkową do pomiaru, ponieważ wolniejsze skanowanie może wydłużyć czas do rozpoczęcia monitorowania w czasie rzeczywistym. [Konfiguracja FIM](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html)
- **Znaleziska.** Pojedynczy błąd logowania, zwykła edycja dokumentu, uwierzytelnienie RDP i rozpoznanie dysku to informacje do korelacji i analizy. Zachowano ich tagi MSP. Progi i działanie monitorów `high` i `critical` pozostają bez zmian. Zdarzenie 6416 dla klasy DiskDrive nie potwierdza użycia magistrali USB ani kopiowania danych. Samo rozszerzenie `.locked` lub zakodowany PowerShell wymaga kontekstu operatora.

## Profil telemetryczny stacji roboczej

| Źródło | Zakres profilu | Uzasadnienie |
| --- | --- | --- |
| Security i RDP | 4625, 4648, 4624 typu 2 i 10 oraz RDP 1149. Osobno 1102, 4719, 4698, 4702, 4720, 4732, 4733 i 6416 dla klasy DiskDrive. | Umożliwia analizę logowań, zmian audytu, zadań i kont. Profil nie śledzi każdego udanego połączenia sieciowego typu 3 ani rutynowych zdarzeń przydzielenia specjalnych uprawnień 4672. [Zalecenia audytu Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) |
| Defender | Wykrycia i remediacja 1116–1119, blokady 1121 i 1123, stan i zmiany ochrony 5000, 5001, 5004, 5007, 5008, 5010, 5012 i 5013. | Pozwala odróżnić wykrycie, blokadę, nieskuteczną remediację i wyłączenie ochrony. Zdarzenia rutynowych skanów i trybu audytu ASR pozostają w dzienniku Windows. Zdarzenie 5007 warto zliczyć osobno, ponieważ obejmuje także prawidłowe zmiany konfiguracji. [Zdarzenia Defendera](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) |
| Sysmon | Uruchomienia procesów, wybrana aktywność sieciowa, operacje między procesami, pliki, rejestr i WMI. | Szczegółowe filtry działają w Sysmonie. Subskrypcja Wazuh filtruje kanał według ID. [Zgłoszenie dotyczące złożonych filtrów Sysmon w Wazuh 5.0.0](https://github.com/wazuh/wazuh/issues/42846) |

## Zakres Sysmon

| ID | Zakres i interpretacja |
| --- | --- |
| 1 | Uruchomienia procesów, w tym `cmd.exe` i PowerShell, wraz z wierszem poleceń startu procesu. Wbudowane polecenie wykonane w już otwartej sesji CMD może nie tworzyć nowego procesu. `SHA256` służy do identyfikacji pliku, a `IMPHASH` do porównań tablicy importów plików PE. Przy regułach Sigma sprawdź, czy używany zestaw WCS zachowuje odpowiednie pole i wartość. Koszt haszowania zmierz w pilocie. |
| 3, 22 | Połączenia i DNS dla tej samej listy narzędzi, m.in. CMD, PowerShell, curl, interpreterów skryptów i wybranych programów systemowych. Dodatkowy filtr ścieżek obejmuje procesy z `Users\Public` i `Downloads`. ProgramData i Temp nie są zbierane masowo. Zapytania do `.arpa` są odfiltrowane dla ID 22. |
| 6 | Ładowanie sterowników. Sprawdź wolumen po restarcie i aktualizacji Windows. |
| 8 | Tworzenie wątku przez proces z `Users\Public`, `Downloads`, `AppData\Local\Temp` lub `AppData\Roaming`, a także tworzenie wątku w LSASS bez względu na źródło. Dla pozostałych par procesów widoczność zależy od innych źródeł telemetrii. |
| 10 | Otwarcie LSASS z katalogu systemowego. Filtr pomija maski `0x400`, `0x1000` i `0x1400`, które obejmują zapytania o informacje o procesie. Inne maski są rejestrowane. Rekord opisuje otwarcie procesu i wymaga oceny źródła, maski i innych sygnałów. |
| 11 | Wybrane pliki wykonywalne, obrazy dysków, skrypty i skróty w katalogach użytkownika i `Users\Public`. W Temp, Roaming oraz ProgramData filtr ogranicza się do skryptów i skrótów. Osobno zbiera pliki ze Startup oraz `C:\Windows\System32\Tasks`. Dla instalacji Windows pod inną ścieżką dopasuj tę ostatnią regułę. |
| 12–14 | Autostart, wykluczenia i polityki Defendera, wartości `ImagePath` usług oraz `Debugger` pod Image File Execution Options. Utrzymuj istniejący kanał Defendera i audyt zadań w Security jako dodatkowe źródła. |
| 15 | Tylko strumień `Zone.Identifier` dla wybranych rozszerzeń. Pole `Contents` może zawierać URL, jeśli aplikacja zapisała go w ADS. Przed wykorzystaniem w analizie potwierdź, co Wazuh 5.0.0 zachowuje po normalizacji. Zapisany URL może zawierać wrażliwe dane, także w parametrach zapytania. |
| 19–21, 25 | Subskrypcje WMI i zmiany obrazu procesu. |

Źródła i ograniczenia zdarzeń opisuje [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Łączenie sygnałów i zamiana zdarzeń w znaleziska wymagają odpowiednich reguł detektora. Profil rozszerza zbieranie telemetrii.

Najpierw ustal, które ID, pary procesów i ścieżki odpowiadają za wolumen podczas normalnej pracy. Ewentualne wykluczenia oprzyj na potwierdzonym zachowaniu i konkretnych ścieżkach, szczególnie przy dostępie do LSASS i tworzeniu zdalnych wątków. Ogólne wykluczenie Defendera, procesów systemowych lub aktualizatorów może ukryć potrzebny kontekst.

## Pilotaż na Windows

Przejdź [odbiór rozszerzonego profilu Sysmon](05-testy-i-troubleshooting.md#odbiór-rozszerzonego-profilu-sysmon) na stacji testowej przed zastosowaniem go w całej flocie.

1. Użyj jednego laptopa testowego i danych testowych. Przed instalacją sprawdź faktyczne ścieżki Dokumentów i Pulpitu. Jeśli laptop ma umożliwić przetestowanie obu wariantów, użyj dwóch profili testowych, z przekierowaniem do OneDrive i bez niego. Nie wyłączaj synchronizacji na koncie pracownika na potrzeby testu. [Odczyt folderów w PowerShell](02-wdrozenie-pierwszego-klienta.md#1-utwórz-grupy-i-wgraj-konfigurację)
2. Na tym samym laptopie powtórz podobny okres zwykłej pracy bez agenta, z agentem Wazuh i z agentem oraz Sysmonem. Osobno zmierz start i czas pierwszego skanu FIM. Porównaj CPU, RAM i operacje dyskowe oraz zapisz liczbę zdarzeń według kanału i ID. Uwzględnij pracę biurową i synchronizację plików. Wynik z jednego laptopa pozwala ocenić profil pilota, a wynik dla floty wymaga pomiaru na reprezentatywnych stacjach.
3. Przetestuj oba warianty zbierania procesów, zapis dokumentu, pojedynczy błąd logowania, autoryzowane RDP, rozpoznanie dysku oraz testowe powiadomienie. Porównaj dziennik Windows i indeks Wazuh w tym samym oknie czasu. Sprawdź m.in. 4624 typu 2 lub 10 względem typu 3, 6416 klasy DiskDrive względem innego urządzenia oraz zdarzenia ochrony Defendera względem rutynowych wpisów skanowania. Potwierdź normalizację, znalezisko i alert, jeśli istnieje reguła dla danego zdarzenia. Reguły zatwierdzaj po testach w przestrzeni Test, przed promocją do Custom.
4. Zapisuj rutynowe logowania, podłączanie dysków i edycje dokumentów jako materiał do korelacji. Dopóki klient nie ustali priorytetów, używaj testowego kanału powiadomień. Porównaj liczbę faktycznych przypadków z liczbą znalezisk i sprawdź duplikaty z detektorów Standard i Custom, zanim zmienisz progi.
5. Zachowaj przetestowaną konfigurację grup i profil Sysmona. Aby osobno ocenić działanie samego agenta po wyłączeniu Sysmona, najpierw zdejmij grupę `windows-sysmon`, aby przywrócić subskrypcję Security 4688. Rozszerzenie wdrożenia uzależnij od zachowanej widoczności i uzgodnionych limitów obciążenia i szumu.

### Zakres FIM

Dokumenty i Pulpit są punktem startowym, gdy użytkownicy rzeczywiście zapisują tam pliki robocze. Jeżeli kluczowe pliki są w osobnym katalogu lokalnym lub synchronizowanym przez OneDrive, dodaj konkretne podfoldery po sprawdzeniu przeznaczenia i wolumenu. Sama obecność OneDrive nie oznacza, że Dokumenty i Pulpit zostały do niego przekierowane. Katalog współdzielony lub dane dostępne w chmurze oceniaj osobno, zależnie od miejsca przechowywania. [Konfiguracja zakresu FIM](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html)

Pomiń w profilu FIM całe `C:\Users`, `AppData`, pamięci podręczne, katalogi tymczasowe i cały OneDrive. W Pobranych profil Sysmon już obserwuje tworzenie wybranych typów plików i uruchamianie procesów. FIM dodaj tam tylko dla konkretnego wymagania, którego ten sygnał nie pokrywa. Wartości `report_changes="no"` ograniczają dane do metadanych i skrótów. Ścieżki i nazwy plików wciąż mogą zawierać dane klienta.

## Przepływ danych do Technopartnera

Pierwszy klient zaczyna od samodzielnej instalacji Wazuh 5.0.0. Odbiór obejmuje lokalne indeksowanie, detekcje, dashboard i powiadomienia. Po odbiorze uruchom odczyt uzgodnionych znalezisk przez CCS. Przetestuj uprawnienia, dashboard centrali i przerwę łączności przed wdrożeniem kolejnej firmy. [Etapy i kryteria odbioru CCS](07-cross-cluster-search.md)
