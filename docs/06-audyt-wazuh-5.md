# Audyt Wazuh 5.0.0 i plan pilotażu

## Zgodność konfiguracji

Projekt odpowiada architekturze Wazuh 5.0.0. Agent korzysta z rejestracji tokenem i komunikacji HTTPS z Managerem. Manager normalizuje dane do WCS i wysyła je bezpośrednio do Indexera, a detektory uruchamiają reguły w formacie Sigma Wazuh. Powiadomienia korzystają z Alerting. Nie znaleziono zależności od Filebeat ani starszych reguł XML Wazuh 4.x. [Informacje o wydaniu 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)

| Obszar | Wynik |
| --- | --- |
| Profile agentów | `verify-agent-conf` z oficjalnego obrazu Wazuh Manager 5.0.0 zaakceptował wszystkie cztery profile osobno i połączony profil Windows. Linuksowy walidator zgłosił oczekiwane ostrzeżenie dotyczące opcji `hotfixes`, która jest potrzebna do oceny podatności na Windows. |
| Reguły i dashboardy | Przeszła kontrola formatu Sigma, pól WCS oraz struktury i referencji plików zapisanych obiektów. Test działania wymaga importu w Dashboardzie, normalizacji zdarzeń i aktywnych detektorów. |
| Alerting | Przeszły cztery testy na OpenSearch 3.6.0 z syntetycznymi danymi. Obejmują progi, okna czasowe, filtrowanie grup i aktualizację spraw. Dostarczenie wiadomości, import do Indexera Wazuh i uprawnienia rzeczywistych kont sprawdź na instalacji pilotażowej. |
| Windows i Sysmon | Przeszły kontrola składni XML i statyczna analiza PowerShell. Na Windows pozostają do sprawdzenia instalacja MSI, rejestracja, zastosowanie filtrów Event Log i przyjęcie profilu przez Sysmon. |

## Zmiany ograniczające obciążenie i szum

- **Dzienniki Windows.** `System` zbiera zdarzenia krytyczne, błędy oraz czyszczenie dziennika i zmiany usług. `Application` zbiera zdarzenia krytyczne i błędy. Defender, wybrane zdarzenia Security i RDP pozostają w profilu bazowym. Pełny kanał PowerShell Operational można włączyć dla uzgodnionego przypadku. [Konfiguracja zbierania dzienników](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- **Jedno źródło zdarzeń procesów.** Profil bazowy pobiera Security 4688, jeśli generuje je polityka audytu Windows. Ostatnia grupa `windows-sysmon` zastępuje filtr Security wersją bez 4688 i zbiera Sysmon ID 1. Ten wariant wymaga działającego profilu Sysmona na stacji. [Konfiguracja grup](https://documentation.wazuh.com/current/user-manual/agent/agent-management/grouping-agents.html)
- **Sysmon.** Profil zachowuje uruchomienia procesów, SHA256 i autostarty. ID 3 i 22 dotyczą wybranych narzędzi. Wzbogacanie połączeń o odwrotny DNS jest wyłączone, a zdarzenia zapytań DNS ID 22 pozostają dostępne. ID 11 rejestruje wybrane rozszerzenia w Downloads, Desktop i Documents oraz wszystkie wpisy w Startup. Zapewnia to mniejszy zakres zbierania plików tworzonych przez aktualizacje i aplikacje w AppData. Szczegóły procesu nadal mogą zawierać wrażliwe argumenty. [Dokumentacja Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- **Skanowanie.** Syscollector ma interwał 6 godzin, z zachowaniem skanu przy starcie i inwentaryzacji poprawek. Przykładowy profil FIM ma pełny skan co 12 godzin, limit 200 plików/s oraz zachowuje obserwację w czasie rzeczywistym i `report_changes="no"`. Wazuh 5.0 zawsze buduje bazę FIM przy starcie. Limit jest wartością początkową do pomiaru, ponieważ wolniejsze skanowanie może wydłużyć czas do rozpoczęcia monitorowania w czasie rzeczywistym. [Konfiguracja FIM](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html)
- **Znaleziska.** Pojedynczy błąd logowania, zwykła edycja dokumentu, uwierzytelnienie RDP i rozpoznanie dysku to informacje do korelacji i analizy. Zachowano ich tagi MSP. Progi i działanie monitorów `high` i `critical` pozostają bez zmian. Zdarzenie 6416 dla klasy DiskDrive nie potwierdza użycia magistrali USB ani kopiowania danych. Samo rozszerzenie `.locked` lub zakodowany PowerShell wymaga kontekstu operatora.

## Pilotaż na Windows

1. Użyj jednego laptopa testowego i danych testowych. Przed instalacją sprawdź faktyczne ścieżki Dokumentów i Pulpitu. Jeśli laptop ma umożliwić przetestowanie obu wariantów, użyj dwóch profili testowych, z przekierowaniem do OneDrive i bez niego. Nie wyłączaj synchronizacji na koncie pracownika na potrzeby testu. [Odczyt folderów w PowerShell](02-wdrozenie-pierwszego-klienta.md#1-utwórz-grupy-i-wgraj-konfigurację)
2. Na tym samym laptopie powtórz podobny okres zwykłej pracy bez agenta, z agentem Wazuh i z agentem oraz Sysmonem. Osobno zmierz start i czas pierwszego skanu FIM. Porównaj CPU, RAM i operacje dyskowe oraz zapisz liczbę zdarzeń według kanału i ID. Uwzględnij pracę biurową i synchronizację plików. Wynik z jednego laptopa pozwala ocenić profil pilota, a wynik dla floty wymaga pomiaru na reprezentatywnych stacjach.
3. Przetestuj oba warianty zbierania procesów, zapis dokumentu, pojedynczy błąd logowania, autoryzowane RDP, rozpoznanie nośnika oraz testowe powiadomienie. Potwierdź zdarzenie surowe, jego normalizację, znalezisko i alert tam, gdzie jest oczekiwany. Reguły zatwierdzaj po testach w przestrzeni Test, przed promocją do Custom.
4. Zapisuj rutynowe logowania, podłączanie dysków i edycje dokumentów jako materiał do korelacji. Dopóki klient nie ustali priorytetów, używaj testowego kanału powiadomień. Porównaj liczbę faktycznych przypadków z liczbą znalezisk i sprawdź duplikaty z detektorów Standard i Custom, zanim zmienisz progi.
5. Zachowaj przetestowaną konfigurację grup i profil Sysmona. Aby osobno ocenić działanie samego agenta po wyłączeniu Sysmona, najpierw zdejmij grupę `windows-sysmon`, aby przywrócić subskrypcję Security 4688. Rozszerzenie wdrożenia uzależnij od zachowanej widoczności i uzgodnionych limitów obciążenia i szumu.

### Zakres FIM

Dokumenty i Pulpit są punktem startowym, gdy użytkownicy rzeczywiście zapisują tam pliki robocze. Jeżeli kluczowe pliki są w osobnym katalogu lokalnym lub synchronizowanym przez OneDrive, dodaj konkretne podfoldery po sprawdzeniu przeznaczenia i wolumenu. Sama obecność OneDrive nie oznacza, że Dokumenty i Pulpit zostały do niego przekierowane. Katalog współdzielony lub dane dostępne w chmurze oceniaj osobno, zależnie od miejsca przechowywania. [Konfiguracja zakresu FIM](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html)

Pomiń w profilu FIM całe `C:\Users`, `AppData`, pamięci podręczne, katalogi tymczasowe i cały OneDrive. W Pobranych profil Sysmon już obserwuje tworzenie wybranych typów plików i uruchamianie procesów. FIM dodaj tam tylko dla konkretnego wymagania, którego ten sygnał nie pokrywa. Wartości `report_changes="no"` ograniczają dane do metadanych i skrótów. Ścieżki i nazwy plików wciąż mogą zawierać dane klienta.

## Przepływ danych do Technopartnera

1. **Pilotaż u klienta.** Pierwszy klient zaczyna od nowej instalacji Wazuh 5.0.0. Agent wysyła zdarzenia do lokalnego Managera, który przekazuje je do lokalnego Indexera. Sprawdź lokalne detekcje i testowe powiadomienia bez połączenia z centralą.
2. **Pierwszy transfer.** Proponowany zakres na start to wybrane znaleziska `high` i `critical` oraz alerty z korelacji. Surowe logi, ścieżki dokumentów i pełne argumenty poleceń pozostają lokalnie, dopóki klient i Technopartner nie uzgodnią wyjątków, odbiorców i retencji. Zakres eksportu oraz miejsce obsługi spraw wymagają osobnej decyzji.
3. **Próba odbioru w centrali.** Przetestuj eksport z instalacji pilotażowej na danych syntetycznych. Nadaj każdej instalacji stały identyfikator i rozdziel dane oraz uprawnienia według klienta. Deduplikuj po identyfikatorze instalacji i identyfikatorze znaleziska albo alertu. Zweryfikuj przerwę łączności, wznowienie transmisji i próbę odczytu danych innego klienta przez konto z ograniczonym dostępem. Lokalny Wazuh ma działać podczas przerwy.
