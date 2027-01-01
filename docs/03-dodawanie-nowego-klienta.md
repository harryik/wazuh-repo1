# 03. Wdrożenie kolejnej firmy

Po odbiorze pierwszej instalacji wykonaj [etap CCS](07-cross-cluster-search.md). Kolejna firma dostaje własny Manager, Indexer i Dashboard Wazuh 5.0.0.

1. Skopiuj [kartę wdrożenia](../clients/example-client/client.env.example) do prywatnego rejestru wdrożeń. Nadaj stałe `CLIENT_ID`, `INSTALLATION_ID` oraz unikalny `CCS_ALIAS`. `CLIENT_ID` ma od 1 do 48 znaków, zaczyna się literą lub cyfrą i używa małych liter ASCII, cyfr oraz myślników.
2. W nowej instalacji utwórz grupę `client-<ID>`, `windows-base` i wybrane grupy ról. Uzgodnij ścieżki FIM stacji, zakres audytu i retencję dla tego klienta. [Profile i kolejność grup](08-profile-windows.md)
3. Wdróż agenta na urządzeniu testowym przez wrapper z właściwym `-ClientId` i `-DeviceRole`. Zainstaluj lokalne detektory, dashboard i monitory. Uruchom import monitorów z identyfikatorem klienta. Jeśli klient używa powiadomień, podaj ID kanału. Przetestuj przepływ lokalny. [Instrukcja wdrożenia](02-wdrozenie-pierwszego-klienta.md)
4. Dodaj nowy alias do centralnego Indexera. Przetestuj dozwolony zakres zapytań i separację między aliasami. [Kryteria odbioru CCS](07-cross-cluster-search.md#kryteria-odbioru-przed-wdrożeniem-kolejnej-firmy)
