# Utrzymanie Indexera w pilocie

## Retencja

Szablony w [base/indexer](../base/indexer) ustawiają 30 dni dla zdarzeń i 90 dni dla znalezisk. Wiek liczy się od utworzenia indeksu zaplecza. Polityki sprawdzają rollover po 7 dniach albo po przekroczeniu progów rozmiaru lub liczby dokumentów. Puste indeksy nie są rolowane wyłącznie z powodu wieku.

W Dev Tools utwórz polityki przez `PUT _plugins/_ism/policies/msp-events-retention` i `PUT _plugins/_ism/policies/msp-findings-retention`, wklejając odpowiednie JSON-y. Polityki mają priorytet 1 i obejmują nowo tworzone indeksy zaplecza. Przed przełączeniem istniejących indeksów zrób snapshot i sprawdź ich wiek, aby świadomie objąć je nowym terminem usuwania.

Dla istniejących strumieni zdarzeń:

```http
POST _plugins/_ism/change_policy/.ds-wazuh-events-v5-*
{
  "policy_id": "msp-events-retention",
  "include": [{"state": "hot"}],
  "state": "hot"
}
```

Dla znalezisk użyj wzorca `.ds-wazuh-findings-v5-*` i identyfikatora `msp-findings-retention`. Przypisanie jest asynchroniczne. Sprawdź każdy indeks przez `GET _plugins/_ism/explain/<wzorzec>?show_policy=true`. Nie restartuj Indexera w trakcie przełączenia. [Retencja Wazuh 5.0](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html#managing-data-retention)

Jeśli po dwóch cyklach ISM indeks nadal jest w stanie `hot` i czeka na rollover według starej polityki, sprawdź jego wiek i snapshot. Na świeżych indeksach pilota zadziałało ponowne przypisanie przez `POST _plugins/_ism/remove/<dokładna-nazwa-indeksu>` i `POST _plugins/_ism/add/<dokładna-nazwa-indeksu>` z `{"policy_id":"<nowa-polityka>"}`. Weryfikuj każdą nazwę i przypisanie przez `explain`. Te operacje dotyczą polityki ISM.

## Snapshoty i próba odtworzenia

1. Utwórz katalog repozytorium z właścicielem `wazuh-indexer:wazuh-indexer` pod ścieżką dopuszczoną przez `path.repo` na węźle Indexera. Zarejestruj go przez `PUT _snapshot/wazuh-pilot-local`, wklejając [snapshot-repository-local.json](../base/indexer/snapshot-repository-local.json). Potwierdź dostęp przez `POST _snapshot/wazuh-pilot-local/_verify`.
2. Przez `POST _plugins/_sm/policies/msp-pilot-daily` utwórz politykę z [msp-pilot-daily.json](../base/indexer/msp-pilot-daily.json). Tworzy snapshot codziennie o 02:00 UTC, obejmuje strumienie zdarzeń i znalezisk oraz indeksy stanów i treści detekcyjnej. Utrzymuje maksymalnie siedem snapshotów z harmonogramu. W `GET _plugins/_sm/policies/msp-pilot-daily/_explain` sprawdź stan i wynik ostatniego uruchomienia.
3. Po pierwszym snapshocie sprawdź `state: SUCCESS` i zero nieudanych shardów. Odtwórz wybrany indeks zdarzeń oraz odpowiadający mu indeks znalezisk pod odrębnymi nazwami z prefiksem `restore-check-`, z `include_global_state: false`, `include_aliases: false` i blokadą zapisu. Porównaj znane zdarzenie z odpowiadającym mu znaleziskiem. Po weryfikacji usuń wyłącznie tymczasowe indeksy.
4. Przed produkcją przechowuj kopię poza serwerem Indexera i zabezpiecz również konfigurację usług, tożsamość agenta, klucze i certyfikaty zgodnie z instrukcją Wazuh. Repozytorium lokalne leży na dysku danych. W GitHub przechowuj wyłącznie szablony i instrukcje. [Kopie Wazuh](https://documentation.wazuh.com/current/backup-guide/creating/wazuh-central-components.html) · [Odtwarzanie snapshotów](https://docs.opensearch.org/latest/tuning-your-cluster/availability-and-recovery/snapshots/snapshot-restore/)

## Sprawdzenie dashboardu i monitora

Zaimportuj [MSP — przegląd klienta](../base/dashboards/msp-client-overview.ndjson), w razie aktualizacji nadpisując obiekty o tych samych identyfikatorach. Panel Windows Defender grupuje telemetrię według stacji, ścieżki i nazwy zagrożenia oraz rozróżnia wykrycie i kwarantannę.

Monitor powtarzających się logowań testuj w trybie `dryrun` na tymczasowym indeksie z syntetycznymi znaleziskami. Siedem zgodnych wpisów w oknie 10 minut nie uruchamia progu. Ósmy wpis dla tego samego adresu IP i grupy powoduje pojawienie się jednego wyniku. Wpisy innej grupy, spoza okna, z innego adresu lub bez adresu nie uzupełniają tego progu. Test uruchamiaj bez akcji powiadomień.
