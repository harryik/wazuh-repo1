# Utrzymanie Indexera w pilocie

## Retencja

Szablony w [base/indexer](../base/indexer) ustawiają 30 dni dla zdarzeń i 90 dni dla znalezisk. Wiek liczy się od utworzenia indeksu zaplecza. Polityki sprawdzają rollover po 7 dniach albo po przekroczeniu progów rozmiaru lub liczby dokumentów. Puste indeksy nie są rolowane wyłącznie z powodu wieku.

W Dev Tools utwórz polityki przez `PUT _plugins/_ism/policies/msp-events-retention` i `PUT _plugins/_ism/policies/msp-findings-retention`, wklejając odpowiednie JSON-y. Polityki mają priorytet 1 i obejmują nowo tworzone indeksy zaplecza. Przed przełączeniem istniejących indeksów sprawdź ich wiek i upewnij się, że kopia Proxmox obejmuje dane Indexera.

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

Jeśli po dwóch cyklach ISM indeks nadal jest w stanie `hot` i czeka na rollover według starej polityki, sprawdź jego wiek i dostępność kopii Proxmox. Na świeżych indeksach pilota zadziałało ponowne przypisanie przez `POST _plugins/_ism/remove/<dokładna-nazwa-indeksu>` i `POST _plugins/_ism/add/<dokładna-nazwa-indeksu>` z `{"policy_id":"<nowa-polityka>"}`. Weryfikuj każdą nazwę i przypisanie przez `explain`. Te operacje dotyczą polityki ISM.

## Kopia środowiska w Proxmox

Jeśli Wazuh działa w Proxmox, zweryfikuj, czy kopia całej maszyny lub kontenera obejmuje konfigurację Wazuh i katalog danych Indexera. Przy LXC sprawdź dodatkowe punkty montowania. Próbę odtworzenia uruchom w oddzielnej instancji, a następnie sprawdź stan usług i dostępność wcześniejszych zdarzeń oraz znalezisk. [Kopie Proxmox](https://github.com/proxmox/pve-docs/blob/master/vzdump.adoc)

## Sprawdzenie dashboardu i monitora

Zaimportuj [MSP — przegląd klienta](../base/dashboards/msp-client-overview.ndjson), w razie aktualizacji nadpisując obiekty o tych samych identyfikatorach. Panel Windows Defender pokazuje osobne wykrycia i działania według czasu, stacji, zagrożenia i ścieżki. Zmiany ustawień (`5007`) trafiają do oddzielnej tabeli z wartością poprzednią i nową. Szczegóły kodu, w tym brakujące pola, można sprawdzić w oryginalnym zdarzeniu.

Monitor powtarzających się logowań testuj w trybie `dryrun` na tymczasowym indeksie z syntetycznymi znaleziskami. Siedem zgodnych wpisów w oknie 10 minut nie uruchamia progu. Ósmy wpis dla tego samego adresu IP i grupy powoduje pojawienie się jednego wyniku. Wpisy innej grupy, spoza okna, z innego adresu lub bez adresu nie uzupełniają tego progu. Test uruchamiaj bez akcji powiadomień.
