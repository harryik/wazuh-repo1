# 07. Cross-Cluster Search po pierwszym wdrożeniu

## Etap 1 · samodzielny Wazuh 5.0.0 u pierwszego klienta

Wykonaj [lokalne wdrożenie](02-wdrozenie-pierwszego-klienta.md) i potwierdź, że agenci, detektory, dashboard i monitory działają w sieci klienta. Na tym etapie pozostaw transport Indexera wyłącznie w sieci administracyjnej klienta. Lokalny przewodnik nie wymaga konfiguracji z katalogu `central/`.

W prywatnym rejestrze wdrożeń zapisz `CLIENT_ID`, stały `INSTALLATION_ID` i zarezerwuj osobny `CCS_ALIAS` dla każdej instalacji. Możesz użyć identyfikatora instalacji jako aliasu (np. `example-client-prod-01`). Dodaj wersję Indexera, właściciela, planowaną nazwę DNS w sieci prywatnej i uzgodniony zakres dostępu. [Karta przykładowa](../clients/example-client/client.env.example) służy do ewidencji.

## Etap 2 · podłączenie centrali przed kolejnym klientem

```text
Agenci → lokalny Manager → lokalny Indexer → lokalny Dashboard i Alerting
                                  ↑
                          prywatny VPN, TLS transportu
                                  │
                        centralny Indexer ← centralny Dashboard
```

Centrala odpytuje Indexer klienta na żywo. Detektory, monitory, rejestracja agentów, kopie zapasowe i retencja są obsługiwane lokalnie. Zakres startowy to odczyt `wazuh-findings-v5-*`. Uzgodnij pola dostępne dla operatora, bo dokument znaleziska może ujawniać m.in. nazwę hosta lub ścieżkę pliku. Zdarzenia, indeksy stanu i indeksy systemowe pozostają poza rolą analityka.

1. Przygotuj centralny Wazuh Indexer w tym samym wydaniu 5.0.0. Zapisz wersje obu klastrów z `GET /` i sprawdź wymaganą rolę węzłów `remote_cluster_client`, jeżeli nadpisano `node.roles`. Zaloguj się do centralnego Indexera i potwierdź, że konfigurujesz właściwy klaster. [Dokumentacja CCS dla OpenSearch 3.6](https://docs.opensearch.org/3.6/search-plugins/cross-cluster-search/)
2. Zezwól koordynującym węzłom centrali na połączenie przez VPN do portu transportowego klienta (zwykle `9300/TCP`, sprawdź konfigurację). W trybie `sniff` osiągalne muszą być zarówno seed, jak i adresy publikowane przez węzły transportowe wybrane przez CCS. Przy nakładającej się adresacji lub NAT zaplanuj osobny punkt dostępowy w trybie `proxy`. Do CCS nie wystawiaj portu transportowego do Internetu. [Konfiguracja trybów CCS](https://docs.opensearch.org/3.6/search-plugins/cross-cluster-search/)
3. Przed podłączeniem uzgodnij obustronne zaufanie TLS transportu. Użyj certyfikatów węzłów z właściwymi nazwami SAN, zaufanymi CA i dopuszczeniem konkretnych tożsamości węzłów, np. przez `plugins.security.nodes_dn` tam, gdzie konfiguracja tego wymaga. Zachowaj weryfikację TLS oraz obecne wpisy dla węzłów lokalnych. Skopiuj konfigurację przed zmianą i zaplanuj ewentualny restart. Sprawdź lokalny przepływ po zmianach certyfikatów. [TLS OpenSearch Security](https://docs.opensearch.org/3.6/security/configuration/tls/)
4. W centrali uwierzytelnij analityka i nadaj uprawnienia potrzebne do korzystania z centralnej przestrzeni Dashboardu. Na zdalnym Indexerze zmapuj przekazywaną tożsamość lub jej role backendowe do roli z prawem wyszukiwania wyłącznie w zaakceptowanych indeksach lub strumieniach znalezisk. Uprawnienie `indices:admin/shards/search_shards` ma zastosowanie przy `ccs_minimize_roundtrips=false`. Zweryfikuj uprawnienia do zapytań, także przez API, zwykłym kontem analityka. Alias klastra, grupa agenta i filtr UI służą do identyfikacji i nawigacji. Dostęp egzekwują role Indexera. [Uprawnienia CCS](https://docs.opensearch.org/3.6/search-plugins/cross-cluster-search/#setting-permissions)
5. W Dev Tools centrali jako administrator wykonaj `PUT /_cluster/settings` z treścią [szablonu JSON](../central/ccs/remote-cluster.example.json). Podmień alias we wszystkich kluczach oraz adres i port transportu. Szablon wymaga dostępności źródła przez `skip_unavailable: false`, żeby awaria pierwszego klienta była widoczna w zapytaniu. Po dodaniu dalszych źródeł możesz stosować wyniki częściowe w widokach operacyjnych, jeśli dashboard pokazuje pominięte klastry. Raporty wymagające pełnych danych powinny weryfikować kompletność.
6. W centralnym Dashboardzie utwórz widok danych o wzorcu `example-client-prod-01:wazuh-findings-v5-*` z polem czasu `@timestamp`. W Discover porównaj jego wyniki z lokalnym panelem dla tego samego zakresu czasu. Klienta identyfikuj po aliasie zdalnego klastra. Identyfikatory agentów i nazwy hostów mogą się powtarzać między instalacjami.

## Kryteria odbioru przed wdrożeniem kolejnej firmy

- [ ] `GET /_remote/info` wskazuje `connected: true` dla oczekiwanego aliasu. Przykładowe zapytania są w [checks.http](../central/ccs/checks.http).
- [ ] Konto analityka odczytuje testowe znalezisko u pierwszego klienta i dostaje odmowę przy odczycie istniejącego strumienia zdarzeń. Konto bez roli zdalnej dostaje odmowę odczytu znalezisk.
- [ ] Centralny Discover pokazuje testowe znalezisko. Natywne lokalne widoki Wazuh i monitory sprawdzono w instalacji klienta. Jeśli centrala ma też używać konkretnych natywnych modułów Dashboardu, zweryfikuj je osobno z CCS.
- [ ] Podczas zaplanowanej przerwy VPN centrala wykrywa niedostępność źródła, a lokalny Wazuh zbiera i analizuje nowe zdarzenia. Po wznowieniu łączności centrala widzi dane z czasu przerwy w granicach retencji klienta.
- [ ] Przed dopuszczeniem drugiej instalacji do dostępu SOC sprawdzono rozdzielenie uprawnień, w tym odmowę odczytu drugiego aliasu przez konto ograniczone do pierwszego. Można wykorzystać drugi klaster testowy.

## Wycofanie połączenia

Na centralnym Indexerze przywróć ustawienia zapisane przed zmianą. Dla nowego aliasu w trybie `sniff` możesz usunąć wpisy trwałe, ustawiając ich wartości na `null`.

```http
PUT /_cluster/settings
{
  "persistent": {
    "cluster.remote.example-client-prod-01.mode": null,
    "cluster.remote.example-client-prod-01.seeds": null,
    "cluster.remote.example-client-prod-01.skip_unavailable": null
  }
}
```

Sprawdź, czy alias zniknął z `GET /_remote/info`. Wycofaj mapowanie roli i regułę VPN przydzielone do tego połączenia. Jeżeli zmieniano zaufanie transportowe, przywróć uzgodnioną konfigurację bez usuwania zaufania potrzebnego lokalnym węzłom lub innym połączeniom. Potwierdź działanie lokalnego przepływu.
