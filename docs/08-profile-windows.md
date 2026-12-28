# 08. Profile Windows dla Wazuh 5.0.0

Utwórz grupy dla używanych ról. Kolejność przypisania to `windows-base`, `client-<ID>`, jedna grupa roli, a na stacji roboczej opcjonalnie `windows-sysmon` jako ostatnia. Rolę instalatora ustaw parametrem `-DeviceRole`. Grupy lokalnych monitorów i widoków zachowują filtr `client-<ID>`. [Kolejność grup Wazuh](https://documentation.wazuh.com/current/user-manual/agent/agent-management/grouping-agents.html)

| Urządzenie | `-DeviceRole` | Grupa roli i konfiguracja | Zakres |
| --- | --- | --- | --- |
| Laptop lub komputer pracownika | `Workstation` (domyślny) | [windows-workstation](../base/agent/windows-workstation/agent.conf) | Filtr Security z bazy i FIM Dokumentów oraz Pulpitu. Opcjonalny profil Sysmon liczy procesy przez ID 1 i zastępuje Security 4688. |
| Windows Server bez roli DC | `Server` | [windows-server](../base/agent/windows-server/agent.conf) | Security obejmuje m.in. logowanie interaktywne i RDP, procesy, usługi, zadania oraz cykl życia lokalnych kont i grup. |
| Kontroler domeny | `DomainController` | [windows-domain-controller](../base/agent/windows-domain-controller/agent.conf) | Security obejmuje m.in. błędy logowania, błędy wstępnego uwierzytelniania Kerberos, blokady kont, zmiany członkostwa grup AD oraz audytowane zmiany obiektów katalogu. |

Profile serwera i DC zastępują subskrypcję kanału Security z bazy. Zachowują wspólne kanały System, Application, Defender i RDP oraz ustawienia SCA i Syscollector. Przypisz `windows-domain-controller` jako jedyną grupę roli na DC. Zweryfikuj dostępność wspólnych kanałów w danej instalacji Windows Server. Oba profile serwerowe korzystają z audytu procesów 4688. Przełącznik `-InstallSysmon` wybiera profil roli. Na serwerze i DC po sprawdzeniu Sysmona dodaj opcjonalną grupę `windows-sysmon-server` z [agent.conf](../base/agent/windows-sysmon-server/agent.conf). Ta grupa nie zmienia Security. Zweryfikuj 4688 i zawartość wiersza poleceń zgodnie z polityką audytu. Profile serwerowe nie dodają wzorców FIM Dokumentów i Pulpitu. Jeśli potrzebujesz FIM na serwerze, uzgodnij konkretne ścieżki i obciążenie oraz sprawdź też domyślne ustawienia lokalne agenta.

## Audyt Windows przed włączeniem profilu

Włącz uzgodnione podkategorie **Advanced Audit Policy Configuration** za pomocą GPO dla właściwej jednostki organizacyjnej. Potwierdź skuteczne ustawienia przez `auditpol /get /category:*`. Filtry Wazuh zbierają zdarzenia, które Windows już zapisał. [Zalecenia audytu Windows](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)

| Rola | Podkategorie do weryfikacji | Przykłady |
| --- | --- | --- |
| Stacja robocza | Zgodnie z tabelą pierwszego wdrożenia | 4625, 6416 dla klasy DiskDrive, 4688 lub Sysmon ID 1. |
| Serwer | Audit Logon, Process Creation, Security System Extension, Other Object Access Events, User Account Management, Security Group Management, Audit Policy Change | 4625, 4688, 4697, 4698, 4720, 4732, 4719. |
| DC | Audit Logon, Process Creation, Security System Extension, User Account Management, Security Group Management, Kerberos Authentication Service, Directory Service Changes, Audit Policy Change | 4625, 4688, 4697, 4740, 4728/4729, 4771, 5136, 4719. |

Dla błędów logowania i Kerberos sprawdź audyt porażek. Dla 4688 oraz zmian systemowych, kont i grup sprawdź audyt sukcesów. Dla 5136 włącz audyt sukcesów **Directory Service Changes** i ogranicz SACL do uzgodnionych obiektów i atrybutów AD. Zmierz wolumen przed rozszerzeniem zakresu. [Zdarzenie 5136](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136)

## Odbiór profilu

1. Zweryfikuj pliki grup narzędziem `verify-agent-conf` z Managera 5.0.0. Przypisz profil na reprezentatywnej maszynie testowej i sprawdź **Active**, kolejność grup i synchronizację.
2. Na serwerze porównaj zatwierdzone zdarzenie logowania i uruchomienia procesu z Event Viewer oraz z `wazuh-events-v5-*` w tym samym oknie czasu. Na testowym DC sprawdź kontrolowaną zmianę członkostwa grupy testowej i, jeśli włączono odpowiednią SACL, audytowaną zmianę obiektu. W Discover porównaj m.in. `event.code`, grupę roli i host. Licz znaleziska osobno od zdarzeń, gdyż wymagają dopasowania aktywnej reguły.
3. Na serwerze i DC potwierdź brak grup `windows-workstation` i `windows-sysmon`. W skutecznej konfiguracji sprawdź filtr Security i zakres FIM. Na stacji z Sysmonem porównaj jedno uruchomienie aplikacji z wpisem Sysmon ID 1 i upewnij się, że nie ma drugiego wpisu 4688 z tej subskrypcji.
4. Zmierz obciążenie i liczbę zdarzeń dla każdej roli przed szerszym rolloutem. Szczególnej uwagi wymagają procesy 4688 i zmiany katalogowe na DC.

## Migracja wcześniejszego pilota stacji roboczych

Zapisz dotychczasową konfigurację grupy `client-<ID>`. Przenieś jej ustawienia FIM Dokumentów i Pulpitu do `windows-workstation`, zachowując ścieżki dostosowane do klienta. Sprawdź porządek grup, szczególnie ostatnie miejsce `windows-sysmon` na stacjach, które go używają. Po synchronizacji i weryfikacji FIM usuń te wpisy z grupy klienta, zachowując jej członkostwo i pozostałe ustawienia. Wykonaj migrację przed dodaniem serwerów i DC.
