# 03. Nowa firma w 5 minut

Ta checklista zakłada gotowy stos, działający profil `windows-base`, przygotowany pakiet MSI i uzgodniony zakres monitoringu. Pięć minut dotyczy przygotowania profilu i grupy. Akceptacja dostępu, instalacja oraz testy wymagają osobnego czasu. Przykładowy identyfikator to `biuro-demo`.

1. W katalogu repozytorium utwórz profil na podstawie kancelarii. Identyfikator ma od 1 do 48 znaków i składa się z małych liter ASCII, cyfr i myślników. Powinien zaczynać się literą lub cyfrą.

   ```bash
   cp -r -- clients/kancelaria clients/biuro-demo
   sed -i 's/client-kancelaria/client-biuro-demo/g' clients/biuro-demo/agent.conf
   sed -i 's/^CLIENT_ID=kancelaria$/CLIENT_ID=biuro-demo/' clients/biuro-demo/client.env.example
   git diff --no-index -- clients/kancelaria clients/biuro-demo
   ```

   `git diff --no-index` zwraca `1` po znalezieniu różnic. Dopasuj foldery FIM i zakres audytu do nowej firmy. Jeżeli dodajesz wariant reguły FIM, nadaj mu nowe `id` w źródłowym YAML i wygeneruj plik importowy zgodnie z [README](../README.md#wzorce-open-source). Sprawdź `agent.conf` na Managerze.

   ```bash
   sudo /var/wazuh-manager/bin/verify-agent-conf -f "$PWD/clients/biuro-demo/agent.conf"
   ```

2. W **Agents management → Groups → Add new group** dodaj `client-biuro-demo`. W **Edit group configuration** wklej `clients/biuro-demo/agent.conf` i kliknij **Save**. Grupa `windows-base` jest wspólna. W **Agents management → Enrollment tokens → Create token** utwórz token dla pilota `biuro-demo`, z czasem `1h` i jednym użyciem, zgodnie z [instrukcją pierwszego wdrożenia](02-wdrozenie-kancelaria.md).
3. Na pierwszym laptopie uruchom jako administrator z katalogu repozytorium po pobraniu pakietu MSI zgodnie z instrukcją pierwszego wdrożenia.

   ```powershell
   $pilotToken = Read-Host 'Wklej jednorazowy token firmy biuro-demo' -AsSecureString
   .\scripts\deploy-wazuh-windows.ps1 -ClientId biuro-demo -ManagerHost 'siem.example.net' -EnrollmentToken $pilotToken
   Remove-Variable pilotToken
   Get-Service WazuhSvc
   ```

4. W **Agents management → Summary** potwierdź **Active**, `windows-base` i `client-biuro-demo`. W **Explore → Dashboards → MSP — przegląd klienta** wybierz `client-biuro-demo`. Wspólne reguły i detektory obsługują klientów z tymi samymi źródłami zdarzeń.
5. W **Explore → Notifications → Channels** utwórz `biuro-demo-soc`. Dodaj własne monitory zgodnie z przewodnikiem wdrożenia, podstawiając `CLIENT_ID='biuro-demo'` i ID nowego kanału. Zweryfikuj, że konto klienta widzi tylko swoje rekordy, używając [zasad izolacji](01-wymagania-i-architektura.md#dostęp-dla-wielu-firm). Uruchom [testy pilota](05-testy-i-troubleshooting.md) przed podłączeniem reszty urządzeń.
