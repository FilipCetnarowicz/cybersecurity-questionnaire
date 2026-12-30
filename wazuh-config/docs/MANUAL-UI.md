# Czynności Interaktywne i Weryfikacja w Wazuh Dashboard (`MANUAL-UI.md`)

Zgodnie z przyjętą hierarchią IaC (1. Pliki -> 2. REST API -> 3. Interfejs WWW), zdecydowana większość konfiguracji nakładana jest automatycznie przez `./deploy.sh`. Poniższa lista obejmuje **wyłącznie** kroki, które w Wazuh 5.0 wymagają interaktywnego zatwierdzenia lub testu wizualnego w przeglądarce (`https://wazuh-bench.lab.internal:443`).

## 1. Weryfikacja połączenia Dashboard <-> Server API
1. Zaloguj się do `https://wazuh-bench.lab.internal:443` jako `admin` (hasło `WAZUH_INDEXER_ADMIN_PASSWORD` z sejfu).
2. Przejdź do **Dashboard management -> Server API** i potwierdź, że karta `default` (`https://localhost:55000`, `run_as: true`) ma status **Online**.

## 2. Walidacja Log Test i promocja przestrzeni `Draft -> Test -> Custom` w Ruleset Management
W Wazuh 5.0 promocja zawartości z przestrzeni `Draft` do produkcyjnej przestrzeni `Custom` posiada interaktywną bramkę bezpieczeństwa z podglądem elementów oznaczonych do nadpisania:
1. Otwórz **Ruleset management -> Overview** i upewnij się, że selektor przestrzeni (prawy górny róg) wskazuje **Draft**.
2. Utwórz/zweryfikuj integracje `custom-core` (kategoria *Unclassified*) oraz `corp-pentest-custom` (kategoria *System Activity*) i wklej przygotowane pliki YAML z katalogów `detection/decoders/` oraz `detection/sigma-rules/` w edytorze YAML (**Decoders -> Create -> YAML Editor** oraz **Rules -> Create -> YAML Editor**).
3. W **Overview -> Space actions -> Edit** potwierdź ustawienie Root Decodera na `decoder/core-wazuh-message/0`.
4. Kliknij **Space actions -> Promote**, wpisz `promote`, aby przenieść zawartość do przestrzeni **Test**.
5. Otwórz **Ruleset management -> Log test**, przełącz przestrzeń na **Test**, wybierz integrację `corp-pentest-custom` i wklej przykładowy log HTTP/JSON w celu potwierdzenia poprawnej ekstrakcji pól WCS i dopasowania reguły Sigma.
6. Wróć do **Overview** (w przestrzeni **Test**), wybierz **Space actions -> Promote** i wypromuj przetestowaną zawartość do przestrzeni **Custom**.
7. W **Ruleset management -> Detectors** zweryfikuj lub aktywuj detektor `wazuh5-pentest-custom-detector-wazuh5-pentest-bench` na indeksach `wazuh-events-v5-*` (interwał: `1m`).



## 5. Przygotowanie widoku Case Management na czas porównania pentestowego
1. Przejdź do **Threat intelligence -> Threat Hunting -> Findings** i zapisz filtr widoku dla grupy obserwowanych hostów testowych.
2. Podczas pentestu otwieraj incydenty przyciskiem **Open case** bezpośrednio z wybranych rekordów *Findings*, co ułatwi zestawienie czasów detekcji (MTTD) z dotychczasową instancją.
