'use strict';

/**
 * Rozszerzone, przystępne wyjaśnienia (przycisk MORE) dla wszystkich 152 pytań Wazuh 5.0.
 * Pisane prostym i logicznym językiem dla osób mniej zagłębionych w szczegóły techniczne:
 *   - what: proste wytłumaczenie, o co chodzi w tym pytaniu i co oznaczają skróty
 *   - why:  konkretny wpływ na bezpieczeństwo, działanie firmy i wyniki podczas pentestu
 *   - tip:  krótka, praktyczna podpowiedź, co wybrać w typowym środowisku
 */

const QUESTION_MORE_INFO = {
  // ============================================================================
  // SEKCJA 1: Architektura Hosta, Sieć i Wymiarowanie Zasobów (Q001 - Q016)
  // ============================================================================
  deployment_env_name: {
    what: 'To po prostu czytelna etykieta (nazwa robocza) tego konkretnego serwera testowego — coś jak nazwa projektu na okładce segregatora. Pojawia się w nagłówkach wygenerowanych plików, w nazwach kanałów powiadomień oraz w raportach z testów.',
    why: 'Kiedy porównujesz dwie instancje Wazuh podczas pentestu (starą i nową), jednoznaczna nazwa eliminuje pomyłki przy przeglądaniu alertów, backupów i logów z obu maszyn jednocześnie.',
    tip: 'Wpisz krótką nazwę bez spacji i polskich znaków (np. wazuh5-pentest-lab lub wazuh-nowy-2026). Domyślna wartość sprawdzi się od razu.'
  },
  host_fqdn: {
    what: 'FQDN to pełny adres sieciowy tego serwera w Twoim wewnętrznym DNS, np. wazuh-bench.lab.internal (nazwa maszyny + nazwa domeny). Agenci na innych komputerach łączą się z serwerem właśnie po tej nazwie.',
    why: 'Wazuh 5.0 sprawdza certyfikat bezpieczeństwa serwera dokładnie tak samo jak przeglądarka sprawdza stronę banku. Jeśli nazwa serwera nie zgadza się z nazwą wpisaną w certyfikat (pole SAN), agenci odmówią wysłania logów.',
    tip: 'Podaj taką nazwę, pod którą ten serwer Ubuntu będzie widoczny w firmowym DNS (albo w pliku /etc/hosts). Jeśli jeszcze nie masz wpisu DNS, użyj planowanej nazwy i dodaj ją w sieci przed podpinaniem agentów.'
  },
  host_mgmt_ip: {
    what: 'To stały adres IPv4 serwera Ubuntu, na którym zainstalujesz Wazuh. Pod tym adresem będzie działał panel WWW (Dashboard) oraz administracyjne połączenie SSH.',
    why: 'Adres ten trafia zarówno do reguł zapory sieciowej (firewalla), jak i do certyfikatów szyfrujących. Serwer SIEM musi mieć stały adres IP — gdyby zmienił się z DHCP, agenci i przeglądarka przestaliby go widzieć.',
    tip: 'Wpisz statyczny adres IP swojej maszyny testowej Ubuntu 26.04 (możesz go sprawdzić na hoście komendą ip -4 a).'
  },
  separate_agent_interface: {
    what: 'Normalnie serwer ma jedną kartę sieciową (jeden adres IP) i obsługuje na niej zarówno panel WWW dla administratorów, jak i napływające logi ze wszystkich komputerów. Ta opcja pozwala rozdzielić ten ruch na dwie różne karty sieciowe / dwa adresy IP.',
    why: 'Gdy panel zarządzania (port 443) jest w osobnym segmencie sieci niż ruch od agentów (port 1517), nawet jeśli pentester przejmie zwykły serwer aplikacji, z tamtej sieci w ogóle nie „zobaczy” strony logowania do Wazuh.',
    tip: 'W prostym środowisku testowym z jedną kartą sieciową zostaw „Nie”. Włącz „Tak” tylko wtedy, gdy Twoja maszyna wirtualna ma faktycznie podpięte dwa interfejsy w różnych VLAN-ach.'
  },
  agent_listener_ip: {
    what: 'To adres IP drugiej, osobnej karty sieciowej serwera, przeznaczonej wyłącznie do odbierania logów od komputerów z zainstalowanym agentem Wazuh.',
    why: 'Wazuh Manager nasłuchuje wtedy na porcie 1517 wyłącznie na tym interfejsie, a generator dopisuje ten adres do certyfikatu TLS i reguł firewalla, żeby agenci mogli się bezpiecznie łączyć.',
    tip: 'Podaj stały adres IP interfejsu z VLAN-u serwerowego/produkcyjnego, z którego agenci mają bezpośrednią trasę sieciową do serwera Wazuh.'
  },
  external_nat_or_lb_san: {
    what: 'Jeśli agenci albo analitycy nie łączą się z serwerem po jego prawdziwym IP, tylko przez adres pośredni — np. Load Balancer, Reverse Proxy albo przekierowanie NAT na firewallu — ten „zewnętrzny” adres trzeba dopisać do certyfikatu serwera (pole SAN).',
    why: 'Wazuh 5.0 blokuje tworzenie tokenu rejestracyjnego dla adresu, którego nie ma w certyfikacie (zgłasza błąd 9025). Bez tego wpisu agenci łączący się np. przez NAT zostaną odrzuceni.',
    tip: 'Jeśli wszystkie testowe komputery są w tej samej sieci firmowej i łączą się wprost do IP/FQDN z Q002–Q003, zostaw to pole puste.'
  },
  vm_cpu_cores: {
    what: 'Liczba rdzeni procesora (vCPU), które przydzieliłeś maszynie wirtualnej z Ubuntu. Wazuh 5.0 na jednym serwerze uruchamia naraz trzy duże usługi: silnik analizy logów (Manager), bazę wyszukiwania (Indexer) i panel WWW (Dashboard).',
    why: 'Zbyt mało rdzeni sprawia, że podczas intensywnych skanów pentestowych lub pobierania bazy podatności CVE wykresy ładują się wolno, a alerty pojawiają się z opóźnieniem. Generator dopasowuje do tej liczby wątki pracy API i indeksowania.',
    tip: 'Minimum do uruchomienia to 4 vCPU, ale dla wygodnego testowania kilkudziesięciu maszyn zalecane jest 8 vCPU. Wpisz dokładną liczbę rdzeni swojej VM.'
  },
  vm_ram_gb: {
    what: 'Całkowita pamięć operacyjna RAM przydzielona maszynie z Ubuntu. Największym „pożeraczem” RAM-u jest baza wyszukiwania (OpenSearch w Wazuh Indexer), ale swoją część potrzebują też Manager (baza CVE) i system operacyjny.',
    why: 'Na podstawie tej liczby generator wylicza bezpieczny limit pamięci dla Javy (JVM Heap) i ostrzega na żywo, gdyby pamięć była za mała dla planowanej liczby komputerów — chroniąc serwer przed nagłym ubijaniem usług przez Linuxa (OOM Killer).',
    tip: 'Dla małego testu (do 25 agentów) wystarczy 8–16 GB RAM, dla 26–100 agentów celuj w minimum 16–32 GB RAM. Wpisz realny rozmiar RAM maszyny.'
  },
  vm_disk_gb: {
    what: 'Pojemność dysku twardego przeznaczonego na system i zbierane logi. Każdy monitorowany komputer wysyła dziennie dziesiątki lub setki megabajtów zdarzeń, a sama baza podatności CVE zajmuje kilkanaście gigabajtów.',
    why: 'Gdy dysk zapełni się powyżej ~85–90%, OpenSearch ze względów bezpieczeństwa przechodzi w tryb tylko do odczytu i przestaje zapisywać nowe alerty! Generator na żywo porównuje ten rozmiar z Twoją retencją i liczbą agentów.',
    tip: 'Na środowisko porównawcze z kilkudziesięcioma maszynami i 14-dniową historią surowych zdarzeń dobrze zarezerwować co najmniej 250–500 GB.'
  },
  disk_storage_profile: {
    what: 'Rodzaj dysku podpiętego pod serwer (szybki NVMe, zwykły SSD albo klasyczny dysk talerzowy HDD). Baza Wazuh Indexer wykonuje tysiące drobnych zapisów i odczytów na sekundę.',
    why: 'Wolny dysk HDD potrafi „zakorkować” cały system podczas pentestu, kiedy w krótkim czasie wpada lawina logów ze skanerów. Generator dostosowuje buforowanie zapisu systemu Linux (sysctl), żeby jak najlepiej wykorzystać posiadany dysk.',
    tip: 'Wybierz typ, który faktycznie masz na serwerze lub macierzy wirtualizacyjnej (w większości nowoczesnych serwerów będzie to NVMe lub standardowy SSD).'
  },
  expected_server_agents: {
    what: 'Przybliżona liczba serwerów (np. Linux, Windows Server, Kontrolery Domeny), na których zainstalujesz agenta Wazuh w trakcie testów.',
    why: 'Serwery generują znacznie więcej logów niż zwykłe laptopy pracowników (szczególnie kontrolery domeny i serwery WWW). Ta liczba wpływa na wyliczenie zapotrzebowania na dysk oraz na automatyczne limity jednoczesnych połączeń na Wazuh Managerze.',
    tip: 'Nie musi być co do jednej sztuki — podaj szacunkową liczbę z lekkim zapasem (np. jeśli masz 15 serwerów, wpisz 20).'
  },
  expected_workstation_agents: {
    what: 'Przybliżona liczba zwykłych komputerów i laptopów pracowników (stacji roboczych), które chcesz objąć monitoringiem w środowisku testowym.',
    why: 'Stacje robocze generują mniej zdarzeń niż serwery, ale przy większej liczbie nadal zwiększają liczbę otwartych połączeń sieciowych i miejsce potrzebne na historię logów. Generator uwzględnia je w kalkulatorze dysku i limitach połączeń.',
    tip: 'Jeśli testujesz same serwery bez stacji użytkowników, wpisz 0. W przeciwnym razie podaj orientacyjną liczbę testowanych stacji.'
  },
  host_timezone: {
    what: 'Strefa czasowa ustawiona w systemie operacyjnym serwera Ubuntu (np. Europe/Warsaw). Sama baza danych zapisuje zdarzenia w uniwersalnym czasie UTC, ale logi systemowe i harmonogramy backupów korzystają ze strefy hosta.',
    why: 'Po pentestach otrzymasz raport z godzinami ataków (np. „14:32 czasu polskiego”). Spójna strefa czasowa oszczędza ciągłego przeliczania godzin podczas sprawdzania, co i kiedy wykrył Wazuh.',
    tip: 'W Polsce zostaw domyślne Europe/Warsaw (ewentualnie UTC, jeśli wszystkie Wasze serwery w firmie działają wyłącznie na UTC).'
  },
  ntp_servers: {
    what: 'Adresy serwerów wzorcowego czasu (NTP), z którymi Ubuntu będzie automatycznie synchronizować swój zegar co kilka minut za pomocą usługi chrony.',
    why: 'Jeśli zegar serwera rozjedzie się z innymi maszynami choćby o kilka minut, przestaną działać tokeny rejestracyjne, certyfikaty mogą zostać uznane za nieważne, a kolejność zdarzeń w śledztwie powłamaniowym będzie przekłamana.',
    tip: 'Jeśli firma ma własne wewnętrzne serwery NTP (np. kontrolery domeny AD), wpisz ich adresy — działają bez dostępu do Internetu. Jeśli serwer ma wyjście na świat, domyślne serwery Głównego Urzędu Miar (GUM) są świetne.'
  },
  outbound_proxy_url: {
    what: 'Adres firmowego serwera pośredniczącego (proxy), przez który serwer Ubuntu musi przejść, jeśli nie ma bezpośredniego wyjścia do Internetu.',
    why: 'Wazuh 5.0 automatycznie pobiera z chmury Wazuh aktualną bazę podatności (CVE), reguły detekcji i listy złośliwych wskaźników (CTI). W firmach bez bezpośredniego Internetu bez wpisania proxy baza podatności będzie pusta.',
    tip: 'Jeśli Twój serwer testowy może łączyć się z Internetem bezpośrednio, zostaw to pole całkowicie puste. Wpisz adres (np. http://proxy.firma.local:3128) tylko wtedy, gdy ruch wychodzący wymaga proxy.'
  },
  disable_apt_repo_after_install: {
    what: 'Po zainstalowaniu pakietów Wazuh skrypt może zakomentować plik z adresem repozytorium APT, dzięki czemu zwykłe polecenie „apt upgrade” w Ubuntu nie zaktualizuje samo z siebie Wazuha w trakcie testów.',
    why: 'Przypadkowa aktualizacja w środku pentestu mogłaby zrestartować usługi, zmienić zachowanie reguł albo zniekształcić porównanie obu konfiguracji. To oficjalne zalecenie twórców Wazuh.',
    tip: 'Zostaw „Tak” — kiedy po testach będziesz chciał świadomie zaktualizować Wazuha, wystarczy odkomentować jedną linijkę w /etc/apt/sources.list.d/wazuh.list.'
  },

  // ============================================================================
  // SEKCJA 2: Kryptografia, PKI/TLS 1.3 i Hardening Hosta (Q017 - Q032)
  // ============================================================================
  pki_strategy: {
    what: 'Wszystkie elementy Wazuh (panel WWW, baza danych, manager i agenci) rozmawiają ze sobą szyfrowanym połączeniem HTTPS, więc potrzebują cyfrowych „dowodów tożsamości” — certyfikatów TLS. Tu decydujesz, czy serwer ma wystawić je sobie sam (lokalne CA), czy wgrasz certyfikaty z firmowego urzędu certyfikacji.',
    why: 'Lokalne CA uruchamia się samo w kilka minut i w pełni szyfruje ruch (jedyny minus to ostrzeżenie „nieznany wystawca” w przeglądarce przy wejściu do panelu). Firmowe CA sprawia, że przeglądarka firmowa od razu widzi zieloną kłódkę, ale wymaga ręcznego przygotowania plików przed startem.',
    tip: 'Do szybkiego postawienia środowiska porównawczego pod pentest najprościej zostawić „lokalne Root CA”. Firmowe PKI wybierz, jeśli bez problemu wystawiasz certyfikaty w firmowym AD CS.'
  },
  local_ca_key_algo: {
    what: 'Algorytm matematyczny używany do wygenerowania kluczy kryptograficznych lokalnych certyfikatów. RSA 4096-bit to sprawdzony klasyk o ogromnej długości klucza, a ECDSA P-384 to nowsza kryptografia krzywych eliptycznych — równie silna, ale szybsza przy nawiązywaniu połączeń.',
    why: 'Oba warianty są bardzo bezpieczne i zgodne ze współczesnymi standardami audytowymi. RSA 4096 ma najszerszą zgodność ze wszystkimi narzędziami diagnostycznymi, natomiast ECDSA P-384 mniej obciąża procesor przy dziesiątkach jednoczesnych połączeń.',
    tip: 'Jeśli nie masz specjalnego wymogu polityki kryptograficznej w firmie, zostaw domyślne RSA 4096-bit + SHA-384.'
  },
  local_cert_validity_days: {
    what: 'Liczba dni, przez jaką wygenerowane lokalnie certyfikaty serwera będą ważne od momentu utworzenia (np. 365 dni = 1 rok).',
    why: 'Certyfikaty ważne zbyt długo (np. 10 lat) bywają wytykane na audytach bezpieczeństwa, a nawet odrzucane przez nowoczesne przeglądarki. Z kolei zbyt krótki termin (np. 30 dni) wymaga częstej ręcznej rotacji.',
    tip: '365 dni to bezpieczny standard branżowy — certyfikat bez problemu przetrwa całą kampanię pentestów i retestów.'
  },
  tls13_ciphersuites: {
    what: 'Lista konkretnych algorytmów szyfrujących (szyfrów), których serwer pozwala używać agentom do szyfrowania przesyłanych logów w protokole TLS 1.3.',
    why: 'Każdy szyfr w TLS 1.3 jest nowoczesny, ale domyślna opcja wyłącza słabszy wariant 128-bitowy (AES-128) i zostawia wyłącznie najwyższą siłę 256-bitową (AES-256 i ChaCha20), co dobrze wygląda w raporcie z audytu kryptograficznego.',
    tip: 'Zostaw ustawienie domyślne („Tylko silne szyfry 256-bit”). Opcję „Wyłącznie AES-256” wybierz tylko przy ścisłych wymogach formalnych (np. wojskowych/CNSA).'
  },
  tls13_key_exchange_groups: {
    what: 'Mechanizm, dzięki któremu agent i serwer bezpiecznie ustalają wspólny klucz szyfrujący na starcie połączenia. Opcja domyślna używa nowoczesnych grup hybrydowych Post-Quantum (ML-KEM) połączonych z klasycznymi krzywymi — chroniąc ruch nawet przed przyszłymi komputerami kwantowymi („zbierz dziś, odszyfruj za lata”).',
    why: 'Ubuntu 26.04 i Wazuh 5.0 wspierają to natywnie, a dzięki liście zapasowej (X25519/P-384) starsze końcówki Windows lub Linux nadal połączą się bez błędu, po prostu wybierając klasyczną metodę z listy.',
    tip: 'Zostaw domyślną opcję hybrydową Post-Quantum z fallbackiem — daje maksymalne bezpieczeństwo bez psucia kompatybilności.'
  },
  agent_mtls_verification_mode: {
    what: 'W trybie standardowym tylko agent sprawdza certyfikat serwera (i przedstawia swój klucz rejestracyjny). Tryb mTLS (dwustronny TLS) oznacza, że serwer dodatkowo wymaga od każdego podłączanego komputera własnego certyfikatu X.509 podpisanego przez Twoje CA.',
    why: 'mTLS daje ekstremalnie wysoki poziom zaufania (nikt bez osobnego certyfikatu w ogóle nie nawiąże sesji TLS), ale oznacza ręczne lub automatyczne wgrywanie indywidualnego certyfikatu na każdy pojedynczy serwer i stację roboczą.',
    tip: 'Na środowisku testowym/porównawczym zdecydowanie zostaw „none” (standardowe uwierzytelnianie Wazuh 5.0 z tokenami i kluczami agentów po TLS 1.3). Włącz mTLS tylko, jeśli masz w firmie gotową dystrybucję certyfikatów na końcówki.'
  },
  host_firewall_engine: {
    what: 'Wbudowana zapora sieciowa (firewall) bezpośrednio na serwerze Ubuntu. Działa jak strażnik przy drzwiach maszyny: domyślnie blokuje wszystkie połączenia przychodzące i wpuszcza tylko ściśle wskazane porty i podsieci.',
    why: 'Podczas wewnętrznego pentestu skanery szybko odnajdą serwer SIEM. Firewall hostowy zamyka przed pentesterem dostęp do portów technicznych (np. bazy danych 9200 czy panelu 443 ze zwykłego biura) nawet gdyby firmowy firewall sieciowy miał lukę.',
    tip: 'Zostaw domyślny UFW — jest czytelny i łatwy do sprawdzenia komendą „sudo ufw status”. Wybierz nftables, jeśli wolisz czysty plik /etc/nftables.conf, a „none” tylko gdy firewall hosta koliduje z Waszym systemem zarządzania.'
  },
  allowed_dashboard_cidrs: {
    what: 'Lista adresów IP lub całych podsieci w zapisie CIDR (np. 10.20.10.0/24 oznacza wszystkie adresy od 10.20.10.1 do 10.20.10.254), z których wolno otworzyć panel WWW (Dashboard) oraz połączyć się po SSH z tym serwerem.',
    why: 'To jedna z najważniejszych barier bezpieczeństwa: jeśli wpuścisz tu tylko sieć administratorów/VPN, to pentester działający z sieci użytkowników nie zobaczy nawet ekranu logowania ani portu SSH serwera Wazuh.',
    tip: 'Podaj adresy podsieci administracyjnej, stacji SOC lub puli VPN, z której sam będziesz zarządzać tym serwerem. Pojedynczy adres IP wpisuj z maską /32 (np. 10.20.10.55/32).'
  },
  allowed_agents_cidrs: {
    what: 'Lista podsieci (zapis CIDR), w których stoją monitorowane serwery i stacje robocze mające prawo wysyłać swoje logi na port 1517 serwera Wazuh.',
    why: 'Ogranicza kontakt z serwerem wyłącznie do segmentów objętych monitoringiem — np. sieć Wi-Fi dla gości lub drukarki nie będą mogły nawet nawiązać połączenia z portem agentów.',
    tip: 'Wpisz wszystkie podsieci testowej infrastruktury, w których planujesz instalować agentów Wazuh (oddzielone przecinkami).'
  },
  ssh_port_ubuntu: {
    what: 'Numer portu TCP, na którym serwer Ubuntu odbiera zdalne połączenia terminalowe SSH (standardowo port 22).',
    why: 'Skrypt firewalla musi znać ten numer, żeby nie odciąć Cię od własnego serwera po włączeniu zapory! Walidator pilnuje też, żeby port SSH nie pokrywał się z żadnym portem Wazuha.',
    tip: 'Jeśli nie zmieniałeś portu SSH w Ubuntu, zostaw 22. Jeśli używasz niestandardowego (np. 2222), wpisz go tutaj dokładnie tak, jak masz w sshd_config.'
  },
  expose_manager_api_externally: {
    what: 'Wazuh Manager posiada własne REST API na porcie 55000 służące do zarządzania serwerem (dodawanie grup, sprawdzanie agentów). Domyślnie działa ono wyłącznie „wewnątrz” tego samego serwera (na adresie 127.0.0.1), więc korzysta z niego tylko lokalny Dashboard.',
    why: 'Ukrycie portu 55000 przed siecią całkowicie eliminuje ryzyko ataków zdalnych na API Managera podczas pentestu. Zewnętrzny dostęp jest potrzebny tylko wtedy, gdy inny serwer (np. SOAR albo narzędzie automatyzacji) musi zdalnie sterować Wazuhem.',
    tip: 'Zostaw „Nie” dla maksymalnego bezpieczeństwa. Zmień na „Tak” wyłącznie wtedy, gdy realnie łączysz zewnętrzny system (np. Shuffle SOAR) do portu 55000.'
  },
  allowed_manager_api_cidrs: {
    what: 'Lista zaufanych adresów IP lub podsieci (CIDR), które będą mogły połączyć się z otwartym portem 55000 Wazuh Manager API.',
    why: 'Port 55000 pozwala zarządzać całą flotą agentów, więc nawet po jego wystawieniu na sieć powinien być widoczny wyłącznie dla konkretnego serwera SOAR lub stacji administratora — nigdy dla całej firmy.',
    tip: 'Wpisz możliwie najwęższy zakres (najlepiej konkretny adres IP serwera SOAR z maską /32, np. 10.20.10.25/32).'
  },
  expose_indexer_api_externally: {
    what: 'Wazuh Indexer (baza OpenSearch) działa na porcie 9200. W instalacji na jednym serwerze (standalone) zarówno Manager, jak i Dashboard łączą się z nim wewnętrznie przez adres lokalny 127.0.0.1.',
    why: 'Baza na porcie 9200 przechowuje wszystkie zebrane logi i alerty. Jeśli pozostanie dostępna tylko lokalnie (127.0.0.1), żaden napastnik z sieci firmowej nie wyśle do niej ani jednego zapytania.',
    tip: 'Zostaw „Nie”. Zmień na „Tak” tylko jeśli zewnętrzny system raportujący (np. Grafana lub skrypt BI na innej maszynie) musi bezpośrednio odpytywać OpenSearch po porcie 9200.'
  },
  enable_kernel_sysctl_hardening: {
    what: 'Zestaw ustawień jądra systemu Linux (plik sysctl), który jednocześnie przygotowuje pamięć pod bazę OpenSearch i „uszczelnia” stos sieciowy oraz ochronę pamięci samego Ubuntu.',
    why: 'Chroni serwer przed typowymi sztuczkami sieciowymi (np. fałszowaniem tras ICMP, zalaniem SYN flood) oraz utrudnia ewentualną analizę pamięci jądra po lokalnym włamaniu. Wymagane parametry pamięci OpenSearch są wgrywane zawsze, a ta opcja dokłada warstwę bezpieczeństwa CIS.',
    tip: 'Zdecydowanie zostaw „Tak” — nie wpływa negatywnie na działanie Wazuha, a podnosi odporność samego systemu Ubuntu.'
  },
  install_self_monitoring_agent: {
    what: 'Instaluje standardowego agenta Wazuh także na samym serwerze, na którym stoi Wazuh, aby system bezpieczeństwa pilnował również samego siebie (zmian w swoich plikach konfiguracyjnych, logowań SSH i otwartych portów).',
    why: 'Serwer SIEM to łakomy kąsek dla pentestera (przejęcie go pozwala wyłączyć alarmy i zatrzeć ślady). Lokalny agent natychmiast podniesie alarm, jeśli ktoś spróbuje grzebać w konfiguracji Wazuha, a dodatkowo odbiera logi Syslog z urządzeń sieciowych.',
    tip: 'Zostaw „Tak” — to kluczowy element bezpieczeństwa i wymagany element, jeśli włączasz zbieranie Sysloga (Q132) lub logów chmurowych (Q135).'
  },
  harden_ubuntu_sshd_and_auditd: {
    what: 'Włącza w Ubuntu dwa ważne zabezpieczenia: blokuje bezpośrednie logowanie po SSH na konto root (i ogranicza liczbę prób hasła do 3) oraz uruchamia systemowy dziennik auditd pilnujący każdego zapisu w plikach konfiguracji Wazuha.',
    why: 'Nawet jeśli ktoś zdobędzie dostęp do serwera po SSH, nie zaloguje się bezpośrednio jako root i zostawi trwały ślad każdej próby edycji plików w /etc/wazuh-*.',
    tip: 'Zostaw „Tak”, ale przed uruchomieniem skryptów upewnij się, że masz na Ubuntu zwykłe konto użytkownika z prawami sudo (skoro bezpośrednie logowanie root przez SSH zostanie zablokowane).'
  },

  // ============================================================================
  // SEKCJA 3: Komunikacja i Rejestracja Agentów Wazuh 5.0 (Q033 - Q047)
  // ============================================================================
  agent_https_port: {
    what: 'Numer portu sieciowego TCP, na którym serwer Wazuh odbiera wszystkie połączenia od agentów (zarówno pierwszą rejestrację nowego komputera, jak i codzienne przesyłanie logów).',
    why: 'Wazuh 5.0 łączy cały ruch agentów na jednym nowoczesnym, szyfrowanym porcie HTTPS (domyślnie 1517). Zmiana portu bywa potrzebna tylko wtedy, gdy 1517 jest już zajęty albo blokowany przez rygorystyczny firewall firmowy.',
    tip: 'Zostaw standardowy port 1517 — ułatwi to diagnozowanie i będzie zgodne z oficjalną dokumentacją Wazuh 5.0.'
  },
  agent_https_prefix: {
    what: 'Początkowa ścieżka w adresie URL listenera HTTPS (np. https://serwer:1517/wazuh-manager/...). Działa podobnie jak podfolder na stronie internetowej.',
    why: 'Przy standardowym prefiksie /wazuh-manager/ nie trzeba wpisywać dodatkowej ścieżki podczas generowania tokenów. Zmiana ma sens głównie wtedy, gdy stawiasz przed Wazuhem zaawansowany Reverse Proxy rozdzielający różne usługi pod jednym portem.',
    tip: 'Jeśli nie używasz własnego Reverse Proxy warstwy L7, zostaw domyślne /wazuh-manager/.'
  },
  https_max_body_size: {
    what: 'Maksymalny rozmiar jednej „paczki” logów, jaką agent może przesłać w pojedynczym żądaniu HTTPS do serwera.',
    why: 'Jeśli serwer przez chwilę straci połączenie i agent nazbiera sporo logów, wyśle większą paczkę. Zbyt mały limit sprawi, że serwer odrzuci takie paczki; zbyt duży pozwala z kolei zająć dużo pamięci jednym złośliwym żądaniem.',
    tip: 'Domyślne 10M to bardzo dobry kompromis. Zwiększ do 25M tylko wtedy, gdy masz bardzo ruchliwe Kontrolery Domeny AD z Sysmonem i wybierzesz profil paczek 5M w Q093.'
  },
  https_enroll_rate_limit: {
    what: 'Maksymalna liczba prób rejestracji nowych agentów na sekundę, jaką serwer przyjmie. Nadmiarowe próby otrzymują grzeczną odmowę „spróbuj później” (HTTP 429).',
    why: 'Chroni serwer przed prostym atakiem przeciążeniowym (DoS), w którym atakujący wysyła tysiące fałszywych próśb o rejestrację, żeby zatkać procesor serwera Wazuh.',
    tip: '25 rejestracji na sekundę to z ogromnym zapasem (w 10 sekund zarejestrujesz 250 maszyn), a jednocześnie skuteczna tarcza anty-DoS. Zostaw 25.'
  },
  https_cacerts_rate_limit: {
    what: 'Limit zapytań na sekundę o pobranie publicznego certyfikatu CA serwera (endpoint GET /cacerts, z którego agenci mogą pobrać zaufany certyfikat).',
    why: 'Zapytanie o certyfikat CA nie wymaga hasła, więc bez limitu atakujący w sieci mógłby zalać serwer milionem takich zapytań i spowolnić odbieranie prawdziwych alertów.',
    tip: 'Domyślna wartość 20 req/s w zupełności wystarczy do normalnej pracy i chroni przed zalaniem ruchem.'
  },
  remoted_max_handshakes_per_source: {
    what: 'Ogranicza, ile jednoczesnych „powitań” szyfrowanego połączenia TLS 1.3 może rozpocząć w tym samym momencie jeden konkretny adres IP.',
    why: 'Nawiązywanie silnego szyfrowania TLS 1.3 (szczególnie z kryptografią post-kwantową) kosztuje trochę pracy procesora. Bez tego limitu jeden zainfekowany komputer w sieci mógłby zasypać serwer setkami otwieranych połączeń naraz.',
    tip: 'Wartość 32 pozwala bez problemu działać nawet kilkudziesięciu komputerom za jednym wspólnym NAT-em, a jednocześnie blokuje ataki z pojedynczego hosta. Zostaw 32.'
  },
  agent_module_inventory_limit: {
    what: 'Górny limit liczby wpisów (plików w FIM, zainstalowanych pakietów, kluczy rejestru, testów CIS), jakie pojedynczy agent może zsynchronizować w swojej bazie z serwerem.',
    why: 'Chroni serwer i dysk przed sytuacją, w której np. przypadkowe podpięcie katalogu z milionem plików tymczasowych zatka całą bazę danych. Z drugiej strony zbyt mały limit na dużym serwerze WWW mógłby uciąć część monitorowanych plików.',
    tip: 'Domyślne 50 000 obiektów wystarcza na typowe serwery Linux/Windows. Wybierz 100 000, jeśli monitorujesz rozbudowane serwery aplikacyjne z ogromną liczbą plików.'
  },
  auth_disable_shared_password: {
    what: 'Decyduje, czy wyłączyć stare, statyczne jedno hasło dla wszystkich komputerów podczas rejestracji agenta i zezwolić wyłącznie na nowoczesne tokeny rejestracyjne Wazuh 5.0.',
    why: 'Statyczne hasło zapisane w jednym pliku nigdy samo nie wygasa i jeśli wycieknie podczas pentestu, atakujący może dopinać dowolne fałszywe agenty. Tokeny mają krótki czas życia (TTL), limit użyć i przypisaną grupę.',
    tip: 'Zostaw „Tak” — tokeny rejestracyjne są bezpieczniejsze i dużo wygodniejsze w zarządzaniu.'
  },
  enrollment_token_embed_ca: {
    what: 'Gdy generujesz token rejestracyjny do podpięcia nowego komputera, ta opcja dokleja w środku tokenu cały certyfikat Root CA serwera (zamiast samego jego skrótu kontrolnego).',
    why: 'Dzięki temu na nowym komputerze nie musisz wcześniej ręcznie kopiować pliku root-ca.pem — wystarczy jedna komenda z tokenem, a agent od razu wie, komu zaufać i weryfikuje certyfikat serwera.',
    tip: 'Zostaw „Tak” — ogromnie przyspiesza podłączanie maszyn w laboratorium testowym bez żadnego spadku bezpieczeństwa.'
  },
  enrollment_token_default_ttl: {
    what: 'Czas ważności (TTL = Time To Live), po którym wygenerowany token rejestracyjny automatycznie wygasa i przestaje działać.',
    why: 'Jeśli po instalacji agentów zapomnisz wyczyścić historię komend albo notatnik, a pentester znajdzie ten token po 2 dniach — przy TTL 24h token będzie już bezużytecznym kawałkiem tekstu.',
    tip: '24h to idealny balans na dzień instalacji środowiska. Wybierz 2h dla maksymalnego rygoru albo 7d, jeśli podpinasz maszyny etapami przez cały tydzień.'
  },
  enrollment_token_max_uses: {
    what: 'Maksymalna liczba komputerów, które można zarejestrować przy użyciu jednego wygenerowanego tokenu rejestracyjnego.',
    why: 'Gdy w grupie masz 20 serwerów i ustawisz limit na 25 użyć, to nawet w razie wycieku tokenu w trakcie wdrożenia atakujący nie zarejestruje Ci setek „śmieciowych” agentów zaśmiecających konsolę.',
    tip: 'Ustaw liczbę lekko większą niż rozmiar Twojej największej grupy maszyn (domyślne 25 pasuje do domyślnej liczby 20 serwerów).'
  },
  auth_use_source_ip: {
    what: 'Powoduje, że serwer zapamiętuje adres IP komputera w momencie jego rejestracji i oczekuje, że ten konkretny agent będzie później zgłaszał się z tego właśnie adresu.',
    why: 'Utrudnia atakującemu skopiowanie klucza agenta na swoją maszynę i podszywanie się pod istniejący serwer. Może jednak przeszkadzać laptopom, którym serwer DHCP codziennie zmienia adres IP.',
    tip: 'Jeśli monitorujesz głównie serwery ze stałymi IP (lub DHCP z rezerwacjami), zostaw „Tak”. Zmień na „Nie”, jeśli masz dużo laptopów ze zmiennymi adresami IP / roamingiem Wi-Fi.'
  },
  auth_purge_removed_agents: {
    what: 'Kiedy usuwasz starego lub skasowanego agenta z Wazuha, ta opcja usuwa całkowicie jego wpis z bazy kluczy (client.keys), zamiast tylko oznaczać go jako wyłączonego.',
    why: 'W środowiskach testowych maszyny wirtualne często się usuwa i stawia na nowo pod tą samą nazwą. Czyste usuwanie zapobiega błędom duplikatów przy ponownym podłączaniu tej samej nazwy hosta.',
    tip: 'Zostaw „Tak” — utrzymuje porządek w bazie agentów i ułatwia ponowne wdrażanie maszyn testowych.'
  },
  auth_force_disconnected_time: {
    what: 'Jeśli jakiś komputer spróbuje zarejestrować się pod nazwą serwera, który już istnieje w Wazuhu, ta opcja określa, jak długo ten istniejący serwer musi być wyłączony (offline), zanim Wazuh pozwoli nadpisać jego klucz.',
    why: 'Gdyby nadpisywanie działało od razu (0 minut), atakujący mógłby zarejestrować się jako „DC01” i odciąć prawdziwy Kontroler Domeny od wysyłania alertów! Próg 1h blokuje przejęcie aktywnie działającego serwera.',
    tip: 'Domyślne 1h świetnie chroni żywe serwery, a jednocześnie pozwala odtworzyć maszynę po awarii. Jeśli chcesz ręcznie zatwierdzać każdą reinstalację, wybierz „Zablokuj”.'
  },
  agents_disconnection_time: {
    what: 'Po jakim czasie braku „pulsu” (keepalive) od agenta serwer zmienia jego status w panelu z Active (zielony) na Disconnected (czerwony).',
    why: 'Jednym z pierwszych ruchów zaawansowanego pentestera po włamaniu bywa zatrzymanie usługi agenta bezpieczeństwa. Skrócenie tego czasu z 15 minut do 5 minut pozwala znacznie szybciej zauważyć, że ktoś „oślepił” dany serwer.',
    tip: '5 minut to złoty środek (szybki sygnał bez fałszywych alarmów przy chwilowym spadku sieci). Wybierz 2m tylko przy bardzo stabilnej sieci LAN.'
  },

  // ============================================================================
  // SEKCJA 4: Tożsamość, Integracja AD/LDAP/SSO, RBAC i Hardening API (Q048 - Q063)
  // ============================================================================
  auth_identity_provider: {
    what: 'Określa, skąd panel Wazuh Dashboard bierze konta i hasła osób logujących się do systemu: z własnej, osobnej bazy wewnętrznej czy z firmowego Active Directory / systemu logowania jednokrotnego (SSO: Entra ID, Keycloak, Okta).',
    why: 'Podczas wewnętrznego pentestu celem atakujących jest zazwyczaj przejęcie firmowego Active Directory. Jeśli Wazuh ma osobną bazę kont (niezwiązaną z AD), to nawet gdy pentester zdobędzie hasło Domain Admina, nadal NIE zaloguje się do Twojego SIEM-a i nie usunie dowodów!',
    tip: 'Na środowisko porównawcze pod pentest najbezpieczniej zostawić „Wyłącznie lokalna baza użytkowników”. Wybierz AD/OIDC/SAML tylko, gdy specjalnie chcesz przetestować logowanie firmowe.'
  },
  ldap_hosts: {
    what: 'Adresy kontrolerów domeny lub serwerów katalogowych LDAP wraz z numerem szyfrowanego portu LDAPS (zawsze 636, nie szyfrowany na czysto 389).',
    why: 'Wazuh używa szyfrowanego połączenia LDAPS, aby sprawdzać hasła analityków i pobierać ich członkostwo w grupach bez przesyłania haseł jawnym tekstem przez sieć.',
    tip: 'Podaj jeden lub dwa kontrolery domeny (oddzielone przecinkiem dla zapasu), np. dc01.firma.local:636,dc02.firma.local:636.'
  },
  ldap_bind_dn: {
    what: 'Pełna ścieżka (Distinguished Name) konta technicznego w Active Directory, którym Wazuh loguje się do katalogu, żeby móc wyszukać użytkownika i jego grupy.',
    why: 'To konto powinno być zwykłym kontem domenowym tylko do odczytu (nigdy Domain Admin!). Jego hasło nie trafia do repozytorium Git — wstrzykujesz je bezpiecznie na serwerze zgodnie z SECRETS.md.',
    tip: 'Utwórz dedykowane konto serwisowe bez uprawnień administracyjnych (np. svc-wazuh-ldap) i skopiuj jego atrybut distinguishedName z Active Directory.'
  },
  ldap_userbase: {
    what: 'Gałąź (kontener OU) w drzewie Active Directory, w której Wazuh ma szukać kont użytkowników próbujących się zalogować.',
    why: 'Zamiast przeszukiwać cały las AD (w tym konta komputerów, drukarek i zwolnionych pracowników), wskazanie konkretnego OU przyspiesza logowanie i ogranicza pulę kont, które w ogóle mogą próbować dostępu.',
    tip: 'Wskaż OU, w którym znajdują się konta zespołu IT/SecOps (np. OU=IT-Admins,DC=firma,DC=local).'
  },
  ldap_rolebase: {
    what: 'Gałąź (kontener OU) w Active Directory, w której znajdują się grupy bezpieczeństwa używane do nadawania ról (np. grupa administratorów Wazuh i grupa analityków SOC).',
    why: 'Dzięki temu zarządzasz dostępem do SIEM-a w jednym miejscu: dodanie pracownika do grupy w AD automatycznie nadaje mu odpowiednią rolę w Wazuh Dashboard.',
    tip: 'Wpisz ścieżkę OU przechowującą Wasze grupy bezpieczeństwa (np. OU=SecurityGroups,DC=firma,DC=local).'
  },
  oidc_connect_url: {
    what: 'Publiczny lub wewnętrzny adres konfiguracji Twojego dostawcy logowania SSO w standardzie OpenID Connect (zawsze kończy się na /.well-known/openid-configuration).',
    why: 'Pod tym adresem Wazuh automatycznie odczytuje wszystkie potrzebne linki logowania oraz klucze publiczne, którymi weryfikuje kryptograficznie, że token logowania naprawdę pochodzi z Twojego systemu SSO.',
    tip: 'Skopiuj gotowy „Discovery URL” / „OpenID Configuration Endpoint” z panelu Microsoft Entra ID, Keycloak, Okta lub Authentik.'
  },
  oidc_client_id: {
    what: 'Publiczny identyfikator aplikacji, który Twój dostawca SSO (np. Entra ID / Keycloak) nadaje po zarejestrowaniu w nim panelu Wazuh Dashboard.',
    why: 'Pozwala dostawcy SSO rozpoznać, która aplikacja prosi o zalogowanie użytkownika. Tajne hasło aplikacji (Client Secret) dodajesz dopiero później poza Gitem do bezpiecznego keystore.',
    tip: 'Wklej tu dokładny Client ID / Application ID z rejestracji aplikacji w swoim systemie SSO.'
  },
  saml_idp_metadata_url: {
    what: 'Adres URL pliku XML z metadanymi Twojego systemu logowania SAML 2.0 (lub lokalna ścieżka do pobranego pliku XML na serwerze Ubuntu).',
    why: 'Plik metadanych zawiera certyfikat podpisujący i adresy bramek logowania dostawcy tożsamości (IdP), dzięki czemu Wazuh potrafi zweryfikować podpisane odpowiedzi SAML.',
    tip: 'Skopiuj link „App Federation Metadata URL” z Entra ID / ADFS / Okta albo podaj ścieżkę lokalną np. /etc/wazuh-indexer/wazuh-indexer-security/idp-metadata.xml.'
  },
  sso_admin_backend_role: {
    what: 'Dokładna nazwa grupy w Twoim AD lub systemie SSO, której członkowie mają otrzymać pełne prawa administratora w Wazuh Dashboard i Wazuh Manager.',
    why: 'Tylko osoby z tej grupy będą mogły zmieniać konfigurację, dodawać reguły czy usuwać dane. Wszystkie pozostałe osoby nie dostaną uprawnień administracyjnych.',
    tip: 'Wpisz dokładną nazwę grupy (z uwzględnieniem wielkości liter), np. GRP-Wazuh-Admins.'
  },
  sso_analyst_backend_role: {
    what: 'Dokładna nazwa grupy w AD/SSO dla analityków bezpieczeństwa (SOC), którzy mają przeglądać alerty, badać incydenty i prowadzić sprawy (Cases), ale bez prawa psucia konfiguracji serwera.',
    why: 'Realizuje zasadę najmniejszych uprawnień (Least Privilege): codzienna praca w konsoli nie wymaga praw super-administratora, co zmniejsza szkody w razie przejęcia konta analityka.',
    tip: 'Wpisz nazwę grupy zespołu analityków, np. GRP-SOC-Analysts.'
  },
  create_pentest_auditor_role: {
    what: 'Tworzy gotową, odizolowaną rolę (i instrukcję założenia konta) „pentest_auditor” z dostępem wyłącznie do odczytu wykrytych alertów, podatności CVE i wyników CIS — bez możliwości edycji czegokolwiek.',
    why: 'Podczas podsumowania pentestu (tzw. debriefing / Purple Team) możesz bezpiecznie pokazać lub udostępnić wyniki detekcji osobie porównującej obie konfiguracje, mając pewność, że niczego nie zmieni ani nie skasuje.',
    tip: 'Zostaw „Tak” — konto samo w sobie nie działa dopóki nie ustawisz mu hasła wg SECRETS.md, więc nic nie ryzykujesz, a rola jest gotowa od ręki.'
  },
  manager_api_rbac_mode: {
    what: 'Określa domyślną filozofię przyznawania uprawnień w REST API Wazuh Managera: „white” (wszystko zabronione, chyba że jawnie pozwolono) albo „black” (wszystko dozwolone, chyba że jawnie zabroniono).',
    why: 'Tryb „white” (Zero Trust) gwarantuje, że nowo utworzone konto czy integracja nigdy nie dostanie przypadkowo dostępu do wrażliwych funkcji przez przeoczenie na liście zakazów.',
    tip: 'Zdecydowanie zostaw „white” — to jedyny słuszny standard w bezpiecznych wdrożeniach.'
  },
  manager_api_jwt_timeout: {
    what: 'Czas w sekundach, przez jaki ważny jest tymczasowy bilet dostępowy (token JWT) wydawany po zalogowaniu do Wazuh Manager API.',
    why: 'Jeśli ktoś w sieci lub na hoście przechwyci aktywny token sesyjny API, krótszy czas ważności (600 s = 10 minut zamiast 15 minut) ogranicza okno, w którym ten token da się wykorzystać.',
    tip: 'Domyślne 600 sekund działa bezproblemowo z Dashboardem i skryptami, jednocześnie podnosząc bezpieczeństwo.'
  },
  manager_api_max_login_attempts: {
    what: 'Ile razy pod rząd można podać złe hasło do Wazuh Manager API z jednego adresu IP, zanim serwer automatycznie zablokuje ten adres.',
    why: 'Fabryczna wartość (50 prób) pozwala skryptom atakującego na szybkie testowanie słowników haseł. Limit 10 prób błyskawicznie ucina próby zgadywania hasła.',
    tip: 'Zostaw 10 prób — to wystarczający zapas na ludzką literówkę, a jednocześnie skuteczna blokada dla automatów.'
  },
  manager_api_block_time: {
    what: 'Na ile sekund adres IP zostaje czasowo zablokowany przez Wazuh Manager API po przekroczeniu limitu nieudanych logowań z pytania Q061.',
    why: 'Przerwa 15-minutowa (900 s) skutecznie zniechęca narzędzia brute-force, a gdyby administrator sam się pomylił, po kwadransie dostęp wraca bez konieczności ręcznego odblokowywania.',
    tip: 'Domyślne 900 sekund (15 minut) to bardzo rozsądny kompromis.'
  },
  restrict_api_upload_configuration: {
    what: 'Blokuje możliwość zdalnej podmiany krytycznych ustawień połączenia Managera (sekcji <indexer> i wersji agentów) poprzez zapytania REST API.',
    why: 'Skoro konfigurujesz serwer jako kod (IaC), zmiany powinny trafiać przez pliki na serwerze, a nie przez zdalne API. Ta blokada uniemożliwia atakującemu z dostępem do API przekierowanie strumienia logów na swój fałszywy serwer.',
    tip: 'Zostaw „Tak” — wzmacnia model Infrastructure as Code i domyka wektor manipulacji konfiguracją.'
  },

  // ============================================================================
  // SEKCJA 5: Wazuh Indexer (OpenSearch 3.x), Retencja ISM i Archiwizacja (Q064 - Q077)
  // ============================================================================
  indexer_cluster_name: {
    what: 'Wewnętrzna nazwa klastra bazy danych OpenSearch (Wazuh Indexer). Nawet pojedynczy serwer działa technicznie jako jednoelementowy klaster o własnej nazwie.',
    why: 'Własna, unikalna nazwa (inna niż fabryczna) zapobiega przypadkowemu połączeniu się węzłów, gdybyś w tej samej sieci testowej miał uruchomiony inny serwer Wazuh lub OpenSearch.',
    tip: 'Zostaw domyślną nazwę lub dopasuj ją do nazwy swojego środowiska (bez spacji, np. wazuh-pentest-indexer).'
  },
  indexer_jvm_sizing_mode: {
    what: 'Wazuh Indexer działa w środowisku Java (JVM), któremu trzeba z góry przydzielić stały kawałek pamięci RAM (tzw. stertę / Heap). Tu wybierasz, czy generator ma ją wyliczyć automatycznie na podstawie RAM-u z Q008, czy wpiszesz ją ręcznie.',
    why: 'Jeśli dasz bazie zbyt mało RAM-u, zacznie mulić przy wyszukiwaniu. Jeśli dasz jej zbyt dużo (powyżej połowy RAM maszyny), zabraknie pamięci dla systemu Linux i Wazuh Managera, co spowoduje nagłe crashe usług.',
    tip: 'Zostaw tryb „Automatyczny optymalny (~30% RAM)” — został dobrany specjalnie pod serwer All-in-One. Wybierz ręczny tylko wtedy, gdy dokładnie wiesz, ile GB chcesz przydzielić.'
  },
  indexer_jvm_manual_gb: {
    what: 'Dokładna liczba gigabajtów pamięci RAM przydzielona na sztywno silnikowi Java w Wazuh Indexerze (ustawia jednocześnie -Xms i -Xmx na tę samą wartość).',
    why: 'Ustawienie identycznego minimum i maksimum zapobiega kosztownemu rozszerzaniu pamięci w trakcie pracy. Nigdy nie przekraczaj 50% RAM maszyny ani 31 GB (powyżej 31 GB Java przestaje kompresować wskaźniki i paradoksalnie traci pamięć).',
    tip: 'Przykładowo: przy 16 GB RAM bezpieczna wartość to 4–6 GB, a przy 32 GB RAM to 8–12 GB.'
  },
  indexer_memory_lock: {
    what: 'Zabrania systemowi Ubuntu przenoszenia pamięci bazy danych z szybkiego RAM-u na wolny plik wymiany na dysku (SWAP).',
    why: 'Kiedy baza OpenSearch zostanie zepchnięta do SWAP, potrafi „zamarznąć” na kilkanaście sekund w środku analizy alertów, a nawet rozłączyć komunikację z Managerem. Zablokowanie pamięci w RAM trzyma stałą szybkość.',
    tip: 'Zostaw „Tak” — to kluczowe zalecenie wydajnościowe dla każdego wdrożenia OpenSearch.'
  },
  indexer_audit_logging: {
    what: 'Włącza wewnętrzny dziennik audytu bezpieczeństwa w samej bazie danych Wazuh Indexer — zapisuje próby nieudanego logowania do bazy, odmowy dostępu (HTTP 403) oraz próby usuwania lub modyfikowania indeksów.',
    why: 'Daje Ci dowód, gdyby ktoś w trakcie pentestu próbował odpytywać bazę nieautoryzowanym kontem albo zatrzeć ślady w zebranych logach. Normalne codzienne operacje kont systemowych są wyłączone z audytu, żeby nie zaśmiecać dysku.',
    tip: 'Zostaw „Tak” — minimalny narzut na dysk, a bardzo wysoka wartość dowodowa.'
  },
  ism_findings_retention_days: {
    what: 'Ile dni Wazuh ma przechowywać wykryte incydenty i dopasowania reguł bezpieczeństwa (indeksy wazuh-findings-v5-*), zanim automatyczna polityka ISM (sprzątacz indeksów) skasuje najstarsze z nich.',
    why: 'Findings to „esencja” wykrytych ataków i alertów — zajmują znacznie mniej miejsca niż surowe logi. Przechowywanie ich przez 90 dni pozwala spokojnie porównać wyniki po zakończeniu pentestu oraz po poprawkach i retestach.',
    tip: 'Domyślne 90 dni to świetna wartość na testy porównawcze. Zwiększ do 180–365 dni tylko jeśli masz wymóg prawny/audytowy i odpowiednio duży dysk.'
  },
  ism_raw_events_retention_days: {
    what: 'Ile dni przechowywać wszystkie surowe, znormalizowane zdarzenia (indeksy wazuh-events-v5-*) — czyli nawet te logi, które nie wywołały żadnego gotowego alertu.',
    why: 'To bezcenny skarb przy pentestach! Jeśli pentester użył sprytnej techniki, której żadna reguła Sigma jeszcze nie złapała, to mając 14 dni surowych zdarzeń możesz po otrzymaniu raportu cofnąć się w czasie, znaleźć ślady ataku i dopisać brakującą regułę.',
    tip: '14 dni to świetny kompromis między możliwością analizy wstecznej a miejscem na dysku. Skróć do 5–7 dni, jeśli masz mniejszy dysk i kalkulator z lewej strony pokazuje ostrzeżenie.'
  },
  ism_rollover_max_size_gb: {
    what: 'Określa maksymalny rozmiar pojedynczej „paczki” (indeksu) w bazie danych. Gdy paczka urośnie do tego rozmiaru, system zamyka ją i otwiera nową (tzw. rollover), dzięki czemu starą można później łatwo skasować po upływie czasu retencji.',
    why: 'Baza nie potrafi usunąć połowy otwartego pliku — kasuje dopiero zamknięte paczki. Mniejszy próg (np. 10 GB zamiast 20 GB) daje bardziej precyzyjne zwalnianie miejsca na dysku.',
    tip: 'Dla dysków ~200–500 GB zostaw 10 GB. Wybierz 5 GB przy małym dysku (≤150 GB) albo 20 GB przy dużym dysku (>500 GB).'
  },
  cti_sync_interval_minutes: {
    what: 'Co ile minut Wazuh Indexer (moduł Content Manager) ma sprawdzać w chmurze Wazuh CTI, czy pojawiły się nowe bazy podatności CVE, nowe reguły detekcji lub świeże listy złośliwych IP/hashy (ThreatFox IOC).',
    why: 'Częsta synchronizacja sprawia, że świeżo opublikowane luki bezpieczeństwa szybciej pojawią się w Twoich raportach, ale w normalnej pracy 1 godzina w zupełności wystarcza.',
    tip: 'Zostaw standardowe 60 minut (Co 60 minut). Wybierz 360 minut tylko przy bardzo wolnym łączu lub restrykcyjnym proxy.'
  },
  security_analytics_detector_interval: {
    what: 'Co ile minut silnik detekcji (Security Analytics) uruchamia reguły Sigma na świeżo zebranych zdarzeniach, zamieniając podejrzane logi w widoczne alerty (Findings).',
    why: 'Bezpośrednio wpływa na szybkość reakcji podczas testów na żywo: przy 1 minucie widzisz atak w panelu niemal od razu, podczas gdy przy 5 minutach czekasz na kolejny cykl skanowania (ale serwer zużywa mniej CPU).',
    tip: 'Na czas pentestu i porównania zdecydowanie zostaw 1 minutę. Zwiększ do 2m lub 5m tylko na bardzo słabej maszynie (4 vCPU), jeśli procesor będzie stale obciążony.'
  },
  enable_local_index_snapshots: {
    what: 'Konfiguruje lokalny katalog na serwerze (/var/backups/wazuh-snapshots) jako oficjalne repozytorium kopii zapasowych (snapshotów) bazy danych OpenSearch.',
    why: 'Po zakończeniu pentestu możesz jednym poleceniem zrobić „zamrożoną” kopię wszystkich alertów i dowodów z tej tury testów, aby móc je później bezpiecznie zarchiwizować lub odtworzyć do porównania.',
    tip: 'Zostaw „Tak” — samo przygotowanie repozytorium nie zajmuje miejsca na dysku, dopóki nie wykonasz ręcznie snapshotu.'
  },
  dashboard_port: {
    what: 'Port TCP, pod którym otworzysz w przeglądarce graficzny panel Wazuh Dashboard (adres https://twoj-serwer:PORT).',
    why: 'Standardowy port HTTPS to 443 — nie trzeba go wtedy dopisywać na końcu adresu w przeglądarce i rzadziej bywa blokowany przez firmowe firewalle.',
    tip: 'Zostaw standardowy port 443. Zmień (np. na 8443) tylko wtedy, gdy na tej samej maszynie coś innego już zajmuje port 443.'
  },
  dashboard_session_idle_timeout_min: {
    what: 'Po ilu minutach bezczynności w przeglądarce panel Wazuh Dashboard automatycznie wyloguje analityka i poprosi ponownie o hasło.',
    why: 'Podstawowa higiena bezpieczeństwa (wymagana przez standardy ISO 27001 / CIS / PCI-DSS): chroni przed sytuacją, gdy ktoś odejdzie od odblokowanego biurka z otwartą konsolą administratora SIEM.',
    tip: 'Domyślne 30 minut to wygodny i bezpieczny standard. Na czas intensywnego monitorowania ekranu na żywo podczas pentestu możesz ewentualnie wydłużyć do 60 minut.'
  },
  dashboard_disable_telemetry_banners: {
    what: 'Wyłącza wysyłanie anonimowych statystyk użytkowania oraz pobieranie zewnętrznych banerów informacyjnych z poziomu przeglądarki Dashboardu i wtyczki Content Manager.',
    why: 'W bezpiecznych sieciach korporacyjnych i środowiskach testowych konsola bezpieczeństwa nie powinna nawiązywać zbędnych połączeń wychodzących z przeglądarki analityka.',
    tip: 'Zostaw „Tak” — czystszy ruch sieciowy i brak zbędnych powiadomień w interfejsie.'
  },

  // ============================================================================
  // SEKCJA 6: Centralne Grupy Agentów — Systemy Linux i DMZ (Q078 - Q093)
  // ============================================================================
  enable_linux_agents_monitoring: {
    what: 'Zamiast ręcznie konfigurować każdego Linuxa z osobna, Wazuh pozwala wrzucać serwery do gotowych „grup” (tu: linux-servers i opcjonalnie linux-dmz), które same rozsyłają im zasady bezpieczeństwa. W pakiecie agent pilnuje zmian w kluczowych plikach (FIM — jak plomba na konfiguracji), zapisuje uruchamiane komendy (Auditd) i sprawdza typowe oznaki włamania (EDR).',
    why: 'Wystarczy, że przy instalacji na serwerze Linux podasz nazwę grupy, a od razu zyskujesz spójny, mocny monitoring całej floty Linux bez ręcznego edytowania plików na każdej maszynie z osobna.',
    tip: 'Zostaw „Tak”, jeśli w testowanym środowisku masz choć jeden serwer Linux (Ubuntu, Debian, RHEL, Rocky itp.). Wyłącz tylko w sieci w 100% opartej wyłącznie na Windows.'
  },
  enable_linux_dmz_group: {
    what: 'DMZ to najbardziej narażona strefa sieci — stoją tam serwery wystawione na świat (strony WWW, Reverse Proxy, Nginx, Apache). Osobna grupa „linux-dmz” nakłada na nie ostrzejsze pilnowanie katalogów stron (/var/www) oraz logów HTTP niż na zwykłe serwery w środku firmy.',
    why: 'Pentesterzy z zewnątrz niemal zawsze zaczynają od ataku na serwery webowe. Dedykowana polityka DMZ błyskawicznie wychwyci próbę wgrania złośliwego pliku strony (web shella) lub skanowania aplikacji, bez zaśmiecania reguł dla zwykłych serwerów baz danych.',
    tip: 'Zostaw „Tak”, jeśli testujesz serwery WWW / Reverse Proxy. Jeśli masz tylko wewnętrzne serwery bez wystawionych aplikacji webowych, możesz ustawić „Nie”.'
  },
  linux_anti_tampering_uninstall: {
    what: 'Zabezpiecza pakiet agenta na Linuxie przed prostym odinstalowaniem komendą „apt remove wazuh-agent” — nawet gdyby włamywacz zdobył już pełne prawa administratora (root), system zażąda specjalnego tokenu z serwera Wazuh.',
    why: 'Utrudnia atakującemu szybkie usunięcie monitoringu z przejętej maszyny. Ma jednak swoją cenę: kiedy sam będziesz chciał legalnie odinstalować agenta, maszyna musi mieć dostęp do portu 55000 Manager API po autoryzację.',
    tip: 'W laboratorium testowym i na start najwygodniej zostawić „Nie” (domyślnie), żeby nie blokować sobie sprzątania maszyn. Włącz „Tak”, jeśli celowo testujesz odporność agentów na usunięcie (i pamiętaj o Q027).'
  },
  linux_fim_mode: {
    what: 'FIM (File Integrity Monitoring) to „cyfrowy alarm” na ważnych plikach systemowych — jak plomba na szafie z dokumentami. Tryb „Who-data” nie tylko natychmiast wykrywa zmianę pliku, ale też mówi dokładnie, KTÓRY użytkownik i JAKI program ją zrobił. „Real-time” wykrywa natychmiast sam fakt zmiany, a „Scheduled” sprawdza pliki dopiero raz na godzinę.',
    why: 'Gdy podczas pentestu ktoś dopisze swój klucz SSH albo zmodyfikuje /etc/passwd, w trybie „Who-data” od razu widzisz sprawcę (np. przejęty proces serwera WWW php-fpm), zamiast szukać po omacku.',
    tip: 'Zostaw rekomendowane „Who-data”. Zmień na „Real-time” tylko na starszych lub nietypowych serwerach Linux bez usługi auditd.'
  },
  linux_fim_report_changes: {
    what: 'Powoduje, że przy zmianie ważnego pliku tekstowego (np. konfiguracji SSH, harmonogramu cron czy sudoers) Wazuh pokaże Ci w konsoli dokładną różnicę „przed i po” (tzw. diff — co dokładnie dopisano lub skasowano). Pliki z hasłami (/etc/shadow) i klucze prywatne są celowo wykluczone, żeby ich treść nigdy nie wypłynęła.',
    why: 'Zamiast ogólnego komunikatu „plik /etc/crontab został zmieniony”, widzisz od razu wklejoną linijkę z adresem serwera atakującego — to skraca analizę incydentu z kilkunastu minut do kilku sekund.',
    tip: 'Zdecydowanie zostaw „Tak” — ogromny zysk przejrzystości przy zachowaniu pełnej ochrony haseł i kluczy.'
  },
  linux_fim_custom_paths: {
    what: 'Dodatkowe foldery z Twoimi własnymi aplikacjami lub skryptami firmowymi (poza standardowymi katalogami systemu jak /etc czy /usr/bin), które agent ma objąć ochroną przed nieautoryzowaną zmianą.',
    why: 'Wiele firm trzyma własne oprogramowanie, skrypty backupowe lub konfiguracje w katalogach /opt czy /srv. Jeśli pentester podmieni tam skrypt uruchamiany przez crona, Wazuh natychmiast to wyłapie.',
    tip: 'Domyślne /opt,/usr/local/bin to dobry start. Dopisz po przecinku inne ważne foldery swoich aplikacji, ale unikaj katalogów z ciągle zmieniającymi się bazami danych i logami.'
  },
  linux_fim_max_eps: {
    what: 'EPS (Events Per Second) to ogranicznik prędkości wysyłania alertów o zmianach plików z jednego komputera — maksymalna liczba zdarzeń na sekundę.',
    why: 'Podczas zwykłej aktualizacji systemu (apt upgrade) zmieniają się naraz tysiące plików. Ogranicznik 100 EPS sprawia, że taki pojedynczy serwer nie zatka sieci ani nie „zaleje” głównego serwera Wazuh burzą komunikatów.',
    tip: 'Domyślna wartość 100 EPS jest idealnie wyważona — nie trzeba jej zmieniać.'
  },
  linux_collect_auditd_logs: {
    what: 'Włącza zbieranie dziennika Linux Audit (/var/log/audit/audit.log) — to najbardziej szczegółowa „czarna skrzynka” w systemie Linux, zapisująca na poziomie jądra uruchamiane komendy, zmiany uprawnień i próby dostępu do wrażliwych plików.',
    why: 'Zwykłą historię wpisywanych poleceń (.bash_history) atakujący może wyłączyć jedną komendą. Zapisu z jądra Linuxa (auditd) nie da się tak łatwo oszukać — na pentestach to główne źródło wykrywania działań po włamaniu.',
    tip: 'Zdecydowanie zostaw „Tak” — bez auditd widoczność ataków na Linuxie spada drastycznie.'
  },
  linux_collect_journald_and_syslog: {
    what: 'Włącza zbieranie głównych dzienników systemowych Linuxa (systemd-journald oraz logów instalacji pakietów dpkg.log) — trafiają tam m.in. logowania SSH, użycie sudo, błędy usług i instalowanie nowych programów.',
    why: 'Nowoczesne Ubuntu zapisuje niemal wszystkie zdarzenia usług właśnie w journald. Bez tej opcji nie zobaczysz nawet nieudanych logowań SSH ani prób uruchomienia nowych usług przez włamywacza.',
    tip: 'Zostaw „Tak” — to absolutna podstawa monitoringu każdego serwera Linux.'
  },
  linux_web_server_logs_paths: {
    what: 'Lista ścieżek do plików logów serwerów WWW (Nginx, Apache) na maszynach z grupy DMZ, które agent ma na bieżąco czytać i przesyłać do analizy.',
    why: 'W logach dostępowych WWW zostają wyraźne ślady skanerów podatności (Nikto, Nuclei, sqlmap), prób wstrzyknięcia kodu (SQL Injection) czy wywoływania ukrytych backdoorów w PHP/JSP.',
    tip: 'Domyślne ścieżki pokrywają standardowe instalacje Nginx i Apache na Ubuntu/Debian. Jeśli Twój serwer WWW zapisuje logi w innym folderze (np. /var/log/caddy/), dopisz go po przecinku.'
  },
  linux_command_monitoring: {
    what: 'Pozwala agentowi co kilka minut uruchomić dwie bezpieczne komendy diagnostyczne na serwerze Linux: sprawdzenie otwartych portów nasłuchujących (ss -tulpn) oraz wyszukanie plików ze specjalnymi uprawnieniami administratora (bit SUID/SGID).',
    why: 'Jeśli pentester otworzy na serwerze ukryty port (tzw. bind shell) albo zostawi sobie tylną furtkę SUID pozwalającą wrócić na konto root, cykliczne sprawdzenie natychmiast to wykryje. Na zdalnych hostach wymaga dopisania jednej linijki zgody w konfiguracji agenta (opisanej w AGENTS-ENROLLMENT.md).',
    tip: 'Zostaw „Tak” na środowisku pentestowym — to świetna sieć zabezpieczająca na wypadek nietypowych backdoorów.'
  },
  linux_rootcheck_enabled: {
    what: 'Moduł „rootcheck” okresowo szuka na Linuxie klasycznych oznak głębokiego ukrywania się intruza (rootkitów): procesów ukrytych przed zwykłą listą „ps”, ukrytych otwartych portów oraz podejrzanych plików w katalogu /dev.',
    why: 'Zwykłe logi pokazują to, co system zgłasza normalnie, natomiast rootcheck próbuje wykryć nieuczciwe manipulacje samym systemem operacyjnym.',
    tip: 'Zostaw „Tak” — uruchamia się rzadko (co 6 godzin), więc praktycznie nie obciąża serwera.'
  },
  linux_sca_cis_enabled: {
    what: 'SCA (Security Configuration Assessment) to automatyczny „audytor” wbudowany w agenta: sprawdza na każdym Linuxie ponad sto ustawień bezpieczeństwa według światowych list kontrolnych CIS Benchmark (np. słabe uprawnienia plików, niebezpieczne opcje SSH, wyłączone zabezpieczenia jądra).',
    why: 'Zamiast czekać, aż pentester znajdzie prosty błąd konfiguracyjny na serwerze, dostajesz w panelu gotowy wynik procentowy i listę dokładnych rzeczy do poprawy jeszcze przed testami.',
    tip: 'Zostaw „Tak” — bardzo pomocne przy porównywaniu poziomu zabezpieczeń infrastruktury.'
  },
  linux_sca_interval: {
    what: 'Jak często agent Linux ma powtarzać pełny audyt zgodności z listą kontrolną CIS (oprócz skanu, który i tak wykonuje się od razu po uruchomieniu agenta).',
    why: 'Częstsze skany (co 6 godzin) szybciej odświeżają pasek postępu po wprowadzaniu poprawek bezpieczeństwa przed pentestem, a rzadsze (co 24h) minimalizują pracę dysku i CPU.',
    tip: 'Domyślne 12 godzin to optymalny standard dla większości serwerów.'
  },
  linux_docker_listener_enabled: {
    what: 'Włącza specjalny nasłuch zdarzeń silnika kontenerowego Docker na monitorowanych serwerach Linux (tworzenie, uruchamianie, zatrzymywanie kontenerów i ich uprawnień).',
    why: 'Jeśli na monitorowanych serwerach działają kontenery Docker, atakujący często próbują uruchomić uprzywilejowany kontener (--privileged), żeby „uciec” z kontenera na główny serwer. Bez tego modułu tego nie zobaczysz.',
    tip: 'Zostaw „Nie”, jeśli na testowanych serwerach Linux nie używasz Dockera (unikniesz niepotrzebnych komunikatów o braku gniazda Dockera). Włącz „Tak” tylko, gdy faktycznie monitorujesz hosty z Dockerem.'
  },
  agent_batch_profile: {
    what: 'Agenci Wazuh 5.0 nie wysyłają każdego pojedynczego logu osobnym połączeniem sieciowym — pakują je w małe paczki (batch) i wysyłają co kilka sekund. Tu wybierasz, czy paczki mają latać szybciej (co 3 sekundy), czy rzadziej i większe.',
    why: 'Na czas pentestu profil „Niskie opóźnienie (3s)” daje prawie natychmiastowy podgląd działań atakującego w konsoli. Większe paczki (5M) przydają się na ogromnie ruchliwych serwerach, ale wymagają większego limitu max_body_size w Q035.',
    tip: 'Zostaw domyślne „Niskie opóźnienie pod pentest (2M / 3s)” — idealne do testów na żywo.'
  },

  // ============================================================================
  // SEKCJA 7: Centralne Grupy Agentów — Windows i Active Directory (Q094 - Q109)
  // ============================================================================
  enable_windows_agents_monitoring: {
    what: 'Tworzy dedykowane, gotowe grupy konfiguracji dla komputerów i serwerów z systemem Microsoft Windows (zamiast ręcznego ustawiania każdego Windowsa osobno).',
    why: 'System Windows ma zupełnie inne źródła logów niż Linux (Dziennik Zdarzeń EventChannel, Rejestr, PowerShell, Active Directory). Wydzielenie osobnych grup gwarantuje, że agenci Windows dostaną wyłącznie działające u nich reguły bez błędów.',
    tip: 'Zostaw „Tak”, jeśli w testowanym środowisku są jakiekolwiek serwery lub stacje z Windows. Wyłącz tylko, jeśli testujesz środowisko w 100% linuksowe.'
  },
  enable_windows_dc_group: {
    what: 'Tworzy osobną, najbardziej czułą grupę konfiguracji „windows-dc” przeznaczoną wyłącznie dla Kontrolerów Domeny Active Directory (DC).',
    why: 'Kontroler Domeny to „skarbiec” całej firmy — główny cel każdego wewnętrznego pentestu. Osobna grupa włącza na nim monitorowanie folderów SYSVOL/NTDS oraz dzienników AD i DNS, których zwykłe serwery nie posiadają.',
    tip: 'Jeśli masz w środowisku Active Directory, bezwzględnie zostaw „Tak”. Wyłącz tylko w sieci bez domeny AD.'
  },
  enable_windows_workstations_group: {
    what: 'Wydziela osobną grupę „windows-workstations” dla zwykłych komputerów i laptopów pracowników, oddzielając je od serwerów aplikacyjnych („windows-servers”).',
    why: 'Na laptopach pracowników pilnuje się innych miejsc (np. folderu Autostart, otwierania podejrzanych skryptów z phishingu) niż na serwerach (np. katalogów serwera WWW IIS). Osobne grupy zapobiegają mieszaniu polityk.',
    tip: 'Zostaw „Tak”, jeśli podczas pentestu będą testowane również stacje robocze użytkowników. Jeśli testujesz wyłącznie serwery Windows, ustaw „Nie”.'
  },
  windows_sysmon_enabled: {
    what: 'Microsoft Sysmon to darmowy, oficjalny dodatek Microsoftu, który działa w tle na Windowsie i zapisuje o wiele dokładniejsze informacje niż domyślny Windows: pełne linie poleceń uruchamianych programów, ich sumy kontrolne (hashe), połączenia sieciowe i próby zaglądania w pamięć procesu z hasłami (LSASS).',
    why: 'To absolutny „game changer” podczas pentestu! Sam Windows ukrywa przed Tobą mnóstwo detali ataku — dopiero połączenie Sysmona z Wazuhem daje widoczność klasy komercyjnych systemów EDR.',
    tip: 'Zdecydowanie zostaw „Tak” i zainstaluj Sysmona (np. z popularną konfiguracją SwiftOnSecurity / Olaf Hartong) na testowych maszynach Windows.'
  },
  windows_security_channel_profile: {
    what: 'Kanał Windows „Security” to główny dziennik logowań i uprawnień w Windows, ale domyślnie potrafi produkować tysiące mało przydatnych wpisów o każdym pojedynczym pakiecie sieciowym zapory (tzw. szum WFP 5156/5158). Ta opcja określa, jak mocno filtrować ten szum już na komputerze Windows.',
    why: 'Odfiltrowanie bezwartościowego szumu sieciowego (profil domyślny) oszczędza nawet 70% miejsca na dysku i obciążenia serwera Wazuh, zachowując 100% kluczowych zdarzeń z ataków na hasła i Active Directory.',
    tip: 'Zostaw domyślny „Pełny profil detekcji pentestowej z odfiltrowaniem szumu”. „Pełny niefiltrowany” wybieraj tylko wtedy, gdy masz bardzo duży dysk NVMe i specjalną potrzebę logowania każdego połączenia WFP.'
  },
  windows_powershell_scriptblock: {
    what: 'Włącza zbieranie dziennika PowerShell Operational — w szczególności zdarzenia nr 4104 (ScriptBlock Logging), które zapisuje pełną, odszyfrowaną treść każdego skryptu PowerShell wykonywanego na komputerze.',
    why: 'Pentesterzy uwielbiają uruchamiać ukryte, zakodowane skrypty PowerShell prosto w pamięci RAM (bez zapisywania pliku na dysku). Dzięki Event ID 4104 Windows sam zapisuje już rozkodowaną treść skryptu, a Wazuh natychmiast ją widzi.',
    tip: 'Zdecydowanie zostaw „Tak” (i pamiętaj o włączeniu ScriptBlock Logging przez GPO na maszynach Windows).'
  },
  windows_defender_channel: {
    what: 'Zbiera logi z wbudowanego antywirusa Microsoft Defender — zarówno alarmy o wykrytych zagrożeniach (1116/1117), jak i sygnały sabotażu, gdy ktoś wyłącza ochronę w czasie rzeczywistym albo dodaje folder do wyjątków (5001/5007).',
    why: 'Bardzo często pentester po zdobyciu lokalnego administratora dodaje swój katalog narzędzi do wykluczeń Defendera, żeby uruchomić Mimikatza. Samo zdarzenie 5007 to niemal 100% dowód trwającego ataku!',
    tip: 'Zostaw „Tak” — praktycznie zero szumu na co dzień, a ogromna wartość podczas testów.'
  },
  windows_lateral_movement_channels: {
    what: 'Włącza zbieranie pięciu dodatkowych dzienników Windows pokazujących przemieszczanie się między komputerami w sieci (tzw. Lateral Movement): zdalne pulpity RDP, zdalne komendy WMI i WinRM, Harmonogram Zadań oraz dostęp do udziałów sieciowych SMB.',
    why: 'Kiedy pentester zdobędzie pierwszy komputer, zaraz spróbuje przeskoczyć z niego na kolejne serwery (np. przez Evil-WinRM, zdalne WMI albo dodanie zadania w harmonogramie). Te kanały pozwalają śledzić całą jego trasę krok po kroku.',
    tip: 'Zostaw „Tak” — to jeden z najważniejszych elementów wykrywania ataków wewnętrznych w sieci Windows.'
  },
  windows_dc_dns_and_ad_channels: {
    what: 'Na Kontrolerach Domeny włącza dodatkowo zbieranie dzienników samej usługi katalogowej (Directory Service), replikacji plików domenowych (DFS) oraz serwera DNS.',
    why: 'Pozwala wyłapać zaawansowane ataki na fundamenty sieci: manipulowanie rekordami DNS (przekierowywanie ruchu), nietypowe zapytania tunelowania danych przez DNS oraz próby ingerencji w obiekty Active Directory.',
    tip: 'Zostaw „Tak” dla grupy kontrolerów domeny (windows-dc).'
  },
  windows_fim_mode: {
    what: 'Tryb pilnowania ważnych folderów na Windows (np. pliku hosts, Harmonogramu Zadań, folderu Autostart, stron IIS). „Who-data” korzysta z wbudowanego audytu Windows (SACL) i podaje dokładną nazwę użytkownika oraz programu, który zmienił plik; „Real-time” zgłasza samą zmianę.',
    why: 'Wiedza o tym, czy nowy plik w katalogu serwera WWW wrzuciło konto administratora podczas aktualizacji, czy konto usługi webowej (IIS AppPool), pozwala natychmiast odróżnić pracę zespołu od włamania.',
    tip: 'Zostaw domyślne „Who-data”. Zmień na „Real-time” tylko, jeśli polityka GPO w domenie celowo blokuje zmiany wpisów audytu SACL.'
  },
  windows_fim_custom_paths: {
    what: 'Dodatkowe foldery na serwerach Windows (oprócz standardowych katalogów systemowych), które mają być pilnowane pod kątem dodania lub podmiany plików.',
    why: 'Jeśli na serwerze stoi aplikacja webowa IIS (C:\\inetpub\\wwwroot) lub folder skryptów administracyjnych (C:\\Scripts), wrzucenie tam złośliwego pliku natychmiast wywoła alarm w Wazuh.',
    tip: 'Wpisz ścieżki katalogów aplikacji występujących na Twoich serwerach Windows (oddzielone przecinkami) lub zostaw domyślne wartości.'
  },
  windows_registry_fim_enabled: {
    what: 'Włącza pilnowanie najbardziej wrażliwych miejsc w Rejestrze Windows — tam, gdzie programy dopisują się do automatycznego uruchamiania przy starcie (Run/RunOnce, Services) oraz gdzie konfiguruje się przechowywanie haseł w pamięci (LSA, WDigest).',
    why: 'Klasyczna sztuczka pentesterów na Windowsie to zmiana jednego klucza WDigest (UseLogonCredential=1), aby Windows zaczął trzymać hasła użytkowników otwartym tekstem w pamięci RAM. Ten monitoring łapie taką zmianę natychmiast.',
    tip: 'Zdecydowanie zostaw „Tak” — nie generuje dużego obciążenia, a łapie kluczowe techniki utrwalania dostępu.'
  },
  windows_sca_cis_enabled: {
    what: 'Automatyczny audytor konfiguracji (SCA) na komputerach Windows — sprawdza maszynę pod kątem znanych słabych punktów z listy CIS Benchmark, takich jak przestarzały protokół SMBv1, brak podpisywania SMB (SMB Signing) czy podatne protokoły LLMNR/NetBIOS.',
    why: 'Brak SMB Signing i włączony LLMNR to absolutny numer 1 wśród luk wykorzystywanych w pierwszych 15 minutach wewnętrznego pentestu (narzędzie Responder + NTLM Relay). Ten moduł od razu pokaże Ci, które hosty są na to podatne.',
    tip: 'Zostaw „Tak” — daje bezcenną listę słabości Windows przed rozpoczęciem testów.'
  },
  windows_syscollector_hotfixes: {
    what: 'Powoduje, że agent Windows wysyła na serwer pełną listę zainstalowanych aktualizacji zabezpieczeń Microsoftu (poprawek KB, np. KB5034441).',
    why: 'Skaner podatności CVE sprawdza wersję Windowsa i odejmuje luki już załatane przez poprawki KB. Jeśli wyłączysz tę opcję, Wazuh zgłosi Ci setki fałszywych alarmów o dawno załatanych podatnościach!',
    tip: 'Zawsze zostaw „Tak” — bez tego raport podatności dla Windows będzie nieprawdziwy.'
  },
  windows_active_response_enabled_agent: {
    what: 'Pozwala na końcówkach Windows uruchamiać automatyczne akcje obronne (np. dodanie reguły w Zaporze Windows) w lokalnym pliku ossec.conf agenta — pod warunkiem, że w ogóle włączysz Active Response w sekcji 9 (Q127).',
    why: 'W Wazuh 5.0 samo włączenie lub wyłączenie wykonywania reakcji na końcówce zapisuje się w lokalnym ossec.conf agenta (wraz z listą chronionych adresów IP). Generator przygotuje gotowy fragment XML w docs/AGENTS-ENROLLMENT.md.',
    tip: 'Zostaw „Tak” — jeśli w Q127 Active Response jest wyłączone (domyślnie), żaden agent Windows i tak nic sam nie zablokuje.'
  },
  syscollector_scan_interval: {
    what: 'Jak często agenci (Linux i Windows) wykonują pełną inwentaryzację komputera: listę zainstalowanych programów, otwartych portów sieciowych, działających procesów oraz kart sieciowych.',
    why: 'Te dane zasilają zakładkę IT Hygiene oraz Skaner Podatności CVE. Im krótszy interwał, tym szybciej zobaczysz świeżo zainstalowany program lub nowo otwarty port, ale przy bardzo dużej flocie zwiększa to nieco obciążenie.',
    tip: 'Domyślna wartość „Co 1 godzinę” to złoty standard — szybkie odświeżanie bez obciążania końcówek.'
  },

  // ============================================================================
  // SEKCJA 8: Detekcja Pod Pentest (CVE, Reguły Sigma, Dekodery YAML, Alerting) (Q110 - Q126)
  // ============================================================================
  vuln_detection_enabled: {
    what: 'Włącza wbudowany skaner podatności (Vulnerability Detection) — Wazuh porównuje listę oprogramowania z każdego monitorowanego komputera ze światową bazą znanych dziur bezpieczeństwa (CVE) i wylicza stopień zagrożenia (CVSS).',
    why: 'Dzięki temu jeszcze przed pentestem widzisz dokładnie te same niezałatane programy (np. stary OpenSSH, podatny serwer WWW czy stara wersja przeglądarki), których pentester będzie szukał w pierwszej kolejności.',
    tip: 'Zdecydowanie zostaw „Tak” — pamiętaj jedynie, że baza CVE wymaga ok. 15–20 GB miejsca na dysku (kalkulator w lewym panelu już to wlicza).'
  },
  vuln_feed_update_interval: {
    what: 'Co ile minut Wazuh Manager pobiera z bazy Indexera świeżo zsynchronizowane poprawki bazy podatności CVE.',
    why: 'Utrzymuje lokalny skaner Managera na bieżąco z nowo odkrytymi lukami bezpieczeństwa bez nadmiernego obciążania dysku.',
    tip: 'Domyślne 60m to rekomendowany standard Wazuh 5.0.'
  },
  vuln_num_slices: {
    what: 'Ile równoległych wątków naraz pobiera i przetwarza bazę podatności podczas pierwszego uruchomienia serwera.',
    why: 'Wartość 2 przyspiesza start skanera podatności, ale na słabszej maszynie z tylko 8 GB RAM lepiej ustawić 1, żeby pierwsza synchronizacja nie zjadła za dużo pamięci RAM.',
    tip: 'Dla 16 GB RAM i więcej zostaw 2. Jeśli Twoja maszyna testowa ma dokładnie 8 GB RAM, zmień na 1.'
  },
  sigma_pack_ad_credentials: {
    what: 'Gotowy zestaw reguł detekcyjnych (w nowoczesnym formacie Sigma) wykrywających najgroźniejsze ataki na hasła i Active Directory: Kerberoasting (wyciąganie biletów do łamania offline), DCSync (udawanie drugiego kontrolera domeny, żeby wykraść wszystkie hasła firmy) oraz zrzut pamięci LSASS (Mimikatz / MiniDump).',
    why: 'To absolutna „wielka trójka” niemal każdego profesjonalnego pentestu wewnętrznego. Jeśli Twoja stara konfiguracja nie łapała tych technik, ta paczka od razu pokaże ogromną różnicę jakościową.',
    tip: 'Zdecydowanie zostaw „Tak” — kluczowy punkt porównania pod pentest.'
  },
  sigma_pack_windows_powershell_lolbins: {
    what: 'Zestaw reguł wykrywających złośliwe użycie wbudowanych narzędzi Windows (tzw. LOLBins — „Living off the Land Binaries”): zakodowanego PowerShella (-EncodedCommand), obchodzenia antywirusa AMSI, pobierania złośliwego kodu w pamięci oraz wyłączania Microsoft Defendera.',
    why: 'Pentesterzy rzadko używają dziś prostych wirusów .exe — wolą wykorzystywać legalne narzędzia już obecne w Windowsie (PowerShell, certutil, rundll32), bo trudniej je odróżnić od pracy administratora.',
    tip: 'Zostaw „Tak” — świetnie uzupełnia logi PowerShell 4104 i Sysmona.'
  },
  sigma_pack_linux_privesc_rev_shell: {
    what: 'Paczka reguł wykrywających przejmowanie kontroli nad serwerem Linux: uruchamianie zdalnych powłok zwrotnych (reverse shell przez bash /dev/tcp, netcat, python, socat) oraz próby podniesienia uprawnień do roota lub utrwalenia dostępu (dopisywanie kluczy SSH, sudoers, cron, SUID).',
    why: 'Reverse shell to moment, w którym pentester przejmuje pełną kontrolę nad terminalem serwera. Ta paczka daje krytyczny alarm w ciągu minuty od wpisania takiej komendy.',
    tip: 'Zostaw „Tak” — bardzo wysoka skuteczność i minimalna liczba fałszywych alarmów.'
  },
  sigma_pack_web_attacks: {
    what: 'Paczka reguł badających ruch stron WWW i Reverse Proxy pod kątem prób włamania przez przeglądarkę: wstrzykiwania zapytań SQL (SQLi), wychodzenia z katalogów (../etc/passwd), ataków SSRF na metadane chmury oraz sygnatur popularnych skanerów (sqlmap, Nikto, Nuclei, ffuf, gobuster).',
    why: 'Pozwala wychwycić już samą fazę rozpoznania (skanowania stron przez pentestera) zanim jeszcze znajdzie podatność i spróbuje ją wykorzystać.',
    tip: 'Zostaw „Tak”, szczególnie jeśli w testowanym środowisku są serwery aplikacyjne lub WWW.'
  },
  sigma_pack_lateral_movement: {
    what: 'Zestaw reguł wykrywających przeskakiwanie atakującego z jednego komputera na kolejne w sieci firmowej (ruch boczny): używanie narzędzi typu PsExec / Impacket, podłączanie się do ukrytych udziałów administracyjnych (ADMIN$, C$) oraz zdalne uruchamianie procesów przez WMI.',
    why: 'Nawet jeśli początkowy punkt wejścia (np. phishing) zostanie przeoczony, atakujący i tak musi poruszać się po sieci, żeby dotrzeć do serwerów. Te reguły łapią go właśnie w trakcie tego ruchu.',
    tip: 'Zostaw „Tak” — niezbędne podczas każdego testu penetracyjnego sieci wewnętrznej.'
  },
  enable_custom_wcs_decoders: {
    what: 'Dekoder w Wazuh 5.0 to „tłumacz”, który bierze surową linijkę tekstu z logu (np. z firmowego Reverse Proxy lub własnej aplikacji JSON) i rozbija ją na ustandaryzowane pola (IP źródłowe, nazwa użytkownika, adres URL, wynik sukces/błąd), zrozumiałe dla reguł Sigma.',
    why: 'Standardowe dekodery obsługują popularne systemy, ale w firmach często działają własne aplikacje lub nietypowe bramy proxy. Ta opcja generuje gotowy, działający szablon własnej przestrzeni Custom z dekoderami YAML, gotowy do rozbudowy.',
    tip: 'Zostaw „Tak” — daje gotową bazę do podpinania własnych aplikacji firmowych i testowania w Log Test.'
  },
  custom_integration_name: {
    what: 'Nazwa własnego „worka” (integracji) w module Ruleset Management, pod którą zostaną zgrupowane Twoje własne dekodery YAML oraz powiązane z nimi reguły Sigma.',
    why: 'W Wazuh 5.0 reguła Sigma musi w polu logsource.product wskazywać dokładnie taką samą nazwę jak nazwa integracji — generator pilnuje automatycznie, żeby oba miejsca zgadzały się co do znaku.',
    tip: 'Możesz zostawić domyślne corp-pentest-custom (dozwolone litery, cyfry i myślniki, bez spacji).'
  },
  enable_correlation_bruteforce_success: {
    what: 'Tworzy inteligentny monitor korelacyjny, który nie alarmuje o każdym pojedynczym złym haśle, ale podnosi krytyczny alarm wtedy, gdy z jednego adresu IP padnie najpierw seria nieudanych logowań, a chwilę potem nastąpi UDANE logowanie.',
    why: 'Setki nieudanych logowań to codzienny szum w sieci. Natomiast kilka porażek zakończonych sukcesem to niemal pewny sygnał, że atakujący właśnie złamał lub odgadł hasło i wszedł do systemu!',
    tip: 'Zdecydowanie zostaw „Tak” — jedna z najbardziej wartościowych reguł korelacyjnych w każdym SOC.'
  },
  bruteforce_failed_threshold: {
    what: 'Ile nieudanych prób logowania musi poprzedzić udane logowanie (z tego samego IP), aby monitor uznał to za skuteczny atak brute-force.',
    why: 'Zwykły pracownik może pomylić hasło 1–2 razy (np. włączony Caps Lock). Próg 5 nieudanych prób zakończonych sukcesem skutecznie odsiewa ludzkie pomyłki i wyłapuje próby odgadywania.',
    tip: 'Domyślne 5 błędów to sprawdzony, bardzo precyzyjny próg.'
  },
  bruteforce_window_minutes: {
    what: 'Przedział czasu (w minutach), w którym monitor sumuje nieudane próby i sprawdza, czy po nich nastąpiło udane logowanie.',
    why: 'Zbyt krótkie okno (1 min) może przegapić powolny skrypt próbujący hasło co 20 sekund; zbyt długie (60 min) może połączyć poranną pomyłkę z popołudniowym logowaniem.',
    tip: 'Domyślne 10 minut to optymalny balans między czułością a brakiem fałszywych alarmów.'
  },
  enable_correlation_password_spraying: {
    what: 'Wykrywa tzw. Password Spraying — sprytną technikę, w której atakujący zamiast zgadywać 100 haseł na jednym koncie (co zablokuje konto w AD), testuje jedno popularne hasło (np. „Jesien2026!”) po razie na kilkudziesięciu różnych kontach pracowników.',
    why: 'Zwykłe alerty brute-force w ogóle tego nie widzą, bo na żadnym koncie nie przekroczono limitu błędnych prób! Monitor liczy unikalne konta atakowane z jednego IP i bezbłędnie łapie taki skan.',
    tip: 'Zdecydowanie zostaw „Tak” — to ulubiona technika pentesterów w firmowych domenach AD.'
  },
  password_spraying_distinct_users: {
    what: 'Minimalna liczba różnych nazw użytkowników, na które ktoś musi nieudanie spróbować zalogować się z jednego adresu IP w ciągu 15 minut, żeby wywołać alarm Password Spraying.',
    why: 'Jedna osoba na swoim komputerze loguje się zwykle na 1–2 konta. Próby na 6 lub więcej różnych kont z jednego IP w kwadrans to bardzo silny sygnał skanowania haseł.',
    tip: 'Zostaw 6 kont (jeśli masz w firmie serwer terminalowy RDS/Citrix, z którego naraz loguje się 50 osób ze wspólnym IP, rozważ podniesienie np. do 12–15).'
  },
  enable_correlation_fim_ransomware: {
    what: 'Monitor alarmujący w sytuacji, gdy na jednym komputerze w ciągu zaledwie 2 minut nagle zostanie zmodyfikowanych lub usuniętych bardzo wiele monitorowanych plików naraz.',
    why: 'Takie masowe i gwałtowne zmiany to typowy podpis działania oprogramowania szyfrującego (ransomware), złośliwego kasowania danych (wiper) lub automatycznego zacierania śladów na serwerze.',
    tip: 'Zostaw „Tak” — daje szybki sygnał w razie agresywnej symulacji ataku lub incydentu.'
  },
  fim_mass_change_threshold: {
    what: 'Ile plików monitorowanych przez FIM musi zmienić się lub zniknąć na jednym komputerze w ciągu 2 minut, aby uruchomić alert masowej manipulacji.',
    why: 'Zbyt niski próg (np. 10) mógłby odpalać się przy drobnych zmianach konfiguracyjnych, a próg 35 plików w 2 minuty dobrze odróżnia zwykłą pracę od lawinowej zmiany.',
    tip: 'Zostaw 35. Jeśli często robisz automatyczne wdrożenia dużych paczek plików w monitorowanych katalogach, podnieś próg np. do 80–100.'
  },

  // ============================================================================
  // SEKCJA 9: Active Response, Syslog, Chmura i Powiadomienia/SOAR (Q127 - Q140)
  // ============================================================================
  active_response_enabled: {
    what: 'Active Response to funkcja „automatycznego ochroniarza”: kiedy Wazuh wykryje poważny atak, sam wysyła do agenta rozkaz reakcji — np. natychmiastowego zablokowania adresu IP atakującego w firewallu tego serwera.',
    why: 'To ważna decyzja strategiczna przed pentestem! Jeśli to WŁĄCZYSZ, Wazuh może zablokować pentestera już na pierwszym skanie (testujesz aktywną obronę IPS). Jeśli zostawisz WYŁĄCZONE (domyślnie), Wazuh cicho rejestruje całą ścieżkę ataku, co pozwala porównać, co dokładnie system wykrywa na każdym etapie włamania.',
    tip: 'Do czystego porównania skuteczności wykrywania podczas pentestu zostaw „Nie”. Włącz „Tak” tylko, jeśli celowo chcesz testować automatyczne blokowanie.'
  },
  active_response_whitelist_ips: {
    what: 'Lista „nietykalnych” adresów IP i podsieci (bramy sieciowe, serwery DNS, Kontrolery Domeny, sam serwer Wazuh, stacja administratora), których mechanizm Active Response NIGDY nie ma prawa zablokować.',
    why: 'Chroni przed katastrofalnym strzałem w kolano: gdyby atakujący sfałszował adres IP albo wywołał alert wskazujący na Twój Kontroler Domeny lub serwer DNS, bez tej listy serwer sam by się odciął od firmy!',
    tip: 'Wpisz tu obowiązkowo adresy: 127.0.0.1, IP serwera Wazuh, adresy bramy domyślnej, serwerów DNS, Kontrolerów Domeny oraz swojej podsieci administracyjnej.'
  },
  active_response_block_ip_timeout_sec: {
    what: 'Na ile sekund (np. 600 s = 10 minut) automatyczna blokada ma odciąć adres IP atakującego, zanim sama się bezpiecznie wycofa (tryb stateful).',
    why: 'Blokada czasowa zatrzymuje automatyczny skan lub brute-force, a jednocześnie gwarantuje, że w razie przypadkowego zablokowania legalnego adresu system sam odblokuje ruch po kilku minutach bez ręcznej interwencji.',
    tip: 'Domyślne 600 sekund (10 minut) to bezpieczny i praktyczny standard.'
  },
  active_response_host_quarantine: {
    what: 'Dodaje bardzo radykalną reakcję „kwarantanny” dla Linuxa: po wykryciu krytycznego włamania (np. uruchomienia reverse shella) skrypt odcina cały ruch sieciowy tego serwera na firewallu, zostawiając wyłącznie wąski kanał 1517 do serwera Wazuh.',
    why: 'Natychmiast powstrzymuje rozprzestrzenianie się ataku na resztę firmy, pozwalając zespołowi nadal badać maszynę przez Wazuha. Uwaga: odcina też dostęp użytkowników i SSH na czas trwania timeoutu!',
    tip: 'Zostaw „Nie”, chyba że celowo chcesz przetestować scenariusz automatycznej izolacji hosta w laboratorium.'
  },
  max_active_responses_limit: {
    what: 'Górny limit liczby różnych definicji (kanałów) Active Response, jakie Wazuh Indexer pozwoli utworzyć jednocześnie w konfiguracji.',
    why: 'Domyślny limit w Wazuh 5.0 to 10 definicji — przy rozbudowanym środowisku (osobne reakcje dla Linuxa, Windowsa, blokady IP, kwarantanny) szybko go brakuje. Podniesienie do 20 daje wygodny zapas.',
    tip: 'Zostaw domyślne 20 — nie ma żadnego negatywnego wpływu na wydajność.'
  },
  enable_remote_syslog_collector: {
    what: 'Urządzenia sieciowe (firewalle Fortinet/Palo Alto/Cisco, switche, bramy VPN, NAS, hypervisory ESXi) nie pozwalają zainstalować na sobie agenta Wazuh — zamiast tego wysyłają swoje logi protokołem Syslog. Ta opcja uruchamia na Ubuntu bezpieczny odbiór takich logów i przekazuje je do Wazuha.',
    why: 'Podczas pentestu mnóstwo śladów (np. logowania VPN, blokady na firewallu brzegowym, próby logowania do panelu switcha) istnieje wyłącznie w urządzeniach sieciowych. Bez odbiornika Syslog te zdarzenia są niewidoczne.',
    tip: 'Zostaw „Tak” — nawet jeśli na razie nie podłączysz żadnego switcha, gotowy i odizolowany odbiornik będzie czekał na konfigurację po stronie firewalla.'
  },
  remote_syslog_protocol_port: {
    what: 'Sposób, w jaki urządzenia sieciowe wysyłają logi Syslog na ten serwer: szyfrowany TLS (6514/TCP), niezawodny TCP (514/TCP) albo starszy TCP + UDP (514/TCP i 514/UDP).',
    why: 'TLS 6514 szyfruje logi w locie (najwyższe bezpieczeństwo), zwykłe TCP 514 gwarantuje, że pakiety nie zginą po drodze, a UDP 514 jest potrzebne tylko dla starszych switchy i routerów, które nie obsługują TCP ani TLS.',
    tip: 'Jeśli Twoje firewalle obsługują Syslog TLS, wybierz „tls_6514”. W typowej sieci firmowej najbezpieczniejszym uniwersalnym wyborem jest „tcp_514” (lub „tcp_udp_514” dla starszego sprzętu).'
  },
  allowed_syslog_cidrs: {
    what: 'Lista adresów IP lub podsieci (zapis CIDR), w których stoją Twoje firewalle, switche i urządzenia zarządzające uprawnione do wysyłania logów Syslog na ten serwer.',
    why: 'Protokół Syslog (szczególnie 514 TCP/UDP) nie wymaga hasła — gdyby port był otwarty dla całej firmy, pentester ze zwykłego laptopa mógłby wysyłać fałszywe logi (log spoofing) albo zapchać dysk śmieciami.',
    tip: 'Wpisz tu wyłącznie podsieć zarządzania sprzętem sieciowym (Management VLAN) lub konkretne IP firewalli z maską /32.'
  },
  cloud_integrations_selected: {
    what: 'Pozwala przygotować gotowe moduły pobierające logi bezpieczeństwa z chmury i usług SaaS (Microsoft 365, Entra ID / MS Graph, AWS CloudTrail, Azure Log Analytics, Google Cloud, GitHub) za pośrednictwem lokalnego agenta na serwerze Wazuh.',
    why: 'Jeśli pentest lub audyt obejmuje również chmurę (np. logowania do poczty M365, zmiany uprawnień w Azure/AWS lub operacje w GitHub), Wazuh zbierze je w jednym miejscu obok logów z serwerów lokalnych. Klucze API nigdy nie trafiają do Gita — dodajesz je dopiero na serwerze wg SECRETS.md.',
    tip: 'Jeśli testujesz wyłącznie lokalną infrastrukturę w firmie (on-premise), nie zaznaczaj żadnej opcji (zostaw puste). Zaznacz tylko te chmury, do których realnie masz klucze API i chcesz je podpiąć.'
  },
  cloud_tenant_or_org_id: {
    what: 'Jawna, niesekretna nazwa identyfikująca Twoją organizację w wybranej chmurze — np. ID tenanta Microsoft 365/Azure, nazwa organizacji GitHub, ID projektu Google Cloud albo prefiks bucketu AWS S3.',
    why: 'Ten identyfikator trafia wprost do pliku konfiguracyjnego kolektora chmurowego, dzięki czemu po wdrożeniu wystarczy już tylko uzupełnić tajne klucze z sejfu.',
    tip: 'Wpisz swój publiczny identyfikator tenanta/organizacji (nigdy nie wklejaj tu tajnych kluczy ani haseł!).'
  },
  enable_alert_notifications: {
    what: 'Konfiguruje automatyczne wysyłanie powiadomień o najpoważniejszych incydentach z Wazuha na zewnątrz — np. na czat zespołu (Slack/Teams), do systemu zgłoszeń/SOAR albo na skrzynkę e-mail.',
    why: 'Nawet najlepszy system SIEM nie pomoże, jeśli krytyczny alert o włamaniu czeka niezauważony w panelu WWW. Powiadomienia natychmiast zwracają uwagę osoby obserwującej pentest.',
    tip: 'Zostaw „Tak”, jeśli chcesz mieć gotowy kanał alarmowy (np. pod Shuffle SOAR, Teams albo e-mail). Możesz ustawić „Nie”, jeśli podczas testów będziesz po prostu sprawdzać alerty bezpośrednio w Dashboardzie.'
  },
  notification_channel_type: {
    what: 'Wybór sposobu dostarczania powiadomień alarmowych: techniczny Webhook HTTPS (dla systemów automatyzacji SOAR/Jira/n8n), komunikator czatowy (Slack/Microsoft Teams) albo klasyczny e-mail przez serwer pocztowy SMTP.',
    why: 'Każdy z tych kanałów ma inny format konfiguracji w OpenSearch Notifications i inny sposób bezpiecznego dodawania sekretu (token w nagłówku vs hasło SMTP w opensearch-keystore).',
    tip: 'Wybierz narzędzie, z którego faktycznie korzystasz w firmie — jeśli nie masz systemu SOAR, najprościej zacząć od Slack/Teams albo firmowego SMTP.'
  },
  notification_target_endpoint: {
    what: 'Adres docelowy systemu odbierającego powiadomienia — np. adres URL webhooka SOAR/Teams (bez tajnego klucza) albo nazwa hosta i port firmowego serwera pocztowego SMTP (np. smtp.firma.local:587).',
    why: 'Generator wpisuje ten adres do definicji kanału powiadomień, a w przypadku wewnętrznych serwerów SOAR automatycznie odblokowuje w Indexerze wysyłkę do sieci prywatnych RFC1918.',
    tip: 'Podaj adres swojego serwera SOAR/SMTP lub bazowy URL webhooka. Tajny token uwierzytelniający przekażesz dopiero na serwerze w zmiennej środowiskowej wg SECRETS.md.'
  },
  notification_min_severity: {
    what: 'Określa minimalną wagę alertu (w skali OpenSearch Alerting od 1 = Krytyczny do 5 = Najniższy), od której system ma wysyłać powiadomienie na zewnętrzny kanał.',
    why: 'Zbyt niski próg powoduje tzw. „zmęczenie alertami” — dziesiątki wiadomości ze skanów zalewają czat lub skrzynkę, przez co łatwo przeoczyć prawdziwe włamanie.',
    tip: 'Zostaw „Poziomy 1–2 (Critical oraz High)” — dostaniesz sygnał o każdym poważnym ataku bez spamu z drobnych zdarzeń.'
  },

  // ============================================================================
  // SEKCJA 10: Utrzymanie, Kopie Zapasowe, Logi Wewnętrzne i Smoke-Testy (Q141 - Q152)
  // ============================================================================
  manager_internal_log_format: {
    what: 'Format, w jakim sam serwer Wazuh Manager zapisuje własne logi diagnostyczne swojej pracy (błędy połączeń, statusy procesów, komunikaty startowe w /var/wazuh-manager/logs/).',
    why: 'Zapis równoległy „plain,json” łączy wygodę czytania gołym okiem w terminalu z możliwością łatwego filtrowania automatycznymi skryptami (jq) podczas szukania przyczyn problemów.',
    tip: 'Zostaw domyślne „plain,json” — działa niezawodnie i ułatwia diagnostykę.'
  },
  manager_api_log_level: {
    what: 'Poziom szczegółowości logów rejestrujących zapytania kierowane do REST API Wazuh Managera (port 55000).',
    why: 'Poziom „info” zapisuje każde logowanie i wywołanie API (co daje pełną rozliczalność na audycie), bez gigantycznego rozmiaru plików, jaki powstaje przy trybie diagnostycznym „debug”.',
    tip: 'Zostaw „info”. Przełącz na „debug” tylko tymczasowo, jeśli kiedykolwiek będziesz diagnozować problem z zewnętrzną integracją API.'
  },
  wdb_backup_enabled: {
    what: 'Włącza wbudowane automatyczne kopie zapasowe wewnętrznej bazy danych Wazuh (global.db), w której serwer trzyma listę wszystkich podpiętych agentów, ich grupy oraz aktualny stan inwentaryzacji.',
    why: 'W razie awarii zasilania, błędu dysku lub nieudanej operacji pozwala błyskawicznie odtworzyć stan zarejestrowanych agentów bez ponownego podpinania wszystkich komputerów.',
    tip: 'Zostaw „Tak” — zajmuje minimalną ilość miejsca, a zabezpiecza serce bazy agentów.'
  },
  wdb_backup_interval: {
    what: 'Jak często Wazuh Manager wykonuje automatyczną kopię zapasową bazy global.db (co 6h, 12h czy raz dziennie).',
    why: 'Kopia co 12 godzin sprawia, że nawet w intensywnym dniu dodawania nowych maszyn testowych przed pentestem w razie awarii tracisz najwyżej pół dnia zmian.',
    tip: 'Zostaw domyślne „Co 12 godzin”.'
  },
  wdb_backup_max_files: {
    what: 'Ile ostatnich kopii zapasowych bazy global.db serwer ma trzymać na dysku, zanim najstarsze zostaną automatycznie skasowane.',
    why: 'Zapobiega powolnemu zapełnianiu dysku przez nieskończoną liczbę starych plików backupu, zachowując jednocześnie historię z całego tygodnia (14 kopii × 12h = 7 dni).',
    tip: 'Domyślne 14 kopii to bardzo rozsądny standard.'
  },
  task_manager_remote_upgrades: {
    what: 'Decyduje, czy z poziomu serwera Wazuh wolno zdalnie wysyłać i instalować paczki aktualizujące agentów (WPK) na monitorowanych serwerach i stacjach.',
    why: 'W zamrożonym środowisku testowym wyłączenie tej funkcji zamyka groźny wektor bezpieczeństwa: nawet gdyby ktoś przejął dostęp do API serwera Wazuh, nie wykorzysta mechanizmu aktualizacji do rozesłania paczki na wszystkie końcówki.',
    tip: 'Zostaw „Nie” na czas pentestu i testów porównawczych — agenci pozostaną w stabilnej wersji 5.0.0.'
  },
  cluster_logical_name: {
    what: 'Nazwa logiczna klastra Wazuh Managera. W architekturze Wazuh 5.0 nawet pojedynczy serwer działa technicznie jako jednoosobowy klaster z rolą „master”, a ta nazwa trafia jako pole wazuh.cluster.name do każdego alertu.',
    why: 'Gdy porównujesz eksporty alertów ze starego i nowego serwera, pole wazuh.cluster.name jednoznacznie odróżnia rekordy pochodzące z tej nowej instancji.',
    tip: 'Możesz zostawić domyślne wazuh5-standalone lub wpisać własną krótką nazwę bez spacji.'
  },
  cluster_node_name: {
    what: 'Nazwa tego konkretnego węzła „master” wewnątrz klastra Wazuh Managera (widoczna m.in. w komendzie cluster_control -l oraz w metadanych zdarzeń).',
    why: 'Porządkuje widoki w panelu Dashboard i ułatwia przyszłą rozbudowę, gdybyś kiedyś chciał dołożyć drugi węzeł (worker). Na serwerze standalone port klastra 1516 i tak nasłuchuje wyłącznie lokalnie na 127.0.0.1.',
    tip: 'Domyślne master-bench-01 sprawdzi się bez żadnych zmian.'
  },
  enable_daily_etc_config_backup_cron: {
    what: 'Dodaje w Ubuntu proste codzienne zadanie (cron o 02:15 w nocy), które pakuje całą konfigurację Wazuha (/etc/wazuh-*) wraz z lokalnymi kluczami CA do chronionego archiwum dostępnego wyłącznie dla roota (0600) i trzyma kopie z ostatnich 14 dni.',
    why: 'Jeśli kiedykolwiek uszkodzisz plik konfiguracyjny albo stracisz klucz lokalnego CA, bez tej kopii trzeba by od nowa rejestrować każdego agenta w firmie. Ten automat ratuje sytuację w minutę.',
    tip: 'Zdecydowanie zostaw „Tak” — dobra praktyka w każdym środowisku.'
  },
  local_agent_stats_report: {
    what: 'Włącza co 60 sekund wysyłanie przez lokalnego agenta na serwerze statystyk jego własnej pracy (zużycie CPU, kolejki, liczba wysłanych zdarzeń), które wyświetlają się na wykresach w zakładce Stats w Dashboardzie.',
    why: 'Pozwala łatwo ocenić podczas pentestu, czy lokalny agent nadąża z czytaniem logów serwera i zdalnego Sysloga bez gubienia zdarzeń.',
    tip: 'Zostaw „Tak” — mały narzut, a bardzo przydatna telemetria kondycji agenta.'
  },
  smoke_test_inject_canary_event: {
    what: 'Na samym końcu wdrożenia skrypt 99-smoke-test.sh wyśle jeden całkowicie bezpieczny, sztuczny wpis testowy (tzw. „kanarek” — canary log) do dziennika Ubuntu, aby można było od razu sprawdzić w Dashboardzie, czy cała droga od logu do bazy działa.',
    why: 'Daje 100% pewności jeszcze przed startem pentestu, że łańcuch Agent -> HTTPS 1517 -> Manager -> Indexer -> Dashboard faktycznie żyje i przetwarza dane, a nie tylko świeci się na zielono w systemd.',
    tip: 'Zdecydowanie zostaw „Tak” — to najprostszy i najskuteczniejszy test działania całego systemu.'
  },
  secrets_preferred_vault_flavor: {
    what: 'Wszystkie hasła i klucze trzymasz poza GitHubem, a wygenerowany przewodnik docs/SECRETS.md prowadzi Cię krok po kroku, jak je dodać na serwerze. Tu wybierasz, czy obok instrukcji dla Bitwardena chcesz widzieć gotowe komendy dla HashiCorp Vault, CyberArk, czy dla obu tych systemów jednocześnie.',
    why: 'Dostosowuje instrukcję SECRETS.md do narzędzi używanych w Twojej firmie — dzięki czemu dostajesz gotowe polecenia „skopiuj i wklej” bez zbędnego szukania składni CLI.',
    tip: 'Zostaw domyślną opcję z oboma systemami (Bitwarden + HashiCorp Vault + CyberArk), jeśli chcesz mieć pełny wybór i porównanie w jednym pliku.'
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { QUESTION_MORE_INFO };
}

