'use strict';

/**
 * Katalog pytań wdrożeniowych Wazuh 5.0 (Standalone / All-in-One na Ubuntu 26.04 LTS).
 * Uporządkowany ściśle od najwyższego priorytetu bezpieczeństwa i architektury (P1)
 * do detali utrzymaniowych i operacyjnych (P5).
 *
 * Każde pytanie posiada rekomendowaną wartość domyślną (secure-by-default),
 * wskazanie docelowego artefaktu IaC/API/Markdown oraz regułę widoczności warunkowej (showIf).
 */

const SECTIONS = [
  {
    id: 's01',
    order: 1,
    priority: 1,
    priorityLabel: 'P1 — Krytyczny',
    title: 'Architektura Hosta, Sieć i Wymiarowanie Zasobów (Ubuntu 26.04 LTS)',
    description: 'Parametry bazowe maszyny wirtualnej/fizycznej, adresacja sieciowa, wyliczenie pamięci JVM oraz izolacja komunikacji.'
  },
  {
    id: 's02',
    order: 2,
    priority: 1,
    priorityLabel: 'P1 — Krytyczny',
    title: 'Kryptografia TLS 1.3 / Post-Quantum, PKI oraz Hardening Hosta',
    description: 'Strategia certyfikatów X.509/SAN, hybrydowe grupy wymiany kluczy ML-KEM, firewall hostowy, sysctl i samo-monitoring serwera.'
  },
  {
    id: 's03',
    order: 3,
    priority: 2,
    priorityLabel: 'P2 — Bardzo wysoki',
    title: 'Komunikacja i Rejestracja Agentów Wazuh 5.0 (HTTPS 1517 i Tokeny)',
    description: 'Konfiguracja wazuh-manager-remoted (HTTPS 1517), limity anty-DoS, tokeny rejestracyjne i polityki przejmowania połączeń.'
  },
  {
    id: 's04',
    order: 4,
    priority: 2,
    priorityLabel: 'P2 — Bardzo wysoki',
    title: 'Tożsamość, Integracja AD/LDAP/SSO, RBAC i Hardening API',
    description: 'Uwierzytelnianie użytkowników w Dashboardzie/Indexerze, mapowanie ról SOC/Pentest oraz zabezpieczenie Wazuh Manager API (:55000).'
  },
  {
    id: 's05',
    order: 5,
    priority: 3,
    priorityLabel: 'P3 — Wysoki',
    title: 'Wazuh Indexer (OpenSearch 3.x), Retencja ISM i Archiwizacja',
    description: 'Wydajność i bezpieczeństwo silnika OpenSearch 3.x, audyt dostępu, polityki retencji findings/events pod pentest i snapshoty.'
  },
  {
    id: 's06',
    order: 6,
    priority: 3,
    priorityLabel: 'P3 — Wysoki',
    title: 'Centralne Polityki Agentów — Systemy Linux i DMZ (agent.conf)',
    description: 'Grupy centralnej konfiguracji dla serwerów Linux: FIM whodata, auditd syscalls, SCA CIS, anti-tampering oraz inwentaryzacja.'
  },
  {
    id: 's07',
    order: 7,
    priority: 3,
    priorityLabel: 'P3 — Wysoki',
    title: 'Centralne Polityki Agentów — Windows i Active Directory (agent.conf)',
    description: 'Grupy dla Kontrolerów Domeny AD, serwerów i stacji Windows: Sysmon, Kerberos/NTLM, PowerShell 4104, Defender i rejestr.'
  },
  {
    id: 's08',
    order: 8,
    priority: 4,
    priorityLabel: 'P4 — Średnio-wysoki',
    title: 'Detekcja Pod Pentest: Vulnerability Scanner, Reguły Sigma, Dekodery YAML i Korelacja',
    description: 'Skaner CVE, wzbogacanie CTI/IOC, paczki reguł Sigma w Security Analytics, customowe dekodery WCS oraz monitory korelacyjne Alerting.'
  },
  {
    id: 's09',
    order: 9,
    priority: 4,
    priorityLabel: 'P4 — Średni',
    title: 'Active Response, Zbieranie Syslog, Chmura i Integracje SOAR/Powiadomienia',
    description: 'Automatyczna reakcja na incydenty (blokowanie IP, izolacja hosta), odbiór logów sieciowych Syslog, chmura i kanały alarmowe.'
  },
  {
    id: 's10',
    order: 10,
    priority: 5,
    priorityLabel: 'P5 — Operacyjny',
    title: 'Utrzymanie, Kopie Zapasowe, Logowanie Wewnętrzne i Smoke-Testy',
    description: 'Rotacja logów wewnętrznych, harmonogram backupów bazy wdb i konfiguracji, zarządzanie zadaniami oraz testy powdrożeniowe.'
  }
];

const QUESTIONS = [
  // ============================================================================
  // SEKCJA 1 (P1): Architektura Hosta, Sieć i Wymiarowanie Zasobów (Q001 - Q016)
  // ============================================================================
  {
    id: 'deployment_env_name',
    code: 'Q001',
    section: 's01',
    priority: 1,
    target: 'wazuh-manager.conf / README.md',
    type: 'text',
    label: 'Jaka jest nazwa identyfikacyjna tej testowej instancji Wazuh (np. na potrzeby porównania podczas pentestu)?',
    default: 'wazuh5-pentest-bench',
    placeholder: 'wazuh5-pentest-bench',
    hint: 'Używana jako nazwa klastra/środowiska w metadanych, raportach smoke-testów i nagłówkach konfiguracji.'
  },
  {
    id: 'host_fqdn',
    code: 'Q002',
    section: 's01',
    priority: 1,
    target: 'PKI SAN / AGENTS-ENROLLMENT.md',
    type: 'text',
    label: 'Jaka jest pełna nazwa domenowa (FQDN) serwera Ubuntu 26.04 z Wazuhem?',
    default: 'wazuh-bench.lab.internal',
    placeholder: 'wazuh-bench.lab.internal',
    hint: 'Musi znajdować się w polu SAN certyfikatu remoted.pem i apid.pem — agenci Wazuh 5.0 odrzucają połączenie HTTPS 1517 bez zgodności SAN.'
  },
  {
    id: 'host_mgmt_ip',
    code: 'Q003',
    section: 's01',
    priority: 1,
    target: 'wazuh-manager.conf / UFW / PKI SAN',
    type: 'text',
    label: 'Jaki jest główny adres IPv4 serwera Ubuntu 26.04?',
    default: '10.20.30.10',
    placeholder: '10.20.30.10',
    hint: 'Wpisywany do SAN certyfikatów TLS oraz reguł firewalla hostowego i bindowania usług.'
  },
  {
    id: 'separate_agent_interface',
    code: 'Q004',
    section: 's01',
    priority: 1,
    target: 'wazuh-manager.conf / UFW',
    type: 'boolean',
    label: 'Czy ruch z agentów (port 1517/TCP) ma być odbierany na osobnym, dedykowanym interfejsie/adresie IP innym niż interfejs zarządczy Dashboardu (443/TCP)?',
    default: false,
    hint: 'Separacja płaszczyzny zarządzania (SOC) od płaszczyzny telemetrii agentów utrudnia atak na Dashboard z segmentów serwerowych.'
  },
  {
    id: 'agent_listener_ip',
    code: 'Q005',
    section: 's01',
    priority: 1,
    target: 'wazuh-manager.conf (<remote><https><bind_addr>)',
    type: 'text',
    label: 'Podaj adres IPv4 dedykowanego interfejsu nasłuchu dla agentów (1517/TCP):',
    default: '10.20.31.10',
    placeholder: '10.20.31.10',
    showIf: { field: 'separate_agent_interface', equals: true },
    hint: 'Wazuh Manager powiąże listener HTTPS 1517 wyłącznie z tym adresem IP i doda go do SAN certyfikatu.'
  },
  {
    id: 'external_nat_or_lb_san',
    code: 'Q006',
    section: 's01',
    priority: 1,
    target: '/etc/wazuh-manager/local.env (CERT_SANS)',
    type: 'text',
    label: 'Dodatkowe adresy IP lub nazwy DNS (np. VIP, NAT, Reverse Proxy), przez które agenci lub analitycy łączą się z serwerem (oddzielone przecinkami, puste jeśli brak):',
    default: '',
    placeholder: 'np. siem-ingest.lab.internal,192.0.2.50',
    hint: 'Wazuh 5.0 nie wygeneruje tokenu rejestracyjnego dla adresu nieobecnego w WAZUH_MANAGER_REMOTED_CERT_SANS (błąd 9025).'
  },
  {
    id: 'vm_cpu_cores',
    code: 'Q007',
    section: 's01',
    priority: 1,
    target: 'wazuh-manager.conf / jvm.options',
    type: 'number',
    min: 4,
    max: 128,
    unit: 'vCPU',
    label: 'Ile rdzeni vCPU przydzielono maszynie Ubuntu 26.04 (minimum 4 vCPU dla All-in-One)?',
    default: 8,
    hint: 'Determinuje liczbę wątków silnika normalizacji, równoległość synchronizacji CVE (numSlices) oraz pule wątków OpenSearch 3.'
  },
  {
    id: 'vm_ram_gb',
    code: 'Q008',
    section: 's01',
    priority: 1,
    target: '/etc/wazuh-indexer/jvm.options',
    type: 'number',
    min: 8,
    max: 512,
    unit: 'GB',
    label: 'Ile pamięci RAM (GB) posiada serwer Ubuntu 26.04 (8 GB do 25 agentów, zalecane ≥16 GB dla 26–100 agentów w Wazuh 5.0)?',
    default: 16,
    hint: 'Kluczowe dla wyliczenia sterty JVM (-Xms/-Xmx) dla Wazuh Indexera (zalecane 25–35% RAM na hoście współdzielonym All-in-One).'
  },
  {
    id: 'vm_disk_gb',
    code: 'Q009',
    section: 's01',
    priority: 1,
    target: 'api/indexer/ism-*.json',
    type: 'number',
    min: 50,
    max: 20000,
    unit: 'GB',
    label: 'Jaka jest całkowita pojemność przestrzeni dyskowej przeznaczonej na dane Wazuha i system (GB)?',
    default: 250,
    hint: 'Sam feed Vulnerability Scannera w Wazuh 5.0 wymaga min. 15–20 GB, a każda aktywna kategoria data streamu rezerwuje do 20–40 GB przed rolloverem.'
  },
  {
    id: 'disk_storage_profile',
    code: 'Q010',
    section: 's01',
    priority: 1,
    target: 'opensearch.yml / sysctl',
    type: 'select',
    label: 'Jaki typ nośnika dyskowego obsługuje katalog /var/lib/wazuh-indexer?',
    default: 'nvme_ssd',
    options: [
      { value: 'nvme_ssd', label: 'NVMe / Szybki SSD Enterprise (zalecane dla OpenSearch 3.x)' },
      { value: 'sata_ssd', label: 'Standardowy SSD / Macierz wirtualna ze średnim IOPS' },
      { value: 'hdd', label: 'Dyski talerzowe HDD / Wolny storage sieciowy (wymaga konserwatywnych kolejek)' }
    ],
    hint: 'Wpływa na parametry buforowania I/O systemu Linux (vm.dirty_ratio) oraz częstotliwość odświeżania indeksów.'
  },
  {
    id: 'expected_server_agents',
    code: 'Q011',
    section: 's01',
    priority: 1,
    target: 'Walidator zasobów & manager/wazuh-manager-internal-options.conf',
    type: 'number',
    min: 1,
    max: 500,
    unit: 'hostów',
    label: 'Szacowana liczba monitorowanych serwerów (Linux / Windows Server / DC) w środowisku testowym:',
    default: 20,
    hint: 'Serwery generują średnio 2–4x więcej zdarzeń i findings na sekundę niż stacje robocze; skaluje też limity remoted.max_parallel_connections i authd.max_agents.'
  },
  {
    id: 'expected_workstation_agents',
    code: 'Q012',
    section: 's01',
    priority: 1,
    target: 'Walidator zasobów & manager/wazuh-manager-internal-options.conf',
    type: 'number',
    min: 0,
    max: 500,
    unit: 'hostów',
    label: 'Szacowana liczba monitorowanych stacji roboczych (Windows / Linux / macOS) w środowisku testowym:',
    default: 15,
    hint: 'Służy do oszacowania zapotrzebowania na pamięć JVM, limity połączeń równoległych remoted oraz przestrzeń dyskową ISM.'
  },
  {
    id: 'host_timezone',
    code: 'Q013',
    section: 's01',
    priority: 2,
    target: 'scripts/01-system-prep.sh',
    type: 'text',
    label: 'Strefa czasowa systemu Ubuntu 26.04 (istotna dla korelacji osi czasu z raportem pentestera):',
    default: 'Europe/Warsaw',
    placeholder: 'Europe/Warsaw',
    hint: 'Ustawiana przez timedatectl na hoście; znaczniki @timestamp w indeksach pozostają w standardzie UTC.'
  },
  {
    id: 'ntp_servers',
    code: 'Q014',
    section: 's01',
    priority: 1,
    target: 'scripts/01-system-prep.sh (chrony)',
    type: 'text',
    label: 'Adresy serwerów NTP (chrony) do synchronizacji czasu (oddzielone przecinkami):',
    default: 'tempus1.gum.gov.pl,tempus2.gum.gov.pl',
    placeholder: 'ntp1.corp.internal,ntp2.corp.internal',
    hint: 'Rozjazd zegara zaburza walidację certyfikatów X.509/tokenów rejestracyjnych oraz oś czasu podczas analizy powłamaniowej.'
  },
  {
    id: 'outbound_proxy_url',
    code: 'Q015',
    section: 's01',
    priority: 2,
    target: 'indexer/jvm.options.d/proxy.options & /etc/default/wazuh-indexer',
    type: 'text',
    label: 'Adres wychodzącego proxy HTTP/HTTPS (jeśli serwer Wazuh nie ma bezpośredniego wyjścia do Internetu po feed CTI/CVE; puste jeśli dostęp bezpośredni):',
    default: '',
    placeholder: 'http://proxy.lab.internal:3128',
    hint: 'W Wazuh 5.0 moduł Content Manager w Indexerze pobiera reguły, dekodery, IOC ThreatFox i bazę CVE z chmury Wazuh CTI przez parametry JVM oraz /etc/default/wazuh-indexer.'
  },
  {
    id: 'disable_apt_repo_after_install',
    code: 'Q016',
    section: 's01',
    priority: 2,
    target: 'scripts/02-install-packages.sh',
    type: 'boolean',
    label: 'Czy po zainstalowaniu pakietów wyłączyć repozytorium APT Wazuha (#deb), aby zablokować przypadkową aktualizację podczas pentestu?',
    default: true,
    hint: 'Oficjalne zalecenie dokumentacji Wazuh 5.0 chroniące stabilność wersji podczas testów porównawczych.'
  },

  // ============================================================================
  // SEKCJA 2 (P1): Kryptografia, PKI/TLS 1.3 i Hardening Hosta (Q017 - Q032)
  // ============================================================================
  {
    id: 'pki_strategy',
    code: 'Q017',
    section: 's02',
    priority: 1,
    target: 'scripts/03-setup-pki.sh / SECRETS.md',
    type: 'select',
    label: 'Jaka strategia PKI / certyfikatów TLS ma zostać użyta dla komponentów Wazuh 5.0?',
    default: 'local_ca',
    options: [
      { value: 'local_ca', label: 'Dedykowane lokalne Root CA generowane automatycznie na hoście z pełnymi polami SAN (klucze nigdy nie trafiają do Gita)' },
      { value: 'corporate_ca', label: 'Własne firmowe PKI / Active Directory CS / Let’s Encrypt (wgranie certyfikatów poza Gitem wg instrukcji w SECRETS.md)' }
    ],
    hint: 'Lokalne CA z publikacją paczki wazuh-manager-certs stamp pozwala na natychmiastowy start z pełną weryfikacją łańcucha; firmowe CA eliminuje ostrzeżenia w przeglądarce.'
  },
  {
    id: 'local_ca_key_algo',
    code: 'Q018',
    section: 's02',
    priority: 2,
    target: 'scripts/03-setup-pki.sh & docs/SECRETS.md',
    type: 'select',
    label: 'Parametry kryptograficzne lokalnie generowanych kluczy i certyfikatów PKI:',
    default: 'rsa_4096',
    showIf: { field: 'pki_strategy', equals: 'local_ca' },
    options: [
      { value: 'rsa_4096', label: 'RSA 4096-bit + SHA-384 (maksymalna kompatybilność z OpenSearch 3 i narzędziami Wazuh)' },
      { value: 'ecdsa_p384', label: 'ECDSA P-384 (secp384r1) + SHA-384 (wyższa wydajność TLS handshake)' }
    ],
    hint: 'Używane przez 03-setup-pki.sh podczas generowania/rotacji dedykowanego lokalnego Root CA oraz certyfikatów serwerowych z pełnym SAN.'
  },
  {
    id: 'local_cert_validity_days',
    code: 'Q019',
    section: 's02',
    priority: 3,
    target: 'scripts/03-setup-pki.sh & docs/SECRETS.md',
    type: 'number',
    min: 30,
    max: 3650,
    unit: 'dni',
    label: 'Okres ważności generowanych lokalnie certyfikatów serwerowych X.509 (dni):',
    default: 365,
    showIf: { field: 'pki_strategy', equals: 'local_ca' },
    hint: '365 dni spełnia standardy audytowe (CAB Forum / CIS) przy zachowaniu bezobsługowości w trakcie kampanii pentestowej.'
  },
  {
    id: 'tls13_ciphersuites',
    code: 'Q020',
    section: 's02',
    priority: 1,
    target: 'wazuh-manager.conf (<remote><https> & <auth>)',
    type: 'select',
    label: 'Zestaw szyfrów TLS 1.3 (ciphersuites) wymagany na porcie komunikacji agentów (1517/TCP) i rejestracji:',
    default: 'strict_256_chacha',
    options: [
      { value: 'strict_256_chacha', label: 'Tylko silne szyfry 256-bit: TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 (Rekomendowane)' },
      { value: 'standard_tls13', label: 'Pełny standard TLS 1.3: TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256' },
      { value: 'aes256_only', label: 'Wyłącznie TLS_AES_256_GCM_SHA384 (środowiska CNSA / rygorystyczne wymogi AES-256)' }
    ],
    hint: 'Wazuh 5.0 wymusza TLS 1.3 na listenerze HTTPS; zawężenie do szyfrów 256-bit eliminuje AES-128 bez utraty kompatybilności z nowoczesnymi OS.'
  },
  {
    id: 'tls13_key_exchange_groups',
    code: 'Q021',
    section: 's02',
    priority: 1,
    target: 'wazuh-manager.conf (<remote><https><groups>)',
    type: 'select',
    label: 'Grupy wymiany kluczy TLS 1.3 na listenerze agentów (w tym kryptografia post-kwantowa ML-KEM w Ubuntu 26.04 / OpenSSL 3.5+):',
    default: 'pq_hybrid_with_fallback',
    options: [
      { value: 'pq_hybrid_with_fallback', label: 'Hybrydowe Post-Quantum + klasyczne ECDHE: X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256 (Rekomendowane)' },
      { value: 'classic_ecdhe_strict', label: 'Klasyczne krzywe eliptyczne: X25519:P-384:P-256 (maksymalna kompatybilność ze starszymi bibliotekami TLS)' },
      { value: 'high_sec_p384_x448', label: 'Wysokie bezpieczeństwo klasyczne: X448:P-521:P-384:X25519' }
    ],
    hint: 'Wazuh 5.0 natywnie wspiera hybrydowe grupy ML-KEM (FIPS 203); fallback na X25519/P-384 gwarantuje działanie na starszych końcówkach Windows/Linux.'
  },
  {
    id: 'agent_mtls_verification_mode',
    code: 'Q022',
    section: 's02',
    priority: 1,
    target: 'wazuh-manager.conf (<remote><https><verification_mode>)',
    type: 'select',
    label: 'Tryb dwustronnej weryfikacji certyfikatów klienckich mTLS dla agentów łączących się z portem 1517:',
    default: 'none',
    options: [
      { value: 'none', label: 'Standardowy: uwierzytelnienie kluczem agenta/tokenem po TLS 1.3 bez wymagania osobnego certyfikatu X.509 na każdym agencie' },
      { value: 'certificate', label: 'mTLS Certificate: wymagaj ważnego certyfikatu klienta X.509 podpisanego przez CA na każdym agencie' },
      { value: 'full', label: 'mTLS Full: wymagaj certyfikatu klienta X.509 ORAZ zgodności źródłowego IP agenta z polem SAN certyfikatu' }
    ],
    hint: 'Tryb mTLS znacząco podnosi barierę podszycia się pod agenta, ale wymaga dystrybucji indywidualnych certyfikatów X.509 na każdą końcówkę (opisane w SECRETS.md).'
  },
  {
    id: 'host_firewall_engine',
    code: 'Q023',
    section: 's02',
    priority: 1,
    target: 'system/firewall-rules.sh',
    type: 'select',
    label: 'Który mechanizm zapory sieciowej (firewall) na hoście Ubuntu 26.04 ma zostać skonfigurowany?',
    default: 'ufw',
    options: [
      { value: 'ufw', label: 'UFW (domyślny, czytelny frontend nftables w Ubuntu 26.04 z polityką default deny incoming)' },
      { value: 'nftables', label: 'Natywny zestaw reguł /etc/nftables.conf (bezpośrednia tablica inet filter z rate-limitingiem)' },
      { value: 'none', label: 'Brak zmian w firewallu hosta (filtrowanie realizowane wyłącznie na zewnętrznym firewallu sieciowym)' }
    ],
    hint: 'Firewall hostowy izoluje porty wewnętrzne (9200, 9300, 1516, 55000) przed skanowaniem podczas pentestu wewnętrznego.'
  },
  {
    id: 'allowed_dashboard_cidrs',
    code: 'Q024',
    section: 's02',
    priority: 1,
    target: 'system/firewall-rules.sh (443/TCP)',
    type: 'text',
    label: 'Podsieci CIDR uprawnione do dostępu do Wazuh Dashboard (port 443/TCP) oraz SSH (oddzielone przecinkami):',
    default: '10.20.10.0/24',
    placeholder: '10.20.10.0/24,10.20.99.0/28',
    showIf: { field: 'host_firewall_engine', notEquals: 'none' },
    hint: 'Ogranicz wyłącznie do VLAN-u administracyjnego / SOC / VPN, aby pentester ze zwykłego VLAN-u użytkowników nie mógł atakować panelu WWW.'
  },
  {
    id: 'allowed_agents_cidrs',
    code: 'Q025',
    section: 's02',
    priority: 1,
    target: 'system/firewall-rules.sh (1517/TCP)',
    type: 'text',
    label: 'Podsieci CIDR monitorowanych końcówek uprawnione do komunikacji z Wazuh Managerem (port 1517/TCP):',
    default: '10.20.0.0/16',
    placeholder: '10.20.0.0/16,172.16.10.0/24',
    showIf: { field: 'host_firewall_engine', notEquals: 'none' },
    hint: 'Obejmuje segmenty serwerowe, DMZ oraz VLAN-y stacji roboczych objętych testem.'
  },
  {
    id: 'ssh_port_ubuntu',
    code: 'Q026',
    section: 's02',
    priority: 2,
    target: 'system/firewall-rules.sh',
    type: 'number',
    min: 1,
    max: 65535,
    unit: 'TCP',
    label: 'Port usługi SSH na serwerze Ubuntu 26.04 (do uwzględnienia w regułach firewalla dla sieci administracyjnej):',
    default: 22,
    showIf: { field: 'host_firewall_engine', notEquals: 'none' },
    hint: 'Skrypt firewalla dopuści ruch SSH wyłącznie z podsieci administracyjnych wskazanych wyżej.'
  },
  {
    id: 'expose_manager_api_externally',
    code: 'Q027',
    section: 's02',
    priority: 1,
    target: 'manager/api.yaml (host) & firewall',
    type: 'boolean',
    label: 'Czy Wazuh Manager API (55000/TCP) ma być dostępne spoza localhosta (np. dla zewnętrznego systemu SOAR lub walidacji deinstalacji pakietu Linux anti-tampering)?',
    default: false,
    hint: 'W instalacji All-in-One najbezpieczniej bindować API wyłącznie do 127.0.0.1 — Dashboard komunikuje się z nim lokalnie, a port 55000 jest niewidoczny z sieci.'
  },
  {
    id: 'allowed_manager_api_cidrs',
    code: 'Q028',
    section: 's02',
    priority: 1,
    target: 'system/firewall-rules.sh (55000/TCP)',
    type: 'text',
    label: 'Podsieci CIDR uprawnione do łączenia się z Wazuh Manager API (55000/TCP):',
    default: '10.20.10.0/24',
    placeholder: '10.20.10.0/24',
    showIf: { field: 'expose_manager_api_externally', equals: true },
    hint: 'Nigdy nie wystawiaj portu 55000/TCP dla całej sieci korporacyjnej, jeśli potrzebuje go tylko SOAR lub wybrane serwery.'
  },
  {
    id: 'expose_indexer_api_externally',
    code: 'Q029',
    section: 's02',
    priority: 1,
    target: 'indexer/opensearch.yml (network.host) & firewall (9200/TCP)',
    type: 'boolean',
    label: 'Czy Wazuh Indexer REST API (9200/TCP) ma nasłuchiwać na interfejsie sieciowym (zamiast wyłącznie 127.0.0.1)?',
    default: false,
    hint: 'W trybie standalone zarówno Manager, jak i Dashboard łączą się z Indexerem po 127.0.0.1:9200. Bindowanie do loopback całkowicie zamyka powierzchnię ataku na OpenSearch.'
  },
  {
    id: 'enable_kernel_sysctl_hardening',
    code: 'Q030',
    section: 's02',
    priority: 1,
    target: 'system/99-wazuh-hardening.sysctl.conf',
    type: 'boolean',
    label: 'Czy zastosować pełny profil hardeningu jądra Linux (sysctl: vm.max_map_count=262144, tcp_syncookies, rp_filter, blokada ICMP redirects, dmesg_restrict, kptr_restrict)?',
    default: true,
    hint: 'Łączy wymagania wydajnościowe OpenSearch 3.x z zabezpieczeniami sieciowymi i ochroną pamięci jądra wg CIS Ubuntu 26.04 Benchmark.'
  },
  {
    id: 'install_self_monitoring_agent',
    code: 'Q031',
    section: 's02',
    priority: 1,
    target: 'system/local-agent-ossec.conf & agents/groups/wazuh-self/agent.conf',
    type: 'boolean',
    label: 'Czy zainstalować i zarejestrować lokalny pakiet wazuh-agent na samym serwerze Ubuntu 26.04 w celu monitorowania integralności serwera SIEM?',
    default: true,
    hint: 'W Wazuh 5.0 telemetrię bezpieczeństwa samego hosta serwera SIEM zbiera lokalny pakiet wazuh-agent — wykryje on próby kompromitacji serwera Wazuh podczas pentestu.'
  },
  {
    id: 'harden_ubuntu_sshd_and_auditd',
    code: 'Q032',
    section: 's02',
    priority: 2,
    target: 'scripts/01-system-prep.sh',
    type: 'boolean',
    label: 'Czy włączyć na hoście Ubuntu 26.04 usługę auditd z regułami śledzenia zmian w /etc/wazuh-* oraz wymusić podstawowy hardening SSHD (PermitRootLogin no, MaxAuthTries 3)?',
    default: true,
    hint: 'Zapewnia pełną rozliczalność działań administracyjnych na serwerze Wazuh i chroni przed brute-force na SSH.'
  },

  // ============================================================================
  // SEKCJA 3 (P2): Komunikacja i Rejestracja Agentów Wazuh 5.0 (Q033 - Q047)
  // ============================================================================
  {
    id: 'agent_https_port',
    code: 'Q033',
    section: 's03',
    priority: 2,
    target: 'wazuh-manager.conf (<remote><https><port>)',
    type: 'number',
    min: 1024,
    max: 65535,
    unit: 'TCP',
    label: 'Port listenera HTTPS dla agentów Wazuh 5.0:',
    default: 1517,
    hint: 'Domyślny port 1517/TCP w Wazuh 5.0 obsługuje zarówno rejestrację (POST /enroll), pobieranie CA, jak i przesyłanie telemetrii po TLS 1.3.'
  },
  {
    id: 'agent_https_prefix',
    code: 'Q034',
    section: 's03',
    priority: 4,
    target: 'wazuh-manager.conf (<remote><https><global_prefix>)',
    type: 'text',
    label: 'Prefiks ścieżki URL na listenerze HTTPS agentów (global_prefix):',
    default: '/wazuh-manager/',
    placeholder: '/wazuh-manager/',
    hint: 'Domyślna wartość /wazuh-manager/ pozwala pominąć prefiks w tokenach rejestracyjnych; zmień tylko przy routingu przez L7 Reverse Proxy.'
  },
  {
    id: 'https_max_body_size',
    code: 'Q035',
    section: 's03',
    priority: 3,
    target: 'wazuh-manager.conf (<max_body_size>) & wazuh-manager-internal-options.conf',
    type: 'select',
    label: 'Maksymalny dopuszczalny rozmiar pojedynczego żądania HTTP z paczką zdarzeń od agenta (max_body_size):',
    default: '10M',
    options: [
      { value: '5M', label: '5M (rygorystyczny limit pamięciowy dla małych paczek)' },
      { value: '10M', label: '10M (domyślny złoty środek dla batchingu Wazuh 5.0)' },
      { value: '25M', label: '25M (dla serwerów AD/Sysmon wysyłających duże paczki po chwilowej utracie łączności)' }
    ],
    hint: 'Musi być większy niż parametr <agent><batch><size> w grupach agentów; generator automatycznie synchronizuje z nim również remoted.auth_max_body_size.'
  },
  {
    id: 'https_enroll_rate_limit',
    code: 'Q036',
    section: 's03',
    priority: 2,
    target: 'wazuh-manager.conf (<remote><https><enroll_rate_limit>)',
    type: 'number',
    min: 1,
    max: 10000,
    unit: 'req/s',
    label: 'Limit żądań rejestracji na sekundę (enroll_rate_limit — ochrona przed DoS na endpoint /enroll):',
    default: 25,
    hint: 'Obniżenie domyślnego limitu 100 do 25 req/s w środowisku do kilkuset hostów skutecznie tłumi floodowanie żądaniami rejestracji (HTTP 429).'
  },
  {
    id: 'https_cacerts_rate_limit',
    code: 'Q037',
    section: 's03',
    priority: 3,
    target: 'wazuh-manager.conf (<remote><https><cacerts_rate_limit>)',
    type: 'number',
    min: 1,
    max: 10000,
    unit: 'req/s',
    label: 'Limit pobrań bundla CA na sekundę (cacerts_rate_limit dla GET /cacerts):',
    default: 20,
    hint: 'Chroni wątek HTTPS remoted przed wyczerpaniem zasobów nieautoryzowanymi odpytaniami o certyfikat CA.'
  },
  {
    id: 'remoted_max_handshakes_per_source',
    code: 'Q038',
    section: 's03',
    priority: 2,
    target: 'manager/wazuh-manager-internal-options.conf (remoted.max_handshakes_per_source)',
    type: 'number',
    min: 4,
    max: 512,
    unit: 'połączeń/IP',
    label: 'Limit równoległych uzgodnień TLS 1.3 handshake z jednego źródłowego adresu IP (remoted.max_handshakes_per_source):',
    default: 32,
    hint: 'Zabezpiecza listener HTTPS 1517 przed atakami wyczerpania CPU kryptograficznego (TLS handshake flood) z pojedynczego hosta w sieci.'
  },
  {
    id: 'agent_module_inventory_limit',
    code: 'Q039',
    section: 's03',
    priority: 3,
    target: 'manager/wazuh-manager-internal-options.conf (fim.*_limit / syscollector.*_limit)',
    type: 'select',
    label: 'Centralny limit rekordów baz FIM, Syscollector i SCA dystrybuowany przez Managera do wszystkich agentów Wazuh 5.0:',
    default: '50000',
    options: [
      { value: '30000', label: '30 000 obiektów na moduł (oszczędny profil pamięciowy dla mniejszych maszyn)' },
      { value: '50000', label: '50 000 obiektów na moduł (zalecany balans dla serwerów Linux/Windows i FIM)' },
      { value: '100000', label: '100 000 obiektów na moduł (rozbudowane serwery aplikacyjne, IIS/WWW i głębokie drzewa plików)' }
    ],
    hint: 'W Wazuh 5.0 proces wazuh-manager-remoted centralnie narzuca podłączonym agentom limity synchronizacji tabel FIM, pakietów i testów CIS.'
  },
  {
    id: 'auth_disable_shared_password',
    code: 'Q040',
    section: 's03',
    priority: 2,
    target: 'wazuh-manager.conf (<auth><use_password>)',
    type: 'boolean',
    label: 'Czy wyłączyć statyczne hasło współdzielone rejestracji (<auth><use_password>no) i wymusić wyłącznie kryptograficzne tokeny rejestracyjne Wazuh 5.0?',
    default: true,
    hint: 'Eliminuje ryzyko kompromitacji statycznego hasła authd.pass — każdy token rejestracyjny posiada własny limit użyć, TTL i docelową grupę.'
  },
  {
    id: 'enrollment_token_embed_ca',
    code: 'Q041',
    section: 's03',
    priority: 2,
    target: 'docs/AGENTS-ENROLLMENT.md',
    type: 'boolean',
    label: 'Czy generowane tokeny rejestracyjne agentów mają zawierać osadzony certyfikat Root CA (--embed-ca) zamiast samego skrótu SHA-256 (pin)?',
    default: true,
    hint: 'Osadzenie CA w tokenie eliminuje konieczność wcześniejszego kopiowania pliku root-ca.pem na każdą końcówkę w laboratorium testowym.'
  },
  {
    id: 'enrollment_token_default_ttl',
    code: 'Q042',
    section: 's03',
    priority: 2,
    target: 'docs/AGENTS-ENROLLMENT.md',
    type: 'select',
    label: 'Domyślny czas ważności (TTL) tokenów rejestracyjnych generowanych dla grup agentów:',
    default: '24h',
    options: [
      { value: '2h', label: '2h (krótkie okno wdrożeniowe — maksymalne bezpieczeństwo)' },
      { value: '24h', label: '24h (optymalne na dzień zestawiania środowiska testowego)' },
      { value: '7d', label: '7d (wygodne przy stopniowym dopinaniu maszyn w tygodniu przed pentestem)' }
    ],
    hint: 'Po wygaśnięciu TTL przechwycony przez pentestera token w historii lub skrypcie wdrożeniowym staje się bezużyteczny.'
  },
  {
    id: 'enrollment_token_max_uses',
    code: 'Q043',
    section: 's03',
    priority: 2,
    target: 'docs/AGENTS-ENROLLMENT.md',
    type: 'number',
    min: 1,
    max: 1000,
    unit: 'użyć',
    label: 'Domyślny limit użyć pojedynczego tokenu rejestracyjnego (--max-uses) na grupę:',
    default: 25,
    hint: 'Ograniczenie liczby rejestracji na token uniemożliwia masowe zarejestrowanie fałszywych agentów (rogue agents) w razie wycieku tokenu.'
  },
  {
    id: 'auth_use_source_ip',
    code: 'Q044',
    section: 's03',
    priority: 2,
    target: 'wazuh-manager.conf (<auth><use_source_ip>)',
    type: 'boolean',
    label: 'Czy wiązać rejestrowanych agentów z ich źródłowym adresem IP (<auth><use_source_ip>yes</use_source_ip>)?',
    default: true,
    hint: 'W sieciach serwerowych ze statycznymi IP utrudnia przejęcie tożsamości innego agenta z obcego hosta; wyłącz tylko przy dynamicznym DHCP bez rezerwacji.'
  },
  {
    id: 'auth_purge_removed_agents',
    code: 'Q045',
    section: 's03',
    priority: 3,
    target: 'wazuh-manager.conf (<auth><purge>)',
    type: 'boolean',
    label: 'Czy całkowicie usuwać wpisy wyrejestrowanych agentów z client.keys (<purge>yes</purge>)?',
    default: true,
    hint: 'Pozwala na czyste ponowne rejestrowanie odtwarzanych maszyn testowych pod tą samą nazwą hosta.'
  },
  {
    id: 'auth_force_disconnected_time',
    code: 'Q046',
    section: 's03',
    priority: 2,
    target: 'wazuh-manager.conf (<auth><force>)',
    type: 'select',
    label: 'Minimalny czas braku komunikacji istniejącego agenta wymagany przed zezwoleniem na nadpisanie jego rejestracji (<force><disconnected_time>):',
    default: '1h',
    options: [
      { value: '15m', label: '15m (szybka przebudowa maszyn w dynamicznym labie)' },
      { value: '1h', label: '1h (rekomendowana ochrona przed przejęciem aktywnego agenta)' },
      { value: '24h', label: '24h (rygorystyczna ochrona tożsamości aktywnych hostów)' },
      { value: 'disabled', label: 'Zablokuj automatyczne nadpisywanie (force/enabled = no — wymagane ręczne usunięcie agenta)' }
    ],
    hint: 'Chroni przed sytuacją, w której atakujący próbuje nadpisać klucz aktywnie działającego serwera, aby oślepić telemetrię z tego hosta.'
  },
  {
    id: 'agents_disconnection_time',
    code: 'Q047',
    section: 's03',
    priority: 3,
    target: 'wazuh-manager.conf (<agents_disconnection_time>) & wazuh-manager-internal-options.conf',
    type: 'select',
    label: 'Po jakim czasie ciszy serwer oznacza agenta jako rozłączonego (agents_disconnection_time — ważny sygnał sabotażu podczas pentestu)?',
    default: '5m',
    options: [
      { value: '2m', label: '2m (bardzo szybkie wykrycie zatrzymania usługi agenta przez pentestera)' },
      { value: '5m', label: '5m (optymalny balans między szybkością detekcji sabotażu a stabilnością sieci)' },
      { value: '15m', label: '15m (standardowa wartość domyślna Wazuh 5.0)' }
    ],
    hint: 'Krótszy czas (5m zamiast 15m) pozwala szybciej zauważyć sabotaż agenta; generator automatycznie dostraja też remoted.control_keepalive_throttle.'
  },

  // ============================================================================
  // SEKCJA 4 (P2): Tożsamość, SSO/LDAP/AD, RBAC i Hardening API (Q048 - Q063)
  // ============================================================================
  {
    id: 'auth_identity_provider',
    code: 'Q048',
    section: 's04',
    priority: 2,
    target: 'indexer/wazuh-indexer-security/config.yml & MANUAL-UI.md',
    type: 'select',
    label: 'Jaki dostawca tożsamości będzie używany do logowania analityków i administratorów w Wazuh Dashboard?',
    default: 'internal_only',
    options: [
      { value: 'internal_only', label: 'Wyłącznie lokalna baza użytkowników OpenSearch Security (izolowana od firmowego AD na czas pentestu!)' },
      { value: 'ad_ldap', label: 'Integracja z Active Directory / LDAPS (uwierzytelnianie i autoryzacja po grupach AD)' },
      { value: 'oidc', label: 'Single Sign-On OpenID Connect (OIDC — np. Microsoft Entra ID, Keycloak, Okta, Authentik)' },
      { value: 'saml', label: 'Single Sign-On SAML 2.0 (np. Entra ID, PingOne, ADFS, Okta)' }
    ],
    hint: 'Uwaga pod pentest: pełna izolacja od firmowego AD (internal_only lub osobny IdP z MFA) gwarantuje, że nawet przejęcie Domain Admina przez pentestera nie da mu dostępu do konsoli SIEM!'
  },
  {
    id: 'ldap_hosts',
    code: 'Q049',
    section: 's04',
    priority: 2,
    target: 'indexer/wazuh-indexer-security/config.yml',
    type: 'text',
    label: 'Adresy serwerów LDAPS (host:port, oddzielone przecinkami):',
    default: 'dc01.lab.internal:636',
    placeholder: 'dc01.lab.internal:636,dc02.lab.internal:636',
    showIf: { field: 'auth_identity_provider', equals: 'ad_ldap' },
    hint: 'Używaj wyłącznie szyfrowanego kanału LDAPS (636/TCP) z weryfikacją certyfikatu CA kontrolera domeny.'
  },
  {
    id: 'ldap_bind_dn',
    code: 'Q050',
    section: 's04',
    priority: 2,
    target: 'indexer/wazuh-indexer-security/config.yml & SECRETS.md',
    type: 'text',
    label: 'Konto serwisowe Bind DN (tylko do odczytu katalogu LDAP/AD):',
    default: 'CN=svc-wazuh-ldap,OU=ServiceAccounts,DC=lab,DC=internal',
    showIf: { field: 'auth_identity_provider', equals: 'ad_ldap' },
    hint: 'Konto powinno mieć wyłącznie minimalne uprawnienia Read-Only w AD; hasło wstrzykiwane jest poza Gitem zgodnie z SECRETS.md.'
  },
  {
    id: 'ldap_userbase',
    code: 'Q051',
    section: 's04',
    priority: 3,
    target: 'indexer/wazuh-indexer-security/config.yml',
    type: 'text',
    label: 'Ścieżka Base DN dla wyszukiwania użytkowników (userbase) w LDAP/AD:',
    default: 'OU=Users,DC=lab,DC=internal',
    showIf: { field: 'auth_identity_provider', equals: 'ad_ldap' },
    hint: 'Zawężenie do dedykowanego OU działu IT/SOC przyspiesza zapytania i ogranicza zakres kont mogących próbować logowania.'
  },
  {
    id: 'ldap_rolebase',
    code: 'Q052',
    section: 's04',
    priority: 3,
    target: 'indexer/wazuh-indexer-security/config.yml',
    type: 'text',
    label: 'Ścieżka Base DN dla grup bezpieczeństwa (rolebase) w LDAP/AD:',
    default: 'OU=SecurityGroups,DC=lab,DC=internal',
    showIf: { field: 'auth_identity_provider', equals: 'ad_ldap' },
    hint: 'Grupy pobrane z tego kontenera są mapowane na role przez REST API OpenSearch Security.'
  },
  {
    id: 'oidc_connect_url',
    code: 'Q053',
    section: 's04',
    priority: 2,
    target: 'indexer/wazuh-indexer-security/config.yml',
    type: 'text',
    label: 'Adres URL dokumentu discovery OIDC (.well-known/openid-configuration):',
    default: 'https://sso.lab.internal/realms/secops/.well-known/openid-configuration',
    showIf: { field: 'auth_identity_provider', equals: 'oidc' },
    hint: 'Wazuh Indexer pobiera z tego adresu klucze publiczne JWKS do weryfikacji tokenów ID/Access.'
  },
  {
    id: 'oidc_client_id',
    code: 'Q054',
    section: 's04',
    priority: 2,
    target: 'dashboard/opensearch_dashboards.yml',
    type: 'text',
    label: 'Identyfikator aplikacji OIDC (client_id):',
    default: 'wazuh-dashboard-pentest',
    showIf: { field: 'auth_identity_provider', equals: 'oidc' },
    hint: 'Client Secret aplikacji OIDC nigdy nie trafia do repozytorium — umieszczany jest w keystore zgodnie z SECRETS.md.'
  },
  {
    id: 'saml_idp_metadata_url',
    code: 'Q055',
    section: 's04',
    priority: 2,
    target: 'indexer/wazuh-indexer-security/config.yml',
    type: 'text',
    label: 'Adres URL metadanych IdP SAML 2.0 (lub ścieżka lokalna do pliku XML metadanych):',
    default: 'https://sso.lab.internal/FederationMetadata/2007-06/FederationMetadata.xml',
    showIf: { field: 'auth_identity_provider', equals: 'saml' },
    hint: 'Entity ID dla Wazuh Dashboard zostanie skonfigurowane jako wazuh-saml-<deployment_env_name>.'
  },
  {
    id: 'sso_admin_backend_role',
    code: 'Q056',
    section: 's04',
    priority: 2,
    target: 'api/indexer/security-roles-mapping.json & api/manager/rbac-*.json',
    type: 'text',
    label: 'Nazwa grupy zewnętrznej (AD/OIDC/SAML) mapowanej na pełne uprawnienia administracyjne platformy Wazuh:',
    default: 'GRP-Wazuh-Admins',
    showIf: { field: 'auth_identity_provider', notEquals: 'internal_only' },
    hint: 'Członkowie tej grupy otrzymają mapowanie zarówno w OpenSearch Security, jak i w kontekście run_as Wazuh Manager API.'
  },
  {
    id: 'sso_analyst_backend_role',
    code: 'Q057',
    section: 's04',
    priority: 3,
    target: 'api/indexer/security-roles-mapping.json',
    type: 'text',
    label: 'Nazwa grupy zewnętrznej (AD/OIDC/SAML) mapowanej na rolę analityka SOC (odczyt findings/events + zarządzanie Case Management):',
    default: 'GRP-SOC-Analysts',
    showIf: { field: 'auth_identity_provider', notEquals: 'internal_only' },
    hint: 'Stosuje zasadę Least Privilege: analityk bada incydenty bez prawa zmiany konfiguracji Managera i usuwania indeksów.'
  },
  {
    id: 'create_pentest_auditor_role',
    code: 'Q058',
    section: 's04',
    priority: 2,
    target: 'api/indexer/security-roles.json & api/manager/rbac-*.json',
    type: 'boolean',
    label: 'Czy utworzyć dedykowaną rolę i konto tylko-do-odczytu (pentest_auditor) dla zespołu Purple Team / audytora porównującego skuteczność detekcji?',
    default: true,
    hint: 'Pozwala bezpiecznie udostępnić podgląd wykrytych findings podczas debriefingu z pentesterami bez ryzyka modyfikacji reguł i konfiguracji.'
  },
  {
    id: 'manager_api_rbac_mode',
    code: 'Q059',
    section: 's04',
    priority: 2,
    target: 'api/manager/security-config.json (PUT /security/config)',
    type: 'select',
    label: 'Tryb autoryzacji RBAC w Wazuh Manager API (rbac_mode):',
    default: 'white',
    options: [
      { value: 'white', label: 'White mode — domyślnie zabroń wszystkiego, co nie jest jawnie dozwolone polityką (Rekomendowane)' },
      { value: 'black', label: 'Black mode — domyślnie zezwalaj, blokuj tylko jawnie wskazane akcje' }
    ],
    hint: 'Tryb white gwarantuje egzekwowanie modelu Zero Trust w API Managera (:55000).'
  },
  {
    id: 'manager_api_jwt_timeout',
    code: 'Q060',
    section: 's04',
    priority: 2,
    target: 'api/manager/security-config.json (auth_token_exp_timeout)',
    type: 'number',
    min: 60,
    max: 3600,
    unit: 'sekund',
    label: 'Czas ważności tokenu JWT w Wazuh Manager API (auth_token_exp_timeout):',
    default: 600,
    hint: 'Skrócenie z domyślnych 900s (15 min) do 600s (10 min) zawęża okno wykorzystania przejętego tokenu API.'
  },
  {
    id: 'manager_api_max_login_attempts',
    code: 'Q061',
    section: 's04',
    priority: 2,
    target: 'manager/api.yaml (access.max_login_attempts)',
    type: 'number',
    min: 3,
    max: 100,
    unit: 'prób',
    label: 'Maksymalna liczba nieudanych prób logowania do Manager API z jednego IP przed blokadą (max_login_attempts):',
    default: 10,
    hint: 'Domyślna wartość Wazuha (50) jest zbyt liberalna — obniżenie do 10 skutecznie blokuje słownikowe ataki brute-force.'
  },
  {
    id: 'manager_api_block_time',
    code: 'Q062',
    section: 's04',
    priority: 3,
    target: 'manager/api.yaml (access.block_time)',
    type: 'number',
    min: 60,
    max: 86400,
    unit: 'sekund',
    label: 'Czas blokady adresu IP po przekroczeniu limitu błędnych logowań do Manager API (block_time):',
    default: 900,
    hint: '900 sekund (15 minut) zniechęca automatyczne skanery bez trwałego blokowania administratora przy pomyłce.'
  },
  {
    id: 'restrict_api_upload_configuration',
    code: 'Q063',
    section: 's04',
    priority: 2,
    target: 'manager/api.yaml (upload_configuration)',
    type: 'boolean',
    label: 'Czy zablokować możliwość zdalnej modyfikacji sekcji <indexer> i <allow_higher_versions> w wazuh-manager.conf przez REST API?',
    default: true,
    hint: 'Wymusza zmianę krytycznych połączeń Managera wyłącznie z poziomu plików na serwerze (podejście IaC), uniemożliwiając przekierowanie strumienia danych z poziomu API.'
  },

  // ============================================================================
  // SEKCJA 5 (P3): Wazuh Indexer (OpenSearch 3.x), Retencja ISM i Archiwizacja (Q064 - Q077)
  // ============================================================================
  {
    id: 'indexer_cluster_name',
    code: 'Q064',
    section: 's05',
    priority: 3,
    target: 'indexer/opensearch.yml',
    type: 'text',
    label: 'Nazwa klastra Wazuh Indexera (OpenSearch 3.x):',
    default: 'wazuh-pentest-indexer',
    hint: 'Unikalna nazwa klastra zapobiega przypadkowemu połączeniu węzłów w środowiskach laboratoryjnych.'
  },
  {
    id: 'indexer_jvm_sizing_mode',
    code: 'Q065',
    section: 's05',
    priority: 2,
    target: 'indexer/jvm.options',
    type: 'select',
    label: 'Sposób wyliczenia rozmiaru sterty JVM (-Xms / -Xmx) dla Wazuh Indexera:',
    default: 'auto_optimal',
    options: [
      { value: 'auto_optimal', label: 'Automatyczny optymalny dla All-in-One (~30% RAM hosta, min. 2 GB, maks. 31 GB)' },
      { value: 'auto_conservative', label: 'Konserwatywny zgodnie z minimum dokumentacji (25% RAM hosta — więcej pamięci dla silnika normalizacji i CVE)' },
      { value: 'manual', label: 'Ręczne podanie wartości w GB' }
    ],
    hint: 'Na hoście All-in-One ustawienie 50% RAM dla Indexera może zagłodzić Wazuh Managera podczas synchronizacji bazy CVE i intensywnych skanów.'
  },
  {
    id: 'indexer_jvm_manual_gb',
    code: 'Q066',
    section: 's05',
    priority: 2,
    target: 'indexer/jvm.options',
    type: 'number',
    min: 2,
    max: 31,
    unit: 'GB',
    label: 'Ręczny rozmiar sterty JVM (-Xms = -Xmx) w GB:',
    default: 4,
    showIf: { field: 'indexer_jvm_sizing_mode', equals: 'manual' },
    hint: 'Nie przekraczaj 31 GB (granica Compressed OOPs w JVM) ani 50% całkowitej pamięci RAM maszyny.'
  },
  {
    id: 'indexer_memory_lock',
    code: 'Q067',
    section: 's05',
    priority: 3,
    target: 'indexer/opensearch.yml (bootstrap.memory_lock)',
    type: 'boolean',
    label: 'Czy wymusić zablokowanie pamięci JVM w RAM bez zrzucania do SWAP (bootstrap.memory_lock: true)?',
    default: true,
    hint: 'Swappowanie pamięci sterty OpenSearch drastycznie obniża szybkość ewaluacji reguł Sigma podczas pików ruchu na penteście.'
  },
  {
    id: 'indexer_audit_logging',
    code: 'Q068',
    section: 's05',
    priority: 2,
    target: 'indexer/opensearch.yml (plugins.security.audit)',
    type: 'boolean',
    label: 'Czy włączyć logowanie audytowe OpenSearch Security (śledzenie nieudanych logowań, braku uprawnień oraz prób manipulacji indeksami)?',
    default: true,
    hint: 'Zapewnia ślad audytowy na wypadek prób nieautoryzowanego dostępu lub skasowania dowodów w bazie Indexera.'
  },
  {
    id: 'ism_findings_retention_days',
    code: 'Q069',
    section: 's05',
    priority: 2,
    target: 'api/indexer/ism-findings-retention.json',
    type: 'number',
    min: 7,
    max: 1825,
    unit: 'dni',
    label: 'Czas retencji wykrytych incydentów i dopasowań reguł (wazuh-findings-v5-*) przed automatycznym usunięciem przez ISM:',
    default: 90,
    hint: 'Domyślne 90 dni pozwala swobodnie przeprowadzić pentest, retesty po łataniu oraz pełną analizę porównawczą ze starą instancją.'
  },
  {
    id: 'ism_raw_events_retention_days',
    code: 'Q070',
    section: 's05',
    priority: 2,
    target: 'api/indexer/ism-events-retention.json',
    type: 'number',
    min: 1,
    max: 365,
    unit: 'dni',
    label: 'Czas retencji znormalizowanych zdarzeń surowych (wazuh-events-v5-*) po rolloverze indeksu:',
    default: 14,
    hint: 'Domyślnie Wazuh 5.0 usuwa surowe zdarzenia bardzo szybko po rolloverze; wydłużenie do 14 dni na czas pentestu pozwala odtworzyć ataki, których żadna reguła Sigma nie złapała!'
  },
  {
    id: 'ism_rollover_max_size_gb',
    code: 'Q071',
    section: 's05',
    priority: 3,
    target: 'api/indexer/ism-*.json',
    type: 'select',
    label: 'Maksymalny rozmiar pojedynczego indeksu data streamu wyzwalający rollover ISM:',
    default: '10gb',
    options: [
      { value: '5gb', label: '5 GB (precyzyjna kontrola miejsca na mniejszych dyskach ≤150 GB)' },
      { value: '10gb', label: '10 GB (optymalna granulacja rotacji dla standalone All-in-One)' },
      { value: '20gb', label: '20 GB (standardowa wartość domyślna Wazuh 5.0 dla większych dysków)' }
    ],
    hint: 'W Wazuh 5.0 indeks nie podlega usunięciu przez retencję dopóki nie nastąpi rollover — mniejszy próg (10 GB) zapobiega blokowaniu miejsca w małych kategoriach.'
  },
  {
    id: 'cti_sync_interval_minutes',
    code: 'Q072',
    section: 's05',
    priority: 3,
    target: 'api/indexer/cluster-settings.json',
    type: 'select',
    label: 'Interwał synchronizacji katalogu Wazuh CTI (reguły standardowe, dekodery, wskaźniki IOC ThreatFox, CVE) w Content Managerze:',
    default: '60m',
    options: [
      { value: '30m', label: 'Co 30 minut (najszybsze dostarczanie nowych CVE i IOC)' },
      { value: '60m', label: 'Co 60 minut (rekomendowany standard Wazuh 5.0)' },
      { value: '360m', label: 'Co 6 godzin (mniejsze obciążenie łącza i Indexera)' }
    ],
    hint: 'Ustawia dynamiczny parametr plugins.content_manager.catalog.sync_interval w Wazuh Indexerze.'
  },
  {
    id: 'security_analytics_detector_interval',
    code: 'Q073',
    section: 's05',
    priority: 2,
    target: 'api/indexer/detector-pentest-custom.json & MANUAL-UI.md',
    type: 'select',
    label: 'Częstotliwość uruchamiania detektorów reguł Sigma w Security Analytics (wpływa na opóźnienie między zdarzeniem a pojawieniem się Finding):',
    default: '1m',
    options: [
      { value: '1m', label: 'Co 1 minutę (niemal natychmiastowa widoczność ataków podczas pentestu — Rekomendowane)' },
      { value: '2m', label: 'Co 2 minuty (zbalansowane obciążenie CPU Indexera)' },
      { value: '5m', label: 'Co 5 minut (tryb oszczędzania zasobów na słabszych VM)' }
    ],
    hint: 'W Wazuh 5.0 detekcja wykonywana jest cyklicznie przez detektory Security Analytics w Indexerze — interwał 1m minimalizuje MTTD podczas testów na żywo.'
  },
  {
    id: 'enable_local_index_snapshots',
    code: 'Q074',
    section: 's05',
    priority: 3,
    target: 'opensearch.yml (path.repo) & api/indexer/snapshot-repository.json',
    type: 'boolean',
    label: 'Czy skonfigurować lokalne repozytorium snapshotów OpenSearch (/var/backups/wazuh-snapshots) do archiwizacji dowodów z pentestu?',
    default: true,
    hint: 'Pozwala zamrozić i wyeksportować pełny stan indeksów findings po zakończeniu tury testów penetracyjnych.'
  },
  {
    id: 'dashboard_port',
    code: 'Q075',
    section: 's05',
    priority: 3,
    target: 'dashboard/opensearch_dashboards.yml',
    type: 'number',
    min: 443,
    max: 65535,
    unit: 'TCP',
    label: 'Port HTTPS interfejsu Wazuh Dashboard:',
    default: 443,
    hint: 'Standardowy port 443/TCP z wymuszoną weryfikacją certyfikatu Indexera (opensearch.ssl.verificationMode: full).'
  },
  {
    id: 'dashboard_session_idle_timeout_min',
    code: 'Q076',
    section: 's05',
    priority: 3,
    target: 'dashboard/opensearch_dashboards.yml',
    type: 'number',
    min: 5,
    max: 480,
    unit: 'minut',
    label: 'Czas bezczynności sesji przeglądarkowej w Wazuh Dashboard przed automatycznym wylogowaniem (minuty):',
    default: 30,
    hint: 'Chroni pozostawioną otwartą konsolę analityka zgodnie z wymogami CIS / PCI-DSS / ISO 27001.'
  },
  {
    id: 'dashboard_disable_telemetry_banners',
    code: 'Q077',
    section: 's05',
    priority: 5,
    target: 'dashboard/opensearch_dashboards.yml & cluster-settings.json',
    type: 'boolean',
    label: 'Czy wyłączyć telemetrię UI i zewnętrzne połączenia informacyjne z poziomu Dashboardu i Content Managera?',
    default: true,
    hint: 'Eliminuje zbędne zapytania telemetryczne z interfejsu analityka oraz wtyczki Content Manager w Indexerze.'
  },

  // ============================================================================
  // SEKCJA 6 (P3): Centralne Grupy Agentów — Systemy Linux i DMZ (Q078 - Q093)
  // ============================================================================
  {
    id: 'enable_linux_agents_monitoring',
    code: 'Q078',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf',
    type: 'boolean',
    label: 'Czy w testowej infrastrukturze występują serwery lub hosty Linux do objęcia centralną konfiguracją (agent.conf)?',
    default: true,
    hint: 'Generuje dedykowaną grupę linux-servers (oraz opcjonalnie linux-dmz) z pełnym zestawem polityk EDR/FIM/Auditd.'
  },
  {
    id: 'enable_linux_dmz_group',
    code: 'Q079',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-dmz/agent.conf',
    type: 'boolean',
    label: 'Czy wydzielić osobną, zaostrzoną grupę centralnej konfiguracji dla serwerów wystawionych w DMZ / Web (linux-dmz)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Grupa linux-dmz dodatkowo monitoruje w czasie rzeczywistym katalogi /var/www, /etc/nginx, /etc/apache2 oraz logi dostępowe HTTP pod kątem web shelli i SQLi/XSS.'
  },
  {
    id: 'linux_anti_tampering_uninstall',
    code: 'Q080',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf (<anti_tampering>)',
    type: 'boolean',
    label: 'Czy włączyć ochronę przed nieautoryzowanym odinstalowaniem agenta na Linuxie (<anti_tampering><package_uninstallation>yes)?',
    default: false,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Blokuje apt remove wazuh-agent przez atakującego z rootem bez ważnego tokenu z Manager API (wymaga dostępności portu 55000/TCP podczas legalnej deinstalacji; automatycznie izolowane w bloku os="Linux").'
  },
  {
    id: 'linux_fim_mode',
    code: 'Q081',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf (<syscheck>)',
    type: 'select',
    label: 'Tryb monitorowania integralności plików (FIM / syscheck) dla kluczowych katalogów systemowych Linux (/etc, /bin, /sbin, /usr/bin, /usr/sbin, /root/.ssh):',
    default: 'whodata',
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    options: [
      { value: 'whodata', label: 'Who-data (integracja z Linux auditd — rejestruje użytkownika, UID, proces i rodzica dokonującego zmiany! Rekomendowane)' },
      { value: 'realtime', label: 'Real-time (inotify — natychmiastowe wykrycie zmiany bez metadanych procesu z auditd)' },
      { value: 'scheduled', label: 'Tylko skanowanie cykliczne (minimalne zużycie zasobów, opóźniona detekcja)' }
    ],
    hint: 'Tryb whodata na penteście od razu pokazuje, który proces (np. php-fpm lub przejęte konto sudo) dopisał klucz SSH lub zmodyfikował /etc/passwd.'
  },
  {
    id: 'linux_fim_report_changes',
    code: 'Q082',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf (<syscheck>)',
    type: 'boolean',
    label: 'Czy rejestrować dokładny diff zmian tekstowych (report_changes="yes") w /etc/ssh, /etc/pam.d, /etc/sudoers.d, /etc/crontab i /etc/systemd/system (z wykluczeniem /etc/shadow i kluczy prywatnych)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Pozwala zobaczyć w Dashboardzie dokładną linijkę backdoora dodaną przez pentestera, przy jednoczesnej ochronie haseł z /etc/shadow przed wysłaniem w diffie.'
  },
  {
    id: 'linux_fim_custom_paths',
    code: 'Q083',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-servers/agent.conf',
    type: 'text',
    label: 'Dodatkowe katalogi aplikacyjne na serwerach Linux do monitorowania FIM (oddzielone przecinkami, puste jeśli tylko standardowe):',
    default: '/opt,/usr/local/bin',
    placeholder: '/opt/app/config,/srv/scripts',
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Dodaj ścieżki z binariami i konfiguracją wewnętrznych aplikacji biznesowych.'
  },
  {
    id: 'linux_fim_max_eps',
    code: 'Q084',
    section: 's06',
    priority: 4,
    target: 'agents/groups/linux-*/agent.conf (<syscheck><max_eps>)',
    type: 'number',
    min: 10,
    max: 1000,
    unit: 'EPS',
    label: 'Maksymalna przepustowość zdarzeń FIM z pojedynczego agenta Linux (max_eps — ochrona przed burzą zdarzeń podczas apt upgrade):',
    default: 100,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: '100 zdarzeń/s zapewnia płynną detekcję bez dławienia łącza podczas prac administracyjnych.'
  },
  {
    id: 'linux_collect_auditd_logs',
    code: 'Q085',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf (<localfile>)',
    type: 'boolean',
    label: 'Czy zbierać logi wywołań systemowych Linux Audit (/var/log/audit/audit.log — uruchomienia komend execve, eskalacje uprawnień, tryb promiscuous, dostęp do .bash_history)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Najważniejsze źródło telemetrii post-exploitation na Linuxie — wykrywa komendy wykonane nawet po wyczyszczeniu historii powłoki.'
  },
  {
    id: 'linux_collect_journald_and_syslog',
    code: 'Q086',
    section: 's06',
    priority: 2,
    target: 'agents/groups/linux-*/agent.conf (<localfile>)',
    type: 'boolean',
    label: 'Czy zbierać strumień systemd-journald oraz logi uwierzytelniania i menedżera pakietów (/var/log/auth.log, /var/log/dpkg.log)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'W Ubuntu 26.04 LTS natywny odczyt journald gwarantuje brak luk w logach usług systemd.'
  },
  {
    id: 'linux_web_server_logs_paths',
    code: 'Q087',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-dmz/agent.conf (<localfile>)',
    type: 'text',
    label: 'Ścieżki logów serwerów WWW / Reverse Proxy w grupie linux-dmz (oddzielone przecinkami):',
    default: '/var/log/nginx/access.log,/var/log/nginx/error.log,/var/log/apache2/access.log,/var/log/apache2/error.log',
    showIf: { field: 'enable_linux_dmz_group', equals: true },
    hint: 'Niezbędne do wykrywania skanowania podatności webowych, SQL Injection, LFI/RFI, Shellshock i prób użycia web shella.'
  },
  {
    id: 'linux_command_monitoring',
    code: 'Q088',
    section: 's06',
    priority: 3,
    target: 'local-agent-ossec.conf & linux-*/agent.conf (<wodle name="command">)',
    type: 'boolean',
    label: 'Czy włączyć cykliczny monitoring komend na Linuxie (wykrywanie nowych otwartych portów nasłuchujących ss -tulpn oraz nowych plików z bitem SUID/SGID)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Wykrywa bind shells oraz nowe binaria SUID; na zdalnych końcówkach wymaga jawnego zezwolenia wazuh_command.remote_commands=1 opisanego w AGENTS-ENROLLMENT.md.'
  },
  {
    id: 'linux_rootcheck_enabled',
    code: 'Q089',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-*/agent.conf (<rootcheck>)',
    type: 'boolean',
    label: 'Czy włączyć skanowanie anomalii i rootkitów (rootcheck — ukryte procesy, ukryte porty, podejrzane pliki w /dev)?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Uzupełnia telemetrię logów o wykrywanie prostych rootkitów LKM/LD_PRELOAD ukrywających procesy przed ps.'
  },
  {
    id: 'linux_sca_cis_enabled',
    code: 'Q090',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-*/agent.conf (<sca>)',
    type: 'boolean',
    label: 'Czy włączyć automatyczny audyt konfiguracji bezpieczeństwa (SCA — benchmarki CIS dla Ubuntu/Debian/RHEL) na serwerach Linux?',
    default: true,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Przed pentestem natychmiast wskaże błędne konfiguracje hostów (np. słabe uprawnienia, brak ASLR, niebezpieczne opcje NFS/SSH).'
  },
  {
    id: 'linux_sca_interval',
    code: 'Q091',
    section: 's06',
    priority: 4,
    target: 'agents/groups/linux-*/agent.conf (<sca><interval>)',
    type: 'select',
    label: 'Częstotliwość uruchamiania skanu SCA CIS na hostach Linux:',
    default: '12h',
    showIf: { field: 'linux_sca_cis_enabled', equals: true },
    options: [
      { value: '6h', label: 'Co 6 godzin (częsta weryfikacja zmian hardeningowych przed pentestem)' },
      { value: '12h', label: 'Co 12 godzin (rekomendowany standard)' },
      { value: '24h', label: 'Co 24 godziny (minimalny narzut CPU)' }
    ],
    hint: 'Skan wykonywany jest również automatycznie przy starcie agenta (scan_on_start=yes).'
  },
  {
    id: 'linux_docker_listener_enabled',
    code: 'Q092',
    section: 's06',
    priority: 3,
    target: 'agents/groups/linux-servers/agent.conf (docker-listener)',
    type: 'boolean',
    label: 'Czy niektóre monitorowane serwery Linux uruchamiają kontenery Docker (włączenie modułu wodle docker-listener)?',
    default: false,
    showIf: { field: 'enable_linux_agents_monitoring', equals: true },
    hint: 'Pozwala wykryć uruchomienie uprzywilejowanego kontenera (--privileged) służącego do ucieczki na hosta; zostaw wyłączone jeśli nie używasz Dockera.'
  },
  {
    id: 'agent_batch_profile',
    code: 'Q093',
    section: 's06',
    priority: 3,
    target: 'agents/groups/*/agent.conf (<agent><batch>)',
    type: 'select',
    label: 'Profil buforowania i paczkowania zdarzeń na agentach Wazuh 5.0 (<agent><batch>):',
    default: 'low_latency',
    options: [
      { value: 'low_latency', label: 'Niskie opóźnienie pod pentest: size=2M, interval=3s (szybkie dostarczanie zdarzeń na serwer)' },
      { value: 'balanced', label: 'Zbalansowany domyślny: size=2M, interval=10s' },
      { value: 'high_throughput', label: 'Wysoka przepustowość: size=5M, interval=5s (dla bardzo obciążonych serwerów logów i AD)' }
    ],
    hint: 'W Wazuh 5.0 sekcja <agent><batch> steruje paczkowaniem telemetrii HTTPS 1517 i jest dystrybuowana centralnie w agent.conf.'
  },

  // ============================================================================
  // SEKCJA 7 (P3): Centralne Grupy Agentów — Windows i Active Directory (Q094 - Q109)
  // ============================================================================
  {
    id: 'enable_windows_agents_monitoring',
    code: 'Q094',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf',
    type: 'boolean',
    label: 'Czy w testowej infrastrukturze występują systemy Microsoft Windows (serwery, kontrolery domeny lub stacje robocze)?',
    default: true,
    hint: 'Generuje dedykowane grupy centralnej konfiguracji dla systemów Windows bez niekompatybilnych tagów linuksowych (takich jak anti_tampering).'
  },
  {
    id: 'enable_windows_dc_group',
    code: 'Q095',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-dc/agent.conf',
    type: 'boolean',
    label: 'Czy w infrastrukturze działają Kontrolery Domeny Active Directory (wydzielenie grupy windows-dc)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Kontrolery Domeny to główny cel każdego wewnętrznego pentestu — grupa windows-dc zbiera zdarzenia Directory Service, DNS Server, Kerberos i replikacji DCSync.'
  },
  {
    id: 'enable_windows_workstations_group',
    code: 'Q096',
    section: 's07',
    priority: 3,
    target: 'agents/groups/windows-workstations/agent.conf',
    type: 'boolean',
    label: 'Czy wydzielić osobną grupę dla stacji roboczych Windows (windows-workstations) oprócz serwerów członkowskich (windows-servers)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Pozwala oddzielić polityki stacji użytkowników (phishing, makra, USB, LAPS) od serwerów aplikacyjnych.'
  },
  {
    id: 'windows_sysmon_enabled',
    code: 'Q097',
    section: 's07',
    priority: 1,
    target: 'agents/groups/windows-*/agent.conf (Sysmon EventChannel)',
    type: 'boolean',
    label: 'Czy na hostach Windows jest (lub będzie) wdrożony Microsoft Sysmon (zbieranie kanału Microsoft-Windows-Sysmon/Operational)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Kluczowy mnożnik jakości detekcji na penteście Windows: dostarcza hashe procesów (EID 1), połączenia sieciowe (EID 3), dostęp do LSASS (EID 10), named pipes i zapytania DNS (EID 22).'
  },
  {
    id: 'windows_security_channel_profile',
    code: 'Q098',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (Security EventChannel)',
    type: 'select',
    label: 'Zakres filtrowania kanału Windows Security Event Log:',
    default: 'high_signal_pentest',
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    options: [
      { value: 'high_signal_pentest', label: 'Pełny profil detekcji pentestowej z odfiltrowaniem znanego szumu platformowego (4656/4658/4690/5156/5158)' },
      { value: 'critical_auth_and_ad', label: 'Tylko kluczowe zdarzenia logowania, uprawnień, procesów, Kerberos/NTLM i zmian grup AD (oszczędność miejsca)' },
      { value: 'unfiltered_all', label: 'Pełny niefiltrowany strumień Security (bardzo duży wolumen danych — tylko przy dużym dysku NVMe)' }
    ],
    hint: 'Odfiltrowanie szumu filtrowania pakietów WFP (5156/5158) oszczędza do 70% miejsca bez utraty widoczności ataków Kerberoasting, Pass-the-Hash czy DCSync.'
  },
  {
    id: 'windows_powershell_scriptblock',
    code: 'Q099',
    section: 's07',
    priority: 1,
    target: 'agents/groups/windows-*/agent.conf (PowerShell Operational)',
    type: 'boolean',
    label: 'Czy zbierać logi Microsoft-Windows-PowerShell/Operational (w tym ScriptBlock Logging Event ID 4104 i Module Logging 4103)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Ujawnia zdekodowaną treść zaciemnionych skryptów PowerShell (Invoke-Mimikatz, BloodHound/SharpHound, AMSI bypass) wykonywanych w pamięci.'
  },
  {
    id: 'windows_defender_channel',
    code: 'Q100',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (Defender Operational)',
    type: 'boolean',
    label: 'Czy monitorować kanał Microsoft-Windows-Windows Defender/Operational (alerty malware 1116/1117 oraz próby wyłączenia ochrony/dodania wykluczeń 5001/5007)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Pentesterzy po zdobyciu uprawnień lokalnego administratora często dodają wykluczenie Defendera — zdarzenie 5007 natychmiast to zdradza.'
  },
  {
    id: 'windows_lateral_movement_channels',
    code: 'Q101',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (RDP / WMI / Tasks / SMB)',
    type: 'boolean',
    label: 'Czy zbierać dodatkowe kanały ruchu bocznego i persystencji (TaskScheduler, WMI-Activity, TerminalServices/RDP, SMBServer, WinRM)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Zapewnia widoczność technik Lateral Movement (zdalne WMI, WinRM/Evil-WinRM, sesje RDP, zdalne zadania harmonogramu).'
  },
  {
    id: 'windows_dc_dns_and_ad_channels',
    code: 'Q102',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-dc/agent.conf',
    type: 'boolean',
    label: 'Czy na Kontrolerach Domeny (windows-dc) zbierać kanały Directory Service, DFS Replication oraz DNS Server?',
    default: true,
    showIf: { field: 'enable_windows_dc_group', equals: true },
    hint: 'Pozwala wykryć manipulacje obiektami AD, ataki DNS (np. zatruwanie rekordów / tunelowanie C2) oraz anomalie replikacji.'
  },
  {
    id: 'windows_fim_mode',
    code: 'Q103',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (<syscheck>)',
    type: 'select',
    label: 'Tryb FIM (syscheck) dla krytycznych katalogów Windows (System32\\drivers\\etc, Startup, Tasks, katalogi skryptów i IIS inetpub):',
    default: 'whodata',
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    options: [
      { value: 'whodata', label: 'Who-data (wykorzystuje Windows SACL Audit — podaje konto użytkownika i proces modyfikujący plik)' },
      { value: 'realtime', label: 'Real-time (powiadomienia katalogowe Windows bez automatycznej konfiguracji SACL)' }
    ],
    hint: 'Who-data na Windowsie automatycznie konfiguruje wpisy SACL i identyfikuje konto domenowe, które wrzuciło web shella lub plik wykonywalny.'
  },
  {
    id: 'windows_fim_custom_paths',
    code: 'Q104',
    section: 's07',
    priority: 3,
    target: 'agents/groups/windows-servers/agent.conf',
    type: 'text',
    label: 'Dodatkowe katalogi na serwerach Windows do monitorowania FIM (oddzielone przecinkami):',
    default: 'C:\\inetpub\\wwwroot,C:\\Scripts',
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Monitorowanie C:\\inetpub\\wwwroot w czasie rzeczywistym błyskawicznie wykrywa wgranie web shelli (.aspx, .ashx, .php).'
  },
  {
    id: 'windows_registry_fim_enabled',
    code: 'Q105',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (<windows_registry>)',
    type: 'boolean',
    label: 'Czy monitorować krytyczne klucze Rejestru Windows odpowiedzialne za autostart i bezpieczeństwo poświadczeń (Run/RunOnce, Services, Winlogon, LSA/WDigest, SecurityProviders)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Wykrywa m.in. włączenie jawnych haseł w pamięci LSASS (UseLogonCredential=1 w WDigest) oraz rejestrację złośliwych usług.'
  },
  {
    id: 'windows_sca_cis_enabled',
    code: 'Q106',
    section: 's07',
    priority: 3,
    target: 'agents/groups/windows-*/agent.conf (<sca>)',
    type: 'boolean',
    label: 'Czy włączyć skanowanie zgodności z benchmarkami CIS dla Windows Server i stacji Windows?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Weryfikuje m.in. wyłączenie SMBv1, LLMNR/NetBIOS, wymuszenie SMB Signing (krytyczne przeciw NTLM Relay na penteście!) oraz polityki haseł.'
  },
  {
    id: 'windows_syscollector_hotfixes',
    code: 'Q107',
    section: 's07',
    priority: 2,
    target: 'agents/groups/windows-*/agent.conf (syscollector)',
    type: 'boolean',
    label: 'Czy włączyć zbieranie zainstalowanych poprawek KB (<hotfixes>yes</hotfixes>) w module Syscollector na Windows?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'Absolutnie wymagane, aby skaner podatności Wazuh 5.0 nie zgłaszał fałszywych CVE dla załatanych już systemów Windows!'
  },
  {
    id: 'windows_active_response_enabled_agent',
    code: 'Q108',
    section: 's07',
    priority: 3,
    target: 'docs/AGENTS-ENROLLMENT.md (lokalny ossec.conf <active-response>)',
    type: 'boolean',
    label: 'Czy pozostawić aktywnego demona wykonywania akcji Active Response w lokalnym ossec.conf agentów Windows (<active-response><disabled>no)?',
    default: true,
    showIf: { field: 'enable_windows_agents_monitoring', equals: true },
    hint: 'W Wazuh 5.0 sekcja <active-response> wraz z listą <allowlist> jest odczytywana wyłącznie z lokalnego pliku ossec.conf na końcówce (gotowy blok w AGENTS-ENROLLMENT.md).'
  },
  {
    id: 'syscollector_scan_interval',
    code: 'Q109',
    section: 's07',
    priority: 4,
    target: 'agents/groups/*/agent.conf (syscollector)',
    type: 'select',
    label: 'Częstotliwość pełnej inwentaryzacji Syscollector (pakiety, porty, procesy, interfejsy sieciowe) dla wszystkich grup agentów:',
    default: '1h',
    options: [
      { value: '30m', label: 'Co 30 minut (szybkie odświeżanie stanu IT Hygiene i podatności)' },
      { value: '1h', label: 'Co 1 godzinę (domyślny standard produkcyjny)' },
      { value: '6h', label: 'Co 6 godzin (mniejsze zużycie CPU i sieci)' }
    ],
    hint: 'Zasila widoki Inventory Data, IT Hygiene oraz silnik korelacji podatności CVE.'
  },

  // ============================================================================
  // SEKCJA 8 (P4): Detekcja Pod Pentest (CVE, Reguły Sigma, Dekodery YAML, Alerting) (Q110 - Q126)
  // ============================================================================
  {
    id: 'vuln_detection_enabled',
    code: 'Q110',
    section: 's08',
    priority: 2,
    target: 'wazuh-manager.conf (<vulnerability-detection>)',
    type: 'boolean',
    label: 'Czy włączyć moduł skanera podatności CVE (Vulnerability Detection) na Wazuh Managerze?',
    default: true,
    hint: 'Koreluje inwentarz pakietów i poprawek KB z bazą Wazuh CTI (CVSS 4.0/3.1), pokazując te same luki CVE, które wykorzysta pentester.'
  },
  {
    id: 'vuln_feed_update_interval',
    code: 'Q111',
    section: 's08',
    priority: 3,
    target: 'wazuh-manager.conf (<feed-update-interval>)',
    type: 'select',
    label: 'Częstotliwość aktualizacji lokalnej bazy podatności Managera z Indexera (feed-update-interval):',
    default: '60m',
    showIf: { field: 'vuln_detection_enabled', equals: true },
    options: [
      { value: '30m', label: '30m (częsta aktualizacja)' },
      { value: '60m', label: '60m (rekomendowana wartość domyślna Wazuh 5.0)' },
      { value: '4h', label: '4h (mniejsze obciążenie dysku i pamięci)' }
    ],
    hint: 'Manager pobiera zaktualizowane rekordy podatności z Content Managera w Indexerze.'
  },
  {
    id: 'vuln_num_slices',
    code: 'Q112',
    section: 's08',
    priority: 4,
    target: 'wazuh-manager.conf (<numSlices>)',
    type: 'number',
    min: 1,
    max: 8,
    unit: 'wątków',
    label: 'Liczba równoległych strumieni inicjalnej synchronizacji bazy podatności (numSlices — zalecane 2, lub 1 przy RAM = 8 GB):',
    default: 2,
    showIf: { field: 'vuln_detection_enabled', equals: true },
    hint: 'Dokumentacja Wazuh 5.0 ostrzega, że wartość >2 podnosi zużycie RAM bez proporcjonalnego zysku czasowego.'
  },
  {
    id: 'sigma_pack_ad_credentials',
    code: 'Q113',
    section: 's08',
    priority: 2,
    target: 'detection/sigma-rules/10-ad-*.yml & 15-lsass-*.yml',
    type: 'boolean',
    label: 'Czy wdrożyć customową paczkę reguł Sigma pod ataki na poświadczenia i Active Directory (Kerberoasting RC4, AS-REP Roasting, DCSync, dostęp do pamięci LSASS / Mimikatz)?',
    default: true,
    hint: 'Mapuje techniki MITRE ATT&CK T1558.003, T1558.004, T1003.006 oraz T1003.001 na znormalizowane pola WCS.'
  },
  {
    id: 'sigma_pack_windows_powershell_lolbins',
    code: 'Q114',
    section: 's08',
    priority: 2,
    target: 'detection/sigma-rules/20-windows-powershell-*.yml',
    type: 'boolean',
    label: 'Czy wdrożyć paczkę reguł Sigma wykrywającą złośliwy PowerShell i LOLBins (EncodedCommand, AMSI bypass, IEX/DownloadString, certutil, rundll32 comsvcs.dll, regsvr32)?',
    default: true,
    hint: 'Pokrywa najpopularniejsze techniki wykonania kodu i obchodzenia zabezpieczeń (T1059.001, T1218, T1562.001).'
  },
  {
    id: 'sigma_pack_linux_privesc_rev_shell',
    code: 'Q115',
    section: 's08',
    priority: 2,
    target: 'detection/sigma-rules/30-linux-*.yml & 35-rev-shell.yml',
    type: 'boolean',
    label: 'Czy wdrożyć paczkę reguł Sigma pod eskalację uprawnień, persystencję i reverse shelle na Linuxie (bash /dev/tcp, nc -e, python pty.spawn, socat, manipulacje sudoers/cron/authorized_keys)?',
    default: true,
    hint: 'Wykrywa interaktywne powłoki zwrotne oraz utrzymanie dostępu (T1059.004, T1548.003, T1098.004).'
  },
  {
    id: 'sigma_pack_web_attacks',
    code: 'Q116',
    section: 's08',
    priority: 2,
    target: 'detection/sigma-rules/40-web-attack-*.yml',
    type: 'boolean',
    label: 'Czy wdrożyć paczkę reguł Sigma pod ataki na aplikacje webowe (wykonanie komend przez proces www-data/w3wp, wzorce SQLi, Path Traversal, SSRF, skanery Nikto/Nuclei/ffuf)?',
    default: true,
    hint: 'Pokrywa fazę Initial Access (T1190) oraz uruchomienie web shella (T1505.003).'
  },
  {
    id: 'sigma_pack_lateral_movement',
    code: 'Q117',
    section: 's08',
    priority: 2,
    target: 'detection/sigma-rules/50-lateral-movement-*.yml',
    type: 'boolean',
    label: 'Czy wdrożyć paczkę reguł Sigma pod ruch boczny w sieci wewnętrznej (PsExec/PSEXESVC, udział ADMIN$/IPC$, zdalne tworzenie procesów WMI/WinRM, tunelowanie SSH/Chisel/Ligolo)?',
    default: true,
    hint: 'Pozwala śledzić przemieszczanie się pentestera między segmentami sieci (TA0008 Lateral Movement).'
  },
  {
    id: 'enable_custom_wcs_decoders',
    code: 'Q118',
    section: 's08',
    priority: 3,
    target: 'detection/decoders/*.yml',
    type: 'boolean',
    label: 'Czy wygenerować i wdrożyć w przestrzeni Custom (Content Manager) własną integrację z dekoderami YAML (Wazuh Common Schema) dla logów reverse proxy i aplikacji wewnętrznych?',
    default: true,
    hint: 'Tworzy kompletny łańcuch Wazuh 5.0: decoder/core-wazuh-message/0 -> dekodery potomne WCS -> promocja Draft -> Test -> Custom.'
  },
  {
    id: 'custom_integration_name',
    code: 'Q119',
    section: 's08',
    priority: 4,
    target: 'detection/decoders/*.yml & sigma-rules/*.yml',
    type: 'text',
    label: 'Nazwa własnej integracji detekcyjnej w Content Managerze (logsource.product w regułach Sigma):',
    default: 'corp-pentest-custom',
    showIf: { field: 'enable_custom_wcs_decoders', equals: true },
    hint: 'W Wazuh 5.0 pole logsource.product w customowej regule Sigma musi dokładnie odpowiadać nazwie integracji.'
  },
  {
    id: 'enable_correlation_bruteforce_success',
    code: 'Q120',
    section: 's08',
    priority: 2,
    target: 'api/indexer/monitor-bruteforce-then-success.json',
    type: 'boolean',
    label: 'Czy utworzyć monitor korelacyjny OpenSearch Alerting (per-bucket) wykrywający udane logowanie poprzedzone serią nieudanych prób z tego samego IP?',
    default: true,
    hint: 'W Wazuh 5.0 korelacja wielozdarzeniowa realizowana jest przez monitory per-bucket na strumieniach wazuh-findings-v5-* w module OpenSearch Alerting.'
  },
  {
    id: 'bruteforce_failed_threshold',
    code: 'Q121',
    section: 's08',
    priority: 3,
    target: 'api/indexer/monitor-bruteforce-then-success.json',
    type: 'number',
    min: 3,
    max: 100,
    unit: 'błędów',
    label: 'Próg nieudanych logowań przed udanym logowaniem wyzwalający alert przełamania hasła:',
    default: 5,
    showIf: { field: 'enable_correlation_bruteforce_success', equals: true },
    hint: '5 nieudanych prób + 1 udana próba w zadanym oknie czasowym precyzyjnie wskazuje skuteczny atak słownikowy.'
  },
  {
    id: 'bruteforce_window_minutes',
    code: 'Q122',
    section: 's08',
    priority: 3,
    target: 'api/indexer/monitor-bruteforce-then-success.json',
    type: 'number',
    min: 1,
    max: 60,
    unit: 'minut',
    label: 'Okno czasowe korelacji dla ataku brute-force (minuty):',
    default: 10,
    showIf: { field: 'enable_correlation_bruteforce_success', equals: true },
    hint: 'Określa zakres czasowy zapytania agregującego composite_agg po polach source.ip oraz wazuh.agent.name.'
  },
  {
    id: 'enable_correlation_password_spraying',
    code: 'Q123',
    section: 's08',
    priority: 2,
    target: 'api/indexer/monitor-password-spraying.json',
    type: 'boolean',
    label: 'Czy utworzyć monitor korelacyjny wykrywający Password Spraying (błędne logowania na wiele różnych kont użytkowników z jednego adresu źródłowego)?',
    default: true,
    hint: 'Najczęstsza technika pentesterów w AD unikająca blokady kont (np. 1 próba hasła Zima2026! na 20 różnych kontach).'
  },
  {
    id: 'password_spraying_distinct_users',
    code: 'Q124',
    section: 's08',
    priority: 3,
    target: 'api/indexer/monitor-password-spraying.json',
    type: 'number',
    min: 3,
    max: 100,
    unit: 'kont',
    label: 'Minimalna liczba unikalnych atakowanych kont użytkowników w ciągu 15 minut wyzwalająca alert Password Spraying:',
    default: 6,
    showIf: { field: 'enable_correlation_password_spraying', equals: true },
    hint: 'Agregacja cardinality po polu user.name pozwala złapać powolny spraying z jednego hosta.'
  },
  {
    id: 'enable_correlation_fim_ransomware',
    code: 'Q125',
    section: 's08',
    priority: 3,
    target: 'api/indexer/monitor-fim-mass-modification.json',
    type: 'boolean',
    label: 'Czy utworzyć monitor korelacyjny wykrywający masową modyfikację/usuwanie plików FIM na pojedynczym hoście (symulacja ransomware / wipera)?',
    default: true,
    hint: 'Alarmuje gdy na jednym agencie w ciągu 2 minut wystąpi lawinowa liczba zdarzeń modyfikacji lub kasowania plików.'
  },
  {
    id: 'fim_mass_change_threshold',
    code: 'Q126',
    section: 's08',
    priority: 4,
    target: 'api/indexer/monitor-fim-mass-modification.json',
    type: 'number',
    min: 10,
    max: 1000,
    unit: 'plików/2m',
    label: 'Próg liczby zmodyfikowanych/usuniętych plików krytycznych w ciągu 2 minut wyzwalający alert masowej manipulacji:',
    default: 35,
    showIf: { field: 'enable_correlation_fim_ransomware', equals: true },
    hint: 'Dostosuj w górę, jeśli na monitorowanych ścieżkach występują częste automatyczne wdrożenia.'
  },

  // ============================================================================
  // SEKCJA 9 (P4): Active Response, Syslog, Chmura i Powiadomienia/SOAR (Q127 - Q140)
  // ============================================================================
  {
    id: 'active_response_enabled',
    code: 'Q127',
    section: 's09',
    priority: 2,
    target: 'active-response/*.py & api/indexer/active-response-channels.json',
    type: 'boolean',
    label: 'Czy skonfigurować automatyczne akcje blokujące Active Response w Wazuh 5.0 (kanały OpenSearch Notifications + monitor Alerting)?',
    default: false,
    hint: 'Włącz jeśli testujesz aktywne blokowanie ataków (IPS/EDR); pozostaw wyłączone jeśli chcesz podczas pentestu cicho zaobserwować pełną ścieżkę ataku bez zbanowania pentestera na pierwszym skanie.'
  },
  {
    id: 'active_response_whitelist_ips',
    code: 'Q128',
    section: 's09',
    priority: 1,
    target: 'active-response/custom-block-attacker-ip.py & ossec.conf (<allowlist>)',
    type: 'text',
    label: 'Lista chronionych adresów IP / CIDR nigdy niepodlegających blokadzie Active Response (bramy, DNS, Kontrolery Domeny, serwer Wazuh):',
    default: '127.0.0.1,10.20.30.10,10.20.10.1,10.20.20.10',
    showIf: { field: 'active_response_enabled', equals: true },
    hint: 'Krytyczne zabezpieczenie przed atakiem DoS polegającym na sfałszowaniu IP kontrolera domeny lub bramy celem wymuszenia samoblokady serwera.'
  },
  {
    id: 'active_response_block_ip_timeout_sec',
    code: 'Q129',
    section: 's09',
    priority: 3,
    target: 'api/indexer/active-response-channels.json (stateful timeout)',
    type: 'number',
    min: 60,
    max: 86400,
    unit: 'sekund',
    label: 'Czas trwania automatycznej blokady IP (stateful timeout w sekundach) po wykryciu ataku sieciowego/webowego/brute-force:',
    default: 600,
    showIf: { field: 'active_response_enabled', equals: true },
    hint: 'W trybie stateful Wazuh 5.0 automatycznie wycofuje regułę blokującą po upływie zadanego czasu.'
  },
  {
    id: 'active_response_host_quarantine',
    code: 'Q130',
    section: 's09',
    priority: 3,
    target: 'active-response/custom-quarantine-host.py & active-response-channels.json',
    type: 'boolean',
    label: 'Czy wygenerować również skrypt i regułę kwarantanny sieciowej skompromitowanego hosta Linux (odcięcie ruchu poza połączeniem HTTPS 1517 do Wazuh Managera)?',
    default: false,
    showIf: { field: 'active_response_enabled', equals: true },
    hint: 'Izoluje host po wykryciu krytycznego finding (np. reverse shell), zachowując kanał zarządzania z serwerem Wazuh.'
  },
  {
    id: 'max_active_responses_limit',
    code: 'Q131',
    section: 's09',
    priority: 4,
    target: 'api/indexer/cluster-settings.json',
    type: 'number',
    min: 10,
    max: 100,
    unit: 'reguł',
    label: 'Maksymalna liczba definicji Active Response akceptowana przez Wazuh Indexer (plugins.notifications.max_active_responses):',
    default: 20,
    showIf: { field: 'active_response_enabled', equals: true },
    hint: 'Domyślny limit w Wazuh 5.0 wynosi 10; podniesienie do 20 daje zapas na osobne reakcje dla Windows i Linux.'
  },
  {
    id: 'enable_remote_syslog_collector',
    code: 'Q132',
    section: 's09',
    priority: 3,
    target: 'system/rsyslog-wazuh-remote.conf & local-agent',
    type: 'boolean',
    label: 'Czy serwer ma odbierać zdalne logi Syslog z urządzeń bezagentowych (firewalle, switche, VPN, hypervisory ESXi/Proxmox, NAS)?',
    default: true,
    hint: 'Konfiguruje dedykowany odbiornik rsyslog na Ubuntu 26.04 zapisujący logi urządzeń do izolowanego katalogu czytanego przez lokalnego wazuh-agent.'
  },
  {
    id: 'remote_syslog_protocol_port',
    code: 'Q133',
    section: 's09',
    priority: 3,
    target: 'system/rsyslog-wazuh-remote.conf & firewall',
    type: 'select',
    label: 'Protokół i port odbiornika zdalnego Sysloga dla urządzeń sieciowych:',
    default: 'tcp_514',
    showIf: { field: 'enable_remote_syslog_collector', equals: true },
    options: [
      { value: 'tls_6514', label: 'Syslog over TLS 6514/TCP (szyfrowany transport — najwyższe bezpieczeństwo)' },
      { value: 'tcp_514', label: 'Syslog 514/TCP (niezawodny transport bez gubienia pakietów)' },
      { value: 'tcp_udp_514', label: 'Syslog 514/TCP + 514/UDP (dla starszych przełączników obsługujących wyłącznie UDP)' }
    ],
    hint: 'Firewall hostowy dopuści ruch na wybranym porcie wyłącznie ze wskazanych podsieci urządzeń sieciowych.'
  },
  {
    id: 'allowed_syslog_cidrs',
    code: 'Q134',
    section: 's09',
    priority: 3,
    target: 'system/firewall-rules.sh & rsyslog',
    type: 'text',
    label: 'Podsieci lub adresy IP urządzeń sieciowych uprawnione do wysyłania logów Syslog (oddzielone przecinkami):',
    default: '10.20.1.0/24',
    placeholder: '10.20.1.0/24,10.20.254.1/32',
    showIf: { field: 'enable_remote_syslog_collector', equals: true },
    hint: 'Uniemożliwia wstrzykiwanie fałszywych wpisów Syslog (log spoofing/flooding) z segmentów użytkowników.'
  },
  {
    id: 'cloud_integrations_selected',
    code: 'Q135',
    section: 's09',
    priority: 3,
    target: 'system/local-agent-ossec.conf & docs/SECRETS.md',
    type: 'multiselect',
    label: 'Które źródła chmurowe / SaaS mają zostać przygotowane do monitorowania przez moduły lokalnego agenta na serwerze (klucze API dodawane wg SECRETS.md)?',
    default: [],
    options: [
      { value: 'office365', label: 'Microsoft 365 Audit Logs (moduł office365 — Exchange, SharePoint, Entra)' },
      { value: 'ms_graph', label: 'Microsoft Graph Security / Entra ID Sign-ins (moduł ms-graph)' },
      { value: 'aws_s3', label: 'Amazon Web Services — CloudTrail / GuardDuty z S3 (wodle aws-s3)' },
      { value: 'azure_logs', label: 'Microsoft Azure Log Analytics / Storage (wodle azure-logs)' },
      { value: 'gcp_pubsub', label: 'Google Cloud Audit Logs (moduł gcp-pubsub)' },
      { value: 'github_audit', label: 'GitHub Enterprise / Organization Audit Logs (moduł github)' }
    ],
    hint: 'Konfiguruje wybrane kolektory w lokalnym pliku /var/ossec/etc/ossec.conf na serwerze Wazuh — sekrety OAuth/API umieszczane są wyłącznie poza Gitem.'
  },
  {
    id: 'cloud_tenant_or_org_id',
    code: 'Q136',
    section: 's09',
    priority: 4,
    target: 'system/local-agent-ossec.conf',
    type: 'text',
    label: 'Identyfikator tenanta chmurowego / nazwa organizacji GitHub, projektu GCP lub prefiksu bucketu S3 (jeśli wybrano integracje chmurowe):',
    default: 'corp-lab-tenant',
    showIf: { field: 'cloud_integrations_selected', notEmpty: true },
    hint: 'Jawny identyfikator organizacji/tenanta/projektu; klucze tajne (client_secret / api_token) pozostają poza repozytorium.'
  },
  {
    id: 'enable_alert_notifications',
    code: 'Q137',
    section: 's09',
    priority: 3,
    target: 'api/indexer/notification-channels.json',
    type: 'boolean',
    label: 'Czy skonfigurować zewnętrzne kanały powiadomień w module OpenSearch Notifications dla krytycznych alertów i monitorów korelacyjnych?',
    default: true,
    hint: 'Tworzy gotowe kanały powiadomień podpięte do wyzwalaczy monitorów Alerting.'
  },
  {
    id: 'notification_channel_type',
    code: 'Q138',
    section: 's09',
    priority: 3,
    target: 'api/indexer/notification-channels.json & SECRETS.md',
    type: 'select',
    label: 'Główny typ kanału powiadomień o krytycznych incydentach:',
    default: 'webhook_soar',
    showIf: { field: 'enable_alert_notifications', equals: true },
    options: [
      { value: 'webhook_soar', label: 'Custom Webhook HTTPS (np. Shuffle SOAR, TheHive, n8n, Jira Automation)' },
      { value: 'slack_teams', label: 'Komunikator zespołu SOC (Slack / Microsoft Teams Incoming Webhook)' },
      { value: 'smtp_email', label: 'Serwer pocztowy SMTP z TLS (powiadomienia e-mail do zespołu SOC)' }
    ],
    hint: 'Adres z tajnym tokenem webhooka lub hasło SMTP uzupełniane są bezpiecznie wg procedury w SECRETS.md.'
  },
  {
    id: 'notification_target_endpoint',
    code: 'Q139',
    section: 's09',
    priority: 4,
    target: 'api/indexer/notification-channels.json',
    type: 'text',
    label: 'Host docelowy powiadomień (adres serwera SOAR/SMTP lub bazowy host webhooka bez tajnego tokenu w URL):',
    default: 'https://soar.lab.internal/api/v1/hooks/wazuh5',
    showIf: { field: 'enable_alert_notifications', equals: true },
    hint: 'Nie wklejaj tu tajnych kluczy API — skrypt API pobierze token uwierzytelniający ze zmiennej środowiskowej podczas wdrożenia.'
  },
  {
    id: 'notification_min_severity',
    code: 'Q140',
    section: 's09',
    priority: 4,
    target: 'api/indexer/monitor-*.json',
    type: 'select',
    label: 'Poziom ważności wyzwalacza (Trigger Severity 1–5) wysyłany na zewnętrzny kanał alarmowy:',
    default: '2',
    showIf: { field: 'enable_alert_notifications', equals: true },
    options: [
      { value: '1', label: 'Poziom 1 (Wyłącznie Highest / Critical — brak szumu)' },
      { value: '2', label: 'Poziomy 1–2 (Critical oraz High — rekomendowane na czas pentestu)' },
      { value: '3', label: 'Poziomy 1–3 (Critical, High oraz Medium)' }
    ],
    hint: 'Zapobiega zalaniu kanału SOC setkami powiadomień niskiego priorytetu podczas skanów rekonesansowych.'
  },

  // ============================================================================
  // SEKCJA 10 (P5): Utrzymanie, Kopie Zapasowe, Logi Wewnętrzne i Smoke-Testy (Q141 - Q152)
  // ============================================================================
  {
    id: 'manager_internal_log_format',
    code: 'Q141',
    section: 's10',
    priority: 4,
    target: 'wazuh-manager.conf (<logging><log_format>)',
    type: 'select',
    label: 'Format logów wewnętrznych Wazuh Managera (/var/wazuh-manager/logs/):',
    default: 'plain,json',
    options: [
      { value: 'plain,json', label: 'Oba formaty jednocześnie: plain,json (czytelność w konsoli + łatwe parsowanie automatyczne)' },
      { value: 'json', label: 'Wyłącznie JSON (ustrukturyzowany log)' },
      { value: 'plain', label: 'Wyłącznie Plain text (domyślny)' }
    ],
    hint: 'Zapis równoległy plain,json ułatwia zarówno szybkie debugowanie w terminalu, jak i automatyczny audyt pracy Managera.'
  },
  {
    id: 'manager_api_log_level',
    code: 'Q142',
    section: 's10',
    priority: 4,
    target: 'manager/api.yaml (logs.level)',
    type: 'select',
    label: 'Poziom szczegółowości logów Wazuh Manager API:',
    default: 'info',
    options: [
      { value: 'info', label: 'info (rejestruje wszystkie wywołania i próby uwierzytelnienia — Rekomendowane)' },
      { value: 'warning', label: 'warning (tylko ostrzeżenia i błędy)' },
      { value: 'debug', label: 'debug (tylko na czas diagnostyki integracji — duży wolumen)' }
    ],
    hint: 'Poziom info jest niezbędny do pełnej rozliczalności zapytań kierowanych do portu 55000/TCP.'
  },
  {
    id: 'wdb_backup_enabled',
    code: 'Q143',
    section: 's10',
    priority: 3,
    target: 'wazuh-manager.conf (<wdb><backup database="global">)',
    type: 'boolean',
    label: 'Czy włączyć automatyczne kopie zapasowe globalnej bazy danych agentów (<wdb><backup database="global">)?',
    default: true,
    hint: 'Zapisuje migawki bazy global.db w /var/wazuh-manager/backup/db/.'
  },
  {
    id: 'wdb_backup_interval',
    code: 'Q144',
    section: 's10',
    priority: 4,
    target: 'wazuh-manager.conf (<wdb>)',
    type: 'select',
    label: 'Interwał wykonywania kopii zapasowej bazy globalnej wdb:',
    default: '12h',
    showIf: { field: 'wdb_backup_enabled', equals: true },
    options: [
      { value: '6h', label: 'Co 6 godzin' },
      { value: '12h', label: 'Co 12 godzin' },
      { value: '1d', label: 'Raz dziennie (domyślne 1d)' }
    ],
    hint: 'Częstszy backup przed i w trakcie pentestu ułatwia szybki powrót do stanu bazowego.'
  },
  {
    id: 'wdb_backup_max_files',
    code: 'Q145',
    section: 's10',
    priority: 5,
    target: 'wazuh-manager.conf (<wdb><max_files>)',
    type: 'number',
    min: 1,
    max: 90,
    unit: 'kopii',
    label: 'Liczba przechowywanych historycznych kopii zapasowych bazy wdb (max_files):',
    default: 14,
    showIf: { field: 'wdb_backup_enabled', equals: true },
    hint: 'Przy interwale 12h wartość 14 zapewnia pełny tydzień historii bazy agentów.'
  },
  {
    id: 'task_manager_remote_upgrades',
    code: 'Q146',
    section: 's10',
    priority: 3,
    target: 'wazuh-manager.conf (<task-manager><upgrade_enabled>)',
    type: 'boolean',
    label: 'Czy zezwolić na zdalne aktualizacje agentów pakietami WPK przez Task Managera (<upgrade_enabled>)?',
    default: false,
    hint: 'Wyłączenie zdalnych aktualizacji WPK w zamrożonym środowisku porównawczym eliminuje wektor dystrybucji pakietów z Managera na końcówki w razie przejęcia API.'
  },
  {
    id: 'cluster_logical_name',
    code: 'Q147',
    section: 's10',
    priority: 5,
    target: 'wazuh-manager.conf (<cluster><name>)',
    type: 'text',
    label: 'Nazwa logiczna klastra Wazuh Managera (w Wazuh 5.0 nawet pojedynczy serwer działa jako jednoosobowy klaster master):',
    default: 'wazuh5-standalone',
    hint: 'Widoczna w polu wazuh.cluster.name każdego znormalizowanego zdarzenia i finding.'
  },
  {
    id: 'cluster_node_name',
    code: 'Q148',
    section: 's10',
    priority: 5,
    target: 'wazuh-manager.conf (<cluster><node_name>)',
    type: 'text',
    label: 'Nazwa węzła master w sekcji <cluster> Wazuh Managera:',
    default: 'master-bench-01',
    hint: 'Na serwerze standalone węzeł master nasłuchuje na porcie klastra 1516 wyłącznie na bezpiecznym adresie 127.0.0.1.'
  },
  {
    id: 'enable_daily_etc_config_backup_cron',
    code: 'Q149',
    section: 's10',
    priority: 3,
    target: 'system/wazuh-backup.cron',
    type: 'boolean',
    label: 'Czy skonfigurować codzienny szyfrowany/uprawniony (0600 root) backup katalogów /etc/wazuh-manager, /etc/wazuh-indexer i /etc/wazuh-dashboard (wraz z kluczami CA)?',
    default: true,
    hint: 'Dokumentacja Wazuh 5.0 podkreśla konieczność backupu /etc/wazuh-*/ca — utrata klucza CA wymaga ponownej rejestracji wszystkich agentów.'
  },
  {
    id: 'local_agent_stats_report',
    code: 'Q150',
    section: 's10',
    priority: 4,
    target: 'system/local-agent-ossec.conf (<stats_report>)',
    type: 'boolean',
    label: 'Czy włączyć raportowanie statystyk wydajnościowych agenta (<stats_report><enabled>yes, co 60s) na lokalnym agencie serwera?',
    default: true,
    hint: 'W Wazuh 5.0 opcja stats_report jest domyślnie wyłączona — jej włączenie wypełnia zakładkę Stats agenta w Dashboardzie.'
  },
  {
    id: 'smoke_test_inject_canary_event',
    code: 'Q151',
    section: 's10',
    priority: 3,
    target: 'scripts/99-smoke-test.sh',
    type: 'boolean',
    label: 'Czy końcowy skrypt 99-smoke-test.sh ma po wdrożeniu wygenerować bezpieczne zdarzenie testowe (canary log) i zweryfikować jego pojawienie się jako Finding w Indexerze?',
    default: true,
    hint: 'Daje 100% pewności przed startem pentestu, że cały potok Agent -> HTTPS 1517 -> Silnik Normalizacji -> Indexer -> Detektor Sigma działa poprawnie.'
  },
  {
    id: 'secrets_preferred_vault_flavor',
    code: 'Q152',
    section: 's10',
    priority: 4,
    target: 'docs/SECRETS.md',
    type: 'select',
    label: 'Który system automatycznego zarządzania sekretami ma być wyróżniony jako wariant referencyjny obok Bitwardena w przewodniku SECRETS.md?',
    default: 'both_vault_and_cyberark',
    options: [
      { value: 'both_vault_and_cyberark', label: 'Pełne procedury zarówno dla HashiCorp Vault (Vault CLI / Agent), jak i CyberArk (Conjur CLI / Credential Provider) obok Bitwardena' },
      { value: 'hashicorp_vault', label: 'Bitwarden + HashiCorp Vault (KV v2 + Vault Agent sink)' },
      { value: 'cyberark', label: 'Bitwarden + CyberArk Conjur / Secrets Manager' }
    ],
    hint: 'Określa zakres gotowych przykładów komend wstrzykujących 5 haseł instalacyjnych i sekrety integracji poza GitHubem.'
  }
];

const QUESTION_BY_ID = new Map(QUESTIONS.map((q) => [q.id, q]));

function isQuestionVisible(question, answers, visited = new Set()) {
  if (!question || !question.showIf) return true;
  if (visited.has(question.id)) return true;
  visited.add(question.id);

  const cond = question.showIf;
  const parentQuestion = QUESTION_BY_ID.get(cond.field);
  if (parentQuestion && !isQuestionVisible(parentQuestion, answers, visited)) {
    return false;
  }

  const val = answers[cond.field];
  if (Object.prototype.hasOwnProperty.call(cond, 'equals')) {
    return val === cond.equals;
  }
  if (Object.prototype.hasOwnProperty.call(cond, 'notEquals')) {
    return val !== cond.notEquals;
  }
  if (Object.prototype.hasOwnProperty.call(cond, 'in')) {
    return Array.isArray(cond.in) && cond.in.includes(val);
  }
  if (cond.notEmpty) {
    return Array.isArray(val) ? val.length > 0 : Boolean(val);
  }
  return true;
}

function getDefaultAnswers() {
  const defaults = {};
  for (const q of QUESTIONS) {
    defaults[q.id] = Array.isArray(q.default) ? [...q.default] : q.default;
  }
  return defaults;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    SECTIONS,
    QUESTIONS,
    isQuestionVisible,
    getDefaultAnswers
  };
}
