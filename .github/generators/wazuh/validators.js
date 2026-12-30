'use strict';

/**
 * Silnik walidacji spójności, bezpieczeństwa wejścia i wymiarowania zasobów dla Wazuh 5.0.
 * Współdzielony pomiędzy interaktywnym kreatorem w przeglądarce (questionnaire-wazuh.html)
 * a generatorem chmurowym w GitHub Actions (.github/scripts/generate.js).
 */

function computeJvmHeapGb(answers) {
  const ram = Number(answers.vm_ram_gb) || 16;
  const mode = answers.indexer_jvm_sizing_mode || 'auto_optimal';
  if (mode === 'manual') {
    const manual = Number(answers.indexer_jvm_manual_gb) || 4;
    return Math.max(2, Math.min(31, Math.round(manual)));
  }
  if (mode === 'auto_conservative') {
    return Math.max(2, Math.min(31, Math.floor(ram * 0.25)));
  }
  // auto_optimal: ~30% RAM na hoście All-in-One (Manager + Indexer + Dashboard)
  return Math.max(2, Math.min(31, Math.round(ram * 0.30)));
}

function computeBatchValues(answers) {
  const profile = answers.agent_batch_profile || 'low_latency';
  if (profile === 'high_throughput') {
    return { size: '5M', interval: '5s', sizeMb: 5 };
  }
  if (profile === 'balanced') {
    return { size: '2M', interval: '10s', sizeMb: 2 };
  }
  return { size: '2M', interval: '3s', sizeMb: 2 };
}

function computeCapacitySummary(answers) {
  const servers = Number(answers.expected_server_agents) || 0;
  const workstations = Number(answers.expected_workstation_agents) || 0;
  const selfAgent = answers.install_self_monitoring_agent ? 1 : 0;
  const totalAgents = servers + workstations + selfAgent;

  const ramGb = Number(answers.vm_ram_gb) || 16;
  const diskGb = Number(answers.vm_disk_gb) || 250;
  const heapGb = computeJvmHeapGb(answers);

  const rolloverGb = parseInt(String(answers.ism_rollover_max_size_gb || '10gb'), 10) || 10;
  const findingsDays = Number(answers.ism_findings_retention_days) || 90;
  const eventsDays = Number(answers.ism_raw_events_retention_days) || 14;

  // Szacowanie przestrzeni dyskowej wg modelu data streamów Wazuh 5.0:
  // OS + pakiety + baza CVE (~28 GB) + aktywne strumienie przed rolloverem + historia findings + surowe zdarzenia
  const baseSystemAndCveGb = answers.vuln_detection_enabled ? 28 : 14;
  let activeStreamsCount = 2; // system-activity + access-management
  if (answers.enable_linux_agents_monitoring && answers.enable_linux_dmz_group) {
    activeStreamsCount += 1; // applications / web access streams
  }
  if (answers.enable_remote_syslog_collector) activeStreamsCount += 1;
  if (Array.isArray(answers.cloud_integrations_selected) && answers.cloud_integrations_selected.length > 0) {
    activeStreamsCount += 1;
  }

  let winVolumeFactor = 1.0;
  if (answers.enable_windows_agents_monitoring) {
    if (answers.windows_security_channel_profile === 'unfiltered_all') {
      winVolumeFactor = 2.2;
    } else if (answers.windows_security_channel_profile === 'critical_auth_and_ad') {
      winVolumeFactor = 0.65;
    }
  }

  const rolloverBufferGb = activeStreamsCount * rolloverGb * 1.5;
  const findingsVolumeGb = ((servers * 0.04) + (workstations * 0.01)) * findingsDays;
  const rawEventsVolumeGb = ((servers * 0.22) + (workstations * 0.06)) * winVolumeFactor * eventsDays;
  const estimatedDiskGb = Math.ceil(baseSystemAndCveGb + rolloverBufferGb + findingsVolumeGb + rawEventsVolumeGb);

  // Parametry skalowania wewnętrznych limitów połączeń Wazuh Managera 5.0
  const recommendedParallelConnections = Math.max(256, Math.min(8192, totalAgents * 4));
  const recommendedMaxAgents = Math.max(100, totalAgents * 2);

  // Zliczanie aktywnych grup agentów
  const enabledGroups = [];
  if (answers.install_self_monitoring_agent) enabledGroups.push('wazuh-self');
  if (answers.enable_linux_agents_monitoring) {
    enabledGroups.push('linux-servers');
    if (answers.enable_linux_dmz_group) enabledGroups.push('linux-dmz');
  }
  if (answers.enable_windows_agents_monitoring) {
    enabledGroups.push('windows-servers');
    if (answers.enable_windows_dc_group) enabledGroups.push('windows-dc');
    if (answers.enable_windows_workstations_group) enabledGroups.push('windows-workstations');
  }

  return {
    servers,
    workstations,
    totalAgents,
    ramGb,
    diskGb,
    heapGb,
    estimatedDiskGb,
    recommendedParallelConnections,
    recommendedMaxAgents,
    enabledGroups
  };
}

function validateAnswers(answers) {
  const issues = [];
  const cap = computeCapacitySummary(answers);
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const cidrRegex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]?\d))?$/;
  const fqdnRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  const slugRegex = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$/;
  const unsafeShellXmlChars = /[\r\n"'`$\\;<>|]/;

  const validateSlug = (val, field, label) => {
    const str = String(val || '').trim();
    if (!slugRegex.test(str)) {
      issues.push({
        level: 'error',
        field,
        message: `Pole "${label}" musi składać się z 2–63 bezpiecznych znaków (litery, cyfry, kropka, myślnik, podkreślenie).`
      });
    }
  };

  const validateCidrList = (raw, field, label, allowEmpty = false) => {
    const str = String(raw || '').trim();
    if (!str) {
      if (!allowEmpty) {
        issues.push({
          level: 'error',
          field,
          message: `Lista adresów IPv4/CIDR dla "${label}" nie może być pusta.`
        });
      }
      return;
    }
    const items = str.split(',').map((s) => s.trim()).filter(Boolean);
    if (items.length === 0 && !allowEmpty) {
      issues.push({ level: 'error', field, message: `Lista adresów IPv4/CIDR dla "${label}" nie może być pusta.` });
      return;
    }
    for (const item of items) {
      if (!cidrRegex.test(item)) {
        issues.push({
          level: 'error',
          field,
          message: `Nieprawidłowy wpis IPv4 lub podsieci CIDR "${item}" w polu "${label}" (wymagany format np. 10.20.10.0/24 lub 10.20.30.10).`
        });
        break;
      }
    }
  };

  // 1. Walidacja identyfikatorów i formatów sieciowych
  validateSlug(answers.deployment_env_name, 'deployment_env_name', 'Nazwa instancji Wazuh (Q001)');
  validateSlug(answers.indexer_cluster_name, 'indexer_cluster_name', 'Nazwa klastra Wazuh Indexer (Q064)');
  validateSlug(answers.cluster_logical_name, 'cluster_logical_name', 'Nazwa logiczna klastra Managera (Q147)');
  validateSlug(answers.cluster_node_name, 'cluster_node_name', 'Nazwa węzła master (Q148)');
  if (answers.enable_custom_wcs_decoders) {
    validateSlug(answers.custom_integration_name, 'custom_integration_name', 'Nazwa integracji detekcyjnej (Q119)');
  }

  if (!answers.host_mgmt_ip || !ipv4Regex.test(String(answers.host_mgmt_ip).trim())) {
    issues.push({
      level: 'error',
      field: 'host_mgmt_ip',
      message: 'Główny adres IPv4 serwera Ubuntu (Q003) musi być poprawnym adresem IPv4 (np. 10.20.30.10).'
    });
  }

  if (answers.separate_agent_interface && (!answers.agent_listener_ip || !ipv4Regex.test(String(answers.agent_listener_ip).trim()))) {
    issues.push({
      level: 'error',
      field: 'agent_listener_ip',
      message: 'Adres dedykowanego interfejsu nasłuchu agentów (Q005) musi być poprawnym adresem IPv4.'
    });
  }

  if (!answers.host_fqdn || !fqdnRegex.test(String(answers.host_fqdn).trim())) {
    issues.push({
      level: 'error',
      field: 'host_fqdn',
      message: 'Nazwa FQDN serwera (Q002) zawiera niedozwolone znaki lub ma nieprawidłowy format DNS.'
    });
  }

  const extraSansRaw = String(answers.external_nat_or_lb_san || '').trim();
  if (extraSansRaw) {
    for (const san of extraSansRaw.split(',').map((s) => s.trim()).filter(Boolean)) {
      if (!ipv4Regex.test(san) && !fqdnRegex.test(san)) {
        issues.push({
          level: 'error',
          field: 'external_nat_or_lb_san',
          message: `Nieprawidłowy wpis SAN "${san}" w Q006 — dopuszczalne są wyłącznie poprawne adresy IPv4 oraz nazwy FQDN.`
        });
        break;
      }
    }
  }

  const tz = String(answers.host_timezone || '').trim();
  if (!tz || !/^[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+)*$/.test(tz)) {
    issues.push({
      level: 'error',
      field: 'host_timezone',
      message: 'Strefa czasowa Ubuntu (Q013) ma nieprawidłowy format (przykładowo: Europe/Warsaw lub UTC).'
    });
  }

  const ntpRaw = String(answers.ntp_servers || '').trim();
  const ntpItems = ntpRaw.split(',').map((s) => s.trim()).filter(Boolean);
  if (ntpItems.length === 0 || ntpItems.some((h) => !ipv4Regex.test(h) && !fqdnRegex.test(h))) {
    issues.push({
      level: 'error',
      field: 'ntp_servers',
      message: 'Lista serwerów NTP (Q014) musi zawierać co najmniej jeden poprawny adres IPv4 lub nazwę FQDN.'
    });
  }

  const proxyRaw = String(answers.outbound_proxy_url || '').trim();
  if (proxyRaw && !/^https?:\/\/[a-zA-Z0-9.-]+(:\d{1,5})?\/?$/.test(proxyRaw)) {
    issues.push({
      level: 'error',
      field: 'outbound_proxy_url',
      message: 'Adres proxy wychodzącego (Q015) musi mieć format http://host:port lub https://host:port bez poświadczeń w URL.'
    });
  }

  const prefix = String(answers.agent_https_prefix || '');
  if (!prefix.startsWith('/') || !/^\/[a-zA-Z0-9/_-]*$/.test(prefix)) {
    issues.push({
      level: 'error',
      field: 'agent_https_prefix',
      message: 'Prefiks URL listenera HTTPS (Q034) w Wazuh 5.0 musi zaczynać się od "/" i zawierać wyłącznie bezpieczne znaki ścieżki URL.'
    });
  }

  // Walidacja list CIDR firewalla, Sysloga oraz Active Response
  if (answers.host_firewall_engine !== 'none') {
    validateCidrList(answers.allowed_dashboard_cidrs, 'allowed_dashboard_cidrs', 'Podsieci administracyjne Dashboard/SSH (Q024)');
    validateCidrList(answers.allowed_agents_cidrs, 'allowed_agents_cidrs', 'Podsieci agentów 1517/TCP (Q025)');
    if (answers.expose_manager_api_externally) {
      validateCidrList(answers.allowed_manager_api_cidrs, 'allowed_manager_api_cidrs', 'Podsieci Manager API 55000/TCP (Q028)');
    }
  }
  if (answers.enable_remote_syslog_collector) {
    validateCidrList(answers.allowed_syslog_cidrs, 'allowed_syslog_cidrs', 'Podsieci urządzeń Syslog (Q134)');
  }
  if (answers.active_response_enabled) {
    validateCidrList(answers.active_response_whitelist_ips, 'active_response_whitelist_ips', 'Lista chronionych IP Active Response (Q128)', false);
  }

  // Walidacja parametrów IdP / SSO / ścieżek FIM / kanałów powiadomień pod kątem wstrzyknięć
  if (answers.auth_identity_provider === 'ad_ldap') {
    const ldapHosts = String(answers.ldap_hosts || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (ldapHosts.length === 0 || ldapHosts.some((h) => !/^[a-zA-Z0-9.-]+:\d{1,5}$/.test(h))) {
      issues.push({
        level: 'error',
        field: 'ldap_hosts',
        message: 'Adresy serwerów LDAPS (Q049) muszą być podane w formacie host:port (np. dc01.lab.internal:636).'
      });
    }
    for (const [f, lbl] of [
      ['ldap_bind_dn', 'Bind DN (Q050)'],
      ['ldap_userbase', 'Userbase DN (Q051)'],
      ['ldap_rolebase', 'Rolebase DN (Q052)']
    ]) {
      const dn = String(answers[f] || '').trim();
      if (!dn || unsafeShellXmlChars.test(dn)) {
        issues.push({ level: 'error', field: f, message: `Pole ${lbl} jest puste lub zawiera niedozwolone znaki specjalne.` });
      }
    }
  } else if (answers.auth_identity_provider === 'oidc') {
    const oidcUrl = String(answers.oidc_connect_url || '').trim();
    if (!oidcUrl.startsWith('https://') || unsafeShellXmlChars.test(oidcUrl) || /\s/.test(oidcUrl)) {
      issues.push({ level: 'error', field: 'oidc_connect_url', message: 'Adres discovery OIDC (Q053) musi być poprawnym adresem https://.' });
    }
    if (!/^[a-zA-Z0-9._:@/-]+$/.test(String(answers.oidc_client_id || '').trim())) {
      issues.push({ level: 'error', field: 'oidc_client_id', message: 'Identyfikator aplikacji OIDC client_id (Q054) zawiera niedozwolone znaki.' });
    }
  } else if (answers.auth_identity_provider === 'saml') {
    const samlUrl = String(answers.saml_idp_metadata_url || '').trim();
    if ((!samlUrl.startsWith('https://') && !samlUrl.startsWith('/')) || unsafeShellXmlChars.test(samlUrl) || /\s/.test(samlUrl)) {
      issues.push({ level: 'error', field: 'saml_idp_metadata_url', message: 'Źródło metadanych SAML (Q055) musi zaczynać się od https:// lub ścieżki absolutnej "/".' });
    }
  }

  if (answers.auth_identity_provider !== 'internal_only') {
    for (const [f, lbl] of [
      ['sso_admin_backend_role', 'Grupa administratorów SSO/AD (Q056)'],
      ['sso_analyst_backend_role', 'Grupa analityków SOC SSO/AD (Q057)']
    ]) {
      const roleVal = String(answers[f] || '').trim();
      if (!roleVal || unsafeShellXmlChars.test(roleVal)) {
        issues.push({ level: 'error', field: f, message: `Pole "${lbl}" jest puste lub zawiera niedozwolone znaki.` });
      }
    }
  }

  if (Array.isArray(answers.cloud_integrations_selected) && answers.cloud_integrations_selected.length > 0) {
    const tenantVal = String(answers.cloud_tenant_or_org_id || '').trim();
    if (!tenantVal || !/^[a-zA-Z0-9._:-]+$/.test(tenantVal)) {
      issues.push({
        level: 'error',
        field: 'cloud_tenant_or_org_id',
        message: 'Identyfikator tenanta / organizacji chmurowej (Q136) zawiera niedozwolone znaki.'
      });
    }
  }

  if (answers.enable_alert_notifications) {
    const targetUrl = String(answers.notification_target_endpoint || '').trim();
    if (!targetUrl || unsafeShellXmlChars.test(targetUrl) || /\s/.test(targetUrl)) {
      issues.push({
        level: 'error',
        field: 'notification_target_endpoint',
        message: 'Adres docelowy powiadomień (Q139) nie może być pusty ani zawierać spacji czy znaków specjalnych powłoki.'
      });
    } else if (answers.notification_channel_type !== 'smtp_email' && !targetUrl.startsWith('https://')) {
      issues.push({
        level: 'error',
        field: 'notification_target_endpoint',
        message: 'Kanał Webhook SOAR / Slack / Teams (Q139) wymaga szyfrowanego adresu rozpoczynającego się od https://.'
      });
    }
  }

  for (const [f, enabled, lbl] of [
    ['linux_fim_custom_paths', answers.enable_linux_agents_monitoring, 'Ścieżki FIM Linux (Q083)'],
    ['linux_web_server_logs_paths', answers.enable_linux_agents_monitoring && answers.enable_linux_dmz_group, 'Ścieżki logów WWW DMZ (Q087)'],
    ['windows_fim_custom_paths', answers.enable_windows_agents_monitoring, 'Ścieżki FIM Windows (Q104)']
  ]) {
    if (enabled && /[\r\n"'`$;<>|]/.test(String(answers[f] || ''))) {
      issues.push({
        level: 'error',
        field: f,
        message: `Pole "${lbl}" zawiera niedozwolone znaki sterujące XML/powłoki.`
      });
    }
  }

  // 2. Kolizje portów (Wazuh 5.0 i usługi hosta Ubuntu 26.04 odmawiają startu przy duplikacie portów)
  const usedPorts = new Map();
  const checkPort = (port, label, field) => {
    const p = Number(port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      issues.push({ level: 'error', field, message: `Port dla "${label}" jest poza zakresem 1–65535.` });
      return;
    }
    if (usedPorts.has(p)) {
      issues.push({
        level: 'error',
        field,
        message: `Kolizja portów TCP (${p}): "${label}" koliduje z "${usedPorts.get(p)}". Usługi nie uruchomią się przy zduplikowanych portach.`
      });
    } else {
      usedPorts.set(p, label);
    }
  };

  checkPort(answers.ssh_port_ubuntu || 22, 'Ubuntu OpenSSH Server', 'ssh_port_ubuntu');
  checkPort(answers.agent_https_port || 1517, 'Wazuh Agent HTTPS Listener', 'agent_https_port');
  checkPort(1515, 'Wazuh Manager Authd Port', 'agent_https_port');
  checkPort(1516, 'Wazuh Cluster Master Port', 'cluster_logical_name');
  checkPort(55000, 'Wazuh Manager API', 'expose_manager_api_externally');
  checkPort(9200, 'Wazuh Indexer HTTP API', 'expose_indexer_api_externally');
  checkPort(9300, 'Wazuh Indexer Transport Port', 'indexer_cluster_name');
  checkPort(answers.dashboard_port || 443, 'Wazuh Dashboard HTTPS', 'dashboard_port');
  if (answers.enable_remote_syslog_collector) {
    const syslogPort = answers.remote_syslog_protocol_port === 'tls_6514' ? 6514 : 514;
    checkPort(syslogPort, 'Rsyslog Remote Collector', 'remote_syslog_protocol_port');
  }

  // 3. Walidacja wymiarowania RAM, CPU, JVM i dysku
  if (cap.totalAgents > 25 && cap.ramGb < 16) {
    issues.push({
      level: 'warning',
      field: 'vm_ram_gb',
      message: `Zadeklarowano ${cap.totalAgents} agentów przy ${cap.ramGb} GB RAM. Dla >25 agentów w trybie All-in-One dokumentacja Wazuh 5.0 wymaga min. 16 GB RAM.`
    });
  }

  if (cap.totalAgents > 100) {
    issues.push({
      level: 'warning',
      field: 'expected_server_agents',
      message: `Łączna liczba agentów (${cap.totalAgents}) przekracza próg 100 hostów dla typowej instalacji standalone. Zalecane ≥32 GB RAM, ≥12 vCPU i dysk NVMe.`
    });
  }

  if (answers.indexer_jvm_sizing_mode === 'manual' && cap.heapGb > Math.floor(cap.ramGb * 0.5)) {
    issues.push({
      level: 'error',
      field: 'indexer_jvm_manual_gb',
      message: `Sterta JVM (${cap.heapGb} GB) przekracza 50% pamięci RAM hosta (${cap.ramGb} GB), co grozi zabiciem usług przez OOM Killer na hoście All-in-One.`
    });
  }

  if (cap.diskGb < cap.estimatedDiskGb) {
    issues.push({
      level: 'warning',
      field: 'vm_disk_gb',
      message: `Szacowane zapotrzebowanie na dysk przy obecnej retencji (${answers.ism_findings_retention_days}d findings / ${answers.ism_raw_events_retention_days}d events) to ok. ${cap.estimatedDiskGb} GB, a podano ${cap.diskGb} GB. Rozważ zwiększenie dysku lub skrócenie retencji events.`
    });
  }

  // 4. Reguły operacyjne Wazuh 5.0
  const batch = computeBatchValues(answers);
  const maxBodyMb = parseInt(String(answers.https_max_body_size || '10M'), 10) || 10;
  if (batch.sizeMb >= maxBodyMb) {
    issues.push({
      level: 'error',
      field: 'https_max_body_size',
      message: `Limit max_body_size (${answers.https_max_body_size}) musi być większy niż rozmiar paczki batch agenta (${batch.size}), w przeciwnym razie paczki telemetrii zostaną odrzucone.`
    });
  }

  const maxUses = Number(answers.enrollment_token_max_uses) || 25;
  const largestFleetGroup = Math.max(cap.servers, cap.workstations);
  if (maxUses < largestFleetGroup) {
    issues.push({
      level: 'warning',
      field: 'enrollment_token_max_uses',
      message: `Limit użyć pojedynczego tokenu rejestracyjnego (${maxUses} w Q043) jest mniejszy niż deklarowana liczba hostów w grupie (${largestFleetGroup}). Wygeneruj więcej tokenów na grupę lub zwiększ Q043.`
    });
  }

  if (answers.enable_linux_agents_monitoring && answers.linux_anti_tampering_uninstall && !answers.expose_manager_api_externally) {
    issues.push({
      level: 'warning',
      field: 'linux_anti_tampering_uninstall',
      message: 'Włączono anti_tampering dla zdalnych agentów Linux (Q080), ale Manager API (55000/TCP) nasłuchuje tylko na 127.0.0.1 (Q027). Zdalna autoryzowana deinstalacja pakietu DEB/RPM będzie wymagać chwilowego udostępnienia API.'
    });
  }

  if (answers.vuln_detection_enabled && cap.ramGb <= 8 && Number(answers.vuln_num_slices) > 1) {
    issues.push({
      level: 'warning',
      field: 'vuln_num_slices',
      message: 'Przy 8 GB RAM zaleca się ustawienie numSlices = 1 (Q112), aby ograniczyć szczytowe zużycie pamięci podczas pierwszej synchronizacji CVE.'
    });
  }

  if (answers.enable_remote_syslog_collector && !answers.install_self_monitoring_agent) {
    issues.push({
      level: 'warning',
      field: 'install_self_monitoring_agent',
      message: 'Zdalny kolektor rsyslog (Q132) przekazuje logi sieciowe do Wazuh Managera za pośrednictwem lokalnego pakietu wazuh-agent (Q031). Zaleca się włączenie Q031.'
    });
  }

  if (Array.isArray(answers.cloud_integrations_selected) && answers.cloud_integrations_selected.length > 0 && !answers.install_self_monitoring_agent) {
    issues.push({
      level: 'warning',
      field: 'install_self_monitoring_agent',
      message: 'Moduły integracji chmurowych/SaaS (Q135) wykonywane są przez lokalnego wazuh-agent na serwerze (Q031). Włącz Q031, aby zbierać logi chmurowe.'
    });
  }

  return {
    valid: !issues.some((i) => i.level === 'error'),
    issues,
    capacity: cap
  };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    computeJvmHeapGb,
    computeBatchValues,
    computeCapacitySummary,
    validateAnswers
  };
}
