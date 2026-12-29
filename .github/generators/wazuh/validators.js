'use strict';

/**
 * Silnik walidacji spójności, wymiarowania zasobów i reguł bezpieczeństwa dla Wazuh 5.0.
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
  if (answers.enable_remote_syslog_collector) activeStreamsCount += 1;
  if (Array.isArray(answers.cloud_integrations_selected) && answers.cloud_integrations_selected.length > 0) {
    activeStreamsCount += 1;
  }
  const rolloverBufferGb = activeStreamsCount * rolloverGb * 1.5;
  const findingsVolumeGb = ((servers * 0.04) + (workstations * 0.01)) * findingsDays;
  const rawEventsVolumeGb = ((servers * 0.22) + (workstations * 0.06)) * eventsDays;
  const estimatedDiskGb = Math.ceil(baseSystemAndCveGb + rolloverBufferGb + findingsVolumeGb + rawEventsVolumeGb);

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
    totalAgents,
    ramGb,
    diskGb,
    heapGb,
    estimatedDiskGb,
    enabledGroups
  };
}

function validateAnswers(answers) {
  const issues = [];
  const cap = computeCapacitySummary(answers);
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const fqdnRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

  // 1. Walidacja formatów sieciowych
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

  if (!String(answers.agent_https_prefix || '').startsWith('/')) {
    issues.push({
      level: 'error',
      field: 'agent_https_prefix',
      message: 'Prefiks URL listenera HTTPS (Q034) w Wazuh 5.0 musi zaczynać się od znaku "/".'
    });
  }

  // 2. Kolizje portów (Wazuh 5.0 odmawia startu przy duplikacie portów)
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
        message: `Kolizja portów TCP (${p}): "${label}" koliduje z "${usedPorts.get(p)}". Wazuh 5.0 nie uruchomi się przy zduplikowanych portach.`
      });
    } else {
      usedPorts.set(p, label);
    }
  };

  checkPort(answers.agent_https_port || 1517, 'Agent HTTPS Listener', 'agent_https_port');
  if (answers.enable_legacy_4x_listener) {
    checkPort(answers.legacy_listener_port || 1514, 'Legacy 4.x Listener', 'legacy_listener_port');
    checkPort(1515, 'Legacy Authd Port 1515', 'enable_legacy_4x_listener');
  }
  checkPort(1516, 'Wazuh Cluster Master Port', 'cluster_logical_name');
  checkPort(55000, 'Wazuh Manager API', 'expose_manager_api_externally');
  checkPort(9200, 'Wazuh Indexer HTTP API', 'expose_indexer_api_externally');
  checkPort(answers.dashboard_port || 443, 'Wazuh Dashboard HTTPS', 'dashboard_port');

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

  // 4. Reguły specyficzne dla Wazuh 5.0
  const batch = computeBatchValues(answers);
  const maxBodyMb = parseInt(String(answers.https_max_body_size || '10M'), 10) || 10;
  if (batch.sizeMb >= maxBodyMb) {
    issues.push({
      level: 'error',
      field: 'https_max_body_size',
      message: `Limit max_body_size (${answers.https_max_body_size}) musi być większy niż rozmiar paczki batch agenta (${batch.size}), w przeciwnym razie paczki telemetrii zostaną odrzucone.`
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

  if (answers.active_response_enabled && !String(answers.active_response_whitelist_ips || '').trim()) {
    issues.push({
      level: 'error',
      field: 'active_response_whitelist_ips',
      message: 'Przy włączonym Active Response lista chronionych adresów IP (whitelist Q128) nie może być pusta — grozi to odcięciem bramy lub kontrolera domeny.'
    });
  }

  if (answers.enable_remote_syslog_collector && !answers.install_self_monitoring_agent) {
    issues.push({
      level: 'warning',
      field: 'install_self_monitoring_agent',
      message: 'Zdalny kolektor rsyslog (Q132) przekazuje logi sieciowe do Wazuh Managera za pośrednictwem lokalnego pakietu wazuh-agent (Q031). Zaleca się włączenie Q031.'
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
