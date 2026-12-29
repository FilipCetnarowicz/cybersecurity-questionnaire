'use strict';

/**
 * Moduł 02: Centralne grupy i polityki agentów Wazuh 5.0 (/etc/wazuh-manager/shared/<GRUPA>/agent.conf).
 * Każdy plik posiada pojedynczy korzeń <agent_config os="...">, dzięki czemu przechodzi rygorystyczną
 * walidację zarówno xmllint, jak i /var/wazuh-manager/bin/verify-agent-conf.
 * UWAGA Wazuh 5.0:
 *  - Sekcja <anti_tampering> występuje wyłącznie w grupach os="Linux" (agent Windows nie uruchomi się z tym tagiem).
 *  - Wewnątrz <agent> w pliku agent.conf dozwolony jest wyłącznie pod-element <batch>.
 */

const { computeBatchValues } = require('../validators');

function xmlEscape(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function yn(b) {
  return b ? 'yes' : 'no';
}

function fimAttr(mode, reportChanges) {
  const attrs = ['check_all="yes"'];
  if (mode === 'whodata') {
    attrs.push('whodata="yes"');
  } else if (mode === 'realtime') {
    attrs.push('realtime="yes"');
  }
  if (reportChanges) {
    attrs.push('report_changes="yes"');
  }
  return attrs.join(' ');
}

function buildSyscollectorBlock(interval, includeHotfixes) {
  return `  <wodle name="syscollector">
    <disabled>no</disabled>
    <interval>${xmlEscape(interval || '1h')}</interval>
    <scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="yes">yes</ports>
    <processes>yes</processes>${includeHotfixes ? '\n    <hotfixes>yes</hotfixes>' : ''}
    <synchronization>
      <max_eps>50</max_eps>
    </synchronization>
  </wodle>`;
}

function generateWazuhSelfGroup(a, batch) {
  const remoteSyslogBlock = a.enable_remote_syslog_collector
    ? `
  <!-- Odczyt odseparowanych logów zdalnego kolektora rsyslog z urządzeń sieciowych/firewalli -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/wazuh-remote-syslog/*.log</location>
  </localfile>`
    : '';

  const selectedClouds = Array.isArray(a.cloud_integrations_selected) ? a.cloud_integrations_selected : [];
  const tenant = xmlEscape(a.cloud_tenant_or_org_id || 'corp-lab-tenant');
  const cloudBlocks = [];

  if (selectedClouds.includes('office365')) {
    cloudBlocks.push(`
  <office365>
    <enabled>yes</enabled>
    <interval>5m</interval>
    <curl_max_size>10M</curl_max_size>
    <only_future_events>yes</only_future_events>
    <api_auth>
      <tenant_id>${tenant}</tenant_id>
      <client_id>__SET_IN_LOCAL_KEYSTORE_OR_FILE_SEE_SECRETS_MD__</client_id>
      <client_secret_path>/var/ossec/etc/secrets/o365_client.secret</client_secret_path>
      <api_type>commercial</api_type>
    </api_auth>
    <subscriptions>
      <subscription>Audit.AzureActiveDirectory</subscription>
      <subscription>Audit.Exchange</subscription>
      <subscription>Audit.SharePoint</subscription>
      <subscription>Audit.General</subscription>
    </subscriptions>
  </office365>`);
  }

  if (selectedClouds.includes('ms_graph')) {
    cloudBlocks.push(`
  <ms-graph>
    <enabled>yes</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>10M</curl_max_size>
    <run_on_start>yes</run_on_start>
    <interval>5m</interval>
    <version>v1.0</version>
    <api_auth>
      <client_id>__SET_CLIENT_ID_SEE_SECRETS_MD__</client_id>
      <tenant_domain>${tenant}</tenant_domain>
      <secret_value_path>/var/ossec/etc/secrets/msgraph.secret</secret_value_path>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
      <relationship>incidents</relationship>
    </resource>
  </ms-graph>`);
  }

  if (selectedClouds.includes('aws_s3')) {
    cloudBlocks.push(`
  <wodle name="aws-s3">
    <disabled>no</disabled>
    <interval>10m</interval>
    <run_on_start>yes</run_on_start>
    <skip_on_error>yes</skip_on_error>
    <bucket type="cloudtrail">
      <name>${tenant}-cloudtrail-logs</name>
      <aws_profile>wazuh-readonly</aws_profile>
    </bucket>
  </wodle>`);
  }

  if (selectedClouds.includes('github_audit')) {
    cloudBlocks.push(`
  <github>
    <enabled>yes</enabled>
    <interval>10m</interval>
    <time_delay>1m</time_delay>
    <curl_max_size>10M</curl_max_size>
    <only_future_events>yes</only_future_events>
    <api_auth>
      <org_name>${tenant}</org_name>
      <api_token_path>/var/ossec/etc/secrets/github_audit.token</api_token_path>
    </api_auth>
    <api_parameters>
      <event_type>all</event_type>
    </api_parameters>
  </github>`);
  }

  return `<!--
  Plik docelowy: /etc/wazuh-manager/shared/wazuh-self/agent.conf
  Grupa samo-monitoringu serwera Ubuntu 26.04 LTS hostującego Wazuh 5.0 (ochrona integralności SIEM)
-->
<agent_config os="Linux">
  <agent>
    <batch>
      <size>${batch.size}</size>
      <interval>${batch.interval}</interval>
    </batch>
  </agent>

  <syscheck>
    <disabled>no</disabled>
    <frequency>1800</frequency>
    <scan_on_start>yes</scan_on_start>
    <max_eps>100</max_eps>
    <directories check_all="yes" whodata="yes" report_changes="yes">/etc/wazuh-manager,/etc/wazuh-indexer,/etc/wazuh-dashboard,/etc/ssh,/etc/sudoers,/etc/sudoers.d</directories>
    <directories check_all="yes" whodata="yes">/var/wazuh-manager/api/configuration,/usr/bin,/usr/sbin</directories>
    <nodiff>/etc/shadow</nodiff>
    <nodiff>/etc/wazuh-manager/certs/remoted-key.pem</nodiff>
    <nodiff>/etc/wazuh-manager/certs/apid-key.pem</nodiff>
    <nodiff>/etc/wazuh-manager/ca/root-ca.key</nodiff>
    <nodiff>/etc/wazuh-indexer/certs/indexer-key.pem</nodiff>
    <nodiff>/etc/wazuh-indexer/certs/admin-key.pem</nodiff>
    <nodiff>/etc/wazuh-dashboard/certs/dashboard-key.pem</nodiff>
    <ignore>/etc/wazuh-manager/enrollment_tokens.json</ignore>
  </syscheck>

  <localfile>
    <log_format>journald</log_format>
    <location>journald</location>
  </localfile>

  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/wazuh-manager/logs/api.log</location>
  </localfile>${remoteSyslogBlock}${cloudBlocks.join('\n')}

  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>

${buildSyscollectorBlock(a.syscollector_scan_interval, false)}
</agent_config>
`;
}

function generateLinuxGroup(a, batch, isDmz) {
  const groupLabel = isDmz ? 'linux-dmz (Serwery DMZ / Web / Reverse Proxy)' : 'linux-servers (Serwery wewnętrzne Linux)';
  const antiTampering = a.linux_anti_tampering_uninstall
    ? `
  <anti_tampering>
    <package_uninstallation>yes</package_uninstallation>
  </anti_tampering>\n`
    : '';

  const customFimPaths = String(a.linux_fim_custom_paths || '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);

  const dmzFimLine = isDmz
    ? `\n    <directories ${fimAttr(a.linux_fim_mode, true)}>/var/www,/etc/nginx,/etc/apache2,/etc/haproxy</directories>`
    : '';
  const customFimLine = customFimPaths.length
    ? `\n    <directories ${fimAttr(a.linux_fim_mode, false)}>${xmlEscape(customFimPaths.join(','))}</directories>`
    : '';

  const webLogFiles = isDmz
    ? String(a.linux_web_server_logs_paths || '')
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
        .map(
          (logPath) => `
  <localfile>
    <log_format>${logPath.includes('apache') ? 'apache' : 'syslog'}</log_format>
    <location>${xmlEscape(logPath)}</location>
  </localfile>`
        )
        .join('')
    : '';

  const commandBlocks = a.linux_command_monitoring
    ? `
  <wodle name="command">
    <disabled>no</disabled>
    <tag>listening-ports-audit</tag>
    <command>ss -tulpn</command>
    <interval>5m</interval>
    <ignore_output>no</ignore_output>
    <run_on_start>yes</run_on_start>
    <timeout>15</timeout>
  </wodle>

  <wodle name="command">
    <disabled>no</disabled>
    <tag>suid-binaries-audit</tag>
    <command>find /usr /bin /sbin /opt -xdev -perm -4000 -type f 2>/dev/null</command>
    <interval>30m</interval>
    <ignore_output>no</ignore_output>
    <run_on_start>yes</run_on_start>
    <timeout>30</timeout>
  </wodle>`
    : '';

  const dockerBlock = !isDmz && a.linux_docker_listener_enabled
    ? `
  <wodle name="docker-listener">
    <disabled>no</disabled>
    <interval>2m</interval>
    <attempts>5</attempts>
    <run_on_start>yes</run_on_start>
  </wodle>`
    : '';

  return `<!--
  Plik docelowy: /etc/wazuh-manager/shared/${isDmz ? 'linux-dmz' : 'linux-servers'}/agent.conf
  Profil: ${groupLabel}
-->
<agent_config os="Linux">
  <agent>
    <batch>
      <size>${batch.size}</size>
      <interval>${batch.interval}</interval>
    </batch>
  </agent>${antiTampering}
  <syscheck>
    <disabled>no</disabled>
    <frequency>3600</frequency>
    <scan_on_start>yes</scan_on_start>
    <max_eps>${Number(a.linux_fim_max_eps) || 100}</max_eps>
    <directories ${fimAttr(a.linux_fim_mode, a.linux_fim_report_changes)}>/etc/ssh,/etc/pam.d,/etc/sudoers,/etc/sudoers.d,/etc/crontab,/etc/cron.d,/etc/systemd/system,/root/.ssh</directories>
    <directories ${fimAttr(a.linux_fim_mode, false)}>/etc,/bin,/sbin,/usr/bin,/usr/sbin</directories>${dmzFimLine}${customFimLine}
    <nodiff>/etc/shadow</nodiff>
    <nodiff>/etc/gshadow</nodiff>
    <nodiff type="sregex">\.key$|\.pem$|\.p12$|\.kdbx$</nodiff>
    <ignore>/etc/mtab</ignore>
    <ignore>/etc/hosts.deny</ignore>
    <ignore>/etc/adjtime</ignore>
    <ignore type="sregex">\.swp$|~$</ignore>
  </syscheck>

  <rootcheck>
    <disabled>${yn(!a.linux_rootcheck_enabled)}</disabled>
    <check_files>yes</check_files>
    <check_trojans>yes</check_trojans>
    <check_dev>yes</check_dev>
    <check_sys>yes</check_sys>
    <check_pids>yes</check_pids>
    <check_ports>yes</check_ports>
    <check_if>yes</check_if>
    <frequency>21600</frequency>
  </rootcheck>
${a.linux_collect_journald_and_syslog ? `
  <localfile>
    <log_format>journald</log_format>
    <location>journald</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/dpkg.log</location>
  </localfile>` : ''}
${a.linux_collect_auditd_logs ? `
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>` : ''}${webLogFiles}${commandBlocks}${dockerBlock}

  <sca>
    <enabled>${yn(a.linux_sca_cis_enabled)}</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>${xmlEscape(a.linux_sca_interval || '12h')}</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>

  <active-response>
    <disabled>${yn(!a.active_response_enabled)}</disabled>
  </active-response>

${buildSyscollectorBlock(a.syscollector_scan_interval, false)}
</agent_config>
`;
}

function generateWindowsGroup(a, batch, role) {
  // role: 'dc' | 'servers' | 'workstations'
  const groupName = role === 'dc' ? 'windows-dc' : role === 'workstations' ? 'windows-workstations' : 'windows-servers';
  const fimModeAttr = a.windows_fim_mode === 'whodata' ? 'check_all="yes" whodata="yes"' : 'check_all="yes" realtime="yes"';

  let securityQueryBlock = '';
  if (a.windows_security_channel_profile === 'high_signal_pentest') {
    securityQueryBlock = `
    <query>Event/System[EventID != 5156 and EventID != 5158 and EventID != 4656 and EventID != 4658 and EventID != 4690]</query>`;
  } else if (a.windows_security_channel_profile === 'critical_auth_and_ad') {
    securityQueryBlock = `
    <query>Event/System[EventID=4624 or EventID=4625 or EventID=4648 or EventID=4662 or EventID=4672 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=4768 or EventID=4769 or EventID=4771 or EventID=4776 or EventID=1102]</query>`;
  }

  let roleSpecificFim = '';
  if (role === 'dc') {
    roleSpecificFim = `
    <directories ${fimModeAttr}>C:\\Windows\\SYSVOL,C:\\Windows\\NTDS,C:\\Windows\\System32\\drivers\\etc,C:\\Windows\\Tasks</directories>`;
  } else if (role === 'workstations') {
    roleSpecificFim = `
    <directories ${fimModeAttr}>C:\\Windows\\System32\\drivers\\etc,C:\\Windows\\Tasks,C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp</directories>`;
  } else {
    const customPaths = String(a.windows_fim_custom_paths || '')
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean);
    const allPaths = ['C:\\Windows\\System32\\drivers\\etc', 'C:\\Windows\\Tasks', ...customPaths];
    roleSpecificFim = `
    <directories ${fimModeAttr}>${xmlEscape(allPaths.join(','))}</directories>`;
  }

  const registryBlock = a.windows_registry_fim_enabled
    ? `
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</windows_registry>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce</windows_registry>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Lsa</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest</windows_registry>`
    : '';

  const dcExtraChannels = role === 'dc' && a.windows_dc_dns_and_ad_channels
    ? `
  <localfile>
    <location>Directory Service</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>DNS Server</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>DFS Replication</location>
    <log_format>eventchannel</log_format>
  </localfile>`
    : '';

  const lateralChannels = a.windows_lateral_movement_channels
    ? `
  <localfile>
    <location>Microsoft-Windows-TaskScheduler/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-WMI-Activity/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-WinRM/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-SMBServer/Security</location>
    <log_format>eventchannel</log_format>
  </localfile>`
    : '';

  return `<!--
  Plik docelowy: /etc/wazuh-manager/shared/${groupName}/agent.conf
  UWAGA Wazuh 5.0: Sekcja <anti_tampering> jest celowo pominięta (obsługiwana wyłącznie przez pakiety DEB/RPM Linux).
-->
<agent_config os="Windows">
  <agent>
    <batch>
      <size>${batch.size}</size>
      <interval>${batch.interval}</interval>
    </batch>
  </agent>

  <syscheck>
    <disabled>no</disabled>
    <frequency>3600</frequency>
    <max_eps>100</max_eps>${roleSpecificFim}${registryBlock}
    <ignore type="sregex">\.log$|\.tmp$|\.etl$</ignore>
  </syscheck>

  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>${securityQueryBlock}
  </localfile>
${a.windows_sysmon_enabled ? `
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>` : ''}
${a.windows_powershell_scriptblock ? `
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>` : ''}
${a.windows_defender_channel ? `
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>` : ''}${lateralChannels}${dcExtraChannels}

  <sca>
    <enabled>${yn(a.windows_sca_cis_enabled)}</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
  </sca>

  <active-response>
    <disabled>${yn(!a.windows_active_response_enabled_agent || !a.active_response_enabled)}</disabled>
  </active-response>

${buildSyscollectorBlock(a.syscollector_scan_interval, Boolean(a.windows_syscollector_hotfixes))}
</agent_config>
`;
}

function buildAgentGroupFiles(answers) {
  const files = {};
  const batch = computeBatchValues(answers);

  if (answers.install_self_monitoring_agent) {
    files['agents/groups/wazuh-self/agent.conf'] = generateWazuhSelfGroup(answers, batch);
  }
  if (answers.enable_linux_agents_monitoring) {
    files['agents/groups/linux-servers/agent.conf'] = generateLinuxGroup(answers, batch, false);
    if (answers.enable_linux_dmz_group) {
      files['agents/groups/linux-dmz/agent.conf'] = generateLinuxGroup(answers, batch, true);
    }
  }
  if (answers.enable_windows_agents_monitoring) {
    files['agents/groups/windows-servers/agent.conf'] = generateWindowsGroup(answers, batch, 'servers');
    if (answers.enable_windows_dc_group) {
      files['agents/groups/windows-dc/agent.conf'] = generateWindowsGroup(answers, batch, 'dc');
    }
    if (answers.enable_windows_workstations_group) {
      files['agents/groups/windows-workstations/agent.conf'] = generateWindowsGroup(answers, batch, 'workstations');
    }
  }

  return files;
}

module.exports = { buildAgentGroupFiles };
