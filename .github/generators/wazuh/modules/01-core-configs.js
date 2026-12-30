'use strict';

/**
 * Moduł 01: Główne pliki konfiguracyjne 1:1 dla demonów Wazuh 5.0 oraz hardeningu Ubuntu 26.04 LTS.
 * Wszystkie ścieżki, sekcje XML/YAML i parametry wewnętrzne są ściśle zgodne ze specyfikacją Wazuh 5.0.0.
 */

const { computeJvmHeapGb, computeCapacitySummary } = require('../validators');

function xmlEscape(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function yn(boolVal) {
  return boolVal ? 'yes' : 'no';
}

function resolveTls13Ciphers(profile) {
  if (profile === 'aes256_only') {
    return 'TLS_AES_256_GCM_SHA384';
  }
  if (profile === 'standard_tls13') {
    return 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256';
  }
  return 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256';
}

function resolveTls13Groups(profile) {
  if (profile === 'classic_ecdhe_strict') {
    return 'X25519:P-384:P-256';
  }
  if (profile === 'high_sec_p384_x448') {
    return 'X448:P-521:P-384:X25519';
  }
  return 'X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256';
}

function generateWazuhManagerConf(a) {
  const agentBindIp = a.separate_agent_interface ? a.agent_listener_ip : a.host_mgmt_ip;
  const indexerHost = a.expose_indexer_api_externally ? a.host_mgmt_ip : '127.0.0.1';
  const ciphers = resolveTls13Ciphers(a.tls13_ciphersuites);
  const groups = resolveTls13Groups(a.tls13_key_exchange_groups);

  let mtlsBlock = '';
  if (a.agent_mtls_verification_mode && a.agent_mtls_verification_mode !== 'none') {
    mtlsBlock = `
      <ca>/etc/wazuh-manager/certs/root-ca.pem</ca>
      <verification_mode>${xmlEscape(a.agent_mtls_verification_mode)}</verification_mode>`;
  } else {
    mtlsBlock = `
      <verification_mode>none</verification_mode>`;
  }

  const forceEnabled = a.auth_force_disconnected_time !== 'disabled';
  const forceDiscTime = forceEnabled ? a.auth_force_disconnected_time : '1h';
  const useSharedPassword = !a.auth_disable_shared_password;

  return `<!--
  Plik docelowy (1:1): /etc/wazuh-manager/wazuh-manager.conf
  Środowisko: ${xmlEscape(a.deployment_env_name)} (Wazuh 5.0 Standalone na Ubuntu 26.04 LTS)
  Walidacja przed restartem: /var/wazuh-manager/bin/wazuh-manager-conf validate
-->
<wazuh_config>
  <global>
    <agents_disconnection_time>${xmlEscape(a.agents_disconnection_time || '5m')}</agents_disconnection_time>
  </global>

  <logging>
    <log_format>${xmlEscape(a.manager_internal_log_format || 'plain,json')}</log_format>
  </logging>

  <remote>
    <https>
      <port>${Number(a.agent_https_port) || 1517}</port>
      <bind_addr>${xmlEscape(agentBindIp)}</bind_addr>
      <global_prefix>${xmlEscape(a.agent_https_prefix || '/wazuh-manager/')}</global_prefix>
      <certificate>/etc/wazuh-manager/certs/remoted.pem</certificate>
      <key>/etc/wazuh-manager/certs/remoted-key.pem</key>
      <ca_certificate>/etc/wazuh-manager/certs/root-ca.pem</ca_certificate>${mtlsBlock}
      <ciphers>${ciphers}</ciphers>
      <groups>${groups}</groups>
      <max_body_size>${xmlEscape(a.https_max_body_size || '10M')}</max_body_size>
      <enroll_rate_limit>${Number(a.https_enroll_rate_limit) || 25}</enroll_rate_limit>
      <cacerts_rate_limit>${Number(a.https_cacerts_rate_limit) || 20}</cacerts_rate_limit>
    </https>
    <legacy>
      <enabled>no</enabled>
    </legacy>
    <agents>
      <allow_higher_versions>no</allow_higher_versions>
    </agents>
  </remote>

  <auth>
    <disabled>no</disabled>
    <port>1515</port>
    <ipv6>no</ipv6>
    <use_source_ip>${yn(a.auth_use_source_ip)}</use_source_ip>
    <purge>${yn(a.auth_purge_removed_agents)}</purge>
    <use_password>${yn(useSharedPassword)}</use_password>
    <remote_enrollment>yes</remote_enrollment>
    <legacy_enrollment>no</legacy_enrollment>
    <ciphers>${ciphers}</ciphers>
    <ssl_verify_host>no</ssl_verify_host>
    <ssl_manager_cert>/etc/wazuh-manager/certs/remoted.pem</ssl_manager_cert>
    <ssl_manager_key>/etc/wazuh-manager/certs/remoted-key.pem</ssl_manager_key>
    <force>
      <enabled>${yn(forceEnabled)}</enabled>
      <key_mismatch>yes</key_mismatch>
      <disconnected_time enabled="${yn(forceEnabled)}">${xmlEscape(forceDiscTime)}</disconnected_time>
      <after_registration_time>1h</after_registration_time>
    </force>
    <agents>
      <allow_higher_versions>no</allow_higher_versions>
    </agents>
  </auth>

  <indexer>
    <hosts>
      <host>https://${xmlEscape(indexerHost)}:9200</host>
    </hosts>
    <ssl>
      <certificate_authorities>
        <ca>/etc/wazuh-manager/certs/indexer-ca.pem</ca>
      </certificate_authorities>
    </ssl>
  </indexer>

  <vulnerability-detection>
    <enabled>${yn(a.vuln_detection_enabled)}</enabled>
    <feed-update-interval>${xmlEscape(a.vuln_feed_update_interval || '60m')}</feed-update-interval>
    <pageSize>100</pageSize>
    <numSlices>${Number(a.vuln_num_slices) || 2}</numSlices>
  </vulnerability-detection>

  <task-manager>
    <task_ttl>3600</task_ttl>
    <cleanup_interval>300</cleanup_interval>
    <max_payload_bytes>1048576</max_payload_bytes>
    <max_tasks_per_poll>100</max_tasks_per_poll>
    <upgrade_enabled>${yn(a.task_manager_remote_upgrades)}</upgrade_enabled>
  </task-manager>

  <wdb>
    <backup database="global">
      <enabled>${yn(a.wdb_backup_enabled)}</enabled>
      <interval>${xmlEscape(a.wdb_backup_interval || '12h')}</interval>
      <max_files>${Number(a.wdb_backup_max_files) || 14}</max_files>
    </backup>
  </wdb>

  <cluster>
    <name>${xmlEscape(a.cluster_logical_name || 'wazuh5-standalone')}</name>
    <node_name>${xmlEscape(a.cluster_node_name || 'master-bench-01')}</node_name>
    <node_type>master</node_type>
    <key>__CLUSTER_KEY_MANAGED_ON_HOST__</key>
    <port>1516</port>
    <bind_addr>127.0.0.1</bind_addr>
    <nodes>
      <node>127.0.0.1</node>
    </nodes>
    <hidden>no</hidden>
  </cluster>
</wazuh_config>
`;
}

function generateManagerApiYaml(a) {
  const hosts = a.expose_manager_api_externally
    ? `['127.0.0.1', '${a.host_mgmt_ip}']`
    : `['127.0.0.1', '::1']`;
  const allowUpload = !a.restrict_api_upload_configuration;

  return `# Plik docelowy (1:1): /var/wazuh-manager/api/configuration/api.yaml
# Uprawnienia docelowe: root:wazuh-manager (0660)
# Walidacja: /var/wazuh-manager/bin/wazuh-manager-apid -t -c /var/wazuh-manager/api/configuration/api.yaml
# UWAGA Wazuh 5.0: https.use_ca MUSI pozostać false, ponieważ Wazuh Dashboard w 5.0 nie prezentuje certyfikatu klienta do API.

host: ${hosts}
port: 55000

https:
  enabled: true
  key: "apid-key.pem"
  cert: "apid.pem"
  use_ca: false
  ca: "root-ca.pem"
  ssl_ciphers: ""

intervals:
  request_timeout: 12

logs:
  level: "${a.manager_api_log_level || 'info'}"
  format: "plain,json"
  max_size:
    enabled: false
    size: "10M"

cors:
  enabled: false
  source_route: "https://${a.host_fqdn}"
  expose_headers: "*"
  allow_headers: "*"
  allow_credentials: false

access:
  max_login_attempts: ${Number(a.manager_api_max_login_attempts) || 10}
  block_time: ${Number(a.manager_api_block_time) || 900}
  max_request_per_minute: 300
  max_unauthenticated_request_per_minute: 10

max_upload_size: 10485760
auth_context_max_payload_size: ${a.auth_identity_provider === 'internal_only' ? 65536 : 262144}
authentication_pool_size: ${Math.min(8, Math.max(2, Math.floor((Number(a.vm_cpu_cores) || 8) / 4)))}

upload_configuration:
  agents:
    allow_higher_versions:
      allow: ${allowUpload}
  indexer:
    allow: ${allowUpload}
`;
}

function generateManagerInternalOptions(a) {
  const cap = computeCapacitySummary(a);
  const maxBodyMb = parseInt(String(a.https_max_body_size || '10M'), 10) || 10;
  const maxBodyBytes = maxBodyMb * 1024 * 1024;
  const maxDecodedBytes = Math.min(268435456, maxBodyBytes * 4);
  // Dokumentacja Wazuh 5.0 wymaga remoted.control_keepalive_throttle < 0.5 * agents_disconnection_time
  const keepaliveThrottle = a.agents_disconnection_time === '2m' ? 30 : 60;
  const handshakesPerSource = Number(a.remoted_max_handshakes_per_source) || 32;
  const moduleInventoryLimit = Number(a.agent_module_inventory_limit) || 50000;

  return `# Plik docelowy (1:1): /etc/wazuh-manager/wazuh-manager-internal-options.conf
# Uprawnienia docelowe: root:wazuh-manager (0640)
# Wewnętrzne parametry demonów Wazuh Manager 5.0 (zachowywane podczas aktualizacji pakietu APT)

# Hardening anty-DoS oraz przepustowość HTTPS 1517 (wazuh-manager-remoted)
remoted.receive_chunk=16384
remoted.max_handshakes_per_source=${handshakesPerSource}
remoted.max_parallel_connections=${cap.recommendedParallelConnections}
remoted.control_keepalive_throttle=${keepaliveThrottle}
remoted.auth_max_body_size=${maxBodyBytes}
remoted.auth_max_decoded_body_size=${maxDecodedBytes}

# Skalowanie bazy rejestracji agentów (wazuh-manager-authd) dla floty ${cap.totalAgents} hostów
authd.max_agents=${cap.recommendedMaxAgents}

# Równoległość silnika normalizacji WCS (0 = automatycznie 1 wątek na rdzeń vCPU)
analysisd.orchestrator_threads=0
analysisd.indexer_queue_max_bytes=64MB

# Centralne limity synchronizacji tabel inwentaryzacji rozsyłane do agentów Wazuh 5.0
fim.file_limit=${moduleInventoryLimit}
fim.registry_key_limit=${moduleInventoryLimit}
fim.registry_value_limit=${moduleInventoryLimit}
syscollector.packages_limit=${moduleInventoryLimit}
sca.checks_limit=${moduleInventoryLimit}
`;
}

function generateOpenSearchYml(a) {
  const networkHost = a.expose_indexer_api_externally ? a.host_mgmt_ip : '127.0.0.1';
  const proxyComment = a.outbound_proxy_url
    ? `# Wychodzące proxy dla modułu Content Manager (CTI/CVE): /etc/wazuh-indexer/jvm.options.d/proxy.options (${a.outbound_proxy_url})`
    : '# Bezpośredni dostęp wychodzący HTTPS dla synchronizacji Wazuh CTI';

  const snapshotLine = a.enable_local_index_snapshots
    ? 'path.repo: ["/var/backups/wazuh-snapshots"]'
    : '# Lokalne repozytorium snapshotów wyłączone w kwestionariuszu';

  const auditBlock = a.indexer_audit_logging
    ? `plugins.security.audit.type: internal_opensearch
plugins.security.audit.config.enable_rest: true
plugins.security.audit.config.enable_transport: false
plugins.security.audit.config.disabled_rest_categories:
  - AUTHENTICATED
  - GRANTED_PRIVILEGES
plugins.security.audit.ignore_users:
  - kibanaserver
  - wazuh-manager`
    : '# Logowanie audytowe OpenSearch Security wyłączone';

  return `# Plik docelowy (1:1): /etc/wazuh-indexer/opensearch.yml
# Silnik: Wazuh Indexer 5.0 (OpenSearch 3.x) na Ubuntu 26.04 LTS
${proxyComment}

network.host: "${networkHost}"
node.name: "node-1"
cluster.name: "${a.indexer_cluster_name || 'wazuh-pentest-indexer'}"
cluster.initial_cluster_manager_nodes:
  - "node-1"

bootstrap.memory_lock: ${Boolean(a.indexer_memory_lock)}
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
${snapshotLine}

# Kryptografia TLS 1.3 / mTLS węzła Wazuh Indexer
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: /etc/wazuh-indexer/certs/indexer.pem
plugins.security.ssl.http.pemkey_filepath: /etc/wazuh-indexer/certs/indexer-key.pem
plugins.security.ssl.http.pemtrustedcas_filepath: /etc/wazuh-indexer/certs/root-ca.pem
plugins.security.ssl.http.enabled_protocols:
  - "TLSv1.3"
  - "TLSv1.2"

plugins.security.ssl.transport.pemcert_filepath: /etc/wazuh-indexer/certs/indexer.pem
plugins.security.ssl.transport.pemkey_filepath: /etc/wazuh-indexer/certs/indexer-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: /etc/wazuh-indexer/certs/root-ca.pem
plugins.security.ssl.transport.enforce_hostname_verification: false

# Kolejność pól RFC2253 wymagana przez wtyczkę OpenSearch Security w Wazuh 5.0
# (04-configure-indexer.sh dodatkowo weryfikuje i synchronizuje DN z faktycznym certyfikatem X.509)
plugins.security.authcz.admin_dn:
  - "C=US,L=California,O=Wazuh,OU=Wazuh,CN=admin"
plugins.security.nodes_dn:
  - "C=US,L=California,O=Wazuh,OU=Wazuh,CN=node-1"
  - "C=US,L=California,O=Wazuh,OU=Wazuh,CN=indexer"
  - "C=US,L=California,O=Wazuh,OU=Wazuh,CN=${a.host_fqdn}"

plugins.security.allow_default_init_securityindex: true
plugins.security.restapi.roles_enabled:
  - "all_access"
  - "security_rest_api_access"
plugins.security.system_indices.enabled: true
plugins.security.system_indices.indices:
  - ".plugins-ml-*"
  - ".opendistro-alerting-*"
  - ".opendistro-ism-*"
  - ".opensearch-notifications-*"
  - ".opensearch-sap-*"

${auditBlock}

compatibility.override_main_response_version: false
`;
}

function generateJvmOptions(a) {
  const heapGb = computeJvmHeapGb(a);
  return `## Plik docelowy (1:1): /etc/wazuh-indexer/jvm.options
## Wyliczono dla hosta All-in-One (${a.vm_ram_gb} GB RAM, tryb: ${a.indexer_jvm_sizing_mode})
## Xms oraz Xmx muszą być identyczne, aby wyeliminować kosztowne zmiany rozmiaru sterty w locie.

-Xms${heapGb}g
-Xmx${heapGb}g

## Zbieracz śmieci G1GC zoptymalizowany dla OpenSearch 3.x (JDK 25)
-XX:+UseG1GC
-XX:G1ReservePercent=25
-XX:InitiatingHeapOccupancyPercent=30

## Hardening i diagnostyka OOM
-Djava.io.tmpdir=/var/lib/wazuh-indexer/tmp
-XX:+HeapDumpOnOutOfMemoryError
-XX:HeapDumpPath=/var/lib/wazuh-indexer
-XX:ErrorFile=/var/log/wazuh-indexer/hs_err_pid%p.log
-Dfile.encoding=UTF-8
-Djava.awt.headless=true
`;
}

function generateIndexerProxyJvmOptions(a) {
  const raw = String(a.outbound_proxy_url || '').trim();
  if (!raw) return null;
  let proxyHost = 'proxy.lab.internal';
  let proxyPort = '3128';
  try {
    const u = new URL(raw);
    proxyHost = u.hostname;
    proxyPort = u.port || (u.protocol === 'https:' ? '443' : '80');
  } catch (_) {
    // Walidator blokuje niepoprawne URL-e przed generacją
  }

  return `## Plik docelowy (1:1): /etc/wazuh-indexer/jvm.options.d/proxy.options
## Konfiguracja proxy JVM wymagana w Wazuh 5.0 do synchronizacji katalogu Wazuh CTI / CVE
-Dhttp.proxyHost=${proxyHost}
-Dhttp.proxyPort=${proxyPort}
-Dhttps.proxyHost=${proxyHost}
-Dhttps.proxyPort=${proxyPort}
-Dhttp.nonProxyHosts=localhost|127.0.0.1|${a.host_mgmt_ip}|${a.host_fqdn}
`;
}

function generateIndexerSecurityConfigYml(a) {
  let externalAuthc = '';
  let externalAuthz = '';

  if (a.auth_identity_provider === 'ad_ldap') {
    const hostsYaml = String(a.ldap_hosts || 'dc01.lab.internal:636')
      .split(',')
      .map((h) => h.trim())
      .filter(Boolean)
      .map((h) => `              - "${h}"`)
      .join('\n');

    externalAuthc = `
      ldap_auth_domain:
        description: "Uwierzytelnianie Active Directory / LDAPS"
        http_enabled: true
        transport_enabled: true
        order: 1
        http_authenticator:
          type: basic
          challenge: false
        authentication_backend:
          type: ldap
          config:
            enable_ssl: true
            enable_start_tls: false
            enable_ssl_client_auth: false
            verify_hostnames: true
            pemtrustedcas_filepath: /etc/wazuh-indexer/certs/corporate-ad-ca.pem
            hosts:
${hostsYaml}
            bind_dn: "${a.ldap_bind_dn}"
            password: "\${envbc.LDAP_BIND_PASSWORD}"
            userbase: "${a.ldap_userbase}"
            usersearch: "(sAMAccountName={0})"
            username_attribute: sAMAccountName`;

    externalAuthz = `
      roles_from_myldap:
        description: "Autoryzacja po grupach Active Directory / LDAPS"
        http_enabled: true
        transport_enabled: true
        authorization_backend:
          type: ldap
          config:
            enable_ssl: true
            verify_hostnames: true
            pemtrustedcas_filepath: /etc/wazuh-indexer/certs/corporate-ad-ca.pem
            hosts:
${hostsYaml}
            bind_dn: "${a.ldap_bind_dn}"
            password: "\${envbc.LDAP_BIND_PASSWORD}"
            rolebase: "${a.ldap_rolebase}"
            rolesearch: "(member={0})"
            userrolename: disabled
            rolename: cn
            resolve_nested_roles: true
            userbase: "${a.ldap_userbase}"
            usersearch: "(sAMAccountName={0})"`;
  } else if (a.auth_identity_provider === 'oidc') {
    externalAuthc = `
      openid_auth_domain:
        description: "Single Sign-On OpenID Connect (OIDC)"
        http_enabled: true
        transport_enabled: true
        order: 1
        http_authenticator:
          type: openid
          challenge: false
          config:
            subject_key: preferred_username
            roles_key: roles
            openid_connect_url: "${a.oidc_connect_url}"
        authentication_backend:
          type: noop`;
  } else if (a.auth_identity_provider === 'saml') {
    externalAuthc = `
      saml_auth_domain:
        description: "Single Sign-On SAML 2.0"
        http_enabled: true
        transport_enabled: true
        order: 1
        http_authenticator:
          type: saml
          challenge: true
          config:
            idp:
              metadata_url: "${a.saml_idp_metadata_url}"
              entity_id: "wazuh-idp"
            sp:
              entity_id: "wazuh-saml-${a.deployment_env_name}"
            kibana_url: "https://${a.host_fqdn}:${a.dashboard_port || 443}"
            roles_key: Roles
            exchange_key: "\${envbc.SAML_EXCHANGE_KEY_MIN_32_CHARS}"
        authentication_backend:
          type: noop`;
  }

  return `# Plik docelowy (1:1): /etc/wazuh-indexer/wazuh-indexer-security/config.yml
# Aplikowany selektywnie (-t config) przez /usr/share/wazuh-indexer/bin/indexer-security-init.sh
# UWAGA: Role i mapowania ról wgrywane są bezinwazyjnie przez REST API (api/indexer/security-roles*.json),
# dzięki czemu wbudowane konta systemowe (admin, kibanaserver, wazuh-manager) nigdy nie są nadpisywane.
---
_meta:
  type: "config"
  config_version: 2

config:
  dynamic:
    http:
      anonymous_auth_enabled: false
    auth_failure_listeners:
      ip_rate_limiting:
        type: ip
        allowed_tries: 10
        time_window_seconds: 900
        block_expiry_seconds: 600
        max_blocked_clients: 100000
        max_tracked_clients: 100000
    authc:
      basic_internal_auth_domain:
        description: "Wbudowana baza użytkowników Wazuh Indexer Security"
        http_enabled: true
        transport_enabled: true
        order: 0
        http_authenticator:
          type: basic
          challenge: ${a.auth_identity_provider === 'saml' ? 'false' : 'true'}
        authentication_backend:
          type: intern${externalAuthc}
    authz:${externalAuthz || '\n      {}'}
`;
}

function generateDashboardYml(a) {
  const indexerHost = a.expose_indexer_api_externally ? a.host_mgmt_ip : 'localhost';
  const sessionMs = (Number(a.dashboard_session_idle_timeout_min) || 30) * 60 * 1000;

  let ssoBlock = '';
  if (a.auth_identity_provider === 'oidc') {
    ssoBlock = `
opensearch_security.auth.type: "openid"
opensearch_security.openid.connect_url: "${a.oidc_connect_url}"
opensearch_security.openid.client_id: "${a.oidc_client_id}"
opensearch_security.openid.base_redirect_url: "https://${a.host_fqdn}:${a.dashboard_port || 443}"
opensearch_security.openid.root_ca: "/etc/wazuh-dashboard/certs/corporate-idp-ca.pem"
# client_secret jest wstrzykiwany bezpiecznie do opensearch-dashboards-keystore wg docs/SECRETS.md
`;
  } else if (a.auth_identity_provider === 'saml') {
    ssoBlock = `
opensearch_security.auth.type: "saml"
server.xsrf.allowlist: ["/_opendistro/_security/saml/acs", "/_opendistro/_security/saml/logout", "/_plugins/_security/saml/acs", "/_plugins/_security/saml/logout"]
`;
  }

  return `# Plik docelowy (1:1): /etc/wazuh-dashboard/opensearch_dashboards.yml
# Wazuh Dashboard 5.0 (OpenSearch Dashboards 3.x) — konfiguracja ujednolicona z wazuh_core.hosts

server.host: "${a.host_mgmt_ip}"
server.port: ${Number(a.dashboard_port) || 443}
server.ssl.enabled: true
server.ssl.key: "/etc/wazuh-dashboard/certs/dashboard-key.pem"
server.ssl.certificate: "/etc/wazuh-dashboard/certs/dashboard.pem"
server.ssl.supportedProtocols: ["TLSv1.3", "TLSv1.2"]

opensearch.hosts: ["https://${indexerHost}:9200"]
opensearch.ssl.verificationMode: full
opensearch.ssl.certificateAuthorities: ["/etc/wazuh-dashboard/certs/indexer-ca.pem"]
opensearch.requestHeadersAllowlist: ["securitytenant", "Authorization"]

opensearch_security.multitenancy.enabled: false
opensearch_security.readonly_mode.roles: ["kibana_read_only"]
opensearch_security.cookie.secure: true
opensearch_security.cookie.isSameSite: "Strict"
opensearch_security.session.ttl: ${sessionMs}
opensearch_security.session.keepalive: true
${ssoBlock}
${a.dashboard_disable_telemetry_banners ? 'telemetry.enabled: false\ntelemetry.optIn: false' : ''}

# Natywne połączenie Wazuh 5.0 Dashboard -> Wazuh Manager API (run_as: true egzekwuje RBAC zalogowanego użytkownika)
wazuh_core.hosts:
  default:
    url: https://localhost
    port: 55000
    username: wazuh-internal-client
    run_as: true
    ca: '/etc/wazuh-dashboard/certs/manager-ca.pem'
`;
}

function buildLocalAgentCloudModulesXml(a) {
  const selected = Array.isArray(a.cloud_integrations_selected) ? a.cloud_integrations_selected : [];
  if (selected.length === 0) return '';
  const tenant = xmlEscape(a.cloud_tenant_or_org_id || 'corp-lab-tenant');
  const blocks = [];

  if (selected.includes('office365')) {
    blocks.push(`
  <office365>
    <enabled>yes</enabled>
    <interval>5m</interval>
    <curl_max_size>10M</curl_max_size>
    <only_future_events>yes</only_future_events>
    <subscriptions>
      <subscription>Audit.AzureActiveDirectory</subscription>
      <subscription>Audit.Exchange</subscription>
      <subscription>Audit.SharePoint</subscription>
      <subscription>Audit.General</subscription>
      <subscription>DLP.All</subscription>
    </subscriptions>
    <api_auth>
      <tenant_id>${tenant}</tenant_id>
      <client_id>__O365_CLIENT_ID_MANAGED_ON_HOST__</client_id>
      <client_secret_path>/var/ossec/etc/secrets/o365_client_secret</client_secret_path>
      <api_type>commercial</api_type>
    </api_auth>
  </office365>`);
  }

  if (selected.includes('ms_graph')) {
    blocks.push(`
  <ms-graph>
    <enabled>yes</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>10M</curl_max_size>
    <run_on_start>yes</run_on_start>
    <interval>5m</interval>
    <version>v1.0</version>
    <api_auth>
      <tenant_id>${tenant}</tenant_id>
      <client_id>__MSGRAPH_CLIENT_ID_MANAGED_ON_HOST__</client_id>
      <secret_value>__MSGRAPH_SECRET_MANAGED_ON_HOST__</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
      <relationship>incidents</relationship>
    </resource>
    <resource>
      <name>auditLogs</name>
      <relationship>signIns</relationship>
      <relationship>directoryAudits</relationship>
    </resource>
  </ms-graph>`);
  }

  if (selected.includes('aws_s3')) {
    blocks.push(`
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

  if (selected.includes('azure_logs')) {
    blocks.push(`
  <wodle name="azure-logs">
    <disabled>no</disabled>
    <interval>10m</interval>
    <run_on_start>yes</run_on_start>
    <log_analytics>
      <auth_path>/var/ossec/etc/secrets/azure_log_analytics_auth.txt</auth_path>
      <tenantdomain>${tenant}</tenantdomain>
      <request>
        <tag>azure-activity</tag>
        <query>AzureActivity | where TimeGenerated >= ago(15m)</query>
        <workspace>__AZURE_LA_WORKSPACE_ID_MANAGED_ON_HOST__</workspace>
        <time_offset>15m</time_offset>
      </request>
    </log_analytics>
  </wodle>`);
  }

  if (selected.includes('gcp_pubsub')) {
    blocks.push(`
  <gcp-pubsub>
    <pull_on_start>yes</pull_on_start>
    <interval>5m</interval>
    <project_id>${tenant}</project_id>
    <subscription_name>wazuh-audit-logs-sub</subscription_name>
    <credentials_file>/var/ossec/etc/secrets/gcp_pubsub_credentials.json</credentials_file>
    <max_messages>100</max_messages>
  </gcp-pubsub>`);
  }

  if (selected.includes('github_audit')) {
    blocks.push(`
  <github>
    <enabled>yes</enabled>
    <interval>10m</interval>
    <time_delay>1m</time_delay>
    <curl_max_size>10M</curl_max_size>
    <only_future_events>yes</only_future_events>
    <api_auth>
      <org_name>${tenant}</org_name>
      <api_token>__GITHUB_AUDIT_TOKEN_MANAGED_ON_HOST__</api_token>
    </api_auth>
    <api_parameters>
      <event_type>all</event_type>
    </api_parameters>
  </github>`);
  }

  return blocks.join('\n');
}

function generateSystemFiles(a) {
  const dirtyRatio = a.disk_storage_profile === 'hdd' ? 15 : 20;
  const sysctlConf = `# Plik docelowy: /etc/sysctl.d/99-wazuh-hardening.conf
# Wymagania silnika Wazuh Indexer (OpenSearch 3.x) oraz hardening jądra Ubuntu 26.04 LTS

# Krytyczny parametr pamięci mapowanej dla OpenSearch 3.x
vm.max_map_count = 262144
vm.swappiness = 1
vm.dirty_ratio = ${dirtyRatio}
vm.dirty_background_ratio = 5
fs.file-max = 2097152
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 1024

${a.enable_kernel_sysctl_hardening ? `# Hardening stosu sieciowego TCP/IP oraz ochrony pamięci jądra (CIS Ubuntu 26.04)
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
fs.suid_dumpable = 0` : '# Dodatkowy hardening sysctl wyłączony w kwestionariuszu'}
`;

  const parseCidrs = (raw) =>
    String(raw || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const dashCidrs = parseCidrs(a.allowed_dashboard_cidrs);
  const agentCidrs = parseCidrs(a.allowed_agents_cidrs);
  const apiCidrs = parseCidrs(a.allowed_manager_api_cidrs);
  const syslogCidrs = parseCidrs(a.allowed_syslog_cidrs);
  const indexerAllowedCidrs = [...new Set([...dashCidrs, ...(a.expose_manager_api_externally ? apiCidrs : [])])];
  const agentBindIp = a.separate_agent_interface ? a.agent_listener_ip : a.host_mgmt_ip;

  let firewallScript = `#!/usr/bin/env bash
# Plik: system/firewall-rules.sh
# Konfiguracja zapory hostowej Ubuntu 26.04 LTS dla standalone serwera Wazuh 5.0
set -euo pipefail
`;

  if (a.host_firewall_engine === 'ufw') {
    const lines = [
      'ufw --force reset',
      'ufw default deny incoming',
      'ufw default allow outgoing',
      '# Ruch lokalny loopback (Manager <-> Indexer <-> Dashboard)',
      'ufw allow in on lo'
    ];
    for (const cidr of dashCidrs) {
      lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port ${Number(a.ssh_port_ubuntu) || 22} proto tcp comment "Admin SSH"`);
      lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port ${Number(a.dashboard_port) || 443} proto tcp comment "Wazuh Dashboard HTTPS"`);
    }
    for (const cidr of agentCidrs) {
      lines.push(`ufw allow from "${cidr}" to "${agentBindIp}" port ${Number(a.agent_https_port) || 1517} proto tcp comment "Wazuh 5.0 Agents HTTPS"`);
    }
    if (a.expose_manager_api_externally) {
      for (const cidr of apiCidrs) {
        lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port 55000 proto tcp comment "Wazuh Manager API"`);
      }
    }
    if (a.expose_indexer_api_externally) {
      for (const cidr of indexerAllowedCidrs) {
        lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port 9200 proto tcp comment "Wazuh Indexer REST API"`);
      }
    }
    if (a.enable_remote_syslog_collector) {
      const syslogPort = a.remote_syslog_protocol_port === 'tls_6514' ? 6514 : 514;
      for (const cidr of syslogCidrs) {
        lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port ${syslogPort} proto tcp comment "Remote Syslog TCP"`);
        if (a.remote_syslog_protocol_port === 'tcp_udp_514') {
          lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port 514 proto udp comment "Remote Syslog UDP"`);
        }
      }
    }
    lines.push('ufw --force enable');
    lines.push('ufw status verbose');
    firewallScript += lines.join('\n') + '\n';
  } else if (a.host_firewall_engine === 'nftables') {
    const dashSet = dashCidrs.join(', ') || '127.0.0.1/32';
    const agentSet = agentCidrs.join(', ') || '127.0.0.1/32';
    const syslogPort = a.remote_syslog_protocol_port === 'tls_6514' ? 6514 : 514;
    const extraNftRules = [];
    if (a.expose_manager_api_externally && apiCidrs.length) {
      extraNftRules.push(`    ip saddr { ${apiCidrs.join(', ')} } tcp dport 55000 accept`);
    }
    if (a.expose_indexer_api_externally && indexerAllowedCidrs.length) {
      extraNftRules.push(`    ip saddr { ${indexerAllowedCidrs.join(', ')} } tcp dport 9200 accept`);
    }
    if (a.enable_remote_syslog_collector && syslogCidrs.length) {
      extraNftRules.push(`    ip saddr { ${syslogCidrs.join(', ')} } tcp dport ${syslogPort} accept`);
      if (a.remote_syslog_protocol_port === 'tcp_udp_514') {
        extraNftRules.push(`    ip saddr { ${syslogCidrs.join(', ')} } udp dport 514 accept`);
      }
    }

    firewallScript += `cat > /etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet wazuh_filter {
  set admin_nets { type ipv4_addr; flags interval; elements = { ${dashSet} } }
  set agent_nets { type ipv4_addr; flags interval; elements = { ${agentSet} } }

  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp icmp type echo-request limit rate 5/second accept
    ip saddr @admin_nets tcp dport { ${Number(a.ssh_port_ubuntu) || 22}, ${Number(a.dashboard_port) || 443} } accept
    ip saddr @agent_nets tcp dport ${Number(a.agent_https_port) || 1517} accept
${extraNftRules.join('\n')}
  }
  chain forward { type filter hook forward priority 0; policy drop; }
  chain output { type filter hook output priority 0; policy accept; }
}
EOF
systemctl enable --now nftables
nft -f /etc/nftables.conf
`;
  } else {
    firewallScript += 'echo "[INFO] Konfiguracja lokalnego firewalla pominięta zgodnie z wyborem w kwestionariuszu."\n';
  }

  // Konfiguracja lokalnego pakietu wazuh-agent monitorującego sam serwer Wazuh 5.0
  const localAgentEndpoint = a.agent_https_prefix && a.agent_https_prefix !== '/wazuh-manager/'
    ? `${agentBindIp}:${Number(a.agent_https_port) || 1517}${a.agent_https_prefix}`
    : `${agentBindIp}:${Number(a.agent_https_port) || 1517}`;

  const allowlistEntries = parseCidrs(a.active_response_whitelist_ips || '127.0.0.1')
    .map((ip) => `    <allowlist>${xmlEscape(ip)}</allowlist>`)
    .join('\n');

  const localCmdBlock = a.linux_command_monitoring
    ? `
  <wodle name="command">
    <disabled>no</disabled>
    <tag>listening-ports-linux</tag>
    <command>ss -tulpn</command>
    <interval>10m</interval>
    <ignore_output>no</ignore_output>
    <run_on_start>yes</run_on_start>
    <timeout>30</timeout>
  </wodle>`
    : '';

  const cloudModulesXml = buildLocalAgentCloudModulesXml(a);

  const localAgentConf = `<!--
  Plik docelowy (1:1): /var/ossec/etc/ossec.conf (lokalny pakiet wazuh-agent na hoście Ubuntu 26.04)
  Uprawnienia docelowe: root:wazuh (0640)
  Monitoruje integralność samego serwera SIEM Wazuh 5.0, odbiera grupę centralną "wazuh-self"
  oraz opcjonalnie realizuje lokalne kolektory Syslog i chmury/SaaS.
-->
<ossec_config>
  <agent>
    <manager>
      <endpoint>${xmlEscape(localAgentEndpoint)}</endpoint>
    </manager>
    <ssl>
      <verification_mode>full</verification_mode>
      <ciphers>${resolveTls13Ciphers(a.tls13_ciphersuites)}</ciphers>
    </ssl>
    <notify_time>10</notify_time>
    <auto_restart>yes</auto_restart>
    <stats_report>
      <enabled>${yn(a.local_agent_stats_report)}</enabled>
      <interval>60s</interval>
    </stats_report>
    <config_report>
      <enabled>yes</enabled>
      <interval>3600s</interval>
    </config_report>
    <enrollment>
      <enabled>yes</enabled>
      <agent_name>${xmlEscape(a.host_fqdn)}-self</agent_name>
      <groups>wazuh-self</groups>
    </enrollment>
  </agent>

  <active-response>
    <disabled>${yn(!a.active_response_enabled)}</disabled>
    <ca_store>/var/ossec/etc/wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
${allowlistEntries}
  </active-response>${localCmdBlock}${cloudModulesXml}

  <logging>
    <log_format>plain</log_format>
  </logging>
</ossec_config>
`;

  const localAgentInternalOptions = `# Plik docelowy (1:1): /var/ossec/etc/local_internal_options.conf
# Opcje wewnętrzne lokalnego pakietu wazuh-agent na serwerze Ubuntu 26.04 LTS
wazuh_modules.unmask_credentials=0
rootcheck.max_pid=4194304
`;

  const isSyslogTls = a.remote_syslog_protocol_port === 'tls_6514';
  const syslogPort = isSyslogTls ? 6514 : 514;
  const rsyslogTlsGlobal = isSyslogTls
    ? `global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/wazuh-manager/certs/root-ca.pem"
  DefaultNetstreamDriverCertFile="/etc/wazuh-manager/certs/remoted.pem"
  DefaultNetstreamDriverKeyFile="/etc/wazuh-manager/certs/remoted-key.pem"
)

module(
  load="imtcp"
  MaxSessions="500"
  StreamDriver.Name="gtls"
  StreamDriver.Mode="1"
  StreamDriver.AuthMode="anon"
)`
    : 'module(load="imtcp" MaxSessions="500")';

  const rsyslogConf = `# Plik docelowy: /etc/rsyslog.d/40-wazuh-remote-collector.conf
# Izolowany odbiornik Syslog (${isSyslogTls ? 'TLS 6514/TCP' : a.remote_syslog_protocol_port}) dla urządzeń sieciowych przekazywany do lokalnego wazuh-agent

${rsyslogTlsGlobal}
${a.remote_syslog_protocol_port === 'tcp_udp_514' ? 'module(load="imudp")' : ''}

template(name="WazuhNetworkArchive" type="string" string="/var/log/wazuh-remote-syslog/%FROMHOST-IP%.log")

ruleset(name="wazuh_remote_in") {
  action(
    type="omfile"
    dynaFile="WazuhNetworkArchive"
    createDirs="on"
    dirOwner="root"
    dirGroup="wazuh"
    dirCreateMode="0750"
    fileOwner="root"
    fileGroup="wazuh"
    fileCreateMode="0640"
  )
  stop
}

input(type="imtcp" port="${syslogPort}" ruleset="wazuh_remote_in")
${a.remote_syslog_protocol_port === 'tcp_udp_514' ? 'input(type="imudp" port="514" ruleset="wazuh_remote_in")' : ''}
`;

  const backupCron = `# Plik docelowy: /etc/cron.d/wazuh5-config-backup
# Codzienny backup konfiguracji /etc/wazuh-* oraz kluczy Root CA z uprawnieniami 0600 root:root
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

15 2 * * * root install -d -m 0700 /var/backups/wazuh-etc && umask 077 && tar -czf /var/backups/wazuh-etc/wazuh5-etc-$(date +\\%F).tar.gz /etc/wazuh-manager /etc/wazuh-indexer /etc/wazuh-dashboard /var/wazuh-manager/api/configuration/api.yaml 2>/dev/null && find /var/backups/wazuh-etc -name 'wazuh5-etc-*.tar.gz' -mtime +14 -delete
`;

  return {
    sysctlConf,
    firewallScript,
    localAgentConf,
    localAgentInternalOptions,
    rsyslogConf,
    backupCron
  };
}

function buildCoreConfigFiles(answers) {
  const files = {};
  files['manager/wazuh-manager.conf'] = generateWazuhManagerConf(answers);
  files['manager/api.yaml'] = generateManagerApiYaml(answers);
  files['manager/wazuh-manager-internal-options.conf'] = generateManagerInternalOptions(answers);
  files['indexer/opensearch.yml'] = generateOpenSearchYml(answers);
  files['indexer/jvm.options'] = generateJvmOptions(answers);

  const proxyJvm = generateIndexerProxyJvmOptions(answers);
  if (proxyJvm) {
    files['indexer/jvm.options.d/proxy.options'] = proxyJvm;
  }

  files['indexer/wazuh-indexer-security/config.yml'] = generateIndexerSecurityConfigYml(answers);
  files['dashboard/opensearch_dashboards.yml'] = generateDashboardYml(answers);

  const sys = generateSystemFiles(answers);
  files['system/99-wazuh-hardening.sysctl.conf'] = sys.sysctlConf;
  files['system/firewall-rules.sh'] = sys.firewallScript;
  if (answers.install_self_monitoring_agent) {
    files['system/local-agent-ossec.conf'] = sys.localAgentConf;
    files['system/local-agent-internal-options.conf'] = sys.localAgentInternalOptions;
  }
  if (answers.enable_remote_syslog_collector) {
    files['system/rsyslog-wazuh-remote.conf'] = sys.rsyslogConf;
  }
  if (answers.enable_daily_etc_config_backup_cron) {
    files['system/wazuh-backup.cron'] = sys.backupCron;
  }

  return files;
}

module.exports = { buildCoreConfigFiles };
