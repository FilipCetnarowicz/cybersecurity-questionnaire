'use strict';

/**
 * Moduł 01: Główne pliki konfiguracyjne 1:1 dla demonów Wazuh 5.0 oraz hardeningu Ubuntu 26.04 LTS.
 * Wszystkie sekcje i parametry są ściśle zgodne ze schematem walidacji Wazuh 5.0.0.
 */

const { computeJvmHeapGb } = require('../validators');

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

  let legacyBlock = `    <legacy>
      <enabled>no</enabled>
    </legacy>`;
  if (a.enable_legacy_4x_listener) {
    legacyBlock = `    <legacy>
      <enabled>yes</enabled>
      <ca_delivery>${a.pki_strategy === 'local_ca' ? 'yes' : 'no'}</ca_delivery>
      <port>${Number(a.legacy_listener_port) || 1514}</port>
      <protocol>tcp</protocol>
      <ipv6>no</ipv6>
      <local_ip>${xmlEscape(agentBindIp)}</local_ip>
      <queue_size>${xmlEscape(a.legacy_queue_size || '131072')}</queue_size>
      <rids_closing_time>300s</rids_closing_time>
      <connection_overtake_time>60</connection_overtake_time>
    </legacy>`;
  }

  const forceEnabled = a.auth_force_disconnected_time !== 'disabled';
  const forceDiscTime = forceEnabled ? a.auth_force_disconnected_time : '1h';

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
${legacyBlock}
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
    <use_password>yes</use_password>
    <remote_enrollment>yes</remote_enrollment>
    <legacy_enrollment>${yn(a.enable_legacy_4x_listener)}</legacy_enrollment>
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

function generateLocalInternalOptions(a) {
  return `# Plik docelowy (1:1): /etc/wazuh-manager/local_internal_options.conf
# Opcje wewnętrzne demonów Wazuh 5.0 (nigdy nie nadpisywane podczas aktualizacji pakietu)

# Maskowanie poświadczeń w raportach konfiguracji agentów (1 = ujawniaj jawnie, 0 = maskuj *****)
wazuh_modules.unmask_credentials=0

# Rozszerzony zakres PID dla Linux rootcheck (obsługa nowoczesnych jąder Ubuntu 26.04 do 4194304)
rootcheck.max_pid=4194304

# Rozmiar bufora gniazd wewnętrznych analizy i wdb
wazuh_db.SyncMaxTimePart=10
remoted.receive_chunk=16384
`;
}

function generateOpenSearchYml(a) {
  const networkHost = a.expose_indexer_api_externally ? a.host_mgmt_ip : '127.0.0.1';
  const proxyComment = a.outbound_proxy_url
    ? `# Wychodzące proxy dla modułu Content Manager (CTI/CVE) skonfigurowane w override systemd wazuh-indexer: ${a.outbound_proxy_url}`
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
# Silnik: Wazuh Indexer 5.0 (OpenSearch 3.6+) na Ubuntu 26.04 LTS
${proxyComment}

network.host: "${networkHost}"
node.name: "indexer-01"
cluster.name: "${a.indexer_cluster_name || 'wazuh-pentest-indexer'}"
cluster.initial_cluster_manager_nodes:
  - "indexer-01"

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

plugins.security.authcz.admin_dn:
  - "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.nodes_dn:
  - "CN=indexer-01,OU=Wazuh,O=Wazuh,L=California,C=US"
  - "CN=indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
  - "CN=node-1,OU=Wazuh,O=Wazuh,L=California,C=US"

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

function generateOpenSearchSecurityFiles(a) {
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

  const configYml = `# Plik docelowy: /etc/wazuh-indexer/opensearch-security/config.yml
# Aplikowany za pomocą securityadmin.sh po uzupełnieniu sekretów zgodnie z docs/SECRETS.md
---
_meta:
  type: "config"
  config_version: 2

config:
  dynamic:
    http:
      anonymous_auth_enabled: false
    authc:
      basic_internal_auth_domain:
        description: "Wbudowana baza użytkowników OpenSearch Security"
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

  const rolesYml = `# Plik docelowy: /etc/wazuh-indexer/opensearch-security/roles.yml
---
_meta:
  type: "roles"
  config_version: 2

soc_tier2_analyst:
  reserved: false
  cluster_permissions:
    - "cluster_composite_ops_ro"
    - "cluster:admin/opendistro/alerting/alerts/get"
    - "cluster:admin/opendistro/alerting/alerts/ack"
  index_permissions:
    - index_patterns:
        - "wazuh-findings-v5-*"
        - ".ds-wazuh-findings-v5-*"
        - "wazuh-events-v5-*"
        - ".ds-wazuh-events-v5-*"
        - "wazuh-states-*"
      allowed_actions:
        - "read"
        - "search"
        - "get"

pentest_purple_auditor:
  reserved: false
  cluster_permissions:
    - "cluster_composite_ops_ro"
  index_permissions:
    - index_patterns:
        - "wazuh-findings-v5-*"
        - ".ds-wazuh-findings-v5-*"
        - "wazuh-states-vulnerabilities*"
        - "wazuh-states-sca*"
      allowed_actions:
        - "read"
        - "search"
`;

  const adminBackend = a.auth_identity_provider !== 'internal_only' && a.sso_admin_backend_role
    ? `\n    - "${a.sso_admin_backend_role}"`
    : '';
  const analystBackend = a.auth_identity_provider !== 'internal_only' && a.sso_analyst_backend_role
    ? `\n    - "${a.sso_analyst_backend_role}"`
    : '';

  const rolesMappingYml = `# Plik docelowy: /etc/wazuh-indexer/opensearch-security/roles_mapping.yml
---
_meta:
  type: "rolesmapping"
  config_version: 2

all_access:
  reserved: false
  backend_roles:
    - "admin"${adminBackend}

soc_tier2_analyst:
  reserved: false
  backend_roles:
    - "soc_analyst"${analystBackend}

pentest_purple_auditor:
  reserved: false
  users:
    - "${a.create_pentest_auditor_role ? 'pentest_auditor' : ''}"
  backend_roles:
    - "pentest_auditor"
`;

  const internalUsersYml = `# Plik docelowy: /etc/wazuh-indexer/opensearch-security/internal_users.yml
# UWAGA BEZPIECZEŃSTWA: Żadne jawne hasła ani prawdziwe hashe nie są przechowywane w repozytorium Git.
# Skrypt hash.sh w procedurze docs/SECRETS.md generuje docelowe hashe bcrypt bezpośrednio na hoście Ubuntu.
---
_meta:
  type: "internalusers"
  config_version: 2

pentest_auditor:
  hash: "__REPLACE_WITH_BCRYPT_HASH_VIA_SECRETS_MD__"
  reserved: false
  backend_roles:
    - "pentest_auditor"
  description: "Konto tylko-do-odczytu dla zespołu Purple Team / porównania wyników pentestu"
`;

  return { configYml, rolesYml, rolesMappingYml, internalUsersYml };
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
opensearch_security.session.ttl: ${sessionMs * 4}
opensearch_security.session.keepalive: true
${ssoBlock}
${a.dashboard_disable_telemetry_banners ? 'telemetry.enabled: false\ntelemetry.optIn: false' : ''}

# Natywne połączenie Wazuh 5.0 Dashboard -> Wazuh Manager API (zastępuje dawny wazuh.yml)
wazuh_core.hosts:
  default:
    url: https://localhost
    port: 55000
    username: wazuh-internal-client
    run_as: ${a.auth_identity_provider !== 'internal_only'}
    ca: '/etc/wazuh-dashboard/certs/manager-ca.pem'
`;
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
      if (a.enable_legacy_4x_listener) {
        lines.push(`ufw allow from "${cidr}" to "${agentBindIp}" port ${Number(a.legacy_listener_port) || 1514} proto tcp comment "Legacy 4.x Agents"`);
        lines.push(`ufw allow from "${cidr}" to "${agentBindIp}" port 1515 proto tcp comment "Legacy 4.x Enrollment"`);
      }
    }
    if (a.expose_manager_api_externally) {
      for (const cidr of apiCidrs) {
        lines.push(`ufw allow from "${cidr}" to "${a.host_mgmt_ip}" port 55000 proto tcp comment "Wazuh Manager API"`);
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
${a.expose_manager_api_externally && apiCidrs.length ? `    ip saddr { ${apiCidrs.join(', ')} } tcp dport 55000 accept` : ''}
${a.enable_remote_syslog_collector && syslogCidrs.length ? `    ip saddr { ${syslogCidrs.join(', ')} } tcp dport ${a.remote_syslog_protocol_port === 'tls_6514' ? 6514 : 514} accept` : ''}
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

  // Konfiguracja lokalnego agenta na samym serwerze Wazuh (zastępuje dawny agent 000)
  const localAgentEndpoint = a.agent_https_prefix && a.agent_https_prefix !== '/wazuh-manager/'
    ? `${agentBindIp}:${Number(a.agent_https_port) || 1517}${a.agent_https_prefix}`
    : `${agentBindIp}:${Number(a.agent_https_port) || 1517}`;

  const localAgentConf = `<!--
  Plik docelowy (1:1): /var/ossec/etc/ossec.conf (lokalny pakiet wazuh-agent na hoście Ubuntu 26.04)
  W Wazuh 5.0 serwer nie posiada już wbudowanego agenta 000 — ten agent monitoruje sam serwer SIEM
  i odbiera grupę centralną "wazuh-self".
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

  <logging>
    <log_format>plain</log_format>
  </logging>
</ossec_config>
`;

  const syslogPort = a.remote_syslog_protocol_port === 'tls_6514' ? 6514 : 514;
  const rsyslogConf = `# Plik docelowy: /etc/rsyslog.d/40-wazuh-remote-collector.conf
# Izolowany odbiornik Syslog dla urządzeń sieciowych/firewalli przekazywany do lokalnego wazuh-agent

$CreateDirs on
$DirCreateMode 0750
$FileCreateMode 0640
$FileGroup wazuh

module(load="imtcp" MaxSessions="500")
${a.remote_syslog_protocol_port === 'tcp_udp_514' ? 'module(load="imudp")' : ''}

template(name="WazuhNetworkArchive" type="string" string="/var/log/wazuh-remote-syslog/%FROMHOST-IP%.log")

ruleset(name="wazuh_remote_in") {
  action(type="omfile" dynaFile="WazuhNetworkArchive" dirCreateMode="0750" fileCreateMode="0640")
  stop
}

input(type="imtcp" port="${syslogPort}" ruleset="wazuh_remote_in")
${a.remote_syslog_protocol_port === 'tcp_udp_514' ? `input(type="imudp" port="514" ruleset="wazuh_remote_in")` : ''}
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
    rsyslogConf,
    backupCron
  };
}

function buildCoreConfigFiles(answers) {
  const files = {};
  files['manager/wazuh-manager.conf'] = generateWazuhManagerConf(answers);
  files['manager/api.yaml'] = generateManagerApiYaml(answers);
  files['manager/local_internal_options.conf'] = generateLocalInternalOptions(answers);
  files['indexer/opensearch.yml'] = generateOpenSearchYml(answers);
  files['indexer/jvm.options'] = generateJvmOptions(answers);

  const sec = generateOpenSearchSecurityFiles(answers);
  files['indexer/opensearch-security/config.yml'] = sec.configYml;
  files['indexer/opensearch-security/roles.yml'] = sec.rolesYml;
  files['indexer/opensearch-security/roles_mapping.yml'] = sec.rolesMappingYml;
  files['indexer/opensearch-security/internal_users.yml'] = sec.internalUsersYml;

  files['dashboard/opensearch_dashboards.yml'] = generateDashboardYml(answers);

  const sys = generateSystemFiles(answers);
  files['system/99-wazuh-hardening.sysctl.conf'] = sys.sysctlConf;
  files['system/firewall-rules.sh'] = sys.firewallScript;
  if (answers.install_self_monitoring_agent) {
    files['system/local-agent-ossec.conf'] = sys.localAgentConf;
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
