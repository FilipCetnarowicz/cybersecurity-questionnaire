'use strict';

/**
 * Moduł 05: Idempotentne skrypty etapowe Bash (01..99 + deploy.sh) dla Ubuntu 26.04 LTS
 * oraz dokumentacja Markdown (README.md, docs/SECRETS.md, docs/AGENTS-ENROLLMENT.md, docs/MANUAL-UI.md).
 * Wszystkie generowane skrypty Bash są zgodne z rygorystycznymi regułami ShellCheck.
 */

const { computeCapacitySummary, computeJvmHeapGb } = require('../validators');

function xmlEscape(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildCertSansString(a) {
  const entries = new Set();
  entries.add(`DNS:${a.host_fqdn}`);
  entries.add(`IP:${a.host_mgmt_ip}`);
  if (a.separate_agent_interface && a.agent_listener_ip) {
    entries.add(`IP:${a.agent_listener_ip}`);
  }
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const extras = String(a.external_nat_or_lb_san || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const item of extras) {
    if (item.startsWith('IP:') || item.startsWith('DNS:')) {
      entries.add(item);
    } else if (ipv4Regex.test(item)) {
      entries.add(`IP:${item}`);
    } else {
      entries.add(`DNS:${item}`);
    }
  }
  return Array.from(entries).join(',');
}

function buildBashScripts(a) {
  const files = {};
  const certSans = buildCertSansString(a);
  const indexerHost = a.expose_indexer_api_externally ? a.host_mgmt_ip : '127.0.0.1';
  const agentConnectHost = a.host_fqdn;
  const agentPort = Number(a.agent_https_port) || 1517;
  const ntpList = String(a.ntp_servers || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const pkiAlgo = a.local_ca_key_algo || 'rsa_4096';
  const pkiDays = Number(a.local_cert_validity_days) || 365;
  const opensslKeyGenCmd =
    pkiAlgo === 'ecdsa_p384'
      ? 'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384'
      : 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096';

  files['scripts/lib/common.sh'] = `#!/usr/bin/env bash
# Biblioteka pomocnicza dla idempotentnych skryptów wdrożeniowych Wazuh 5.0 (Ubuntu 26.04 LTS)
set -euo pipefail

CONFIG_ROOT="$(cd "$(dirname "\${BASH_SOURCE[0]}")/../.." && pwd)"
BACKUP_BASE="/var/backups/wazuh-deploy"
TIMESTAMP="\${WAZUH_DEPLOY_TS:-$(date +%Y%m%d-%H%M%S)}"
BACKUP_DIR="\${BACKUP_BASE}/\${TIMESTAMP}"
DRY_RUN="\${WAZUH_DRY_RUN:-0}"
export CONFIG_ROOT BACKUP_DIR DRY_RUN

log_info()  { printf '\\033[1;34m[INFO]\\033[0m  %s\\n' "$*"; }
log_ok()    { printf '\\033[1;32m[OK]\\033[0m    %s\\n' "$*"; }
log_warn()  { printf '\\033[1;33m[WARN]\\033[0m  %s\\n' "$*" >&2; }
log_error() { printf '\\033[1;31m[ERROR]\\033[0m %s\\n' "$*" >&2; }

require_root() {
  if [[ "\${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  if [[ "\${EUID}" -ne 0 ]]; then
    log_error "Uruchom skrypt z uprawnieniami root (np. sudo ./deploy.sh --install)."
    exit 1
  fi
}

backup_file_if_exists() {
  local target="$1"
  if [[ "\${DRY_RUN}" == "1" ]]; then
    log_info "[DRY-RUN] Backup (jeśli istnieje): \${target}"
    return 0
  fi
  if [[ -f "\${target}" ]]; then
    install -d -m 0700 "\${BACKUP_DIR}"
    local rel="\${target#/}"
    local dest_dir
    dest_dir="\${BACKUP_DIR}/$(dirname "\${rel}")"
    install -d -m 0700 "\${dest_dir}"
    cp -a "\${target}" "\${dest_dir}/"
    log_info "Zarchiwizowano \${target} -> \${dest_dir}/"
  fi
}

install_config_file() {
  local src="$1"
  local dst="$2"
  local owner="$3"
  local mode="$4"

  if [[ ! -f "\${src}" ]]; then
    log_error "Brak pliku źródłowego: \${src}"
    exit 1
  fi
  if [[ "\${DRY_RUN}" == "1" ]]; then
    log_info "[DRY-RUN] Instalacja \${src} -> \${dst} (\${owner} \${mode})"
    return 0
  fi
  backup_file_if_exists "\${dst}"
  install -d -m 0750 "$(dirname "\${dst}")"
  install -m "\${mode}" "\${src}" "\${dst}"
  chown "\${owner}" "\${dst}"
  log_ok "Wgrano \${dst} (\${owner}, \${mode})"
}
`;

  files['scripts/01-system-prep.sh'] = `#!/usr/bin/env bash
# Etap 01: Przygotowanie i hardening systemu Ubuntu 26.04 LTS pod Wazuh 5.0 Standalone
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 01: Przygotowanie systemu Ubuntu 26.04 LTS ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Weryfikacja Ubuntu 26.04, /etc/hosts, sysctl, chrony NTP, auditd oraz firewalla."
  exit 0
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "\${ID:-}" != "ubuntu" ]]; then
    log_warn "Wykryto system inny niż Ubuntu (\${ID:-unknown}). Skrypty zoptymalizowano dla Ubuntu 26.04 LTS."
  fi
fi

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \\
  curl gnupg apt-transport-https openssl passwd iproute2 jq tar chrony ca-certificates libxml2-utils \\
  ${a.harden_ubuntu_sshd_and_auditd ? 'auditd audispd-plugins' : ''} \\
  ${a.enable_remote_syslog_collector ? 'rsyslog rsyslog-gnutls' : ''} \\
  ${a.host_firewall_engine === 'ufw' ? 'ufw' : a.host_firewall_engine === 'nftables' ? 'nftables' : ''}

# Zapewnienie lokalnej rozwiązywalności FQDN dla weryfikacji SAN TLS 1.3 lokalnego agenta
if ! getent hosts "${a.host_fqdn}" >/dev/null 2>&1; then
  printf '%s\\t%s\\n' "${a.host_mgmt_ip}" "${a.host_fqdn}" >> /etc/hosts
  log_info "Dodano wpis ${a.host_mgmt_ip} ${a.host_fqdn} do /etc/hosts."
fi

timedatectl set-timezone "${a.host_timezone || 'Europe/Warsaw'}" || true

# Konfiguracja serwerów NTP w chrony
if [[ -d /etc/chrony/conf.d ]]; then
  cat > /etc/chrony/conf.d/50-wazuh-ntp.conf <<'EOF'
${ntpList.map((srv) => `server ${srv} iburst`).join('\n')}
EOF
  systemctl restart chrony || true
fi

# Wgranie parametrów jądra sysctl (vm.max_map_count=262144 + hardening)
install_config_file "\${CONFIG_ROOT}/system/99-wazuh-hardening.sysctl.conf" "/etc/sysctl.d/99-wazuh-hardening.conf" "root:root" "0644"
sysctl --system >/dev/null

# Katalog dla snapshotów OpenSearch
${a.enable_local_index_snapshots ? 'install -d -m 0750 /var/backups/wazuh-snapshots' : '# Snapshoty lokalne wyłączone'}

# Katalog dla zdalnego kolektora rsyslog
${a.enable_remote_syslog_collector ? `install -d -m 0750 /var/log/wazuh-remote-syslog
install_config_file "\${CONFIG_ROOT}/system/rsyslog-wazuh-remote.conf" "/etc/rsyslog.d/40-wazuh-remote-collector.conf" "root:root" "0644"` : '# Zdalny rsyslog wyłączony'}

# Reguły auditd śledzące zmiany w katalogach Wazuh oraz hardening SSHD
${a.harden_ubuntu_sshd_and_auditd ? `if [[ -d /etc/audit/rules.d ]]; then
  cat > /etc/audit/rules.d/60-wazuh-siem.rules <<'EOF'
-w /etc/wazuh-manager/ -p wa -k wazuh_manager_conf
-w /etc/wazuh-indexer/ -p wa -k wazuh_indexer_conf
-w /etc/wazuh-dashboard/ -p wa -k wazuh_dashboard_conf
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes
EOF
  augenrules --load || systemctl restart auditd || true
fi
if [[ -d /etc/ssh/sshd_config.d ]]; then
  cat > /etc/ssh/sshd_config.d/60-wazuh-host-hardening.conf <<'EOF'
PermitRootLogin no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  sshd -t && systemctl reload ssh || true
fi` : '# Hardening auditd/SSHD pominięty'}

# Harmonogram codziennego backupu /etc/wazuh-*
${a.enable_daily_etc_config_backup_cron ? 'install_config_file "${CONFIG_ROOT}/system/wazuh-backup.cron" "/etc/cron.d/wazuh5-config-backup" "root:root" "0600"' : '# Cron backup wyłączony'}

# Aplikacja reguł zapory hostowej
bash "\${CONFIG_ROOT}/system/firewall-rules.sh"
log_ok "Etap 01 zakończony pomyślnie."
`;

  files['scripts/02-install-packages.sh'] = `#!/usr/bin/env bash
# Etap 02: Instalacja natywnych pakietów APT Wazuh 5.0 (Indexer -> Manager -> Dashboard -> lokalny Agent)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 02: Instalacja pakietów Wazuh 5.0 z oficjalnego repozytorium APT ==="

SECRETS_ENV="/root/wazuh-secrets/credentials.env"

if [[ "\${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Sprawdzenie \${SECRETS_ENV} oraz instalacja wazuh-indexer, wazuh-manager, wazuh-dashboard."
  exit 0
fi

# Jeśli pakiety nie są jeszcze zainstalowane, wymagamy pliku credentials.env przygotowanego wg docs/SECRETS.md
if ! dpkg -s wazuh-indexer >/dev/null 2>&1 || ! dpkg -s wazuh-manager >/dev/null 2>&1 || ! dpkg -s wazuh-dashboard >/dev/null 2>&1; then
  if [[ ! -f "\${SECRETS_ENV}" ]]; then
    log_error "Brak pliku \${SECRETS_ENV}! Przed pierwszą instalacją wygeneruj 5 haseł wg instrukcji docs/SECRETS.md."
    exit 1
  fi
  if [[ "$(stat -c '%a' "\${SECRETS_ENV}")" != "600" ]]; then
    chmod 0600 "\${SECRETS_ENV}"
  fi
fi

# Dodanie klucza GPG oraz repozytorium Wazuh 5.x Production
if [[ ! -f /usr/share/keyrings/wazuh.gpg ]]; then
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 0644 /usr/share/keyrings/wazuh.gpg
fi

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq

# 1. Przygotowanie local.env i instalacja wazuh-indexer
if ! dpkg -s wazuh-indexer >/dev/null 2>&1; then
  install -d -m 0750 /etc/wazuh-indexer
  install -m 0600 /dev/null /etc/wazuh-indexer/local.env
  grep '^WAZUH_INDEXER_' "\${SECRETS_ENV}" > /etc/wazuh-indexer/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-indexer
fi
${a.enable_local_index_snapshots ? 'chown wazuh-indexer:wazuh-indexer /var/backups/wazuh-snapshots' : ''}

# 2. Przygotowanie local.env (poświadczenia + SAN certyfikatów) i instalacja wazuh-manager
if ! dpkg -s wazuh-manager >/dev/null 2>&1; then
  install -d -m 0750 /etc/wazuh-manager
  install -m 0600 /dev/null /etc/wazuh-manager/local.env
  grep -E '^(WAZUH_INDEXER_MANAGER_PASSWORD|WAZUH_MANAGER_API_PASSWORD|WAZUH_MANAGER_WUI_PASSWORD)=' "\${SECRETS_ENV}" > /etc/wazuh-manager/local.env
  echo "WAZUH_MANAGER_REMOTED_CERT_SANS=${certSans}" >> /etc/wazuh-manager/local.env
  echo "WAZUH_MANAGER_APID_CERT_SANS=${certSans}" >> /etc/wazuh-manager/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-manager
fi

# 3. Przygotowanie local.env (poświadczenia + SAN certyfikatu) i instalacja wazuh-dashboard
if ! dpkg -s wazuh-dashboard >/dev/null 2>&1; then
  install -d -m 0750 /etc/wazuh-dashboard
  install -m 0600 /dev/null /etc/wazuh-dashboard/local.env
  grep -E '^(WAZUH_INDEXER_KIBANASERVER_PASSWORD|WAZUH_MANAGER_WUI_PASSWORD)=' "\${SECRETS_ENV}" > /etc/wazuh-dashboard/local.env
  echo "WAZUH_DASHBOARD_CERT_SANS=${certSans}" >> /etc/wazuh-dashboard/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-dashboard
fi

# 4. Opcjonalny lokalny wazuh-agent do samo-monitoringu hosta serwera SIEM Wazuh 5.0
${a.install_self_monitoring_agent ? `if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
fi
${a.enable_remote_syslog_collector ? 'chown root:wazuh /var/log/wazuh-remote-syslog && systemctl restart rsyslog || true' : ''}` : '# Lokalny wazuh-agent pominięty'}

# Opcjonalne zamrożenie repozytorium APT po instalacji na czas pentestu
${a.disable_apt_repo_after_install ? `sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
log_info "Repozytorium APT Wazuh zostało zakomentowane (#deb) w celu ochrony przed niekontrolowanym upgrade."` : '# Repozytorium APT pozostawione aktywne'}

log_ok "Etap 02 zakończony pomyślnie."
`;

  files['scripts/03-setup-pki.sh'] = `#!/usr/bin/env bash
# Etap 03: Konfiguracja, rotacja i weryfikacja PKI / X.509 SAN dla Wazuh 5.0
# Strategia: ${a.pki_strategy} (algorytm: ${pkiAlgo}, ważność: ${pkiDays} dni)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 03: Konfiguracja i weryfikacja PKI / TLS SAN ==="

PKI_ALGO="${pkiAlgo}"
PKI_VALIDITY_DAYS="${pkiDays}"
FULL_SANS="${certSans},DNS:localhost,IP:127.0.0.1"

if [[ "\${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Weryfikacja strategii PKI (${a.pki_strategy}, \${PKI_ALGO}, \${PKI_VALIDITY_DAYS}d) oraz SAN (\${FULL_SANS})."
  exit 0
fi

for comp_dir in /etc/wazuh-manager /etc/wazuh-dashboard; do
  install -d -m 0750 "\${comp_dir}"
  touch "\${comp_dir}/local.env"
  chmod 0600 "\${comp_dir}/local.env"
  chown root:root "\${comp_dir}/local.env"
done

sed -i '/^WAZUH_MANAGER_REMOTED_CERT_SANS=/d; /^WAZUH_MANAGER_APID_CERT_SANS=/d' /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_REMOTED_CERT_SANS=${certSans}" >> /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_APID_CERT_SANS=${certSans}" >> /etc/wazuh-manager/local.env

sed -i '/^WAZUH_DASHBOARD_CERT_SANS=/d' /etc/wazuh-dashboard/local.env
echo "WAZUH_DASHBOARD_CERT_SANS=${certSans}" >> /etc/wazuh-dashboard/local.env

${a.pki_strategy === 'local_ca' ? `generate_custom_local_pki() {
  local ca_dir="/root/wazuh-secrets/local-pki"
  install -d -m 0700 "\${ca_dir}"

  if [[ ! -f "\${ca_dir}/root-ca.key" || ! -f "\${ca_dir}/root-ca.pem" ]]; then
    log_info "Generowanie dedykowanego lokalnego Root CA (\${PKI_ALGO}, SHA-384)..."
    ${opensslKeyGenCmd} -out "\${ca_dir}/root-ca.key"
    chmod 0600 "\${ca_dir}/root-ca.key"
    openssl req -x509 -new -key "\${ca_dir}/root-ca.key" -sha384 -days 3650 \\
      -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=Wazuh-Local-Root-CA" \\
      -out "\${ca_dir}/root-ca.pem"
  fi

  issue_leaf_cert() {
    local cn="$1"
    local key_out="$2"
    local cert_out="$3"
    local is_client_only="$4"
    local tmp_csr tmp_ext
    tmp_csr="$(mktemp)"
    tmp_ext="$(mktemp)"

    ${opensslKeyGenCmd} -out "\${key_out}"
    openssl req -new -key "\${key_out}" -sha384 \\
      -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=\${cn}" \\
      -out "\${tmp_csr}"

    if [[ "\${is_client_only}" == "1" ]]; then
      cat > "\${tmp_ext}" <<EOF_EXT
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF_EXT
    else
      cat > "\${tmp_ext}" <<EOF_EXT
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = \${FULL_SANS}
EOF_EXT
    fi

    openssl x509 -req -in "\${tmp_csr}" \\
      -CA "\${ca_dir}/root-ca.pem" -CAkey "\${ca_dir}/root-ca.key" -CAcreateserial \\
      -out "\${cert_out}" -days "\${PKI_VALIDITY_DAYS}" -sha384 -extfile "\${tmp_ext}" >/dev/null 2>&1
    rm -f "\${tmp_csr}" "\${tmp_ext}"
  }

  systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer 2>/dev/null || true

  install -d -m 0750 /etc/wazuh-indexer/certs /etc/wazuh-manager/certs /etc/wazuh-manager/ca /etc/wazuh-dashboard/certs
  issue_leaf_cert "node-1" "/etc/wazuh-indexer/certs/indexer-key.pem" "/etc/wazuh-indexer/certs/indexer.pem" "0"
  issue_leaf_cert "admin" "/etc/wazuh-indexer/certs/admin-key.pem" "/etc/wazuh-indexer/certs/admin.pem" "1"
  issue_leaf_cert "${a.host_fqdn}" "/etc/wazuh-manager/certs/remoted-key.pem" "/etc/wazuh-manager/certs/remoted.pem" "0"
  issue_leaf_cert "${a.host_fqdn}" "/etc/wazuh-manager/certs/apid-key.pem" "/etc/wazuh-manager/certs/apid.pem" "0"
  issue_leaf_cert "${a.host_fqdn}" "/etc/wazuh-dashboard/certs/dashboard-key.pem" "/etc/wazuh-dashboard/certs/dashboard.pem" "0"

  install -m 0640 -o root -g wazuh-indexer "\${ca_dir}/root-ca.pem" /etc/wazuh-indexer/certs/root-ca.pem
  install -m 0600 -o root -g root "\${ca_dir}/root-ca.key" /etc/wazuh-manager/ca/root-ca.key
  install -m 0640 -o root -g wazuh-manager "\${ca_dir}/root-ca.pem" /etc/wazuh-manager/ca/root-ca.pem
  install -m 0640 -o root -g wazuh-manager "\${ca_dir}/root-ca.pem" /etc/wazuh-manager/certs/root-ca.pem
  install -m 0640 -o root -g wazuh-manager "\${ca_dir}/root-ca.pem" /etc/wazuh-manager/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard "\${ca_dir}/root-ca.pem" /etc/wazuh-dashboard/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard "\${ca_dir}/root-ca.pem" /etc/wazuh-dashboard/certs/manager-ca.pem

  install -d -m 0750 /etc/wazuh-indexer/export /etc/wazuh-manager/export
  install -m 0644 "\${ca_dir}/root-ca.pem" /etc/wazuh-indexer/export/ca.pem
  install -m 0644 "\${ca_dir}/root-ca.pem" /etc/wazuh-manager/export/ca.pem

  chown root:wazuh-indexer /etc/wazuh-indexer/certs/indexer*.pem
  chmod 0640 /etc/wazuh-indexer/certs/indexer*.pem
  chown root:root /etc/wazuh-indexer/certs/admin*.pem
  chmod 0600 /etc/wazuh-indexer/certs/admin*.pem
  chown root:wazuh-manager /etc/wazuh-manager/certs/*.pem
  chmod 0640 /etc/wazuh-manager/certs/*.pem
  chown root:wazuh-dashboard /etc/wazuh-dashboard/certs/*.pem
  chmod 0640 /etc/wazuh-dashboard/certs/*.pem
  log_ok "Wygenerowano komplet certyfikatów lokalnego CA (\${PKI_ALGO}, ważność \${PKI_VALIDITY_DAYS} dni, SAN: \${FULL_SANS})."
}

NEED_PKI_REGEN="\${WAZUH_FORCE_CUSTOM_PKI:-0}"
if [[ ! -f /etc/wazuh-manager/certs/remoted.pem ]]; then
  NEED_PKI_REGEN=1
elif ! openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName | grep -Fq "${a.host_fqdn}"; then
  NEED_PKI_REGEN=1
elif [[ "\${PKI_ALGO}" == "ecdsa_p384" ]] && ! openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -text | grep -Fq "ASN1 OID: secp384r1"; then
  NEED_PKI_REGEN=1
fi

if [[ "\${NEED_PKI_REGEN}" == "1" ]]; then
  generate_custom_local_pki
fi` : `log_info "Wybrano strategię corporate_ca — weryfikacja certyfikatów firmowego CA wgranych wg docs/SECRETS.md."`}

# Weryfikacja spójności uprawnień i łańcucha certyfikatów X.509
if [[ -x /usr/share/wazuh-indexer/bin/resolve-credentials.sh ]]; then
  /usr/share/wazuh-indexer/bin/resolve-credentials.sh --check || log_warn "resolve-credentials.sh zgłosił uwagę dotyczącą niestandardowego PKI."
fi
if [[ -x /var/wazuh-manager/bin/wazuh-manager-resolve-credentials ]]; then
  /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check || log_warn "wazuh-manager-resolve-credentials zgłosił uwagę dotyczącą niestandardowego PKI."
fi
openssl verify -CAfile /etc/wazuh-manager/certs/root-ca.pem /etc/wazuh-manager/certs/remoted.pem

# Publikacja generacji bundla CA dla agentów Wazuh 5.0 (GET /cacerts)
/var/wazuh-manager/bin/wazuh-manager-certs stamp || true

# Synchronizacja certyfikatów CA pomiędzy komponentami na hoście All-in-One
if [[ -f /etc/wazuh-manager/certs/root-ca.pem ]]; then
  install -d -m 0750 /etc/wazuh-dashboard/certs
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-manager/certs/root-ca.pem /etc/wazuh-dashboard/certs/manager-ca.pem
fi
if [[ -f /etc/wazuh-indexer/certs/root-ca.pem ]]; then
  install -m 0640 -o root -g wazuh-manager /etc/wazuh-indexer/certs/root-ca.pem /etc/wazuh-manager/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-indexer/certs/root-ca.pem /etc/wazuh-dashboard/certs/indexer-ca.pem
fi

log_ok "Etap 03 zakończony pomyślnie."
`;

  files['scripts/04-configure-indexer.sh'] = `#!/usr/bin/env bash
# Etap 04: Wdrożenie konfiguracji Wazuh Indexera 5.0 (OpenSearch 3.x) i inicjalizacja bezpieczeństwa
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 04: Konfiguracja Wazuh Indexer 5.0 (OpenSearch 3.x) ==="

install_config_file "\${CONFIG_ROOT}/indexer/opensearch.yml" "/etc/wazuh-indexer/opensearch.yml" "root:wazuh-indexer" "0660"
install_config_file "\${CONFIG_ROOT}/indexer/jvm.options" "/etc/wazuh-indexer/jvm.options" "root:wazuh-indexer" "0660"
install_config_file "\${CONFIG_ROOT}/indexer/wazuh-indexer-security/config.yml" "/etc/wazuh-indexer/wazuh-indexer-security/config.yml" "root:wazuh-indexer" "0640"

${a.outbound_proxy_url ? `install_config_file "\${CONFIG_ROOT}/indexer/jvm.options.d/proxy.options" "/etc/wazuh-indexer/jvm.options.d/proxy.options" "root:wazuh-indexer" "0640"
if [[ "\${DRY_RUN}" != "1" ]]; then
  touch /etc/default/wazuh-indexer
  sed -i '/^https_proxy=/d; /^http_proxy=/d; /^no_proxy=/d' /etc/default/wazuh-indexer
  cat >> /etc/default/wazuh-indexer <<'EOF'
https_proxy=${a.outbound_proxy_url}
http_proxy=${a.outbound_proxy_url}
no_proxy=localhost,127.0.0.1,${a.host_mgmt_ip},${a.host_fqdn}
EOF
  install -d -m 0755 /etc/systemd/system/wazuh-indexer.service.d
  cat > /etc/systemd/system/wazuh-indexer.service.d/proxy.conf <<'EOF'
[Service]
Environment="HTTPS_PROXY=${a.outbound_proxy_url}"
Environment="HTTP_PROXY=${a.outbound_proxy_url}"
Environment="NO_PROXY=localhost,127.0.0.1,${a.host_mgmt_ip},${a.host_fqdn}"
EOF
fi` : '# Brak proxy wychodzącego — bezpośrednia synchronizacja Wazuh CTI'}

if [[ "\${DRY_RUN}" == "1" ]]; then
  exit 0
fi

# Dynamiczna synchronizacja admin_dn oraz nodes_dn w formacie RFC2253 z rzeczywistymi certyfikatami X.509
if [[ -f /etc/wazuh-indexer/certs/admin.pem ]]; then
  REAL_ADMIN_DN="$(openssl x509 -in /etc/wazuh-indexer/certs/admin.pem -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  if [[ -n "\${REAL_ADMIN_DN}" ]] && ! grep -Fq "\\"\${REAL_ADMIN_DN}\\"" /etc/wazuh-indexer/opensearch.yml; then
    sed -i "/^plugins.security.authcz.admin_dn:/a\\  - \\"\${REAL_ADMIN_DN}\\"" /etc/wazuh-indexer/opensearch.yml
  fi
fi
if [[ -f /etc/wazuh-indexer/certs/indexer.pem ]]; then
  REAL_NODE_DN="$(openssl x509 -in /etc/wazuh-indexer/certs/indexer.pem -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  if [[ -n "\${REAL_NODE_DN}" ]] && ! grep -Fq "\\"\${REAL_NODE_DN}\\"" /etc/wazuh-indexer/opensearch.yml; then
    sed -i "/^plugins.security.nodes_dn:/a\\  - \\"\${REAL_NODE_DN}\\"" /etc/wazuh-indexer/opensearch.yml
  fi
fi

systemctl daemon-reload
systemctl enable wazuh-indexer
systemctl restart wazuh-indexer

# Oczekiwanie na podniesienie gniazda HTTPS 9200
for _ in $(seq 1 30); do
  if ss -tln | grep -q ':9200 '; then
    break
  fi
  sleep 2
done

# Inicjalizacja indeksu bezpieczeństwa lub selektywne przeładowanie wyłącznie config.yml (-t config)
# bez nadpisywania wbudowanych kont systemowych (admin, kibanaserver, wazuh-manager)
if [[ ! -f /var/lib/wazuh-indexer/.security_initialized ]]; then
  /usr/share/wazuh-indexer/bin/indexer-security-init.sh
  touch /var/lib/wazuh-indexer/.security_initialized
else
  /usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-f /etc/wazuh-indexer/wazuh-indexer-security/config.yml -t config -icl -nhnv" || \\
    log_warn "Pominięto przeładowanie config.yml (uzupełnij sekrety IdP wg docs/SECRETS.md, jeśli skonfigurowano LDAP/SAML)."
fi

log_ok "Etap 04 zakończony pomyślnie."
`;

  files['scripts/05-configure-manager.sh'] = `#!/usr/bin/env bash
# Etap 05: Wdrożenie i walidacja wazuh-manager.conf, api.yaml oraz wazuh-manager-internal-options.conf
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 05: Konfiguracja Wazuh Managera 5.0 ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  xmllint --noout "\${CONFIG_ROOT}/manager/wazuh-manager.conf"
  log_info "[DRY-RUN] Plik wazuh-manager.conf przeszedł walidację XML."
  exit 0
fi

# Zachowanie istniejącego 32-znakowego klucza klastra na hoście (lub wygenerowanie nowego kryptograficznie)
EXISTING_KEY=""
if [[ -f /etc/wazuh-manager/wazuh-manager.conf ]]; then
  EXISTING_KEY="$(sed -n 's|.*<key>\\([0-9a-fA-F]\\{32\\}\\)</key>.*|\\1|p' /etc/wazuh-manager/wazuh-manager.conf | head -n1 || true)"
fi
if [[ -z "\${EXISTING_KEY}" ]]; then
  EXISTING_KEY="$(openssl rand -hex 16)"
fi

TMP_CONF="$(mktemp)"
sed "s/__CLUSTER_KEY_MANAGED_ON_HOST__/\${EXISTING_KEY}/g" "\${CONFIG_ROOT}/manager/wazuh-manager.conf" > "\${TMP_CONF}"

backup_file_if_exists "/etc/wazuh-manager/wazuh-manager.conf"
install -m 0660 "\${TMP_CONF}" "/etc/wazuh-manager/wazuh-manager.conf"
chown root:wazuh-manager "/etc/wazuh-manager/wazuh-manager.conf"
rm -f "\${TMP_CONF}"

install_config_file "\${CONFIG_ROOT}/manager/wazuh-manager-internal-options.conf" "/etc/wazuh-manager/wazuh-manager-internal-options.conf" "root:wazuh-manager" "0640"
install_config_file "\${CONFIG_ROOT}/manager/api.yaml" "/var/wazuh-manager/api/configuration/api.yaml" "root:wazuh-manager" "0660"

# Natywna walidacja schematu Wazuh 5.0 przed restartem usługi
/var/wazuh-manager/bin/wazuh-manager-conf validate
/var/wazuh-manager/bin/wazuh-manager-apid -t -c /var/wazuh-manager/api/configuration/api.yaml

systemctl daemon-reload
systemctl enable wazuh-manager
systemctl restart wazuh-manager

log_ok "Etap 05 zakończony pomyślnie."
`;

  files['scripts/06-configure-dashboard.sh'] = `#!/usr/bin/env bash
# Etap 06: Wdrożenie konfiguracji Wazuh Dashboard 5.0 (opensearch_dashboards.yml)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 06: Konfiguracja Wazuh Dashboard 5.0 ==="

install_config_file "\${CONFIG_ROOT}/dashboard/opensearch_dashboards.yml" "/etc/wazuh-dashboard/opensearch_dashboards.yml" "root:wazuh-dashboard" "0640"

if [[ "\${DRY_RUN}" == "1" ]]; then
  exit 0
fi

chown -R root:wazuh-dashboard /etc/wazuh-dashboard/certs
chmod 0750 /etc/wazuh-dashboard/certs
chmod 0640 /etc/wazuh-dashboard/certs/*.pem

systemctl daemon-reload
systemctl enable wazuh-dashboard
systemctl restart wazuh-dashboard

log_ok "Etap 06 zakończony pomyślnie."
`;

  files['scripts/07-deploy-agent-groups.sh'] = `#!/usr/bin/env bash
# Etap 07: Tworzenie grup centralnych agentów, atomowa dystrybucja agent.conf, skrypty Active Response i lokalny agent
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 07: Wdrożenie grup centralnych agent.conf i lokalnego agenta ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  for conf in "\${CONFIG_ROOT}"/agents/groups/*/agent.conf; do
    [[ -f "\${conf}" ]] || continue
    xmllint --noout "\${conf}"
    log_info "[DRY-RUN] Zwalidowano XML: \${conf}"
  done
  if [[ -f "\${CONFIG_ROOT}/system/local-agent-ossec.conf" ]]; then
    xmllint --noout "\${CONFIG_ROOT}/system/local-agent-ossec.conf"
    log_info "[DRY-RUN] Zwalidowano XML: \${CONFIG_ROOT}/system/local-agent-ossec.conf"
  fi
  exit 0
fi

for group_dir in "\${CONFIG_ROOT}"/agents/groups/*; do
  [[ -d "\${group_dir}" ]] || continue
  group_name="$(basename "\${group_dir}")"
  src_conf="\${group_dir}/agent.conf"
  [[ -f "\${src_conf}" ]] || continue

  if [[ ! -d "/etc/wazuh-manager/shared/\${group_name}" ]]; then
    /var/wazuh-manager/bin/agent_groups -a -g "\${group_name}" -q || install -d -m 0770 -o wazuh-manager -g wazuh-manager "/etc/wazuh-manager/shared/\${group_name}"
  fi

  # Atomowy zapis przez plik z kropką (.agent.conf.tmp), który Wazuh 5.0 pomija podczas synchronizacji do czasu mv
  tmp_target="/etc/wazuh-manager/shared/\${group_name}/.agent.conf.tmp"
  final_target="/etc/wazuh-manager/shared/\${group_name}/agent.conf"
  backup_file_if_exists "\${final_target}"
  install -m 0660 -o wazuh-manager -g wazuh-manager "\${src_conf}" "\${tmp_target}"
  /var/wazuh-manager/bin/verify-agent-conf -f "\${tmp_target}"
  mv -f "\${tmp_target}" "\${final_target}"
  log_ok "Wdrożono i zwalidowano grupę centralną: \${group_name}"
done

# Wdrożenie skryptów Active Response na lokalnym agencie (jeśli włączone)
if [[ -d "\${CONFIG_ROOT}/active-response" && -d "/var/ossec/active-response/bin" ]]; then
  for ar_script in "\${CONFIG_ROOT}"/active-response/*.py; do
    [[ -f "\${ar_script}" ]] || continue
    target_ar="/var/ossec/active-response/bin/$(basename "\${ar_script}")"
    install -m 0750 -o root -g wazuh "\${ar_script}" "\${target_ar}"
    log_ok "Zainstalowano skrypt Active Response: \${target_ar}"
  done
fi

# Konfiguracja i rejestracja lokalnego agenta samo-monitoringu na serwerze Ubuntu 26.04
${a.install_self_monitoring_agent ? `if dpkg -s wazuh-agent >/dev/null 2>&1; then
  install_config_file "\${CONFIG_ROOT}/system/local-agent-ossec.conf" "/var/ossec/etc/ossec.conf" "root:wazuh" "0640"
  install_config_file "\${CONFIG_ROOT}/system/local-agent-internal-options.conf" "/var/ossec/etc/local_internal_options.conf" "root:wazuh" "0640"

  # Wstrzyknięcie sekretów chmurowych z /root/wazuh-secrets/cloud.env poza Gitem (jeśli przygotowano wg docs/SECRETS.md)
  if [[ -f /root/wazuh-secrets/cloud.env ]]; then
    # shellcheck disable=SC1091
    . /root/wazuh-secrets/cloud.env
    [[ -n "\${O365_CLIENT_ID:-}" ]] && sed -i "s|__O365_CLIENT_ID_MANAGED_ON_HOST__|\${O365_CLIENT_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "\${MSGRAPH_CLIENT_ID:-}" ]] && sed -i "s|__MSGRAPH_CLIENT_ID_MANAGED_ON_HOST__|\${MSGRAPH_CLIENT_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "\${MSGRAPH_CLIENT_SECRET:-}" ]] && sed -i "s|__MSGRAPH_SECRET_MANAGED_ON_HOST__|\${MSGRAPH_CLIENT_SECRET}|g" /var/ossec/etc/ossec.conf
    [[ -n "\${AZURE_LA_WORKSPACE_ID:-}" ]] && sed -i "s|__AZURE_LA_WORKSPACE_ID_MANAGED_ON_HOST__|\${AZURE_LA_WORKSPACE_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "\${GITHUB_AUDIT_TOKEN:-}" ]] && sed -i "s|__GITHUB_AUDIT_TOKEN_MANAGED_ON_HOST__|\${GITHUB_AUDIT_TOKEN}|g" /var/ossec/etc/ossec.conf
    chmod 0640 /var/ossec/etc/ossec.conf
    chown root:wazuh /var/ossec/etc/ossec.conf
  fi

  if [[ ! -s /var/ossec/etc/client.keys ]]; then
    log_info "Rejestracja lokalnego agenta samo-monitoringu za pomocą jednorazowego tokenu Wazuh 5.0..."
    systemctl stop wazuh-agent || true
    TOKEN_TMP="$(mktemp)"
    chmod 0600 "\${TOKEN_TMP}"
    /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \\
      --address "${agentConnectHost}" \\
      --port "${agentPort}" \\
      --ttl "15m" \\
      --max-uses 1 \\
      --embed-ca \\
      --description "local-wazuh-self-bootstrap" > "\${TOKEN_TMP}"
    /var/ossec/bin/wazuh-agent-auth --token-file "\${TOKEN_TMP}"
    rm -f "\${TOKEN_TMP}"
  fi
  systemctl enable --now wazuh-agent
fi` : '# Lokalny wazuh-agent wyłączony'}

log_ok "Etap 07 zakończony pomyślnie."
`;

  files['scripts/08-apply-api-configs.sh'] = `#!/usr/bin/env bash
# Etap 08: Wdrożenie konfiguracji przez REST API (Wazuh Manager API :55000 oraz Wazuh Indexer API :9200)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 08: Konfiguracja poprzez REST API (Manager :55000 & Indexer :9200) ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  for jf in "\${CONFIG_ROOT}"/api/manager/*.json "\${CONFIG_ROOT}"/api/indexer/*.json; do
    [[ -f "\${jf}" ]] || continue
    jq empty "\${jf}"
    log_info "[DRY-RUN] Poprawny ładunek JSON: \${jf}"
  done
  exit 0
fi

# Pobranie poświadczeń z bezpiecznych plików eksportu root lub zmiennych środowiskowych
INDEXER_ADMIN_PASS="\${WAZUH_INDEXER_ADMIN_PASSWORD:-}"
if [[ -z "\${INDEXER_ADMIN_PASS}" && -f /etc/wazuh-indexer/export/credentials.env ]]; then
  INDEXER_ADMIN_PASS="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2- | tr -d '\"' || true)"
fi

MANAGER_API_PASS="\${WAZUH_MANAGER_API_PASSWORD:-}"
if [[ -z "\${MANAGER_API_PASS}" && -f /etc/wazuh-manager/export/credentials.env ]]; then
  MANAGER_API_PASS="$(grep '^WAZUH_MANAGER_API_PASSWORD=' /etc/wazuh-manager/export/credentials.env | cut -d= -f2- | tr -d '\"' || true)"
fi

if [[ -z "\${INDEXER_ADMIN_PASS}" || -z "\${MANAGER_API_PASS}" ]]; then
  log_error "Brak poświadczeń API w zmiennych środowiskowych lub /etc/wazuh-*/export/credentials.env. Przekaż zmienne wg docs/SECRETS.md."
  exit 1
fi

MANAGER_CA="/etc/wazuh-manager/certs/root-ca.pem"
INDEXER_CA="/etc/wazuh-indexer/certs/root-ca.pem"
ADMIN_CERT="/etc/wazuh-indexer/certs/admin.pem"
ADMIN_KEY="/etc/wazuh-indexer/certs/admin-key.pem"

get_manager_jwt() {
  curl -fsSL --cacert "\${MANAGER_CA}" -u "wazuh:\${MANAGER_API_PASS}" \\
    -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"
}

# 1. Aktualizacja /security/config (unieważnia bieżące tokeny JWT — po tym kroku pobieramy nowy token!)
JWT="$(get_manager_jwt)"
curl -fsSL --cacert "\${MANAGER_CA}" -X PUT "https://127.0.0.1:55000/security/config" \\
  -H "Authorization: Bearer \${JWT}" \\
  -H "Content-Type: application/json" \\
  -d @"\${CONFIG_ROOT}/api/manager/security-config.json" >/dev/null
log_ok "Zaktualizowano /security/config w Wazuh Manager API."

JWT="$(get_manager_jwt)"

# 2. Weryfikacja i rejestracja grup agentów w Wazuh Manager API (api/manager/agent-groups.json)
jq -r '.groups[].group_id' "\${CONFIG_ROOT}/api/manager/agent-groups.json" | while read -r gid; do
  [[ -n "\${gid}" ]] || continue
  exists="$(curl -fsSL --cacert "\${MANAGER_CA}" -H "Authorization: Bearer \${JWT}" "https://127.0.0.1:55000/groups?groups_list=\${gid}" | jq '.data.total_affected_items // 0' 2>/dev/null || echo 0)"
  if [[ "\${exists}" == "0" ]]; then
    curl -fsSL --cacert "\${MANAGER_CA}" -X POST "https://127.0.0.1:55000/groups" \\
      -H "Authorization: Bearer \${JWT}" -H "Content-Type: application/json" \\
      -d "{\\"group_id\\":\\"\${gid}\\"}" >/dev/null || true
    log_ok "Utworzono grupę w Manager API: \${gid}"
  fi
done

# 3. Utworzenie polityk i ról RBAC w Manager API oraz powiązanie rola <-> polityka (idempotentnie)
jq -c '.policies[]' "\${CONFIG_ROOT}/api/manager/rbac-policies.json" | while read -r pol_obj; do
  pol_name="$(printf '%s' "\${pol_obj}" | jq -r '.name')"
  existing="$(curl -fsSL --cacert "\${MANAGER_CA}" -H "Authorization: Bearer \${JWT}" "https://127.0.0.1:55000/security/policies?search=\${pol_name}" | jq '.data.total_affected_items // 0')"
  if [[ "\${existing}" == "0" ]]; then
    curl -fsSL --cacert "\${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/policies" \\
      -H "Authorization: Bearer \${JWT}" -H "Content-Type: application/json" \\
      -d "\${pol_obj}" >/dev/null
    log_ok "Utworzono politykę RBAC Manager API: \${pol_name}"
  fi
done

jq -c '.roles[]' "\${CONFIG_ROOT}/api/manager/rbac-roles.json" | while read -r role_obj; do
  role_name="$(printf '%s' "\${role_obj}" | jq -r '.name')"
  pol_name="$(printf '%s' "\${role_obj}" | jq -r '.policy_name')"
  role_payload="$(printf '%s' "\${role_obj}" | jq '{name: .name}')"
  existing="$(curl -fsSL --cacert "\${MANAGER_CA}" -H "Authorization: Bearer \${JWT}" "https://127.0.0.1:55000/security/roles?search=\${role_name}" | jq '.data.total_affected_items // 0')"
  if [[ "\${existing}" == "0" ]]; then
    curl -fsSL --cacert "\${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/roles" \\
      -H "Authorization: Bearer \${JWT}" -H "Content-Type: application/json" \\
      -d "\${role_payload}" >/dev/null
    log_ok "Utworzono rolę RBAC Manager API: \${role_name}"
  fi
  role_id="$(curl -fsSL --cacert "\${MANAGER_CA}" -H "Authorization: Bearer \${JWT}" "https://127.0.0.1:55000/security/roles?search=\${role_name}" | jq -r '.data.affected_items[0].id // empty')"
  pol_id="$(curl -fsSL --cacert "\${MANAGER_CA}" -H "Authorization: Bearer \${JWT}" "https://127.0.0.1:55000/security/policies?search=\${pol_name}" | jq -r '.data.affected_items[0].id // empty')"
  if [[ -n "\${role_id}" && -n "\${pol_id}" ]]; then
    curl -fsSL --cacert "\${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/roles/\${role_id}/policies?policy_ids=\${pol_id}" \\
      -H "Authorization: Bearer \${JWT}" >/dev/null 2>&1 || true
  fi
done

# 4. Bezinwazyjne wdrożenie ról i mapowań ról w Wazuh Indexer Security REST API (z certyfikatem admin.pem)
if [[ -f "\${ADMIN_CERT}" && -f "\${ADMIN_KEY}" ]]; then
  jq -r '.roles | keys[]' "\${CONFIG_ROOT}/api/indexer/security-roles.json" | while read -r rname; do
    rbody="$(jq -c --arg r "\${rname}" '.roles[$r]' "\${CONFIG_ROOT}/api/indexer/security-roles.json")"
    curl -fsSL --cacert "\${INDEXER_CA}" --cert "\${ADMIN_CERT}" --key "\${ADMIN_KEY}" \\
      -X PUT "https://${indexerHost}:9200/_plugins/_security/api/roles/\${rname}" \\
      -H "Content-Type: application/json" -d "\${rbody}" >/dev/null
    log_ok "Zaktualizowano rolę OpenSearch Security: \${rname}"
  done

  jq -r '.custom_mappings | keys[]' "\${CONFIG_ROOT}/api/indexer/security-roles-mapping.json" | while read -r mname; do
    mbody="$(jq -c --arg m "\${mname}" '.custom_mappings[$m]' "\${CONFIG_ROOT}/api/indexer/security-roles-mapping.json")"
    curl -fsSL --cacert "\${INDEXER_CA}" --cert "\${ADMIN_CERT}" --key "\${ADMIN_KEY}" \\
      -X PUT "https://${indexerHost}:9200/_plugins/_security/api/rolesmapping/\${mname}" \\
      -H "Content-Type: application/json" -d "\${mbody}" >/dev/null
    log_ok "Zaktualizowano mapowanie roli OpenSearch Security: \${mname}"
  done

  SSO_ADMIN_GRP="$(jq -r '.append_all_access_backend_role // empty' "\${CONFIG_ROOT}/api/indexer/security-roles-mapping.json")"
  if [[ -n "\${SSO_ADMIN_GRP}" ]]; then
    has_grp="$(curl -fsSL --cacert "\${INDEXER_CA}" --cert "\${ADMIN_CERT}" --key "\${ADMIN_KEY}" \\
      "https://${indexerHost}:9200/_plugins/_security/api/rolesmapping/all_access" | jq --arg g "\${SSO_ADMIN_GRP}" '(.all_access.backend_roles // []) | index($g) != null')"
    if [[ "\${has_grp}" != "true" ]]; then
      curl -fsSL --cacert "\${INDEXER_CA}" --cert "\${ADMIN_CERT}" --key "\${ADMIN_KEY}" \\
        -X PATCH "https://${indexerHost}:9200/_plugins/_security/api/rolesmapping/all_access" \\
        -H "Content-Type: application/json" \\
        -d "[{\\"op\\":\\"add\\",\\"path\\":\\"/backend_roles/-\\",\\"value\\":\\"\${SSO_ADMIN_GRP}\\"}]" >/dev/null
      log_ok "Dopisano grupę SSO/AD '\${SSO_ADMIN_GRP}' do all_access z zachowaniem konta admin."
    fi
  fi
fi

# 5. Dynamiczne ustawienia klastra Wazuh Indexer (Content Manager / limity zasobów / host_deny_list)
curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
  -X PUT "https://${indexerHost}:9200/_cluster/settings" \\
  -H "Content-Type: application/json" \\
  -d @"\${CONFIG_ROOT}/api/indexer/cluster-settings.json" >/dev/null
log_ok "Zastosowano dynamiczne ustawienia klastra Wazuh Indexer."

# 6. Polityki retencji ISM (findings oraz raw events)
for policy_id in "wazuh5-findings-retention-policy:ism-findings-retention.json" "wazuh5-events-retention-policy:ism-events-retention.json"; do
  pid="\${policy_id%%:*}"
  pfile="\${policy_id##*:}"
  http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" "https://${indexerHost}:9200/_plugins/_ism/policies/\${pid}")"
  if [[ "\${http_code}" == "404" ]]; then
    curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
      -X PUT "https://${indexerHost}:9200/_plugins/_ism/policies/\${pid}" \\
      -H "Content-Type: application/json" \\
      -d @"\${CONFIG_ROOT}/api/indexer/\${pfile}" >/dev/null
    log_ok "Utworzono politykę ISM: \${pid}"
  fi
done

# 7. Lokalne repozytorium snapshotów
if [[ -f "\${CONFIG_ROOT}/api/indexer/snapshot-repository.json" ]]; then
  curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
    -X PUT "https://${indexerHost}:9200/_snapshot/wazuh_pentest_evidence_repo" \\
    -H "Content-Type: application/json" \\
    -d @"\${CONFIG_ROOT}/api/indexer/snapshot-repository.json" >/dev/null
  log_ok "Skonfigurowano repozytorium snapshotów: wazuh_pentest_evidence_repo"
fi

# 8. Kanały Active Response w module OpenSearch Notifications (config_type: active_response)
if [[ -f "\${CONFIG_ROOT}/api/indexer/active-response-channels.json" ]]; then
  jq -c '.channels[]' "\${CONFIG_ROOT}/api/indexer/active-response-channels.json" | while read -r ar_chan; do
    ar_id="$(printf '%s' "\${ar_chan}" | jq -r '.config_id')"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" "https://${indexerHost}:9200/_plugins/_notifications/configs/\${ar_id}")"
    if [[ "\${http_code}" == "404" ]]; then
      curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
        -X POST "https://${indexerHost}:9200/_plugins/_notifications/configs" \\
        -H "Content-Type: application/json" -d "\${ar_chan}" >/dev/null
      log_ok "Zarejestrowano kanał Active Response: \${ar_id}"
    fi
  done
fi

# 9. Zewnętrzne kanały OpenSearch Notifications (SOAR Webhook / Slack / SMTP)
if [[ -f "\${CONFIG_ROOT}/api/indexer/notification-channels.json" ]]; then
  WEBHOOK_TOKEN="\${WAZUH_WEBHOOK_SECRET:-UNSET_SEE_SECRETS_MD}"
  TMP_CHAN="$(mktemp)"
  sed "s/__WEBHOOK_SECRET_INJECTED_AT_DEPLOY_TIME__/\${WEBHOOK_TOKEN}/g" "\${CONFIG_ROOT}/api/indexer/notification-channels.json" > "\${TMP_CHAN}"

  if jq -e '.sender_account' "\${TMP_CHAN}" >/dev/null 2>&1; then
    sender_id="$(jq -r '.sender_account.config_id' "\${TMP_CHAN}")"
    sender_body="$(jq -c '.sender_account' "\${TMP_CHAN}")"
    sc="$(curl -s -o /dev/null -w '%{http_code}' --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" "https://${indexerHost}:9200/_plugins/_notifications/configs/\${sender_id}")"
    if [[ "\${sc}" == "404" ]]; then
      curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
        -X POST "https://${indexerHost}:9200/_plugins/_notifications/configs" \\
        -H "Content-Type: application/json" -d "\${sender_body}" >/dev/null || log_warn "Pominięto konto SMTP sender."
    fi
  fi

  chan_id="$(jq -r '.channel.config_id' "\${TMP_CHAN}")"
  chan_body="$(jq -c '.channel' "\${TMP_CHAN}")"
  http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" "https://${indexerHost}:9200/_plugins/_notifications/configs/\${chan_id}")"
  if [[ "\${http_code}" == "404" ]]; then
    curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
      -X POST "https://${indexerHost}:9200/_plugins/_notifications/configs" \\
      -H "Content-Type: application/json" \\
      -d "\${chan_body}" >/dev/null || log_warn "Pominięto rejestrację kanału powiadomień (sprawdź docs/SECRETS.md)."
  fi
  rm -f "\${TMP_CHAN}"
fi

log_ok "Etap 08 zakończony pomyślnie."
`;

  files['scripts/09-deploy-detections.sh'] = `#!/usr/bin/env bash
# Etap 09: Wdrożenie monitorów OpenSearch Alerting (korelacja + Active Response), detektorów i synchronizacja CTI
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 09: Wdrożenie detekcji Sigma, dekoderów WCS i monitorów Alerting ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Pominięcie wywołań sieciowych API dla detekcji i monitorów Alerting."
  exit 0
fi

INDEXER_ADMIN_PASS="\${WAZUH_INDEXER_ADMIN_PASSWORD:-}"
if [[ -z "\${INDEXER_ADMIN_PASS}" && -f /etc/wazuh-indexer/export/credentials.env ]]; then
  INDEXER_ADMIN_PASS="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2- | tr -d '\"' || true)"
fi
INDEXER_CA="/etc/wazuh-indexer/certs/root-ca.pem"

# 1. Rejestracja wszystkich monitorów w OpenSearch Alerting (per-bucket korelacja oraz doc_level Active Response)
for monitor_file in "\${CONFIG_ROOT}"/api/indexer/monitor-*.json; do
  [[ -f "\${monitor_file}" ]] || continue
  mon_name="$(jq -r '.name' "\${monitor_file}")"
  exists="$(curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
    -X POST "https://${indexerHost}:9200/_plugins/_alerting/monitors/_search" \\
    -H "Content-Type: application/json" \\
    -d "{\\"query\\":{\\"match_phrase\\":{\\"monitor.name\\":\\"\${mon_name}\\"}}}" | jq '.hits.total.value // 0' 2>/dev/null || echo 0)"
  if [[ "\${exists}" == "0" ]]; then
    curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
      -X POST "https://${indexerHost}:9200/_plugins/_alerting/monitors" \\
      -H "Content-Type: application/json" \\
      -d @"\${monitor_file}" >/dev/null
    log_ok "Wdrożono monitor Alerting: \${mon_name}"
  else
    log_info "Monitor Alerting już istnieje: \${mon_name}"
  fi
done

# 2. Opcjonalna rejestracja detektora Security Analytics (detector-pentest-custom.json)
if [[ -f "\${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json" ]]; then
  det_name="$(jq -r '.name' "\${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json")"
  det_exists="$(curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
    -X POST "https://${indexerHost}:9200/_plugins/_security_analytics/detectors/_search" \\
    -H "Content-Type: application/json" \\
    -d "{\\"query\\":{\\"match_phrase\\":{\\"detector.name\\":\\"\${det_name}\\"}}}" | jq '.hits.total.value // 0' 2>/dev/null || echo 0)"
  if [[ "\${det_exists}" == "0" ]]; then
    curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
      -X POST "https://${indexerHost}:9200/_plugins/_security_analytics/detectors" \\
      -H "Content-Type: application/json" \\
      -d @"\${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json" >/dev/null 2>&1 && \\
      log_ok "Utworzono detektor Security Analytics: \${det_name}" || \\
      log_info "Detektor \${det_name} zostanie aktywowany po promocji przestrzeni Custom w Ruleset Management (docs/MANUAL-UI.md)."
  fi
fi

# 3. Wyzwolenie synchronizacji katalogu Wazuh CTI w Content Managerze
curl -fsSL --cacert "\${INDEXER_CA}" -u "admin:\${INDEXER_ADMIN_PASS}" \\
  -X POST "https://${indexerHost}:9200/_plugins/_content_manager/update" >/dev/null 2>&1 || \\
  log_info "Synchronizacja katalogu Content Manager działa w tle zgodnie z harmonogramem."

log_info "Pliki customowych dekoderów YAML (detection/decoders/) i reguł Sigma (detection/sigma-rules/) są gotowe do promocji Draft -> Test -> Custom (zob. docs/MANUAL-UI.md)."
log_ok "Etap 09 zakończony pomyślnie."
`;

  files['scripts/99-smoke-test.sh'] = `#!/usr/bin/env bash
# Etap 99: Kompleksowy Smoke-Test powdrożeniowy Wazuh 5.0 przed rozpoczęciem pentestu
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "\${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 99: Smoke-Test gotowości bojowej Wazuh 5.0 ==="

if [[ "\${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Pominięcie testów usług uruchomieniowych."
  exit 0
fi

FAILURES=0
check_service() {
  local svc="$1"
  if systemctl is-active --quiet "\${svc}"; then
    log_ok "Usługa aktywna: \${svc}"
  else
    log_error "Usługa NIE działa: \${svc}"
    FAILURES=$((FAILURES + 1))
  fi
}

check_service "wazuh-indexer"
check_service "wazuh-manager"
check_service "wazuh-dashboard"
${a.install_self_monitoring_agent ? 'check_service "wazuh-agent"' : ''}

# 1. Natywne testy konfiguracji i poświadczeń Wazuh 5.0
if /var/wazuh-manager/bin/wazuh-manager-control check; then
  log_ok "wazuh-manager-control check: konfiguracja i poświadczenia poprawne."
else
  log_error "wazuh-manager-control check zgłosił błąd!"
  FAILURES=$((FAILURES + 1))
fi

# 2. Sprawdzenie obecności FQDN w polu SAN certyfikatu listenera agentów (1517/TCP)
if openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName | grep -Fq "${a.host_fqdn}"; then
  log_ok "Certyfikat remoted.pem zawiera wymagany wpis SAN: ${a.host_fqdn}"
else
  log_error "Certyfikat remoted.pem NIE zawiera wpisu SAN: ${a.host_fqdn} (ryzyko błędu 9025 przy tokenach!)"
  FAILURES=$((FAILURES + 1))
fi

# 3. Sprawdzenie komunikacji Wazuh Manager -> Wazuh Indexer przy użyciu klucza z wazuh-manager-keystore
MGR_IDX_PASS="$(/var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k password -g)"
CLUSTER_STATUS="$(curl -fsSL --cacert /etc/wazuh-manager/certs/indexer-ca.pem -u "wazuh-manager:\${MGR_IDX_PASS}" "https://${indexerHost}:9200/_cluster/health" | jq -r '.status')"
if [[ "\${CLUSTER_STATUS}" == "green" || "\${CLUSTER_STATUS}" == "yellow" ]]; then
  log_ok "Połączenie Manager -> Indexer aktywne (status klastra OpenSearch 3: \${CLUSTER_STATUS})"
else
  log_error "Nieprawidłowy status klastra Indexer: \${CLUSTER_STATUS}"
  FAILURES=$((FAILURES + 1))
fi

# 4. Lista węzłów i podpiętych agentów
/var/wazuh-manager/bin/cluster_control -l
/var/wazuh-manager/bin/cluster_control -a || true

# 5. Opcjonalne wstrzyknięcie bezpiecznego zdarzenia testowego (canary log)
${a.smoke_test_inject_canary_event ? `CANARY_ID="WAZUH5-SMOKE-$(date +%s)"
logger -t "wazuh5-pentest-canary" "Canary security verification event id=\${CANARY_ID} outcome=failure user=qtest-canary src=198.51.100.99"
log_ok "Wysłano bezpieczne zdarzenie testowe Canary do journald/syslog (ID: \${CANARY_ID}). Sprawdź indeks wazuh-events-v5-system-activity w Dashboardzie."` : '# Wstrzyknięcie zdarzenia Canary wyłączone'}

if [[ "\${FAILURES}" -gt 0 ]]; then
  log_error "Smoke-test wykrył problemy (\${FAILURES}). Przejrzyj powyższe komunikaty przed startem pentestu."
  exit 1
fi

log_ok "Wszystkie testy zakończone sukcesem! Instancja Wazuh 5.0 (${a.deployment_env_name}) jest gotowa do pentestu."
`;

  files['deploy.sh'] = `#!/usr/bin/env bash
# Główny orkiestrator IaC dla standalone serwera Wazuh 5.0 na Ubuntu 26.04 LTS
# Środowisko: ${a.deployment_env_name}
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
STEPS=(
  "01-system-prep.sh"
  "02-install-packages.sh"
  "03-setup-pki.sh"
  "04-configure-indexer.sh"
  "05-configure-manager.sh"
  "06-configure-dashboard.sh"
  "07-deploy-agent-groups.sh"
  "08-apply-api-configs.sh"
  "09-deploy-detections.sh"
  "99-smoke-test.sh"
)

usage() {
  cat <<'EOF'
Użycie: sudo ./deploy.sh [OPCJA]

Opcje:
  --install          Pełne wdrożenie od zera na czystym Ubuntu 26.04 LTS (etapy 01..99)
  --reconfigure      Idempotentne nałożenie zmienionej konfiguracji i reguł z backupem /etc/wazuh-* (etapy 01, 03..99)
  --step <NR>        Uruchomienie pojedynczego etapu (np. --step 05 lub --step 99)
  --smoke-test       Uruchomienie wyłącznie testów weryfikacyjnych (99-smoke-test.sh)
  --dry-run          Walidacja składni XML/JSON i symulacja kroków bez modyfikacji systemu
  -h, --help         Wyświetlenie pomocy
EOF
}

if [[ $# -eq 0 ]]; then
  usage
  exit 1
fi

WAZUH_DEPLOY_TS="$(date +%Y%m%d-%H%M%S)"
export WAZUH_DEPLOY_TS

MODE=""
TARGET_STEP=""
WAZUH_DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install)
      MODE="install"
      shift
      ;;
    --reconfigure)
      MODE="reconfigure"
      shift
      ;;
    --smoke-test)
      MODE="step"
      TARGET_STEP="99"
      shift
      ;;
    --step)
      MODE="step"
      TARGET_STEP="\${2:-}"
      shift 2
      ;;
    --dry-run)
      WAZUH_DRY_RUN=1
      if [[ -z "\${MODE}" ]]; then MODE="install"; fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Nieznana opcja: $1" >&2
      usage
      exit 1
      ;;
  esac
done

export WAZUH_DRY_RUN

run_step_script() {
  local script_name="$1"
  bash "\${ROOT_DIR}/scripts/\${script_name}"
}

case "\${MODE}" in
  install)
    for s in "\${STEPS[@]}"; do
      run_step_script "\${s}"
    done
    ;;
  reconfigure)
    for s in "\${STEPS[@]}"; do
      [[ "\${s}" == "02-install-packages.sh" ]] && continue
      run_step_script "\${s}"
    done
    ;;
  step)
    matched=0
    for s in "\${STEPS[@]}"; do
      if [[ "\${s}" == "\${TARGET_STEP}"* ]]; then
        run_step_script "\${s}"
        matched=1
      fi
    done
    if [[ "\${matched}" -eq 0 ]]; then
      echo "Nie znaleziono etapu pasującego do prefiksu: \${TARGET_STEP}" >&2
      exit 1
    fi
    ;;
esac
`;

  return files;
}

function buildMarkdownDocs(a) {
  const files = {};
  const cap = computeCapacitySummary(a);
  const heapGb = computeJvmHeapGb(a);
  const vaultFlavor = a.secrets_preferred_vault_flavor || 'both_vault_and_cyberark';
  const showVault = vaultFlavor === 'both_vault_and_cyberark' || vaultFlavor === 'hashicorp_vault';
  const showCyberArk = vaultFlavor === 'both_vault_and_cyberark' || vaultFlavor === 'cyberark';
  const embedCaFlag = a.enrollment_token_embed_ca ? ' --embed-ca' : '';
  const portArg = Number(a.agent_https_port) && Number(a.agent_https_port) !== 1517 ? ` \\\n  --port ${Number(a.agent_https_port)}` : '';

  const allowlistXmlLines = String(a.active_response_whitelist_ips || '127.0.0.1')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((ip) => `    <allowlist>${xmlEscape(ip)}</allowlist>`)
    .join('\n');

  files['README.md'] = `# Konfiguracja IaC Wazuh 5.0 Standalone — \`${a.deployment_env_name}\`

Katalog wygenerowany automatycznie z kwestionariusza \`questionnaire-wazuh.html\` w celu zestawienia z dotychczasową konfiguracją podczas testów penetracyjnych.

## Podsumowanie Architektury Docelowej

| Parametr | Wartość wygenerowana |
| --- | --- |
| **Platforma i OS** | Wazuh 5.0.0 Standalone (All-in-One) na **Ubuntu 26.04 LTS** (natywne pakiety APT, bez Dockera i bez Ansible) |
| **FQDN / IP zarządczy** | \`${a.host_fqdn}\` / \`${a.host_mgmt_ip}\` |
| **Listener HTTPS agentów** | \`${a.separate_agent_interface ? a.agent_listener_ip : a.host_mgmt_ip}:${a.agent_https_port}\` (TLS 1.3, grupy: \`${a.tls13_key_exchange_groups}\`) |
| **Skala monitorowanej floty** | **${cap.totalAgents} hostów** (${cap.servers} serwerów + ${cap.workstations} stacji roboczych${a.install_self_monitoring_agent ? ' + 1 lokalny agent SIEM' : ''}) |
| **Zasoby VM i sterta JVM** | ${a.vm_cpu_cores} vCPU, ${a.vm_ram_gb} GB RAM (\`jvm.options\`: \`-Xms${heapGb}g -Xmx${heapGb}g\`), dysk ${a.vm_disk_gb} GB (szacowane użycie: ~${cap.estimatedDiskGb} GB) |
| **Model tożsamości i RBAC** | \`${a.auth_identity_provider}\`, Manager API \`rbac_mode: ${a.manager_api_rbac_mode}\`, rola audytora pentestu: \`${a.create_pentest_auditor_role ? 'TAK' : 'NIE'}\` |
| **Retencja ISM** | Findings (\`wazuh-findings-v5-*\`): **${a.ism_findings_retention_days} dni** / Raw Events (\`wazuh-events-v5-*\`): **${a.ism_raw_events_retention_days} dni** (rollover \`${a.ism_rollover_max_size_gb}\`) |
| **Aktywne grupy agentów** | ${cap.enabledGroups.map((g) => `\`${g}\``).join(', ')} |
| **Active Response** | \`${a.active_response_enabled ? 'WŁĄCZONE (stateful JSON STDIN + nftables/iptables + allowlist)' : 'WYŁĄCZONE (tryb pasywnej obserwacji pełnego kill-chainu)'}\` |

## Hierarchia Infrastructure as Code w katalogu \`wazuh-config/\`

1. **Pliki główne 1:1 demonów i systemu** (\`manager/\`, \`indexer/\`, \`dashboard/\`, \`system/\`) — kopiowane bezpośrednio na docelowe ścieżki w \`/etc/wazuh-*\` (w tym \`wazuh-manager-internal-options.conf\` oraz \`wazuh-indexer-security/config.yml\`) i walidowane narzędziami \`wazuh-manager-conf validate\` oraz \`wazuh-manager-apid -t\`.
2. **Modularne grupy agentów i reguły detekcji** (\`agents/groups/<grupa>/agent.conf\`, \`detection/decoders/*.yml\`, \`detection/sigma-rules/*.yml\`, \`active-response/*.py\`).
3. **Ładunki REST API** (\`api/manager/*.json\`, \`api/indexer/*.json\`) — aplikowane automatycznie i bezinwazyjnie przez skrypty \`scripts/08-apply-api-configs.sh\` oraz \`scripts/09-deploy-detections.sh\`.
4. **Dokumentacja operacyjna poza Gitem**:
   - [\`docs/SECRETS.md\`](./docs/SECRETS.md) — procedura bezpiecznego wstrzyknięcia sekretów i certyfikatów poza GitHubem (**Bitwarden** oraz **HashiCorp Vault / CyberArk**).
   - [\`docs/AGENTS-ENROLLMENT.md\`](./docs/AGENTS-ENROLLMENT.md) — generowanie tokenów rejestracyjnych Wazuh 5.0, jednolinijkowce podpięcia hostów testowych Linux/Windows oraz bloki lokalnego \`ossec.conf\`.
   - [\`docs/MANUAL-UI.md\`](./docs/MANUAL-UI.md) — wyłącznie czynności weryfikacyjne i interaktywne w interfejsie Wazuh Dashboard.

## Szybkie Wdrożenie na Ubuntu 26.04 LTS

\`\`\`bash
# 1. Przygotuj sekrety poza Gitem na serwerze docelowym wg instrukcji:
less docs/SECRETS.md

# 2. Sprawdź konfigurację w trybie symulacji:
./deploy.sh --dry-run

# 3. Wykonaj pełną instalację i konfigurację od zera (lub --reconfigure przy aktualizacji):
sudo ./deploy.sh --install
\`\`\`
`;

  files['docs/SECRETS.md'] = `# Zarządzanie Sekretami i Kluczami Poza GitHubem (\`SECRETS.md\`)

Żadne hasło, klucz prywatny TLS, klucz klastra ani token API **nie znajduje się w repozytorium Git**. Przed uruchomieniem \`sudo ./deploy.sh --install\` na serwerze Ubuntu 26.04 LTS wykonaj poniższe kroki w wybranym wariancie zarządzania sekretami.

## Wymagania polityki haseł Wazuh 5.0

Instalator i resolver poświadczeń (\`wazuh-manager-resolve-credentials\` oraz \`resolve-credentials.sh\`) wymagają **5 haseł systemowych** o długości **12–64 znaków**, zawierających wyłącznie znaki \`A-Z a-z 0-9 . , _ + : @ % ^ = ~ -\` (co najmniej 1 wielka litera, 1 mała, 1 cyfra i 1 dozwolony symbol; **zakaz spacji przed/po znaku \`=\` i zakaz słowa \`export\` w \`local.env\`**):

1. \`WAZUH_INDEXER_ADMIN_PASSWORD\` — główne konto \`admin\` do Wazuh Dashboard oraz Indexer REST API (\`:9200\`).
2. \`WAZUH_INDEXER_KIBANASERVER_PASSWORD\` — wewnętrzne połączenie Dashboard -> Indexer (\`kibanaserver\`).
3. \`WAZUH_INDEXER_MANAGER_PASSWORD\` — wewnętrzny konektor C++ Manager -> Indexer (\`wazuh-manager\`, trafia do AES-256 \`wazuh-manager-keystore\`).
4. \`WAZUH_MANAGER_API_PASSWORD\` — superużytkownik \`wazuh\` w Wazuh Manager API (\`:55000\`).
5. \`WAZUH_MANAGER_WUI_PASSWORD\` — konto techniczne \`wazuh-internal-client\` dla komunikacji Dashboard -> Manager API.

---

## Wariant A: Bitwarden (Sejf zespołu SecOps / \`bw\` CLI)

### Krok A1 — Wygenerowanie i zapis 5 haseł w Bitwarden oraz na hoście przed instalacją

Na stacji roboczej lub bezpośrednio w sesji root na serwerze Ubuntu 26.04 zaloguj się do Bitwarden CLI i utwórz wpis w kolekcji SecOps, a następnie wystaw tymczasowy plik \`/root/wazuh-secrets/credentials.env\` (\`0600\`):

\`\`\`bash
sudo -i
install -d -m 0700 /root/wazuh-secrets

wazuh_gen_pw() {
  local pw
  while :; do
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9.,_+:@%^=~-' < /dev/urandom | head -c 32)
    [[ $pw =~ [A-Z] && $pw =~ [a-z] && $pw =~ [0-9] && $pw =~ [.,_+:@%^=~-] ]] && break
  done
  printf '%s\\n' "$pw"
}

umask 077
cat > /root/wazuh-secrets/credentials.env <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD="$(wazuh_gen_pw)"
WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(wazuh_gen_pw)"
WAZUH_INDEXER_MANAGER_PASSWORD="$(wazuh_gen_pw)"
WAZUH_MANAGER_API_PASSWORD="$(wazuh_gen_pw)"
WAZUH_MANAGER_WUI_PASSWORD="$(wazuh_gen_pw)"
EOF
\`\`\`

Zapisz zawartość w sejfie Bitwarden (jako *Secure Note* dla środowiska \`${a.deployment_env_name}\`):

\`\`\`bash
export BW_SESSION="$(bw unlock --raw)"
NOTES_CONTENT="$(cat /root/wazuh-secrets/credentials.env)"
bw get template item | jq \\
  --arg name "Wazuh 5.0 - ${a.deployment_env_name}" \\
  --arg notes "$NOTES_CONTENT" \\
  '.type = 2 | .secureNote.type = 0 | .name = $name | .notes = $notes' \\
  | bw encode | bw create item
bw lock
\`\`\`

---
${showVault ? `
## Wariant B1: Automatyczne pobieranie z HashiCorp Vault (KV v2 / Vault Agent)

### Krok B1.1 — Umieszczenie sekretów w silniku KV v2 HashiCorp Vault

\`\`\`bash
vault kv put secret/secops/wazuh/${a.deployment_env_name} \\
  indexer_admin_password="<SILNE_HASLO_1>" \\
  indexer_kibanaserver_password="<SILNE_HASLO_2>" \\
  indexer_manager_password="<SILNE_HASLO_3>" \\
  manager_api_password="<SILNE_HASLO_4>" \\
  manager_wui_password="<SILNE_HASLO_5>" \\
  webhook_secret="<TOKEN_SOAR_WEBHOOK>"
\`\`\`

### Krok B1.2 — Renderowanie \`/root/wazuh-secrets/credentials.env\` na Ubuntu 26.04 (AppRole / Vault CLI)

\`\`\`bash
sudo -i
install -d -m 0700 /root/wazuh-secrets
umask 077

vault kv get -format=json secret/secops/wazuh/${a.deployment_env_name} | jq -r '.data.data |
  "WAZUH_INDEXER_ADMIN_PASSWORD=\\"" + .indexer_admin_password + "\\"\\n" +
  "WAZUH_INDEXER_KIBANASERVER_PASSWORD=\\"" + .indexer_kibanaserver_password + "\\"\\n" +
  "WAZUH_INDEXER_MANAGER_PASSWORD=\\"" + .indexer_manager_password + "\\"\\n" +
  "WAZUH_MANAGER_API_PASSWORD=\\"" + .manager_api_password + "\\"\\n" +
  "WAZUH_MANAGER_WUI_PASSWORD=\\"" + .manager_wui_password + "\\""' \\
  > /root/wazuh-secrets/credentials.env

export WAZUH_WEBHOOK_SECRET="$(vault kv get -field=webhook_secret secret/secops/wazuh/${a.deployment_env_name})"
\`\`\`

---` : ''}
${showCyberArk ? `
## Wariant B2: Automatyczne pobieranie z CyberArk (Conjur / Secrets Manager CLI)

\`\`\`bash
sudo -i
install -d -m 0700 /root/wazuh-secrets
umask 077

PREFIX="secops/wazuh/${a.deployment_env_name}"
cat > /root/wazuh-secrets/credentials.env <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD="$(conjur variable get -i "\${PREFIX}/indexer_admin_password")"
WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(conjur variable get -i "\${PREFIX}/indexer_kibanaserver_password")"
WAZUH_INDEXER_MANAGER_PASSWORD="$(conjur variable get -i "\${PREFIX}/indexer_manager_password")"
WAZUH_MANAGER_API_PASSWORD="$(conjur variable get -i "\${PREFIX}/manager_api_password")"
WAZUH_MANAGER_WUI_PASSWORD="$(conjur variable get -i "\${PREFIX}/manager_wui_password")"
EOF

export WAZUH_WEBHOOK_SECRET="$(conjur variable get -i "\${PREFIX}/webhook_secret")"
\`\`\`

---` : ''}

## Sekrety Dodatkowe (Konto Audytora Pentestu, PKI, SSO, SMTP i Chmura)

${a.create_pentest_auditor_role ? `### 1. Utworzenie konta tylko-do-odczytu \`pentest_auditor\` przez REST API (bez nadpisywania \`internal_users.yml\`)

Po wykonaniu \`./deploy.sh --install\` utwórz konto audytora Purple Team bez naruszania wbudowanych kont systemowych:

\`\`\`bash
AUDITOR_HASH="$(JAVA_HOME=/usr/share/wazuh-indexer/jdk /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p '<HASLO_AUDYTORA_Z_SEJFU>' | tail -n1)"

curl -fsSL --cacert /etc/wazuh-indexer/certs/root-ca.pem \\
  --cert /etc/wazuh-indexer/certs/admin.pem \\
  --key /etc/wazuh-indexer/certs/admin-key.pem \\
  -X PUT "https://${a.expose_indexer_api_externally ? a.host_mgmt_ip : '127.0.0.1'}:9200/_plugins/_security/api/internalusers/pentest_auditor" \\
  -H "Content-Type: application/json" \\
  -d "{\\"hash\\":\\"\${AUDITOR_HASH}\\",\\"backend_roles\\":[\\"pentest_auditor\\"],\\"description\\":\\"Purple Team Read-Only Auditor\\"}"
\`\`\`
` : ''}
${a.pki_strategy === 'local_ca' ? `### 2. Dedykowane lokalne PKI (\`local_ca\`: \`${a.local_ca_key_algo}\`, ważność \`${a.local_cert_validity_days}\` dni)

Skrypt \`scripts/03-setup-pki.sh\` automatycznie weryfikuje i wystawia certyfikaty X.509 z pełnymi polami SAN (\`${buildCertSansString(a)}\`). Aby wymusić pełną regenerację par kluczy wg algorytmu \`${a.local_ca_key_algo}\` z okresem ważności \`${a.local_cert_validity_days}\` dni (klucze Root CA przechowywane wyłącznie w \`/root/wazuh-secrets/local-pki/\` \`0700\`):

\`\`\`bash
sudo WAZUH_FORCE_CUSTOM_PKI=1 ./deploy.sh --step 03
\`\`\`
` : `### 2. Wgranie certyfikatów z firmowego CA (\`corporate_ca\`)

Wgraj pary certyfikat/klucz (PEM bez hasła na kluczu prywatnym, zawierające SAN \`${a.host_fqdn}\` oraz \`${a.host_mgmt_ip}\`):
- **Indexer**: \`/etc/wazuh-indexer/certs/indexer.pem\`, \`indexer-key.pem\` (\`root:wazuh-indexer\`, \`0640\`), \`admin.pem\`, \`admin-key.pem\` (\`root:root\`, \`0600\`) oraz \`root-ca.pem\`.
- **Manager**: \`/etc/wazuh-manager/certs/remoted.pem\`, \`remoted-key.pem\`, \`apid.pem\`, \`apid-key.pem\` (\`root:wazuh-manager\`, \`0640\`) oraz \`/etc/wazuh-manager/ca/root-ca.pem\`.
- **Dashboard**: \`/etc/wazuh-dashboard/certs/dashboard.pem\`, \`dashboard-key.pem\`, \`indexer-ca.pem\`, \`manager-ca.pem\` (\`root:wazuh-dashboard\`, \`0640\`).
Skrypt \`scripts/04-configure-indexer.sh\` automatycznie odczyta rzeczywiste pola \`Subject DN\` w formacie RFC2253 i zsynchronizuje \`admin_dn\` / \`nodes_dn\` w \`opensearch.yml\`.
`}
${a.auth_identity_provider !== 'internal_only' ? `### 3. Sekret integracji SSO / LDAPS (\`${a.auth_identity_provider}\`)

- Dla **AD/LDAPS**: wgraj certyfikat CA domeny do \`/etc/wazuh-indexer/certs/corporate-ad-ca.pem\`, wyeksportuj \`export LDAP_BIND_PASSWORD='<HASLO>'\` i załaduj selektywnie konfigurację uwierzytelniania:
  \`/usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-f /etc/wazuh-indexer/wazuh-indexer-security/config.yml -t config -icl -nhnv"\`
- Dla **OIDC**: dodaj \`opensearch_security.openid.client_secret\` do keystore Dashboardu:
  \`/usr/share/wazuh-dashboard/bin/opensearch-dashboards-keystore add opensearch_security.openid.client_secret\`
- Dla **SAML 2.0**: przekaż minimum 32-znakowy klucz \`export SAML_EXCHANGE_KEY_MIN_32_CHARS="$(openssl rand -hex 32)"\` przed przeładowaniem \`config.yml\`.
` : ''}
${a.enable_alert_notifications && a.notification_channel_type === 'smtp_email' ? `### 4. Poświadczenia konta nadawczego SMTP w \`opensearch-keystore\`

\`\`\`bash
/usr/share/wazuh-indexer/bin/opensearch-keystore add plugins.notifications.core.email.soc-smtp-sender-${a.deployment_env_name}.username
/usr/share/wazuh-indexer/bin/opensearch-keystore add plugins.notifications.core.email.soc-smtp-sender-${a.deployment_env_name}.password
chown root:wazuh-indexer /etc/wazuh-indexer/opensearch.keystore
chmod 0660 /etc/wazuh-indexer/opensearch.keystore
systemctl restart wazuh-indexer
\`\`\`
` : ''}
${Array.isArray(a.cloud_integrations_selected) && a.cloud_integrations_selected.length > 0 ? `### 5. Klucze API modułów chmurowych (${a.cloud_integrations_selected.join(', ')})

Przygotuj plik zmiennych \`/root/wazuh-secrets/cloud.env\` (\`0600\`) oraz pliki sekretów w \`/var/ossec/etc/secrets/\` (\`root:wazuh\`, \`0640\`) przed uruchomieniem \`./deploy.sh --step 07\`:

\`\`\`bash
install -d -m 0750 -o root -g wazuh /var/ossec/etc/secrets
cat > /root/wazuh-secrets/cloud.env <<'EOF'
O365_CLIENT_ID=""
MSGRAPH_CLIENT_ID=""
MSGRAPH_CLIENT_SECRET=""
AZURE_LA_WORKSPACE_ID=""
GITHUB_AUDIT_TOKEN=""
EOF
chmod 0600 /root/wazuh-secrets/cloud.env
\`\`\`
` : ''}

## Obowiązkowe Czyszczenie Plików Tymczasowych Po Wdrożeniu

Po pomyślnym przejściu \`./deploy.sh --install\` każdy komponent przechowuje już poświadczenia we własnym szyfrowanym keystore (\`wazuh-manager-keystore\`, bazie RBAC oraz indeksie bezpieczeństwa OpenSearch). Usuń bezpiecznie jawne kopie robocze:

\`\`\`bash
shred -u /root/wazuh-secrets/credentials.env /root/wazuh-secrets/cloud.env 2>/dev/null || true
shred -u /etc/wazuh-indexer/local.env /etc/wazuh-indexer/export/credentials.env /etc/wazuh-manager/export/credentials.env 2>/dev/null || true
grep -E '^WAZUH_MANAGER_.*_CERT_SANS=' /etc/wazuh-manager/local.env > /etc/wazuh-manager/local.env.sans && mv /etc/wazuh-manager/local.env.sans /etc/wazuh-manager/local.env && chmod 0600 /etc/wazuh-manager/local.env
grep -E '^WAZUH_DASHBOARD_CERT_SANS=' /etc/wazuh-dashboard/local.env > /etc/wazuh-dashboard/local.env.sans && mv /etc/wazuh-dashboard/local.env.sans /etc/wazuh-dashboard/local.env && chmod 0600 /etc/wazuh-dashboard/local.env
\`\`\`
`;

  const groupCommands = cap.enabledGroups
    .filter((g) => g !== 'wazuh-self')
    .map((group) => {
      const isWin = group.startsWith('windows-');
      if (!isWin) {
        return `### Grupa \`${group}\` (Hosty Linux DEB / RPM — HTTPS \`${a.agent_https_port}\`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj dedykowany token rejestracyjny dla grupy \`${group}\`:
\`\`\`bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \\
  --address "${a.host_fqdn}"${portArg} \\
  --ttl "${a.enrollment_token_default_ttl}" \\
  --max-uses ${a.enrollment_token_max_uses}${embedCaFlag} \\
  --description "Pentest enrollment: ${group}"
\`\`\`

2. **Na monitorowanym serwerze Linux (Ubuntu/Debian)** zainstaluj i zarejestruj agenta Wazuh 5.0 z przypisaniem do grupy \`${group}\` (token automatycznie konfiguruje adres \`<endpoint>\` oraz certyfikat CA):
\`\`\`bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_ENROLLMENT_TOKEN='<WKLEJ_TOKEN_Z_KROKU_1>' WAZUH_AGENT_GROUP='${group}' apt-get install -y wazuh-agent
${a.linux_command_monitoring ? 'echo "wazuh_command.remote_commands=1" | sudo tee -a /var/ossec/etc/local_internal_options.conf >/dev/null\n' : ''}sudo systemctl enable --now wazuh-agent
\`\`\``;
      }

      return `### Grupa \`${group}\` (Hosty Microsoft Windows — PowerShell Administrator, HTTPS \`${a.agent_https_port}\`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj token rejestracyjny dla grupy \`${group}\`:
\`\`\`bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \\
  --address "${a.host_fqdn}"${portArg} \\
  --ttl "${a.enrollment_token_default_ttl}" \\
  --max-uses ${a.enrollment_token_max_uses}${embedCaFlag} \\
  --description "Pentest enrollment: ${group}"
\`\`\`

2. **Na hoście Windows (PowerShell jako Administrator)** pobierz oficjalny instalator MSI Wazuh Agent 5.0 i zarejestruj w grupie \`${group}\`:
\`\`\`powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi" -OutFile "$env:TEMP\\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\\wazuh-agent.msi" /q WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" WAZUH_AGENT_GROUP="${group}"
Start-Service -Name WazuhSvc
\`\`\``;
    })
    .join('\n\n---\n\n');

  files['docs/AGENTS-ENROLLMENT.md'] = `# Podłączanie Endpointów Infrastruktury Testowej (\`AGENTS-ENROLLMENT.md\`)

W Wazuh 5.0 agenci komunikują się i rejestrują wyłącznie po protokole **HTTPS (TLS 1.3) na porcie \`${a.agent_https_port}/TCP\`** przy użyciu jednorazowych lub ograniczonych czasowo **tokenów rejestracyjnych** (\`<use_password>${a.auth_disable_shared_password ? 'no' : 'yes'}</use_password>\`).

> **Ważne**: Nazwa \`${a.host_fqdn}\` musi być rozwiązywalna przez DNS z maszyn testowych (lub dodana do \`/etc/hosts\` / \`C:\\Windows\\System32\\drivers\\etc\\hosts\`), ponieważ agenci Wazuh 5.0 rygorystycznie weryfikują zgodność nazwy hosta z polem SAN certyfikatu \`remoted.pem\`.

---

${groupCommands || '_Brak aktywnych zdalnych grup agentów w wybranym profilu._'}

---

## Wariant Rejestracji Bez Zostawiania Tokenu w Historii Powłoki (\`--token-file\`)

Na wrażliwych serwerach, do których pentester może uzyskać dostęp, zamiast zmiennej w linii poleceń zapisz token do pliku tymczasowego \`0600\` i wywołaj \`wazuh-agent-auth --token-file\`:

\`\`\`bash
umask 077
cat > /tmp/wazuh.token <<'EOF'
<WKLEJ_TOKEN>
EOF
sudo /var/ossec/bin/wazuh-agent-auth --token-file /tmp/wazuh.token --groups "linux-servers"
shred -u /tmp/wazuh.token
sudo systemctl enable --now wazuh-agent
\`\`\`

---

## Sekcja \`<active-response>\` oraz \`<allowlist>\` w Lokalnym \`ossec.conf\` Końcówek

W architekturze Wazuh 5.0 sekcja \`<active-response>\` (wraz z listą chronionych adresów \`<allowlist>\`) odczytywana jest **wyłącznie z lokalnego pliku \`ossec.conf\` agenta** (jest ignorowana w centralnym \`agent.conf\`).

- **Lokalny \`/var/ossec/etc/ossec.conf\` na endpointach Linux**:
\`\`\`xml
  <active-response>
    <disabled>${a.active_response_enabled ? 'no' : 'yes'}</disabled>
    <ca_store>/var/ossec/etc/wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
${allowlistXmlLines}
  </active-response>
\`\`\`
${a.enable_windows_agents_monitoring ? `
- **Lokalny \`C:\\Program Files (x86)\\ossec-agent\\ossec.conf\` na endpointach Windows** (zgodnie z Q108: \`disabled=${!a.windows_active_response_enabled_agent || !a.active_response_enabled ? 'yes' : 'no'}\`):
\`\`\`xml
  <active-response>
    <disabled>${!a.windows_active_response_enabled_agent || !a.active_response_enabled ? 'yes' : 'no'}</disabled>
    <ca_store>wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
${allowlistXmlLines}
  </active-response>
\`\`\`
` : ''}
---

## Zarządzanie i Unieważnianie Tokenów Przed Rozpoczęciem Pentestu

Po podpięciu wszystkich maszyn testowych wylistuj i **unieważnij pozostałe aktywne tokeny**, aby pentester po przejęciu pojedynczej stacji nie mógł użyć znalezionego tokenu do rejestracji fałszywych agentów:

\`\`\`bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --list-enrollment-tokens
sudo /var/wazuh-manager/bin/wazuh-manager-authd --purge-enrollment-tokens --all --force
\`\`\`
`;

  files['docs/MANUAL-UI.md'] = `# Czynności Interaktywne i Weryfikacja w Wazuh Dashboard (\`MANUAL-UI.md\`)

Zgodnie z przyjętą hierarchią IaC (1. Pliki -> 2. REST API -> 3. Interfejs WWW), zdecydowana większość konfiguracji nakładana jest automatycznie przez \`./deploy.sh\`. Poniższa lista obejmuje **wyłącznie** kroki, które w Wazuh 5.0 wymagają interaktywnego zatwierdzenia lub testu wizualnego w przeglądarce (\`https://${a.host_fqdn}:${a.dashboard_port}\`).

## 1. Weryfikacja połączenia Dashboard <-> Server API
1. Zaloguj się do \`https://${a.host_fqdn}:${a.dashboard_port}\` jako \`admin\` (hasło \`WAZUH_INDEXER_ADMIN_PASSWORD\` z sejfu).
2. Przejdź do **Dashboard management -> Server API** i potwierdź, że karta \`default\` (\`https://localhost:55000\`, \`run_as: true\`) ma status **Online**.

${a.enable_custom_wcs_decoders ? `## 2. Walidacja Log Test i promocja przestrzeni \`Draft -> Test -> Custom\` w Ruleset Management
W Wazuh 5.0 promocja zawartości z przestrzeni \`Draft\` do produkcyjnej przestrzeni \`Custom\` posiada interaktywną bramkę bezpieczeństwa z podglądem elementów oznaczonych do nadpisania:
1. Otwórz **Ruleset management -> Overview** i upewnij się, że selektor przestrzeni (prawy górny róg) wskazuje **Draft**.
2. Utwórz/zweryfikuj integracje \`custom-core\` (kategoria *Unclassified*) oraz \`${a.custom_integration_name}\` (kategoria *System Activity*) i wklej przygotowane pliki YAML z katalogów \`detection/decoders/\` oraz \`detection/sigma-rules/\` w edytorze YAML (**Decoders -> Create -> YAML Editor** oraz **Rules -> Create -> YAML Editor**).
3. W **Overview -> Space actions -> Edit** potwierdź ustawienie Root Decodera na \`decoder/core-wazuh-message/0\`.
4. Kliknij **Space actions -> Promote**, wpisz \`promote\`, aby przenieść zawartość do przestrzeni **Test**.
5. Otwórz **Ruleset management -> Log test**, przełącz przestrzeń na **Test**, wybierz integrację \`${a.custom_integration_name}\` i wklej przykładowy log HTTP/JSON w celu potwierdzenia poprawnej ekstrakcji pól WCS i dopasowania reguły Sigma.
6. Wróć do **Overview** (w przestrzeni **Test**), wybierz **Space actions -> Promote** i wypromuj przetestowaną zawartość do przestrzeni **Custom**.
7. W **Ruleset management -> Detectors** zweryfikuj lub aktywuj detektor \`wazuh5-pentest-custom-detector-${a.deployment_env_name}\` na indeksach \`wazuh-events-v5-*\` (interwał: \`${a.security_analytics_detector_interval}\`).
` : ''}
${a.active_response_enabled ? `## 3. Potwierdzenie kanałów i monitora Active Response w module Explore
1. Przejdź do **Explore -> Active Responses** i potwierdź obecność kanału \`pentest_block_attacker_ip\` (\`custom-block-attacker-ip.py\`, Location: *Local*, Type: *Stateful*, Timeout: \`${a.active_response_block_ip_timeout_sec}\` s)${a.active_response_host_quarantine ? ' oraz `pentest_quarantine_host` (`custom-quarantine-host.py`)' : ''}.
2. W **Explore -> Alerting -> Monitors** zweryfikuj, że monitor \`[Pentest] Active Response Monitor (${a.deployment_env_name})\` jest w stanie **Enabled**.
` : ''}
${a.auth_identity_provider !== 'internal_only' ? `## 4. Test logowania SSO / LDAPS (\`${a.auth_identity_provider}\`)
1. W oknie prywatnym (Incognito) otwórz \`https://${a.host_fqdn}:${a.dashboard_port}\` i przetestuj logowanie kontem z grupy \`${a.sso_admin_backend_role}\` oraz \`${a.sso_analyst_backend_role}\`.
2. Potwierdź poprawne mapowanie uprawnień w prawym górnym menu profilu użytkownika (*View roles and identities*).
` : ''}
## 5. Przygotowanie widoku Case Management na czas porównania pentestowego
1. Przejdź do **Threat intelligence -> Threat Hunting -> Findings** i zapisz filtr widoku dla grupy obserwowanych hostów testowych.
2. Podczas pentestu otwieraj incydenty przyciskiem **Open case** bezpośrednio z wybranych rekordów *Findings*, co ułatwi zestawienie czasów detekcji (MTTD) z dotychczasową instancją.
`;

  return files;
}

function buildScriptsAndDocsFiles(answers) {
  return {
    ...buildBashScripts(answers),
    ...buildMarkdownDocs(answers)
  };
}

module.exports = { buildScriptsAndDocsFiles };
