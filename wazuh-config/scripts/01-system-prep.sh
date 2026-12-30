#!/usr/bin/env bash
# Etap 01: Przygotowanie i hardening systemu Ubuntu 26.04 LTS pod Wazuh 5.0 Standalone
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 01: Przygotowanie systemu Ubuntu 26.04 LTS ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Weryfikacja Ubuntu 26.04, /etc/hosts, sysctl, chrony NTP, auditd oraz firewalla."
  exit 0
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" ]]; then
    log_warn "Wykryto system inny niż Ubuntu (${ID:-unknown}). Skrypty zoptymalizowano dla Ubuntu 26.04 LTS."
  fi
fi

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  curl gnupg apt-transport-https openssl passwd iproute2 jq tar chrony ca-certificates libxml2-utils \
  auditd audispd-plugins \
  rsyslog rsyslog-gnutls \
  ufw

# Zapewnienie lokalnej rozwiązywalności FQDN dla weryfikacji SAN TLS 1.3 lokalnego agenta
if ! getent hosts "wazuh-bench.lab.internal" >/dev/null 2>&1; then
  printf '%s\t%s\n' "10.20.30.10" "wazuh-bench.lab.internal" >> /etc/hosts
  log_info "Dodano wpis 10.20.30.10 wazuh-bench.lab.internal do /etc/hosts."
fi

timedatectl set-timezone "Europe/Warsaw" || true

# Konfiguracja serwerów NTP w chrony
if [[ -d /etc/chrony/conf.d ]]; then
  cat > /etc/chrony/conf.d/50-wazuh-ntp.conf <<'EOF'
server tempus1.gum.gov.pl iburst
server tempus2.gum.gov.pl iburst
EOF
  systemctl restart chrony || true
fi

# Wgranie parametrów jądra sysctl (vm.max_map_count=262144 + hardening)
install_config_file "${CONFIG_ROOT}/system/99-wazuh-hardening.sysctl.conf" "/etc/sysctl.d/99-wazuh-hardening.conf" "root:root" "0644"
sysctl --system >/dev/null

# Katalog dla snapshotów OpenSearch
install -d -m 0750 /var/backups/wazuh-snapshots

# Katalog dla zdalnego kolektora rsyslog
install -d -m 0750 /var/log/wazuh-remote-syslog
install_config_file "${CONFIG_ROOT}/system/rsyslog-wazuh-remote.conf" "/etc/rsyslog.d/40-wazuh-remote-collector.conf" "root:root" "0644"

# Reguły auditd śledzące zmiany w katalogach Wazuh oraz hardening SSHD
if [[ -d /etc/audit/rules.d ]]; then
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
fi

# Harmonogram codziennego backupu /etc/wazuh-*
install_config_file "${CONFIG_ROOT}/system/wazuh-backup.cron" "/etc/cron.d/wazuh5-config-backup" "root:root" "0600"

# Aplikacja reguł zapory hostowej
bash "${CONFIG_ROOT}/system/firewall-rules.sh"
log_ok "Etap 01 zakończony pomyślnie."
