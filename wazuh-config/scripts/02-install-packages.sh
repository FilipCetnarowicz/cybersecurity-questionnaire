#!/usr/bin/env bash
# Etap 02: Instalacja natywnych pakietów APT Wazuh 5.0 (Indexer -> Manager -> Dashboard -> lokalny Agent)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 02: Instalacja pakietów Wazuh 5.0 z oficjalnego repozytorium APT ==="

SECRETS_ENV="/root/wazuh-secrets/credentials.env"

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Sprawdzenie ${SECRETS_ENV} oraz instalacja wazuh-indexer, wazuh-manager, wazuh-dashboard."
  exit 0
fi

# Jeśli pakiety nie są jeszcze zainstalowane, wymagamy pliku credentials.env przygotowanego wg docs/SECRETS.md
if ! dpkg -s wazuh-indexer >/dev/null 2>&1 || ! dpkg -s wazuh-manager >/dev/null 2>&1 || ! dpkg -s wazuh-dashboard >/dev/null 2>&1; then
  if [[ ! -f "${SECRETS_ENV}" ]]; then
    log_error "Brak pliku ${SECRETS_ENV}! Przed pierwszą instalacją wygeneruj 5 haseł wg instrukcji docs/SECRETS.md."
    exit 1
  fi
  if [[ "$(stat -c '%a' "${SECRETS_ENV}")" != "600" ]]; then
    chmod 0600 "${SECRETS_ENV}"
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
  grep '^WAZUH_INDEXER_' "${SECRETS_ENV}" > /etc/wazuh-indexer/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-indexer
fi
chown wazuh-indexer:wazuh-indexer /var/backups/wazuh-snapshots

# 2. Przygotowanie local.env (poświadczenia + SAN certyfikatów) i instalacja wazuh-manager
if ! dpkg -s wazuh-manager >/dev/null 2>&1; then
  install -d -m 0750 /etc/wazuh-manager
  install -m 0600 /dev/null /etc/wazuh-manager/local.env
  grep -E '^(WAZUH_INDEXER_MANAGER_PASSWORD|WAZUH_MANAGER_API_PASSWORD|WAZUH_MANAGER_WUI_PASSWORD)=' "${SECRETS_ENV}" > /etc/wazuh-manager/local.env
  echo "WAZUH_MANAGER_REMOTED_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env
  echo "WAZUH_MANAGER_APID_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-manager
fi

# 3. Przygotowanie local.env (poświadczenia + SAN certyfikatu) i instalacja wazuh-dashboard
if ! dpkg -s wazuh-dashboard >/dev/null 2>&1; then
  install -d -m 0750 /etc/wazuh-dashboard
  install -m 0600 /dev/null /etc/wazuh-dashboard/local.env
  grep -E '^(WAZUH_INDEXER_KIBANASERVER_PASSWORD|WAZUH_MANAGER_WUI_PASSWORD)=' "${SECRETS_ENV}" > /etc/wazuh-dashboard/local.env
  echo "WAZUH_DASHBOARD_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-dashboard/local.env
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-dashboard
fi

# 4. Opcjonalny lokalny wazuh-agent do samo-monitoringu hosta serwera SIEM Wazuh 5.0
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
fi
chown root:wazuh /var/log/wazuh-remote-syslog && systemctl restart rsyslog || true

# Opcjonalne zamrożenie repozytorium APT po instalacji na czas pentestu
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
log_info "Repozytorium APT Wazuh zostało zakomentowane (#deb) w celu ochrony przed niekontrolowanym upgrade."

log_ok "Etap 02 zakończony pomyślnie."
