#!/usr/bin/env bash
# Etap 03: Weryfikacja i aktualizacja certyfikatów PKI / SAN dla Wazuh 5.0 (Strategia: local_ca)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 03: Konfiguracja i weryfikacja PKI / TLS SAN ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Weryfikacja SAN (DNS:wazuh-bench.lab.internal,IP:10.20.30.10) oraz bundla CA."
  exit 0
fi

install -d -m 0750 /etc/wazuh-manager
touch /etc/wazuh-manager/local.env
chmod 0600 /etc/wazuh-manager/local.env
chown root:root /etc/wazuh-manager/local.env

sed -i '/^WAZUH_MANAGER_REMOTED_CERT_SANS=/d' /etc/wazuh-manager/local.env
sed -i '/^WAZUH_MANAGER_APID_CERT_SANS=/d' /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_REMOTED_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_APID_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env

# Sprawdzenie, czy remoted.pem posiada aktualny główny FQDN w SAN; jeśli nie — regeneracja z lokalnego CA
if [[ -f /etc/wazuh-manager/certs/remoted.pem ]]; then
  if ! openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName | grep -Fq "wazuh-bench.lab.internal"; then
    log_info "Aktualizacja certyfikatów remoted.pem oraz apid.pem o pełną listę SAN..."
    systemctl stop wazuh-manager || true
    rm -f /etc/wazuh-manager/certs/remoted.pem /etc/wazuh-manager/certs/remoted-key.pem
    rm -f /etc/wazuh-manager/certs/apid.pem /etc/wazuh-manager/certs/apid-key.pem
    /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install
  fi
fi

# Weryfikacja spójności uprawnień i łańcucha certyfikatów
/usr/share/wazuh-indexer/bin/resolve-credentials.sh --check
/var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check
openssl verify -CAfile /etc/wazuh-manager/certs/root-ca.pem /etc/wazuh-manager/certs/remoted.pem

# Publikacja generacji bundla CA dla agentów 5.0 (GET /cacerts)
/var/wazuh-manager/bin/wazuh-manager-certs stamp || true

# Synchronizacja certyfikatu CA Managera dla Dashboardu
if [[ -f /etc/wazuh-manager/export/ca.pem ]]; then
  install -d -m 0750 /etc/wazuh-dashboard/certs
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-manager/export/ca.pem /etc/wazuh-dashboard/certs/manager-ca.pem
fi
if [[ -f /etc/wazuh-indexer/export/ca.pem ]]; then
  install -m 0640 -o root -g wazuh-manager /etc/wazuh-indexer/export/ca.pem /etc/wazuh-manager/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-indexer/export/ca.pem /etc/wazuh-dashboard/certs/indexer-ca.pem
fi

log_ok "Etap 03 zakończony pomyślnie."
