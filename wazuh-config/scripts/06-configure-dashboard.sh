#!/usr/bin/env bash
# Etap 06: Wdrożenie konfiguracji Wazuh Dashboard 5.0 (opensearch_dashboards.yml)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 06: Konfiguracja Wazuh Dashboard 5.0 ==="

install_config_file "${CONFIG_ROOT}/dashboard/opensearch_dashboards.yml" "/etc/wazuh-dashboard/opensearch_dashboards.yml" "root:wazuh-dashboard" "0640"

if [[ "${DRY_RUN}" == "1" ]]; then
  exit 0
fi

chown -R root:wazuh-dashboard /etc/wazuh-dashboard/certs
chmod 0750 /etc/wazuh-dashboard/certs
chmod 0640 /etc/wazuh-dashboard/certs/*.pem

systemctl daemon-reload
systemctl enable wazuh-dashboard
systemctl restart wazuh-dashboard

log_ok "Etap 06 zakończony pomyślnie."
