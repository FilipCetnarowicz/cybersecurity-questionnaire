#!/usr/bin/env bash
# Etap 04: Wdrożenie konfiguracji Wazuh Indexera (OpenSearch 3.x) i inicjalizacja bezpieczeństwa
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 04: Konfiguracja Wazuh Indexer (OpenSearch 3.x) ==="

install_config_file "${CONFIG_ROOT}/indexer/opensearch.yml" "/etc/wazuh-indexer/opensearch.yml" "root:wazuh-indexer" "0660"
install_config_file "${CONFIG_ROOT}/indexer/jvm.options" "/etc/wazuh-indexer/jvm.options" "root:wazuh-indexer" "0660"

# Brak proxy wychodzącego

install_config_file "${CONFIG_ROOT}/indexer/opensearch-security/config.yml" "/etc/wazuh-indexer/opensearch-security/config.yml" "root:wazuh-indexer" "0640"
install_config_file "${CONFIG_ROOT}/indexer/opensearch-security/roles.yml" "/etc/wazuh-indexer/opensearch-security/roles.yml" "root:wazuh-indexer" "0640"
install_config_file "${CONFIG_ROOT}/indexer/opensearch-security/roles_mapping.yml" "/etc/wazuh-indexer/opensearch-security/roles_mapping.yml" "root:wazuh-indexer" "0640"

if [[ "${DRY_RUN}" == "1" ]]; then
  exit 0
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

# Jeśli w internal_users.yml nie pozostał placeholder, aplikujemy zmiany RBAC; przy pierwszym starcie uruchamiamy indexer-security-init.sh
if [[ ! -f /var/lib/wazuh-indexer/.security_initialized ]]; then
  /usr/share/wazuh-indexer/bin/indexer-security-init.sh
  touch /var/lib/wazuh-indexer/.security_initialized
fi

log_ok "Etap 04 zakończony pomyślnie."
