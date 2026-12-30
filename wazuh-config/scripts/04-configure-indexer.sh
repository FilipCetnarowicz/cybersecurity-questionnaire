#!/usr/bin/env bash
# Etap 04: Wdrożenie konfiguracji Wazuh Indexera 5.0 (OpenSearch 3.x) i inicjalizacja bezpieczeństwa
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 04: Konfiguracja Wazuh Indexer 5.0 (OpenSearch 3.x) ==="

install_config_file "${CONFIG_ROOT}/indexer/opensearch.yml" "/etc/wazuh-indexer/opensearch.yml" "root:wazuh-indexer" "0660"
install_config_file "${CONFIG_ROOT}/indexer/jvm.options" "/etc/wazuh-indexer/jvm.options" "root:wazuh-indexer" "0660"
install_config_file "${CONFIG_ROOT}/indexer/wazuh-indexer-security/config.yml" "/etc/wazuh-indexer/wazuh-indexer-security/config.yml" "root:wazuh-indexer" "0640"

# Brak proxy wychodzącego — bezpośrednia synchronizacja Wazuh CTI

if [[ "${DRY_RUN}" == "1" ]]; then
  exit 0
fi

# Dynamiczna synchronizacja admin_dn oraz nodes_dn w formacie RFC2253 z rzeczywistymi certyfikatami X.509
if [[ -f /etc/wazuh-indexer/certs/admin.pem ]]; then
  REAL_ADMIN_DN="$(openssl x509 -in /etc/wazuh-indexer/certs/admin.pem -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  if [[ -n "${REAL_ADMIN_DN}" ]] && ! grep -Fq "\"${REAL_ADMIN_DN}\"" /etc/wazuh-indexer/opensearch.yml; then
    sed -i "/^plugins.security.authcz.admin_dn:/a\  - \"${REAL_ADMIN_DN}\"" /etc/wazuh-indexer/opensearch.yml
  fi
fi
if [[ -f /etc/wazuh-indexer/certs/indexer.pem ]]; then
  REAL_NODE_DN="$(openssl x509 -in /etc/wazuh-indexer/certs/indexer.pem -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  if [[ -n "${REAL_NODE_DN}" ]] && ! grep -Fq "\"${REAL_NODE_DN}\"" /etc/wazuh-indexer/opensearch.yml; then
    sed -i "/^plugins.security.nodes_dn:/a\  - \"${REAL_NODE_DN}\"" /etc/wazuh-indexer/opensearch.yml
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
  /usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-f /etc/wazuh-indexer/wazuh-indexer-security/config.yml -t config -icl -nhnv" || \
    log_warn "Pominięto przeładowanie config.yml (uzupełnij sekrety IdP wg docs/SECRETS.md, jeśli skonfigurowano LDAP/SAML)."
fi

log_ok "Etap 04 zakończony pomyślnie."
