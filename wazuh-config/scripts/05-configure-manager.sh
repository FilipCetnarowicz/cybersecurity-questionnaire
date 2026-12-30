#!/usr/bin/env bash
# Etap 05: Wdrożenie i walidacja wazuh-manager.conf, api.yaml oraz wazuh-manager-internal-options.conf
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 05: Konfiguracja Wazuh Managera 5.0 ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  xmllint --noout "${CONFIG_ROOT}/manager/wazuh-manager.conf"
  log_info "[DRY-RUN] Plik wazuh-manager.conf przeszedł walidację XML."
  exit 0
fi

# Zachowanie istniejącego 32-znakowego klucza klastra na hoście (lub wygenerowanie nowego kryptograficznie)
EXISTING_KEY=""
if [[ -f /etc/wazuh-manager/wazuh-manager.conf ]]; then
  EXISTING_KEY="$(sed -n 's|.*<key>\([0-9a-fA-F]\{32\}\)</key>.*|\1|p' /etc/wazuh-manager/wazuh-manager.conf | head -n1 || true)"
fi
if [[ -z "${EXISTING_KEY}" ]]; then
  EXISTING_KEY="$(openssl rand -hex 16)"
fi

TMP_CONF="$(mktemp)"
sed "s/__CLUSTER_KEY_MANAGED_ON_HOST__/${EXISTING_KEY}/g" "${CONFIG_ROOT}/manager/wazuh-manager.conf" > "${TMP_CONF}"

backup_file_if_exists "/etc/wazuh-manager/wazuh-manager.conf"
install -m 0660 "${TMP_CONF}" "/etc/wazuh-manager/wazuh-manager.conf"
chown root:wazuh-manager "/etc/wazuh-manager/wazuh-manager.conf"
rm -f "${TMP_CONF}"

install_config_file "${CONFIG_ROOT}/manager/wazuh-manager-internal-options.conf" "/etc/wazuh-manager/wazuh-manager-internal-options.conf" "root:wazuh-manager" "0640"
install_config_file "${CONFIG_ROOT}/manager/api.yaml" "/var/wazuh-manager/api/configuration/api.yaml" "root:wazuh-manager" "0660"

# Natywna walidacja schematu Wazuh 5.0 przed restartem usługi
/var/wazuh-manager/bin/wazuh-manager-conf validate
/var/wazuh-manager/bin/wazuh-manager-apid -t -c /var/wazuh-manager/api/configuration/api.yaml

systemctl daemon-reload
systemctl enable wazuh-manager
systemctl restart wazuh-manager

log_ok "Etap 05 zakończony pomyślnie."
