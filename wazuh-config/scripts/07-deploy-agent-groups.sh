#!/usr/bin/env bash
# Etap 07: Tworzenie grup centralnych agentów, atomowa dystrybucja agent.conf, skrypty Active Response i lokalny agent
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 07: Wdrożenie grup centralnych agent.conf i lokalnego agenta ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  for conf in "${CONFIG_ROOT}"/agents/groups/*/agent.conf; do
    [[ -f "${conf}" ]] || continue
    xmllint --noout "${conf}"
    log_info "[DRY-RUN] Zwalidowano XML: ${conf}"
  done
  if [[ -f "${CONFIG_ROOT}/system/local-agent-ossec.conf" ]]; then
    xmllint --noout "${CONFIG_ROOT}/system/local-agent-ossec.conf"
    log_info "[DRY-RUN] Zwalidowano XML: ${CONFIG_ROOT}/system/local-agent-ossec.conf"
  fi
  exit 0
fi

for group_dir in "${CONFIG_ROOT}"/agents/groups/*; do
  [[ -d "${group_dir}" ]] || continue
  group_name="$(basename "${group_dir}")"
  src_conf="${group_dir}/agent.conf"
  [[ -f "${src_conf}" ]] || continue

  if [[ ! -d "/etc/wazuh-manager/shared/${group_name}" ]]; then
    /var/wazuh-manager/bin/agent_groups -a -g "${group_name}" -q || install -d -m 0770 -o wazuh-manager -g wazuh-manager "/etc/wazuh-manager/shared/${group_name}"
  fi

  # Atomowy zapis przez plik z kropką (.agent.conf.tmp), który Wazuh 5.0 pomija podczas synchronizacji do czasu mv
  tmp_target="/etc/wazuh-manager/shared/${group_name}/.agent.conf.tmp"
  final_target="/etc/wazuh-manager/shared/${group_name}/agent.conf"
  backup_file_if_exists "${final_target}"
  install -m 0660 -o wazuh-manager -g wazuh-manager "${src_conf}" "${tmp_target}"
  /var/wazuh-manager/bin/verify-agent-conf -f "${tmp_target}"
  mv -f "${tmp_target}" "${final_target}"
  log_ok "Wdrożono i zwalidowano grupę centralną: ${group_name}"
done

# Wdrożenie skryptów Active Response na lokalnym agencie (jeśli włączone)
if [[ -d "${CONFIG_ROOT}/active-response" && -d "/var/ossec/active-response/bin" ]]; then
  for ar_script in "${CONFIG_ROOT}"/active-response/*.py; do
    [[ -f "${ar_script}" ]] || continue
    target_ar="/var/ossec/active-response/bin/$(basename "${ar_script}")"
    install -m 0750 -o root -g wazuh "${ar_script}" "${target_ar}"
    log_ok "Zainstalowano skrypt Active Response: ${target_ar}"
  done
fi

# Konfiguracja i rejestracja lokalnego agenta samo-monitoringu na serwerze Ubuntu 26.04
if dpkg -s wazuh-agent >/dev/null 2>&1; then
  install_config_file "${CONFIG_ROOT}/system/local-agent-ossec.conf" "/var/ossec/etc/ossec.conf" "root:wazuh" "0640"
  install_config_file "${CONFIG_ROOT}/system/local-agent-internal-options.conf" "/var/ossec/etc/local_internal_options.conf" "root:wazuh" "0640"

  # Wstrzyknięcie sekretów chmurowych z /root/wazuh-secrets/cloud.env poza Gitem (jeśli przygotowano wg docs/SECRETS.md)
  if [[ -f /root/wazuh-secrets/cloud.env ]]; then
    # shellcheck disable=SC1091
    . /root/wazuh-secrets/cloud.env
    [[ -n "${O365_CLIENT_ID:-}" ]] && sed -i "s|__O365_CLIENT_ID_MANAGED_ON_HOST__|${O365_CLIENT_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "${MSGRAPH_CLIENT_ID:-}" ]] && sed -i "s|__MSGRAPH_CLIENT_ID_MANAGED_ON_HOST__|${MSGRAPH_CLIENT_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "${MSGRAPH_CLIENT_SECRET:-}" ]] && sed -i "s|__MSGRAPH_SECRET_MANAGED_ON_HOST__|${MSGRAPH_CLIENT_SECRET}|g" /var/ossec/etc/ossec.conf
    [[ -n "${AZURE_LA_WORKSPACE_ID:-}" ]] && sed -i "s|__AZURE_LA_WORKSPACE_ID_MANAGED_ON_HOST__|${AZURE_LA_WORKSPACE_ID}|g" /var/ossec/etc/ossec.conf
    [[ -n "${GITHUB_AUDIT_TOKEN:-}" ]] && sed -i "s|__GITHUB_AUDIT_TOKEN_MANAGED_ON_HOST__|${GITHUB_AUDIT_TOKEN}|g" /var/ossec/etc/ossec.conf
    chmod 0640 /var/ossec/etc/ossec.conf
    chown root:wazuh /var/ossec/etc/ossec.conf
  fi

  if [[ ! -s /var/ossec/etc/client.keys ]]; then
    log_info "Rejestracja lokalnego agenta samo-monitoringu za pomocą jednorazowego tokenu Wazuh 5.0..."
    systemctl stop wazuh-agent || true
    TOKEN_TMP="$(mktemp)"
    chmod 0600 "${TOKEN_TMP}"
    /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
      --address "wazuh-bench.lab.internal" \
      --port "1517" \
      --ttl "15m" \
      --max-uses 1 \
      --embed-ca \
      --description "local-wazuh-self-bootstrap" > "${TOKEN_TMP}"
    /var/ossec/bin/wazuh-agent-auth --token-file "${TOKEN_TMP}"
    rm -f "${TOKEN_TMP}"
  fi
  systemctl enable --now wazuh-agent
fi

log_ok "Etap 07 zakończony pomyślnie."
