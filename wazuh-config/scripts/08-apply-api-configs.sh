#!/usr/bin/env bash
# Etap 08: Wdrożenie konfiguracji przez REST API (Wazuh Manager API :55000 oraz Wazuh Indexer API :9200)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 08: Konfiguracja poprzez REST API (Manager :55000 & Indexer :9200) ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  for jf in "${CONFIG_ROOT}"/api/manager/*.json "${CONFIG_ROOT}"/api/indexer/*.json; do
    [[ -f "${jf}" ]] || continue
    jq empty "${jf}"
    log_info "[DRY-RUN] Poprawny ładunek JSON: ${jf}"
  done
  exit 0
fi

# Pobranie poświadczeń z bezpiecznych plików eksportu root lub zmiennych środowiskowych
INDEXER_ADMIN_PASS="${WAZUH_INDEXER_ADMIN_PASSWORD:-}"
if [[ -z "${INDEXER_ADMIN_PASS}" && -f /etc/wazuh-indexer/export/credentials.env ]]; then
  INDEXER_ADMIN_PASS="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2- | tr -d '"' || true)"
fi

MANAGER_API_PASS="${WAZUH_MANAGER_API_PASSWORD:-}"
if [[ -z "${MANAGER_API_PASS}" && -f /etc/wazuh-manager/export/credentials.env ]]; then
  MANAGER_API_PASS="$(grep '^WAZUH_MANAGER_API_PASSWORD=' /etc/wazuh-manager/export/credentials.env | cut -d= -f2- | tr -d '"' || true)"
fi

if [[ -z "${INDEXER_ADMIN_PASS}" || -z "${MANAGER_API_PASS}" ]]; then
  log_error "Brak poświadczeń API w zmiennych środowiskowych lub /etc/wazuh-*/export/credentials.env. Przekaż zmienne wg docs/SECRETS.md."
  exit 1
fi

MANAGER_CA="/etc/wazuh-manager/certs/root-ca.pem"
INDEXER_CA="/etc/wazuh-indexer/certs/root-ca.pem"
ADMIN_CERT="/etc/wazuh-indexer/certs/admin.pem"
ADMIN_KEY="/etc/wazuh-indexer/certs/admin-key.pem"

get_manager_jwt() {
  curl -fsSL --cacert "${MANAGER_CA}" -u "wazuh:${MANAGER_API_PASS}" \
    -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"
}

# 1. Aktualizacja /security/config (unieważnia bieżące tokeny JWT — po tym kroku pobieramy nowy token!)
JWT="$(get_manager_jwt)"
curl -fsSL --cacert "${MANAGER_CA}" -X PUT "https://127.0.0.1:55000/security/config" \
  -H "Authorization: Bearer ${JWT}" \
  -H "Content-Type: application/json" \
  -d @"${CONFIG_ROOT}/api/manager/security-config.json" >/dev/null
log_ok "Zaktualizowano /security/config w Wazuh Manager API."

JWT="$(get_manager_jwt)"

# 2. Weryfikacja i rejestracja grup agentów w Wazuh Manager API (api/manager/agent-groups.json)
jq -r '.groups[].group_id' "${CONFIG_ROOT}/api/manager/agent-groups.json" | while read -r gid; do
  [[ -n "${gid}" ]] || continue
  exists="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/groups?groups_list=${gid}" | jq '.data.total_affected_items // 0' 2>/dev/null || echo 0)"
  if [[ "${exists}" == "0" ]]; then
    curl -fsSL --cacert "${MANAGER_CA}" -X POST "https://127.0.0.1:55000/groups" \
      -H "Authorization: Bearer ${JWT}" -H "Content-Type: application/json" \
      -d "{\"group_id\":\"${gid}\"}" >/dev/null || true
    log_ok "Utworzono grupę w Manager API: ${gid}"
  fi
done

# 3. Utworzenie polityk i ról RBAC w Manager API oraz powiązanie rola <-> polityka (idempotentnie)
jq -c '.policies[]' "${CONFIG_ROOT}/api/manager/rbac-policies.json" | while read -r pol_obj; do
  pol_name="$(printf '%s' "${pol_obj}" | jq -r '.name')"
  existing="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/security/policies?search=${pol_name}" | jq '.data.total_affected_items // 0')"
  if [[ "${existing}" == "0" ]]; then
    curl -fsSL --cacert "${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/policies" \
      -H "Authorization: Bearer ${JWT}" -H "Content-Type: application/json" \
      -d "${pol_obj}" >/dev/null
    log_ok "Utworzono politykę RBAC Manager API: ${pol_name}"
  fi
done

jq -c '.roles[]' "${CONFIG_ROOT}/api/manager/rbac-roles.json" | while read -r role_obj; do
  role_name="$(printf '%s' "${role_obj}" | jq -r '.name')"
  pol_name="$(printf '%s' "${role_obj}" | jq -r '.policy_name')"
  role_payload="$(printf '%s' "${role_obj}" | jq '{name: .name}')"
  existing="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/security/roles?search=${role_name}" | jq '.data.total_affected_items // 0')"
  if [[ "${existing}" == "0" ]]; then
    curl -fsSL --cacert "${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/roles" \
      -H "Authorization: Bearer ${JWT}" -H "Content-Type: application/json" \
      -d "${role_payload}" >/dev/null
    log_ok "Utworzono rolę RBAC Manager API: ${role_name}"
  fi
  role_id="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/security/roles?search=${role_name}" | jq -r '.data.affected_items[0].id // empty')"
  pol_id="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/security/policies?search=${pol_name}" | jq -r '.data.affected_items[0].id // empty')"
  if [[ -n "${role_id}" && -n "${pol_id}" ]]; then
    curl -fsSL --cacert "${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/roles/${role_id}/policies?policy_ids=${pol_id}" \
      -H "Authorization: Bearer ${JWT}" >/dev/null 2>&1 || true
  fi
done

# 4. Bezinwazyjne wdrożenie ról i mapowań ról w Wazuh Indexer Security REST API (z certyfikatem admin.pem)
if [[ -f "${ADMIN_CERT}" && -f "${ADMIN_KEY}" ]]; then
  jq -r '.roles | keys[]' "${CONFIG_ROOT}/api/indexer/security-roles.json" | while read -r rname; do
    rbody="$(jq -c --arg r "${rname}" '.roles[$r]' "${CONFIG_ROOT}/api/indexer/security-roles.json")"
    curl -fsSL --cacert "${INDEXER_CA}" --cert "${ADMIN_CERT}" --key "${ADMIN_KEY}" \
      -X PUT "https://127.0.0.1:9200/_plugins/_security/api/roles/${rname}" \
      -H "Content-Type: application/json" -d "${rbody}" >/dev/null
    log_ok "Zaktualizowano rolę OpenSearch Security: ${rname}"
  done

  jq -r '.custom_mappings | keys[]' "${CONFIG_ROOT}/api/indexer/security-roles-mapping.json" | while read -r mname; do
    mbody="$(jq -c --arg m "${mname}" '.custom_mappings[$m]' "${CONFIG_ROOT}/api/indexer/security-roles-mapping.json")"
    curl -fsSL --cacert "${INDEXER_CA}" --cert "${ADMIN_CERT}" --key "${ADMIN_KEY}" \
      -X PUT "https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/${mname}" \
      -H "Content-Type: application/json" -d "${mbody}" >/dev/null
    log_ok "Zaktualizowano mapowanie roli OpenSearch Security: ${mname}"
  done

  SSO_ADMIN_GRP="$(jq -r '.append_all_access_backend_role // empty' "${CONFIG_ROOT}/api/indexer/security-roles-mapping.json")"
  if [[ -n "${SSO_ADMIN_GRP}" ]]; then
    has_grp="$(curl -fsSL --cacert "${INDEXER_CA}" --cert "${ADMIN_CERT}" --key "${ADMIN_KEY}" \
      "https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/all_access" | jq --arg g "${SSO_ADMIN_GRP}" '(.all_access.backend_roles // []) | index($g) != null')"
    if [[ "${has_grp}" != "true" ]]; then
      curl -fsSL --cacert "${INDEXER_CA}" --cert "${ADMIN_CERT}" --key "${ADMIN_KEY}" \
        -X PATCH "https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/all_access" \
        -H "Content-Type: application/json" \
        -d "[{\"op\":\"add\",\"path\":\"/backend_roles/-\",\"value\":\"${SSO_ADMIN_GRP}\"}]" >/dev/null
      log_ok "Dopisano grupę SSO/AD '${SSO_ADMIN_GRP}' do all_access z zachowaniem konta admin."
    fi
  fi
fi

# 5. Dynamiczne ustawienia klastra Wazuh Indexer (Content Manager / limity zasobów / host_deny_list)
curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
  -X PUT "https://127.0.0.1:9200/_cluster/settings" \
  -H "Content-Type: application/json" \
  -d @"${CONFIG_ROOT}/api/indexer/cluster-settings.json" >/dev/null
log_ok "Zastosowano dynamiczne ustawienia klastra Wazuh Indexer."

# 6. Polityki retencji ISM (findings oraz raw events)
for policy_id in "wazuh5-findings-retention-policy:ism-findings-retention.json" "wazuh5-events-retention-policy:ism-events-retention.json"; do
  pid="${policy_id%%:*}"
  pfile="${policy_id##*:}"
  http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" "https://127.0.0.1:9200/_plugins/_ism/policies/${pid}")"
  if [[ "${http_code}" == "404" ]]; then
    curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
      -X PUT "https://127.0.0.1:9200/_plugins/_ism/policies/${pid}" \
      -H "Content-Type: application/json" \
      -d @"${CONFIG_ROOT}/api/indexer/${pfile}" >/dev/null
    log_ok "Utworzono politykę ISM: ${pid}"
  fi
done

# 7. Lokalne repozytorium snapshotów
if [[ -f "${CONFIG_ROOT}/api/indexer/snapshot-repository.json" ]]; then
  curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
    -X PUT "https://127.0.0.1:9200/_snapshot/wazuh_pentest_evidence_repo" \
    -H "Content-Type: application/json" \
    -d @"${CONFIG_ROOT}/api/indexer/snapshot-repository.json" >/dev/null
  log_ok "Skonfigurowano repozytorium snapshotów: wazuh_pentest_evidence_repo"
fi

# 8. Kanały Active Response w module OpenSearch Notifications (config_type: active_response)
if [[ -f "${CONFIG_ROOT}/api/indexer/active-response-channels.json" ]]; then
  jq -c '.channels[]' "${CONFIG_ROOT}/api/indexer/active-response-channels.json" | while read -r ar_chan; do
    ar_id="$(printf '%s' "${ar_chan}" | jq -r '.config_id')"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" "https://127.0.0.1:9200/_plugins/_notifications/configs/${ar_id}")"
    if [[ "${http_code}" == "404" ]]; then
      curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
        -X POST "https://127.0.0.1:9200/_plugins/_notifications/configs" \
        -H "Content-Type: application/json" -d "${ar_chan}" >/dev/null
      log_ok "Zarejestrowano kanał Active Response: ${ar_id}"
    fi
  done
fi

# 9. Zewnętrzne kanały OpenSearch Notifications (SOAR Webhook / Slack / SMTP)
if [[ -f "${CONFIG_ROOT}/api/indexer/notification-channels.json" ]]; then
  WEBHOOK_TOKEN="${WAZUH_WEBHOOK_SECRET:-UNSET_SEE_SECRETS_MD}"
  TMP_CHAN="$(mktemp)"
  sed "s/__WEBHOOK_SECRET_INJECTED_AT_DEPLOY_TIME__/${WEBHOOK_TOKEN}/g" "${CONFIG_ROOT}/api/indexer/notification-channels.json" > "${TMP_CHAN}"

  if jq -e '.sender_account' "${TMP_CHAN}" >/dev/null 2>&1; then
    sender_id="$(jq -r '.sender_account.config_id' "${TMP_CHAN}")"
    sender_body="$(jq -c '.sender_account' "${TMP_CHAN}")"
    sc="$(curl -s -o /dev/null -w '%{http_code}' --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" "https://127.0.0.1:9200/_plugins/_notifications/configs/${sender_id}")"
    if [[ "${sc}" == "404" ]]; then
      curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
        -X POST "https://127.0.0.1:9200/_plugins/_notifications/configs" \
        -H "Content-Type: application/json" -d "${sender_body}" >/dev/null || log_warn "Pominięto konto SMTP sender."
    fi
  fi

  chan_id="$(jq -r '.channel.config_id' "${TMP_CHAN}")"
  chan_body="$(jq -c '.channel' "${TMP_CHAN}")"
  http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" "https://127.0.0.1:9200/_plugins/_notifications/configs/${chan_id}")"
  if [[ "${http_code}" == "404" ]]; then
    curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
      -X POST "https://127.0.0.1:9200/_plugins/_notifications/configs" \
      -H "Content-Type: application/json" \
      -d "${chan_body}" >/dev/null || log_warn "Pominięto rejestrację kanału powiadomień (sprawdź docs/SECRETS.md)."
  fi
  rm -f "${TMP_CHAN}"
fi

log_ok "Etap 08 zakończony pomyślnie."
