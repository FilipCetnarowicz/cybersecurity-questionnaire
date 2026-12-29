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

MANAGER_CA="/etc/wazuh-manager/export/ca.pem"
INDEXER_CA="/etc/wazuh-indexer/export/ca.pem"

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

# 2. Utworzenie ról RBAC w Manager API (idempotentnie)
jq -c '.roles[]' "${CONFIG_ROOT}/api/manager/rbac-roles.json" | while read -r role_obj; do
  role_name="$(printf '%s' "${role_obj}" | jq -r '.name')"
  existing="$(curl -fsSL --cacert "${MANAGER_CA}" -H "Authorization: Bearer ${JWT}" "https://127.0.0.1:55000/security/roles?search=${role_name}" | jq '.data.total_affected_items')"
  if [[ "${existing}" == "0" ]]; then
    curl -fsSL --cacert "${MANAGER_CA}" -X POST "https://127.0.0.1:55000/security/roles" \
      -H "Authorization: Bearer ${JWT}" -H "Content-Type: application/json" \
      -d "${role_obj}" >/dev/null
    log_ok "Utworzono rolę Manager API: ${role_name}"
  fi
done

# 3. Dynamiczne ustawienia klastra Wazuh Indexer (Content Manager / Detektory / Active Response)
curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
  -X PUT "https://127.0.0.1:9200/_cluster/settings" \
  -H "Content-Type: application/json" \
  -d @"${CONFIG_ROOT}/api/indexer/cluster-settings.json" >/dev/null
log_ok "Zastosowano dynamiczne ustawienia klastra Wazuh Indexer."

# 4. Polityki retencji ISM (findings oraz raw events)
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

# 5. Lokalne repozytorium snapshotów
if [[ -f "${CONFIG_ROOT}/api/indexer/snapshot-repository.json" ]]; then
  curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
    -X PUT "https://127.0.0.1:9200/_snapshot/wazuh_pentest_evidence_repo" \
    -H "Content-Type: application/json" \
    -d @"${CONFIG_ROOT}/api/indexer/snapshot-repository.json" >/dev/null
  log_ok "Skonfigurowano repozytorium snapshotów: wazuh_pentest_evidence_repo"
fi

# 6. Kanały OpenSearch Notifications (jeśli podano sekret webhooka w zmiennej WAZUH_WEBHOOK_SECRET)
if [[ -f "${CONFIG_ROOT}/api/indexer/notification-channels.json" ]]; then
  WEBHOOK_TOKEN="${WAZUH_WEBHOOK_SECRET:-UNSET_SEE_SECRETS_MD}"
  TMP_CHAN="$(mktemp)"
  sed "s/__WEBHOOK_SECRET_INJECTED_AT_DEPLOY_TIME__/${WEBHOOK_TOKEN}/g" "${CONFIG_ROOT}/api/indexer/notification-channels.json" > "${TMP_CHAN}"
  chan_id="$(jq -r '.config_id' "${TMP_CHAN}")"
  http_code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" "https://127.0.0.1:9200/_plugins/_notifications/configs/${chan_id}")"
  if [[ "${http_code}" == "404" ]]; then
    curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
      -X POST "https://127.0.0.1:9200/_plugins/_notifications/configs" \
      -H "Content-Type: application/json" \
      -d @"${TMP_CHAN}" >/dev/null || log_warn "Pominięto rejestrację kanału powiadomień (sprawdź docs/SECRETS.md)."
  fi
  rm -f "${TMP_CHAN}"
fi

log_ok "Etap 08 zakończony pomyślnie."
