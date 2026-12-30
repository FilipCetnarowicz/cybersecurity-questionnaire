#!/usr/bin/env bash
# Etap 09: Wdrożenie monitorów OpenSearch Alerting (korelacja + Active Response), detektorów i synchronizacja CTI
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 09: Wdrożenie detekcji Sigma, dekoderów WCS i monitorów Alerting ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Pominięcie wywołań sieciowych API dla detekcji i monitorów Alerting."
  exit 0
fi

INDEXER_ADMIN_PASS="${WAZUH_INDEXER_ADMIN_PASSWORD:-}"
if [[ -z "${INDEXER_ADMIN_PASS}" && -f /etc/wazuh-indexer/export/credentials.env ]]; then
  INDEXER_ADMIN_PASS="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2- | tr -d '"' || true)"
fi
INDEXER_CA="/etc/wazuh-indexer/certs/root-ca.pem"

# 1. Rejestracja wszystkich monitorów w OpenSearch Alerting (per-bucket korelacja oraz doc_level Active Response)
for monitor_file in "${CONFIG_ROOT}"/api/indexer/monitor-*.json; do
  [[ -f "${monitor_file}" ]] || continue
  mon_name="$(jq -r '.name' "${monitor_file}")"
  exists="$(curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
    -X POST "https://127.0.0.1:9200/_plugins/_alerting/monitors/_search" \
    -H "Content-Type: application/json" \
    -d "{\"query\":{\"match_phrase\":{\"monitor.name\":\"${mon_name}\"}}}" | jq '.hits.total.value // 0' 2>/dev/null || echo 0)"
  if [[ "${exists}" == "0" ]]; then
    curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
      -X POST "https://127.0.0.1:9200/_plugins/_alerting/monitors" \
      -H "Content-Type: application/json" \
      -d @"${monitor_file}" >/dev/null
    log_ok "Wdrożono monitor Alerting: ${mon_name}"
  else
    log_info "Monitor Alerting już istnieje: ${mon_name}"
  fi
done

# 2. Opcjonalna rejestracja detektora Security Analytics (detector-pentest-custom.json)
if [[ -f "${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json" ]]; then
  det_name="$(jq -r '.name' "${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json")"
  det_exists="$(curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
    -X POST "https://127.0.0.1:9200/_plugins/_security_analytics/detectors/_search" \
    -H "Content-Type: application/json" \
    -d "{\"query\":{\"match_phrase\":{\"detector.name\":\"${det_name}\"}}}" | jq '.hits.total.value // 0' 2>/dev/null || echo 0)"
  if [[ "${det_exists}" == "0" ]]; then
    curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
      -X POST "https://127.0.0.1:9200/_plugins/_security_analytics/detectors" \
      -H "Content-Type: application/json" \
      -d @"${CONFIG_ROOT}/api/indexer/detector-pentest-custom.json" >/dev/null 2>&1 && \
      log_ok "Utworzono detektor Security Analytics: ${det_name}" || \
      log_info "Detektor ${det_name} zostanie aktywowany po promocji przestrzeni Custom w Ruleset Management (docs/MANUAL-UI.md)."
  fi
fi

# 3. Wyzwolenie synchronizacji katalogu Wazuh CTI w Content Managerze
curl -fsSL --cacert "${INDEXER_CA}" -u "admin:${INDEXER_ADMIN_PASS}" \
  -X POST "https://127.0.0.1:9200/_plugins/_content_manager/update" >/dev/null 2>&1 || \
  log_info "Synchronizacja katalogu Content Manager działa w tle zgodnie z harmonogramem."

log_info "Pliki customowych dekoderów YAML (detection/decoders/) i reguł Sigma (detection/sigma-rules/) są gotowe do promocji Draft -> Test -> Custom (zob. docs/MANUAL-UI.md)."
log_ok "Etap 09 zakończony pomyślnie."
