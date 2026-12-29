#!/usr/bin/env bash
# Etap 99: Kompleksowy Smoke-Test powdrożeniowy Wazuh 5.0 przed rozpoczęciem pentestu
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 99: Smoke-Test gotowości bojowej Wazuh 5.0 ==="

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Pominięcie testów usług uruchomieniowych."
  exit 0
fi

FAILURES=0
check_service() {
  local svc="$1"
  if systemctl is-active --quiet "${svc}"; then
    log_ok "Usługa aktywna: ${svc}"
  else
    log_error "Usługa NIE działa: ${svc}"
    FAILURES=$((FAILURES + 1))
  fi
}

check_service "wazuh-indexer"
check_service "wazuh-manager"
check_service "wazuh-dashboard"
check_service "wazuh-agent"

# 1. Natywne testy konfiguracji i poświadczeń Wazuh 5.0
if /var/wazuh-manager/bin/wazuh-manager-control check; then
  log_ok "wazuh-manager-control check: konfiguracja i poświadczenia poprawne."
else
  log_error "wazuh-manager-control check zgłosił błąd!"
  FAILURES=$((FAILURES + 1))
fi

# 2. Sprawdzenie obecności FQDN w polu SAN certyfikatu listenera agentów (1517/TCP)
if openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName | grep -Fq "wazuh-bench.lab.internal"; then
  log_ok "Certyfikat remoted.pem zawiera wymagany wpis SAN: wazuh-bench.lab.internal"
else
  log_error "Certyfikat remoted.pem NIE zawiera wpisu SAN: wazuh-bench.lab.internal (ryzyko błędu 9025 przy tokenach!)"
  FAILURES=$((FAILURES + 1))
fi

# 3. Sprawdzenie komunikacji Wazuh Manager -> Wazuh Indexer przy użyciu klucza z wazuh-manager-keystore
MGR_IDX_PASS="$(/var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k password -g)"
CLUSTER_STATUS="$(curl -fsSL --cacert /etc/wazuh-manager/certs/indexer-ca.pem -u "wazuh-manager:${MGR_IDX_PASS}" "https://127.0.0.1:9200/_cluster/health" | jq -r '.status')"
if [[ "${CLUSTER_STATUS}" == "green" || "${CLUSTER_STATUS}" == "yellow" ]]; then
  log_ok "Połączenie Manager -> Indexer aktywne (status klastra OpenSearch 3: ${CLUSTER_STATUS})"
else
  log_error "Nieprawidłowy status klastra Indexer: ${CLUSTER_STATUS}"
  FAILURES=$((FAILURES + 1))
fi

# 4. Lista węzłów i podpiętych agentów
/var/wazuh-manager/bin/cluster_control -l
/var/wazuh-manager/bin/cluster_control -a || true

# 5. Opcjonalne wstrzyknięcie bezpiecznego zdarzenia testowego (canary log)
CANARY_ID="WAZUH5-SMOKE-$(date +%s)"
logger -t "wazuh5-pentest-canary" "Canary security verification event id=${CANARY_ID} outcome=failure user=qtest-canary src=198.51.100.99"
log_ok "Wysłano bezpieczne zdarzenie testowe Canary do journald/syslog (ID: ${CANARY_ID}). Sprawdź indeks wazuh-events-v5-system-activity w Dashboardzie."

if [[ "${FAILURES}" -gt 0 ]]; then
  log_error "Smoke-test wykrył problemy (${FAILURES}). Przejrzyj powyższe komunikaty przed startem pentestu."
  exit 1
fi

log_ok "Wszystkie testy zakończone sukcesem! Instancja Wazuh 5.0 (wazuh5-pentest-bench) jest gotowa do pentestu."
