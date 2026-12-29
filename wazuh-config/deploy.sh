#!/usr/bin/env bash
# Główny orkiestrator IaC dla standalone serwera Wazuh 5.0 na Ubuntu 26.04 LTS
# Środowisko: wazuh5-pentest-bench
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STEPS=(
  "01-system-prep.sh"
  "02-install-packages.sh"
  "03-setup-pki.sh"
  "04-configure-indexer.sh"
  "05-configure-manager.sh"
  "06-configure-dashboard.sh"
  "07-deploy-agent-groups.sh"
  "08-apply-api-configs.sh"
  "09-deploy-detections.sh"
  "99-smoke-test.sh"
)

usage() {
  cat <<'EOF'
Użycie: sudo ./deploy.sh [OPCJA]

Opcje:
  --install          Pełne wdrożenie od zera na czystym Ubuntu 26.04 LTS (etapy 01..99)
  --reconfigure      Idempotentne nałożenie zmienionej konfiguracji i reguł z backupem /etc/wazuh-* (etapy 01, 03..99)
  --step <NR>        Uruchomienie pojedynczego etapu (np. --step 05 lub --step 99)
  --smoke-test       Uruchomienie wyłącznie testów weryfikacyjnych (99-smoke-test.sh)
  --dry-run          Walidacja składni XML/JSON i symulacja kroków bez modyfikacji systemu
  -h, --help         Wyświetlenie pomocy
EOF
}

if [[ $# -eq 0 ]]; then
  usage
  exit 1
fi

WAZUH_DEPLOY_TS="$(date +%Y%m%d-%H%M%S)"
export WAZUH_DEPLOY_TS

MODE=""
TARGET_STEP=""
WAZUH_DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install)
      MODE="install"
      shift
      ;;
    --reconfigure)
      MODE="reconfigure"
      shift
      ;;
    --smoke-test)
      MODE="step"
      TARGET_STEP="99"
      shift
      ;;
    --step)
      MODE="step"
      TARGET_STEP="${2:-}"
      shift 2
      ;;
    --dry-run)
      WAZUH_DRY_RUN=1
      if [[ -z "${MODE}" ]]; then MODE="install"; fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Nieznana opcja: $1" >&2
      usage
      exit 1
      ;;
  esac
done

export WAZUH_DRY_RUN

run_step_script() {
  local script_name="$1"
  bash "${ROOT_DIR}/scripts/${script_name}"
}

case "${MODE}" in
  install)
    for s in "${STEPS[@]}"; do
      run_step_script "${s}"
    done
    ;;
  reconfigure)
    for s in "${STEPS[@]}"; do
      [[ "${s}" == "02-install-packages.sh" ]] && continue
      run_step_script "${s}"
    done
    ;;
  step)
    matched=0
    for s in "${STEPS[@]}"; do
      if [[ "${s}" == "${TARGET_STEP}"* ]]; then
        run_step_script "${s}"
        matched=1
      fi
    done
    if [[ "${matched}" -eq 0 ]]; then
      echo "Nie znaleziono etapu pasującego do prefiksu: ${TARGET_STEP}" >&2
      exit 1
    fi
    ;;
esac
