#!/usr/bin/env bash
# Biblioteka pomocnicza dla idempotentnych skryptów wdrożeniowych Wazuh 5.0 (Ubuntu 26.04 LTS)
set -euo pipefail

CONFIG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BACKUP_BASE="/var/backups/wazuh-deploy"
TIMESTAMP="${WAZUH_DEPLOY_TS:-$(date +%Y%m%d-%H%M%S)}"
BACKUP_DIR="${BACKUP_BASE}/${TIMESTAMP}"
DRY_RUN="${WAZUH_DRY_RUN:-0}"
export CONFIG_ROOT BACKUP_DIR DRY_RUN

log_info()  { printf '\033[1;34m[INFO]\033[0m  %s\n' "$*"; }
log_ok()    { printf '\033[1;32m[OK]\033[0m    %s\n' "$*"; }
log_warn()  { printf '\033[1;33m[WARN]\033[0m  %s\n' "$*" >&2; }
log_error() { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

require_root() {
  if [[ "${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  if [[ "${EUID}" -ne 0 ]]; then
    log_error "Uruchom skrypt z uprawnieniami root (np. sudo ./deploy.sh --install)."
    exit 1
  fi
}

backup_file_if_exists() {
  local target="$1"
  if [[ "${DRY_RUN}" == "1" ]]; then
    log_info "[DRY-RUN] Backup (jeśli istnieje): ${target}"
    return 0
  fi
  if [[ -f "${target}" ]]; then
    install -d -m 0700 "${BACKUP_DIR}"
    local rel="${target#/}"
    local dest_dir
    dest_dir="${BACKUP_DIR}/$(dirname "${rel}")"
    install -d -m 0700 "${dest_dir}"
    cp -a "${target}" "${dest_dir}/"
    log_info "Zarchiwizowano ${target} -> ${dest_dir}/"
  fi
}

install_config_file() {
  local src="$1"
  local dst="$2"
  local owner="$3"
  local mode="$4"

  if [[ ! -f "${src}" ]]; then
    log_error "Brak pliku źródłowego: ${src}"
    exit 1
  fi
  if [[ "${DRY_RUN}" == "1" ]]; then
    log_info "[DRY-RUN] Instalacja ${src} -> ${dst} (${owner} ${mode})"
    return 0
  fi
  backup_file_if_exists "${dst}"
  install -d -m 0750 "$(dirname "${dst}")"
  install -m "${mode}" "${src}" "${dst}"
  chown "${owner}" "${dst}"
  log_ok "Wgrano ${dst} (${owner}, ${mode})"
}
