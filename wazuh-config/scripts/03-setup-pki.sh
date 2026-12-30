#!/usr/bin/env bash
# Etap 03: Konfiguracja, rotacja i weryfikacja PKI / X.509 SAN dla Wazuh 5.0
# Strategia: local_ca (algorytm: rsa_4096, ważność: 365 dni)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

require_root
log_info "=== Etap 03: Konfiguracja i weryfikacja PKI / TLS SAN ==="

PKI_ALGO="rsa_4096"
PKI_VALIDITY_DAYS="365"
FULL_SANS="DNS:wazuh-bench.lab.internal,IP:10.20.30.10,DNS:localhost,IP:127.0.0.1"

if [[ "${DRY_RUN}" == "1" ]]; then
  log_info "[DRY-RUN] Weryfikacja strategii PKI (local_ca, ${PKI_ALGO}, ${PKI_VALIDITY_DAYS}d) oraz SAN (${FULL_SANS})."
  exit 0
fi

for comp_dir in /etc/wazuh-manager /etc/wazuh-dashboard; do
  install -d -m 0750 "${comp_dir}"
  touch "${comp_dir}/local.env"
  chmod 0600 "${comp_dir}/local.env"
  chown root:root "${comp_dir}/local.env"
done

sed -i '/^WAZUH_MANAGER_REMOTED_CERT_SANS=/d; /^WAZUH_MANAGER_APID_CERT_SANS=/d' /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_REMOTED_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env
echo "WAZUH_MANAGER_APID_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-manager/local.env

sed -i '/^WAZUH_DASHBOARD_CERT_SANS=/d' /etc/wazuh-dashboard/local.env
echo "WAZUH_DASHBOARD_CERT_SANS=DNS:wazuh-bench.lab.internal,IP:10.20.30.10" >> /etc/wazuh-dashboard/local.env

generate_custom_local_pki() {
  local ca_dir="/root/wazuh-secrets/local-pki"
  install -d -m 0700 "${ca_dir}"

  if [[ ! -f "${ca_dir}/root-ca.key" || ! -f "${ca_dir}/root-ca.pem" ]]; then
    log_info "Generowanie dedykowanego lokalnego Root CA (${PKI_ALGO}, SHA-384)..."
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "${ca_dir}/root-ca.key"
    chmod 0600 "${ca_dir}/root-ca.key"
    openssl req -x509 -new -key "${ca_dir}/root-ca.key" -sha384 -days 3650 \
      -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=Wazuh-Local-Root-CA" \
      -out "${ca_dir}/root-ca.pem"
  fi

  issue_leaf_cert() {
    local cn="$1"
    local key_out="$2"
    local cert_out="$3"
    local is_client_only="$4"
    local tmp_csr tmp_ext
    tmp_csr="$(mktemp)"
    tmp_ext="$(mktemp)"

    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "${key_out}"
    openssl req -new -key "${key_out}" -sha384 \
      -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=${cn}" \
      -out "${tmp_csr}"

    if [[ "${is_client_only}" == "1" ]]; then
      cat > "${tmp_ext}" <<EOF_EXT
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF_EXT
    else
      cat > "${tmp_ext}" <<EOF_EXT
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = ${FULL_SANS}
EOF_EXT
    fi

    openssl x509 -req -in "${tmp_csr}" \
      -CA "${ca_dir}/root-ca.pem" -CAkey "${ca_dir}/root-ca.key" -CAcreateserial \
      -out "${cert_out}" -days "${PKI_VALIDITY_DAYS}" -sha384 -extfile "${tmp_ext}" >/dev/null 2>&1
    rm -f "${tmp_csr}" "${tmp_ext}"
  }

  systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer 2>/dev/null || true

  install -d -m 0750 /etc/wazuh-indexer/certs /etc/wazuh-manager/certs /etc/wazuh-manager/ca /etc/wazuh-dashboard/certs
  issue_leaf_cert "node-1" "/etc/wazuh-indexer/certs/indexer-key.pem" "/etc/wazuh-indexer/certs/indexer.pem" "0"
  issue_leaf_cert "admin" "/etc/wazuh-indexer/certs/admin-key.pem" "/etc/wazuh-indexer/certs/admin.pem" "1"
  issue_leaf_cert "wazuh-bench.lab.internal" "/etc/wazuh-manager/certs/remoted-key.pem" "/etc/wazuh-manager/certs/remoted.pem" "0"
  issue_leaf_cert "wazuh-bench.lab.internal" "/etc/wazuh-manager/certs/apid-key.pem" "/etc/wazuh-manager/certs/apid.pem" "0"
  issue_leaf_cert "wazuh-bench.lab.internal" "/etc/wazuh-dashboard/certs/dashboard-key.pem" "/etc/wazuh-dashboard/certs/dashboard.pem" "0"

  install -m 0640 -o root -g wazuh-indexer "${ca_dir}/root-ca.pem" /etc/wazuh-indexer/certs/root-ca.pem
  install -m 0600 -o root -g root "${ca_dir}/root-ca.key" /etc/wazuh-manager/ca/root-ca.key
  install -m 0640 -o root -g wazuh-manager "${ca_dir}/root-ca.pem" /etc/wazuh-manager/ca/root-ca.pem
  install -m 0640 -o root -g wazuh-manager "${ca_dir}/root-ca.pem" /etc/wazuh-manager/certs/root-ca.pem
  install -m 0640 -o root -g wazuh-manager "${ca_dir}/root-ca.pem" /etc/wazuh-manager/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard "${ca_dir}/root-ca.pem" /etc/wazuh-dashboard/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard "${ca_dir}/root-ca.pem" /etc/wazuh-dashboard/certs/manager-ca.pem

  install -d -m 0750 /etc/wazuh-indexer/export /etc/wazuh-manager/export
  install -m 0644 "${ca_dir}/root-ca.pem" /etc/wazuh-indexer/export/ca.pem
  install -m 0644 "${ca_dir}/root-ca.pem" /etc/wazuh-manager/export/ca.pem

  chown root:wazuh-indexer /etc/wazuh-indexer/certs/indexer*.pem
  chmod 0640 /etc/wazuh-indexer/certs/indexer*.pem
  chown root:root /etc/wazuh-indexer/certs/admin*.pem
  chmod 0600 /etc/wazuh-indexer/certs/admin*.pem
  chown root:wazuh-manager /etc/wazuh-manager/certs/*.pem
  chmod 0640 /etc/wazuh-manager/certs/*.pem
  chown root:wazuh-dashboard /etc/wazuh-dashboard/certs/*.pem
  chmod 0640 /etc/wazuh-dashboard/certs/*.pem
  log_ok "Wygenerowano komplet certyfikatów lokalnego CA (${PKI_ALGO}, ważność ${PKI_VALIDITY_DAYS} dni, SAN: ${FULL_SANS})."
}

NEED_PKI_REGEN="${WAZUH_FORCE_CUSTOM_PKI:-0}"
if [[ ! -f /etc/wazuh-manager/certs/remoted.pem ]]; then
  NEED_PKI_REGEN=1
elif ! openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName | grep -Fq "wazuh-bench.lab.internal"; then
  NEED_PKI_REGEN=1
elif [[ "${PKI_ALGO}" == "ecdsa_p384" ]] && ! openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -text | grep -Fq "ASN1 OID: secp384r1"; then
  NEED_PKI_REGEN=1
fi

if [[ "${NEED_PKI_REGEN}" == "1" ]]; then
  generate_custom_local_pki
fi

# Weryfikacja spójności uprawnień i łańcucha certyfikatów X.509
if [[ -x /usr/share/wazuh-indexer/bin/resolve-credentials.sh ]]; then
  /usr/share/wazuh-indexer/bin/resolve-credentials.sh --check || log_warn "resolve-credentials.sh zgłosił uwagę dotyczącą niestandardowego PKI."
fi
if [[ -x /var/wazuh-manager/bin/wazuh-manager-resolve-credentials ]]; then
  /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check || log_warn "wazuh-manager-resolve-credentials zgłosił uwagę dotyczącą niestandardowego PKI."
fi
openssl verify -CAfile /etc/wazuh-manager/certs/root-ca.pem /etc/wazuh-manager/certs/remoted.pem

# Publikacja generacji bundla CA dla agentów Wazuh 5.0 (GET /cacerts)
/var/wazuh-manager/bin/wazuh-manager-certs stamp || true

# Synchronizacja certyfikatów CA pomiędzy komponentami na hoście All-in-One
if [[ -f /etc/wazuh-manager/certs/root-ca.pem ]]; then
  install -d -m 0750 /etc/wazuh-dashboard/certs
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-manager/certs/root-ca.pem /etc/wazuh-dashboard/certs/manager-ca.pem
fi
if [[ -f /etc/wazuh-indexer/certs/root-ca.pem ]]; then
  install -m 0640 -o root -g wazuh-manager /etc/wazuh-indexer/certs/root-ca.pem /etc/wazuh-manager/certs/indexer-ca.pem
  install -m 0640 -o root -g wazuh-dashboard /etc/wazuh-indexer/certs/root-ca.pem /etc/wazuh-dashboard/certs/indexer-ca.pem
fi

log_ok "Etap 03 zakończony pomyślnie."
