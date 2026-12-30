# Zarządzanie Sekretami i Kluczami Poza GitHubem (`SECRETS.md`)

Żadne hasło, klucz prywatny TLS, klucz klastra ani token API **nie znajduje się w repozytorium Git**. Przed uruchomieniem `sudo ./deploy.sh --install` na serwerze Ubuntu 26.04 LTS wykonaj poniższe kroki w wybranym wariancie zarządzania sekretami.

## Wymagania polityki haseł Wazuh 5.0

Instalator i resolver poświadczeń (`wazuh-manager-resolve-credentials` oraz `resolve-credentials.sh`) wymagają **5 haseł systemowych** o długości **12–64 znaków**, zawierających wyłącznie znaki `A-Z a-z 0-9 . , _ + : @ % ^ = ~ -` (co najmniej 1 wielka litera, 1 mała, 1 cyfra i 1 dozwolony symbol; **zakaz spacji przed/po znaku `=` i zakaz słowa `export` w `local.env`**):

1. `WAZUH_INDEXER_ADMIN_PASSWORD` — główne konto `admin` do Wazuh Dashboard oraz Indexer REST API (`:9200`).
2. `WAZUH_INDEXER_KIBANASERVER_PASSWORD` — wewnętrzne połączenie Dashboard -> Indexer (`kibanaserver`).
3. `WAZUH_INDEXER_MANAGER_PASSWORD` — wewnętrzny konektor C++ Manager -> Indexer (`wazuh-manager`, trafia do AES-256 `wazuh-manager-keystore`).
4. `WAZUH_MANAGER_API_PASSWORD` — superużytkownik `wazuh` w Wazuh Manager API (`:55000`).
5. `WAZUH_MANAGER_WUI_PASSWORD` — konto techniczne `wazuh-internal-client` dla komunikacji Dashboard -> Manager API.

---

## Wariant A: Bitwarden (Sejf zespołu SecOps / `bw` CLI)

### Krok A1 — Wygenerowanie i zapis 5 haseł w Bitwarden oraz na hoście przed instalacją

Na stacji roboczej lub bezpośrednio w sesji root na serwerze Ubuntu 26.04 zaloguj się do Bitwarden CLI i utwórz wpis w kolekcji SecOps, a następnie wystaw tymczasowy plik `/root/wazuh-secrets/credentials.env` (`0600`):

```bash
sudo -i
install -d -m 0700 /root/wazuh-secrets

wazuh_gen_pw() {
  local pw
  while :; do
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9.,_+:@%^=~-' < /dev/urandom | head -c 32)
    [[ $pw =~ [A-Z] && $pw =~ [a-z] && $pw =~ [0-9] && $pw =~ [.,_+:@%^=~-] ]] && break
  done
  printf '%s\n' "$pw"
}

umask 077
cat > /root/wazuh-secrets/credentials.env <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD="$(wazuh_gen_pw)"
WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(wazuh_gen_pw)"
WAZUH_INDEXER_MANAGER_PASSWORD="$(wazuh_gen_pw)"
WAZUH_MANAGER_API_PASSWORD="$(wazuh_gen_pw)"
WAZUH_MANAGER_WUI_PASSWORD="$(wazuh_gen_pw)"
EOF
```

Zapisz zawartość w sejfie Bitwarden (jako *Secure Note* dla środowiska `wazuh5-pentest-bench`):

```bash
export BW_SESSION="$(bw unlock --raw)"
NOTES_CONTENT="$(cat /root/wazuh-secrets/credentials.env)"
bw get template item | jq \
  --arg name "Wazuh 5.0 - wazuh5-pentest-bench" \
  --arg notes "$NOTES_CONTENT" \
  '.type = 2 | .secureNote.type = 0 | .name = $name | .notes = $notes' \
  | bw encode | bw create item
bw lock
```

---

## Wariant B1: Automatyczne pobieranie z HashiCorp Vault (KV v2 / Vault Agent)

### Krok B1.1 — Umieszczenie sekretów w silniku KV v2 HashiCorp Vault

```bash
vault kv put secret/secops/wazuh/wazuh5-pentest-bench \
  indexer_admin_password="<SILNE_HASLO_1>" \
  indexer_kibanaserver_password="<SILNE_HASLO_2>" \
  indexer_manager_password="<SILNE_HASLO_3>" \
  manager_api_password="<SILNE_HASLO_4>" \
  manager_wui_password="<SILNE_HASLO_5>" \
  webhook_secret="<TOKEN_SOAR_WEBHOOK>"
```

### Krok B1.2 — Renderowanie `/root/wazuh-secrets/credentials.env` na Ubuntu 26.04 (AppRole / Vault CLI)

```bash
sudo -i
install -d -m 0700 /root/wazuh-secrets
umask 077

vault kv get -format=json secret/secops/wazuh/wazuh5-pentest-bench | jq -r '.data.data |
  "WAZUH_INDEXER_ADMIN_PASSWORD=\"" + .indexer_admin_password + "\"\n" +
  "WAZUH_INDEXER_KIBANASERVER_PASSWORD=\"" + .indexer_kibanaserver_password + "\"\n" +
  "WAZUH_INDEXER_MANAGER_PASSWORD=\"" + .indexer_manager_password + "\"\n" +
  "WAZUH_MANAGER_API_PASSWORD=\"" + .manager_api_password + "\"\n" +
  "WAZUH_MANAGER_WUI_PASSWORD=\"" + .manager_wui_password + "\""' \
  > /root/wazuh-secrets/credentials.env

export WAZUH_WEBHOOK_SECRET="$(vault kv get -field=webhook_secret secret/secops/wazuh/wazuh5-pentest-bench)"
```

---

## Wariant B2: Automatyczne pobieranie z CyberArk (Conjur / Secrets Manager CLI)

```bash
sudo -i
install -d -m 0700 /root/wazuh-secrets
umask 077

PREFIX="secops/wazuh/wazuh5-pentest-bench"
cat > /root/wazuh-secrets/credentials.env <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD="$(conjur variable get -i "${PREFIX}/indexer_admin_password")"
WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(conjur variable get -i "${PREFIX}/indexer_kibanaserver_password")"
WAZUH_INDEXER_MANAGER_PASSWORD="$(conjur variable get -i "${PREFIX}/indexer_manager_password")"
WAZUH_MANAGER_API_PASSWORD="$(conjur variable get -i "${PREFIX}/manager_api_password")"
WAZUH_MANAGER_WUI_PASSWORD="$(conjur variable get -i "${PREFIX}/manager_wui_password")"
EOF

export WAZUH_WEBHOOK_SECRET="$(conjur variable get -i "${PREFIX}/webhook_secret")"
```

---

## Sekrety Dodatkowe (Konto Audytora Pentestu, PKI, SSO, SMTP i Chmura)

### 1. Utworzenie konta tylko-do-odczytu `pentest_auditor` przez REST API (bez nadpisywania `internal_users.yml`)

Po wykonaniu `./deploy.sh --install` utwórz konto audytora Purple Team bez naruszania wbudowanych kont systemowych:

```bash
AUDITOR_HASH="$(JAVA_HOME=/usr/share/wazuh-indexer/jdk /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p '<HASLO_AUDYTORA_Z_SEJFU>' | tail -n1)"

curl -fsSL --cacert /etc/wazuh-indexer/certs/root-ca.pem \
  --cert /etc/wazuh-indexer/certs/admin.pem \
  --key /etc/wazuh-indexer/certs/admin-key.pem \
  -X PUT "https://127.0.0.1:9200/_plugins/_security/api/internalusers/pentest_auditor" \
  -H "Content-Type: application/json" \
  -d "{\"hash\":\"${AUDITOR_HASH}\",\"backend_roles\":[\"pentest_auditor\"],\"description\":\"Purple Team Read-Only Auditor\"}"
```

### 2. Dedykowane lokalne PKI (`local_ca`: `rsa_4096`, ważność `365` dni)

Skrypt `scripts/03-setup-pki.sh` automatycznie weryfikuje i wystawia certyfikaty X.509 z pełnymi polami SAN (`DNS:wazuh-bench.lab.internal,IP:10.20.30.10`). Aby wymusić pełną regenerację par kluczy wg algorytmu `rsa_4096` z okresem ważności `365` dni (klucze Root CA przechowywane wyłącznie w `/root/wazuh-secrets/local-pki/` `0700`):

```bash
sudo WAZUH_FORCE_CUSTOM_PKI=1 ./deploy.sh --step 03
```





## Obowiązkowe Czyszczenie Plików Tymczasowych Po Wdrożeniu

Po pomyślnym przejściu `./deploy.sh --install` każdy komponent przechowuje już poświadczenia we własnym szyfrowanym keystore (`wazuh-manager-keystore`, bazie RBAC oraz indeksie bezpieczeństwa OpenSearch). Usuń bezpiecznie jawne kopie robocze:

```bash
shred -u /root/wazuh-secrets/credentials.env /root/wazuh-secrets/cloud.env 2>/dev/null || true
shred -u /etc/wazuh-indexer/local.env /etc/wazuh-indexer/export/credentials.env /etc/wazuh-manager/export/credentials.env 2>/dev/null || true
grep -E '^WAZUH_MANAGER_.*_CERT_SANS=' /etc/wazuh-manager/local.env > /etc/wazuh-manager/local.env.sans && mv /etc/wazuh-manager/local.env.sans /etc/wazuh-manager/local.env && chmod 0600 /etc/wazuh-manager/local.env
grep -E '^WAZUH_DASHBOARD_CERT_SANS=' /etc/wazuh-dashboard/local.env > /etc/wazuh-dashboard/local.env.sans && mv /etc/wazuh-dashboard/local.env.sans /etc/wazuh-dashboard/local.env && chmod 0600 /etc/wazuh-dashboard/local.env
```
