# Podłączanie Endpointów Infrastruktury Testowej (`AGENTS-ENROLLMENT.md`)

W Wazuh 5.0 agenci komunikują się i rejestrują wyłącznie po protokole **HTTPS (TLS 1.3) na porcie `1517/TCP`** przy użyciu jednorazowych lub ograniczonych czasowo **tokenów rejestracyjnych** (`<use_password>no</use_password>`).

> **Ważne**: Nazwa `wazuh-bench.lab.internal` musi być rozwiązywalna przez DNS z maszyn testowych (lub dodana do `/etc/hosts` / `C:\Windows\System32\drivers\etc\hosts`), ponieważ agenci Wazuh 5.0 rygorystycznie weryfikują zgodność nazwy hosta z polem SAN certyfikatu `remoted.pem`.

---

### Grupa `linux-servers` (Hosty Linux DEB / RPM — HTTPS `1517`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj dedykowany token rejestracyjny dla grupy `linux-servers`:
```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address "wazuh-bench.lab.internal" \
  --ttl "24h" \
  --max-uses 25 --embed-ca \
  --description "Pentest enrollment: linux-servers"
```

2. **Na monitorowanym serwerze Linux (Ubuntu/Debian)** zainstaluj i zarejestruj agenta Wazuh 5.0 z przypisaniem do grupy `linux-servers` (token automatycznie konfiguruje adres `<endpoint>` oraz certyfikat CA):
```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_ENROLLMENT_TOKEN='<WKLEJ_TOKEN_Z_KROKU_1>' WAZUH_AGENT_GROUP='linux-servers' apt-get install -y wazuh-agent
echo "wazuh_command.remote_commands=1" | sudo tee -a /var/ossec/etc/local_internal_options.conf >/dev/null
sudo systemctl enable --now wazuh-agent
```

---

### Grupa `linux-dmz` (Hosty Linux DEB / RPM — HTTPS `1517`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj dedykowany token rejestracyjny dla grupy `linux-dmz`:
```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address "wazuh-bench.lab.internal" \
  --ttl "24h" \
  --max-uses 25 --embed-ca \
  --description "Pentest enrollment: linux-dmz"
```

2. **Na monitorowanym serwerze Linux (Ubuntu/Debian)** zainstaluj i zarejestruj agenta Wazuh 5.0 z przypisaniem do grupy `linux-dmz` (token automatycznie konfiguruje adres `<endpoint>` oraz certyfikat CA):
```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_ENROLLMENT_TOKEN='<WKLEJ_TOKEN_Z_KROKU_1>' WAZUH_AGENT_GROUP='linux-dmz' apt-get install -y wazuh-agent
echo "wazuh_command.remote_commands=1" | sudo tee -a /var/ossec/etc/local_internal_options.conf >/dev/null
sudo systemctl enable --now wazuh-agent
```

---

### Grupa `windows-servers` (Hosty Microsoft Windows — PowerShell Administrator, HTTPS `1517`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj token rejestracyjny dla grupy `windows-servers`:
```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address "wazuh-bench.lab.internal" \
  --ttl "24h" \
  --max-uses 25 --embed-ca \
  --description "Pentest enrollment: windows-servers"
```

2. **Na hoście Windows (PowerShell jako Administrator)** pobierz oficjalny instalator MSI Wazuh Agent 5.0 i zarejestruj w grupie `windows-servers`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" WAZUH_AGENT_GROUP="windows-servers"
Start-Service -Name WazuhSvc
```

---

### Grupa `windows-dc` (Hosty Microsoft Windows — PowerShell Administrator, HTTPS `1517`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj token rejestracyjny dla grupy `windows-dc`:
```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address "wazuh-bench.lab.internal" \
  --ttl "24h" \
  --max-uses 25 --embed-ca \
  --description "Pentest enrollment: windows-dc"
```

2. **Na hoście Windows (PowerShell jako Administrator)** pobierz oficjalny instalator MSI Wazuh Agent 5.0 i zarejestruj w grupie `windows-dc`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" WAZUH_AGENT_GROUP="windows-dc"
Start-Service -Name WazuhSvc
```

---

### Grupa `windows-workstations` (Hosty Microsoft Windows — PowerShell Administrator, HTTPS `1517`)

1. **Na serwerze Wazuh 5.0 (Ubuntu 26.04)** wygeneruj token rejestracyjny dla grupy `windows-workstations`:
```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address "wazuh-bench.lab.internal" \
  --ttl "24h" \
  --max-uses 25 --embed-ca \
  --description "Pentest enrollment: windows-workstations"
```

2. **Na hoście Windows (PowerShell jako Administrator)** pobierz oficjalny instalator MSI Wazuh Agent 5.0 i zarejestruj w grupie `windows-workstations`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" WAZUH_AGENT_GROUP="windows-workstations"
Start-Service -Name WazuhSvc
```

---

## Wariant Rejestracji Bez Zostawiania Tokenu w Historii Powłoki (`--token-file`)

Na wrażliwych serwerach, do których pentester może uzyskać dostęp, zamiast zmiennej w linii poleceń zapisz token do pliku tymczasowego `0600` i wywołaj `wazuh-agent-auth --token-file`:

```bash
umask 077
cat > /tmp/wazuh.token <<'EOF'
<WKLEJ_TOKEN>
EOF
sudo /var/ossec/bin/wazuh-agent-auth --token-file /tmp/wazuh.token --groups "linux-servers"
shred -u /tmp/wazuh.token
sudo systemctl enable --now wazuh-agent
```

---

## Sekcja `<active-response>` oraz `<allowlist>` w Lokalnym `ossec.conf` Końcówek

W architekturze Wazuh 5.0 sekcja `<active-response>` (wraz z listą chronionych adresów `<allowlist>`) odczytywana jest **wyłącznie z lokalnego pliku `ossec.conf` agenta** (jest ignorowana w centralnym `agent.conf`).

- **Lokalny `/var/ossec/etc/ossec.conf` na endpointach Linux**:
```xml
  <active-response>
    <disabled>yes</disabled>
    <ca_store>/var/ossec/etc/wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
    <allowlist>127.0.0.1</allowlist>
    <allowlist>10.20.30.10</allowlist>
    <allowlist>10.20.10.1</allowlist>
    <allowlist>10.20.20.10</allowlist>
  </active-response>
```

- **Lokalny `C:\Program Files (x86)\ossec-agent\ossec.conf` na endpointach Windows** (zgodnie z Q108: `disabled=yes`):
```xml
  <active-response>
    <disabled>yes</disabled>
    <ca_store>wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
    <allowlist>127.0.0.1</allowlist>
    <allowlist>10.20.30.10</allowlist>
    <allowlist>10.20.10.1</allowlist>
    <allowlist>10.20.20.10</allowlist>
  </active-response>
```

---

## Zarządzanie i Unieważnianie Tokenów Przed Rozpoczęciem Pentestu

Po podpięciu wszystkich maszyn testowych wylistuj i **unieważnij pozostałe aktywne tokeny**, aby pentester po przejęciu pojedynczej stacji nie mógł użyć znalezionego tokenu do rejestracji fałszywych agentów:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --list-enrollment-tokens
sudo /var/wazuh-manager/bin/wazuh-manager-authd --purge-enrollment-tokens --all --force
```
