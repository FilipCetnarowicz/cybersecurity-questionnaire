# Podłączanie Endpointów Infrastruktury Testowej (`AGENTS-ENROLLMENT.md`)

W Wazuh 5.0 agenci komunikują się i rejestrują po protokole **HTTPS (TLS 1.3) na porcie `1517/TCP`** przy użyciu jednorazowych lub ograniczonych czasowo **tokenów rejestracyjnych** (bez współdzielonego hasła `authd.pass`).

> **Ważne**: Adres `wazuh-bench.lab.internal` musi być rozwiązywalny przez DNS z maszyn testowych (lub wpisany do `/etc/hosts` / `C:\Windows\System32\drivers\etc\hosts`), ponieważ agenci 5.0 rygorystycznie weryfikują zgodność nazwy hosta z polem SAN certyfikatu `remoted.pem`.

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

2. **Na monitorowanym serwerze Linux (Ubuntu/Debian)** zainstaluj i zarejestruj agenta 5.0 z przypisaniem do grupy `linux-servers`:
```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_MANAGER="wazuh-bench.lab.internal:1517" WAZUH_AGENT_GROUP="linux-servers" WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" apt-get install -y wazuh-agent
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

2. **Na monitorowanym serwerze Linux (Ubuntu/Debian)** zainstaluj i zarejestruj agenta 5.0 z przypisaniem do grupy `linux-dmz`:
```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_MANAGER="wazuh-bench.lab.internal:1517" WAZUH_AGENT_GROUP="linux-dmz" WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>" apt-get install -y wazuh-agent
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

2. **Na hoście Windows (PowerShell jako Administrator)** zainstaluj pakiet MSI Wazuh Agent 5.0 i przypisz do grupy `windows-servers`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/5.x/windows/wazuh-agent-5.0.0-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="wazuh-bench.lab.internal:1517" WAZUH_AGENT_GROUP="windows-servers" WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>"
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

2. **Na hoście Windows (PowerShell jako Administrator)** zainstaluj pakiet MSI Wazuh Agent 5.0 i przypisz do grupy `windows-dc`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/5.x/windows/wazuh-agent-5.0.0-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="wazuh-bench.lab.internal:1517" WAZUH_AGENT_GROUP="windows-dc" WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>"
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

2. **Na hoście Windows (PowerShell jako Administrator)** zainstaluj pakiet MSI Wazuh Agent 5.0 i przypisz do grupy `windows-workstations`:
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/5.x/windows/wazuh-agent-5.0.0-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="wazuh-bench.lab.internal:1517" WAZUH_AGENT_GROUP="windows-workstations" WAZUH_ENROLLMENT_TOKEN="<WKLEJ_TOKEN_Z_KROKU_1>"
Start-Service -Name WazuhSvc
```

---

## Zarządzanie i unieważnianie tokenów przed rozpoczęciem pentestu

Po podpięciu wszystkich maszyn testowych wylistuj i **unieważnij pozostałe aktywne tokeny**, aby pentester po przejęciu pojedynczej stacji nie mógł użyć znalezionego tokenu do rejestracji fałszywych agentów:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --list-enrollment-tokens
sudo /var/wazuh-manager/bin/wazuh-manager-authd --purge-enrollment-tokens --all --force
```
