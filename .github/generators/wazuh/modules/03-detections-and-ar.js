'use strict';

/**
 * Moduł 03: Customowe dekodery YAML (Wazuh Common Schema), reguły Sigma (Security Analytics)
 * oraz skrypty Active Response zgodne z architekturą Wazuh 5.0 (stateful JSON STDIN/STDOUT + logowanie + nftables/iptables).
 */

function buildDecoders(a) {
  const files = {};
  if (!a.enable_custom_wcs_decoders) return files;

  files['detection/decoders/00-root-core-wazuh-message.yml'] = `# Wazuh 5.0 Root Decoder dla przestrzeni Custom (integracja: custom-core)
name: "decoder/core-wazuh-message/0"
metadata:
  author: "SecOps Team (${a.deployment_env_name})"
  date: "2026-12-28T00:00:00Z"
  modified: "2026-12-28T00:00:00Z"
  title: "Wazuh 5.0 Custom Space Root Message Decoder"
  description: "Dekoder bazowy parsujący ładunek JSON oraz przekazujący zdarzenia tekstowe do dekoderów potomnych WCS."
  documentation: ""
  references:
    - "https://documentation.wazuh.com/current/user-manual/data-analysis/decoders.html"
  supports: []
normalize:
  - map:
      - _tmp_json: "parse_json($event.original)"
enabled: true
`;

  files['detection/decoders/10-custom-reverse-proxy-web.yml'] = `# Dekoder potomny WCS dla logów Reverse Proxy / Web Gateway (integracja: ${a.custom_integration_name})
name: "decoder/corp-reverse-proxy/0"
metadata:
  author: "SecOps Team (${a.deployment_env_name})"
  date: "2026-12-28T00:00:00Z"
  modified: "2026-12-28T00:00:00Z"
  title: "Corporate Reverse Proxy & Web Gateway WCS Decoder"
  description: "Normalizuje logi HTTP/Reverse Proxy do pól Wazuh Common Schema (source.ip, url.original, http.response.status_code)."
  documentation: ""
  references:
    - "https://documentation.wazuh.com/current/user-manual/data-analysis/decoders.html"
  supports: []
parents:
  - "decoder/core-wazuh-message/0"
parse|event.original:
  - "<source.ip> - <user.name> [<event.start>] \\"<http.request.method> <url.original> HTTP/<http.version>\\" <http.response.status_code> <http.response.body.bytes> \\"<http.request.referrer>\\" \\"<user_agent.original>\\""
normalize:
  - map:
      - event.category: "array_append(web)"
      - event.dataset: "corp-reverse-proxy"
      - event.kind: "event"
      - service.type: "reverse-proxy"
  - map:
      - event.outcome: "failure"
      - event.type: "array_append(error)"
    check:
      - http.response.status_code: "int_greater_or_equal(400)"
  - map:
      - event.outcome: "success"
      - event.type: "array_append(access)"
    check:
      - http.response.status_code: "int_less(400)"
enabled: true
`;

  files['detection/decoders/20-custom-app-security.yml'] = `# Dekoder potomny WCS dla wewnętrznych zdarzeń bezpieczeństwa aplikacji JSON (integracja: ${a.custom_integration_name})
name: "decoder/corp-app-auth/0"
metadata:
  author: "SecOps Team (${a.deployment_env_name})"
  date: "2026-12-28T00:00:00Z"
  modified: "2026-12-28T00:00:00Z"
  title: "Corporate Application JSON Security Audit Decoder"
  description: "Mapuje zdarzenia uwierzytelniania i autoryzacji aplikacji wewnętrznych z _tmp_json na pola WCS."
  documentation: ""
  references: []
  supports: []
parents:
  - "decoder/core-wazuh-message/0"
check:
  - _tmp_json.app_event: "exists()"
normalize:
  - map:
      - event.category: "array_append(authentication)"
      - event.dataset: "corp-app-auth"
      - event.kind: "event"
      - event.action: "$_tmp_json.app_event"
      - event.outcome: "$_tmp_json.outcome"
      - user.name: "$_tmp_json.username"
      - source.ip: "$_tmp_json.client_ip"
enabled: true
`;

  return files;
}

function buildSigmaRules(a) {
  const files = {};
  const product = a.enable_custom_wcs_decoders ? (a.custom_integration_name || 'corp-pentest-custom') : 'windows';

  if (a.sigma_pack_ad_credentials) {
    files['detection/sigma-rules/10-ad-kerberoasting-dcsync.yml'] = `# Wazuh 5.0 Sigma Rule — Wykrywanie Kerberoastingu (RC4 0x17) oraz replikacji DCSync
logsource:
  product: windows
tags:
  - attack.credential-access
  - attack.t1558.003
  - attack.t1003.006
level: high
status: stable
enabled: true
detection:
  condition: kerberoast_rc4 or dcsync_replication
  kerberoast_rc4:
    event.code: "4769"
    winlog.event_data.TicketEncryptionType: "0x17"
  dcsync_replication:
    event.code: "4662"
    winlog.event_data.Properties|contains:
      - "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
      - "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
      - "89e95b76-444d-4c62-991a-0facbeda640c"
falsepositives:
  - Starsze konta serwisowe z wymuszonym szyfrowaniem RC4 Kerberos
  - Legalne konta Kontrolerów Domeny oraz Microsoft Entra Connect (wyklucz po końcówce $ w user.name)
metadata:
  title: "Pentest AD — Kerberoasting RC4 Service Ticket lub próba replikacji DCSync"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa żądania biletów TGS szyfrowanych słabym algorytmem RC4-HMAC (Kerberoasting)
    oraz odpytania obiektów replikacji katalogu AD charakterystyczne dla Mimikatz lsadump::dcsync / SecretsDump.
  references:
    - "https://attack.mitre.org/techniques/T1558/003/"
    - "https://attack.mitre.org/techniques/T1003/006/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0006
      name:
        - Credential Access
    technique:
      id:
        - T1558.003
        - T1003.006
      name:
        - "Steal or Forge Kerberos Tickets: Kerberoasting"
        - "OS Credential Dumping: DCSync"
  compliance:
    nist_800_53:
      - AU-6
      - SI-4
    pci_dss:
      - "10.2"
`;

    files['detection/sigma-rules/15-windows-lsass-credential-dump.yml'] = `# Wazuh 5.0 Sigma Rule — Dostęp do pamięci procesu LSASS.exe (Sysmon Event ID 10 / Comsvcs MiniDump)
logsource:
  product: windows
tags:
  - attack.credential-access
  - attack.t1003.001
level: critical
status: stable
enabled: true
detection:
  condition: sysmon_lsass_access or comsvcs_minidump
  sysmon_lsass_access:
    event.code: "10"
    winlog.event_data.TargetImage|endswith: "\\\\lsass.exe"
    winlog.event_data.GrantedAccess|contains:
      - "0x1010"
      - "0x1410"
      - "0x1438"
      - "0x143a"
      - "0x1fffff"
  comsvcs_minidump:
    process.command_line|contains:
      - "comsvcs.dll"
      - "MiniDump"
      - "sekurlsa::logonpasswords"
      - "procdump"
falsepositives:
  - Agenty EDR / AV skanujące pamięć procesów systemowych
metadata:
  title: "Pentest Windows — Zrzut pamięci poświadczeń LSASS (Mimikatz / MiniDump / ProcDump)"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa bezpośrednie otwarcie uchwytu pamięci lsass.exe z flagami PROCESS_VM_READ
    lub wywołanie biblioteki comsvcs.dll MiniDump w celu kradzieży poświadczeń domenowych.
  references:
    - "https://attack.mitre.org/techniques/T1003/001/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0006
      name:
        - Credential Access
    technique:
      id:
        - T1003.001
      name:
        - "OS Credential Dumping: LSASS Memory"
  compliance:
    nist_800_53:
      - SI-4
    pci_dss:
      - "11.5"
`;
  }

  if (a.sigma_pack_windows_powershell_lolbins) {
    files['detection/sigma-rules/20-windows-malicious-powershell-lolbins.yml'] = `# Wazuh 5.0 Sigma Rule — Złośliwy PowerShell (ScriptBlock 4104 / EncodedCommand / AMSI Bypass / Defender Tampering)
logsource:
  product: windows
tags:
  - attack.execution
  - attack.defense-evasion
  - attack.t1059.001
  - attack.t1562.001
level: high
status: stable
enabled: true
detection:
  condition: ps_suspicious_scriptblock or ps_encoded_cli or defender_disabled
  ps_suspicious_scriptblock:
    event.code: "4104"
    winlog.event_data.ScriptBlockText|contains:
      - "AmsiUtils"
      - "amsiInitFailed"
      - "Invoke-Mimikatz"
      - "Invoke-BloodHound"
      - "Net.WebClient"
      - "DownloadString"
      - "FromBase64String"
  ps_encoded_cli:
    process.name|endswith:
      - "powershell.exe"
      - "pwsh.exe"
    process.command_line|contains:
      - " -enc "
      - " -EncodedCommand "
      - " -w hidden "
      - " -ep bypass "
  defender_disabled:
    event.code:
      - "5001"
      - "5007"
    winlog.channel: "Microsoft-Windows-Windows Defender/Operational"
falsepositives:
  - Podpisane skrypty wdrożeniowe SCCM/Intune używające parametrów -EncodedCommand
metadata:
  title: "Pentest Windows — Podejrzany ScriptBlock PowerShell, AMSI Bypass lub manipulacja Windows Defenderem"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa techniki obejścia AMSI, bezplikowe pobieranie payloadów w PowerShell (EID 4104)
    oraz próby wyłączenia lub dodania wykluczenia w Microsoft Defenderze (EID 5001/5007).
  references:
    - "https://attack.mitre.org/techniques/T1059/001/"
    - "https://attack.mitre.org/techniques/T1562/001/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0002
        - TA0005
      name:
        - Execution
        - Defense Evasion
    technique:
      id:
        - T1059.001
        - T1562.001
      name:
        - "Command and Scripting Interpreter: PowerShell"
        - "Impair Defenses: Disable or Modify Tools"
  compliance:
    nist_800_53:
      - SI-3
      - AU-6
`;
  }

  if (a.sigma_pack_linux_privesc_rev_shell) {
    files['detection/sigma-rules/30-linux-privesc-persistence.yml'] = `# Wazuh 5.0 Sigma Rule — Eskalacja uprawnień i persystencja na serwerach Linux
logsource:
  product: linux
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1548.003
  - attack.t1098.004
level: high
status: stable
enabled: true
detection:
  condition: critical_auth_file_modified or suspicious_privesc_cmd
  critical_auth_file_modified:
    file.path|contains:
      - "/etc/sudoers"
      - "/root/.ssh/authorized_keys"
      - "/etc/crontab"
      - "/etc/systemd/system/"
      - "/etc/ld.so.preload"
  suspicious_privesc_cmd:
    process.command_line|contains:
      - "chmod +s "
      - "chmod 4755 "
      - "usermod -aG sudo"
      - "NOPASSWD:ALL"
      - "chattr +i "
falsepositives:
  - Zaplanowane zmiany administracyjne i zarządzanie kluczami SSH
metadata:
  title: "Pentest Linux — Persystencja (authorized_keys / systemd / ld.so.preload) lub eskalacja SUID/sudoers"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa modyfikacje plików autoryzacji i autostartu oraz nadawanie bitu SUID lub uprawnień NOPASSWD w sudoers.
  references:
    - "https://attack.mitre.org/techniques/T1098/004/"
    - "https://attack.mitre.org/techniques/T1548/003/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0003
        - TA0004
      name:
        - Persistence
        - Privilege Escalation
    technique:
      id:
        - T1098.004
        - T1548.003
      name:
        - "Account Manipulation: SSH Authorized Keys"
        - "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"
  compliance:
    pci_dss:
      - "10.2.5"
      - "11.5"
`;

    files['detection/sigma-rules/35-linux-reverse-shell-execution.yml'] = `# Wazuh 5.0 Sigma Rule — Uruchomienie interaktywnej powłoki zwrotnej (Reverse Shell) na Linuxie
logsource:
  product: linux
tags:
  - attack.execution
  - attack.t1059.004
level: critical
status: stable
enabled: true
detection:
  condition: revshell_patterns
  revshell_patterns:
    process.command_line|contains:
      - "/dev/tcp/"
      - "nc -e /bin/"
      - "ncat -e /bin/"
      - "pty.spawn("
      - "socat exec:"
      - "mkfifo /tmp/"
      - "bash -i >&"
falsepositives:
  - Brak w środowiskach produkcyjnych
metadata:
  title: "Pentest Linux — Wykrycie uruchomienia Reverse Shell (bash /dev/tcp, netcat, python pty, socat)"
  author: "SecOps Pentest Benchmark"
  description: >-
    Identyfikuje klasyczne jednolinijkowce reverse shell wywoływane po wykorzystaniu podatności RCE lub eskalacji.
  references:
    - "https://attack.mitre.org/techniques/T1059/004/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0002
      name:
        - Execution
    technique:
      id:
        - T1059.004
      name:
        - "Command and Scripting Interpreter: Unix Shell"
  compliance:
    nist_800_53:
      - SI-4
`;
  }

  if (a.sigma_pack_web_attacks) {
    files['detection/sigma-rules/40-web-attack-webshell-sqli.yml'] = `# Wazuh 5.0 Sigma Rule — Ataki Webowe (SQLi / Path Traversal / Skanery / Web Shell)
logsource:
  product: "${product}"
tags:
  - attack.initial-access
  - attack.persistence
  - attack.t1190
  - attack.t1505.003
level: high
status: stable
enabled: true
detection:
  condition: url_exploit_payload or suspicious_scanner_ua
  url_exploit_payload:
    url.original|contains:
      - "../etc/passwd"
      - "..%2f..%2f"
      - "UNION%20SELECT"
      - "WaitFor%20Delay"
      - "cmd.jsp?"
      - "shell.php?"
      - "169.254.169.254"
  suspicious_scanner_ua:
    user_agent.original|contains:
      - "sqlmap"
      - "Nikto"
      - "Nuclei"
      - "ffuf"
      - "gobuster"
      - "Feroxbuster"
falsepositives:
  - Autoryzowane skanery podatności VA uruchamiane przez zespół bezpieczeństwa
metadata:
  title: "Pentest Web/DMZ — Próba eksploatacji SQLi/LFI/SSRF, Web Shell lub automatyczny skaner webowy"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa charakterystyczne ładunki eksploatacji aplikacji webowych oraz sygnatury narzędzi rekonesansowych HTTP.
  references:
    - "https://attack.mitre.org/techniques/T1190/"
    - "https://attack.mitre.org/techniques/T1505/003/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0001
        - TA0003
      name:
        - Initial Access
        - Persistence
    technique:
      id:
        - T1190
        - T1505.003
      name:
        - Exploit Public-Facing Application
        - "Server Software Component: Web Shell"
  compliance:
    pci_dss:
      - "6.4"
      - "10.2"
`;
  }

  if (a.sigma_pack_lateral_movement) {
    files['detection/sigma-rules/50-lateral-movement-smb-wmi-rdp.yml'] = `# Wazuh 5.0 Sigma Rule — Ruch Boczny (PsExec / SMB Admin Shares / WMI / Impacket)
logsource:
  product: windows
tags:
  - attack.lateral-movement
  - attack.t1021.002
  - attack.t1047
level: high
status: stable
enabled: true
detection:
  condition: psexec_service or admin_share_access or wmi_remote_exec
  psexec_service:
    event.code:
      - "7045"
      - "4697"
    winlog.event_data.ServiceName|contains:
      - "PSEXESVC"
      - "RemComSvc"
      - "paexec"
  admin_share_access:
    event.code: "5140"
    winlog.event_data.ShareName|endswith:
      - "\\\\ADMIN$"
      - "\\\\C$"
  wmi_remote_exec:
    process.parent.name|endswith: "\\\\WmiPrvSE.exe"
    process.name|endswith:
      - "\\\\cmd.exe"
      - "\\\\powershell.exe"
      - "\\\\pwsh.exe"
falsepositives:
  - Narzędzia zdalnej administracji IT wykonywane z autoryzowanych serwerów Jump Host (PAW)
metadata:
  title: "Pentest Lateral Movement — Zdalne wykonanie kodu przez PsExec, ADMIN$/C$ lub WmiPrvSE"
  author: "SecOps Pentest Benchmark"
  description: >-
    Wykrywa techniki przemieszczania bocznego w domenie Windows charakterystyczne dla pakietu Impacket (psexec.py, smbexec.py, wmiexec.py) oraz CrackMapExec/NetExec.
  references:
    - "https://attack.mitre.org/techniques/T1021/002/"
    - "https://attack.mitre.org/techniques/T1047/"
  documentation: ""
  supports:
    - ""
  mitre:
    tactic:
      id:
        - TA0008
      name:
        - Lateral Movement
    technique:
      id:
        - T1021.002
        - T1047
      name:
        - "Remote Services: SMB/Windows Admin Shares"
        - Windows Management Instrumentation
  compliance:
    nist_800_53:
      - AC-17
      - SI-4
`;
  }

  return files;
}

function buildActiveResponseScripts(a) {
  const files = {};
  if (!a.active_response_enabled) return files;

  const whitelist = String(a.active_response_whitelist_ips || '127.0.0.1')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  files['active-response/custom-block-attacker-ip.py'] = `#!/usr/bin/env python3
"""
Wazuh 5.0 Stateful Active Response Script: custom-block-attacker-ip.py
Lokalizacja docelowa na agencie Linux: /var/ossec/active-response/bin/custom-block-attacker-ip.py (root:wazuh, 0750)
Obsługuje protokół JSON STDIN/STDOUT Wazuh 5.0 (enable -> check_keys -> continue|abort / disable),
logowanie audytowe do /var/ossec/logs/active-responses.log oraz natywne nftables (Ubuntu 26.04) z fallbackiem do iptables.
"""

from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import sys

LOG_FILE = Path("/var/ossec/logs/active-responses.log")
NFT_TABLE = "wazuh_ar_block"
NFT_SET = "blocked_v4"

PROTECTED_NETWORKS = [
${whitelist.map((ip) => `    "${ip}",`).join('\n')}
]


def write_ar_log(message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S UTC")
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(f"{ts} custom-block-attacker-ip.py: {message}\\n")
    except OSError:
        pass


def is_protected(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if addr.version != 4 or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return True
    for entry in PROTECTED_NETWORKS:
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def block_ip(src_ip: str) -> None:
    if shutil.which("nft"):
        subprocess.run(["nft", "add", "table", "inet", NFT_TABLE], check=False)
        subprocess.run(
            ["nft", "add", "set", "inet", NFT_TABLE, NFT_SET, "{ type ipv4_addr; }"],
            check=False,
        )
        subprocess.run(
            [
                "nft",
                "add",
                "chain",
                "inet",
                NFT_TABLE,
                "input",
                "{ type filter hook input priority -10; policy accept; }",
            ],
            check=False,
        )
        existing = subprocess.run(
            ["nft", "list", "chain", "inet", NFT_TABLE, "input"],
            capture_output=True,
            text=True,
            check=False,
        )
        if f"@{NFT_SET} drop" not in existing.stdout:
            subprocess.run(
                ["nft", "add", "rule", "inet", NFT_TABLE, "input", "ip", "saddr", f"@{NFT_SET}", "drop"],
                check=False,
            )
        subprocess.run(
            ["nft", "add", "element", "inet", NFT_TABLE, NFT_SET, f"{{ {src_ip} }}"],
            check=False,
        )
    elif shutil.which("iptables"):
        subprocess.run(["iptables", "-I", "INPUT", "-s", src_ip, "-j", "DROP"], check=False)


def unblock_ip(src_ip: str) -> None:
    if shutil.which("nft"):
        subprocess.run(
            ["nft", "delete", "element", "inet", NFT_TABLE, NFT_SET, f"{{ {src_ip} }}"],
            check=False,
        )
    elif shutil.which("iptables"):
        subprocess.run(["iptables", "-D", "INPUT", "-s", src_ip, "-j", "DROP"], check=False)


def main() -> int:
    raw = sys.stdin.readline()
    if not raw:
        return 1
    msg = json.loads(raw)
    command = msg.get("command")
    src_ip = (
        (msg.get("source") or {}).get("ip")
        or (((msg.get("parameters") or {}).get("alert") or {}).get("source") or {}).get("ip")
    )
    if not src_ip:
        write_ar_log(f"Pominięto komendę {command}: brak pola source.ip w ładunku JSON")
        return 0
    if is_protected(src_ip):
        write_ar_log(f"Zablokowano próbę nałożenia reguły na chroniony adres IP whitelisty: {src_ip}")
        return 0

    if command == "enable":
        check_msg = {
            "version": 1,
            "origin": {"name": "custom-block-attacker-ip", "module": "active-response"},
            "command": "check_keys",
            "parameters": {"keys": [src_ip]},
        }
        sys.stdout.write(json.dumps(check_msg) + "\\n")
        sys.stdout.flush()

        reply_raw = sys.stdin.readline()
        if not reply_raw:
            return 1
        reply = json.loads(reply_raw)
        if reply.get("command") != "continue":
            write_ar_log(f"Przerwano blokadę {src_ip} po odpowiedzi check_keys={reply.get('command')}")
            return 0

        block_ip(src_ip)
        write_ar_log(f"Nałożono blokadę stateful dla źródłowego adresu IP: {src_ip}")
    elif command == "disable":
        unblock_ip(src_ip)
        write_ar_log(f"Zdjęto blokadę stateful dla źródłowego adresu IP: {src_ip}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
`;

  if (a.active_response_host_quarantine) {
    const managerIp = a.separate_agent_interface ? a.agent_listener_ip : a.host_mgmt_ip;
    const managerPort = Number(a.agent_https_port) || 1517;

    files['active-response/custom-quarantine-host.py'] = `#!/usr/bin/env python3
"""
Wazuh 5.0 Stateful Active Response Script: custom-quarantine-host.py
Lokalizacja docelowa na agencie Linux: /var/ossec/active-response/bin/custom-quarantine-host.py (root:wazuh, 0750)
Izoluje skompromitowany host sieciowo, pozostawiając wyłącznie kanał HTTPS (${managerIp}:${managerPort}) do Wazuh Managera.
Obsługuje natywne nftables (Ubuntu 26.04 LTS) z fallbackiem do iptables oraz logowanie do /var/ossec/logs/active-responses.log.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys

LOG_FILE = Path("/var/ossec/logs/active-responses.log")
WAZUH_MANAGER_IP = "${managerIp}"
WAZUH_MANAGER_PORT = "${managerPort}"
NFT_QUARANTINE_TABLE = "wazuh_ar_quarantine"
IPT_CHAIN = "WAZUH_QUARANTINE"


def write_ar_log(message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S UTC")
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(f"{ts} custom-quarantine-host.py: {message}\\n")
    except OSError:
        pass


def apply_quarantine() -> None:
    if shutil.which("nft"):
        nft_spec = f"""
table inet {NFT_QUARANTINE_TABLE} {{
  chain input {{
    type filter hook input priority -20; policy drop;
    iif "lo" accept
    ip saddr {WAZUH_MANAGER_IP} tcp sport {WAZUH_MANAGER_PORT} ct state established,related accept
  }}
  chain output {{
    type filter hook output priority -20; policy drop;
    oif "lo" accept
    ip daddr {WAZUH_MANAGER_IP} tcp dport {WAZUH_MANAGER_PORT} accept
  }}
}}
"""
        subprocess.run(["nft", "delete", "table", "inet", NFT_QUARANTINE_TABLE], check=False)
        subprocess.run(["nft", "-f", "-"], input=nft_spec, text=True, check=False)
    elif shutil.which("iptables"):
        subprocess.run(["iptables", "-N", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-F", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-A", IPT_CHAIN, "-i", "lo", "-j", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-A", IPT_CHAIN, "-o", "lo", "-j", "ACCEPT"], check=False)
        subprocess.run(
            ["iptables", "-A", IPT_CHAIN, "-d", WAZUH_MANAGER_IP, "-p", "tcp", "--dport", WAZUH_MANAGER_PORT, "-j", "ACCEPT"],
            check=False,
        )
        subprocess.run(
            [
                "iptables",
                "-A",
                IPT_CHAIN,
                "-s",
                WAZUH_MANAGER_IP,
                "-p",
                "tcp",
                "--sport",
                WAZUH_MANAGER_PORT,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ],
            check=False,
        )
        subprocess.run(["iptables", "-A", IPT_CHAIN, "-j", "DROP"], check=False)
        subprocess.run(["iptables", "-I", "INPUT", "1", "-j", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-I", "OUTPUT", "1", "-j", IPT_CHAIN], check=False)


def lift_quarantine() -> None:
    if shutil.which("nft"):
        subprocess.run(["nft", "delete", "table", "inet", NFT_QUARANTINE_TABLE], check=False)
    elif shutil.which("iptables"):
        subprocess.run(["iptables", "-D", "INPUT", "-j", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-D", "OUTPUT", "-j", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-F", IPT_CHAIN], check=False)
        subprocess.run(["iptables", "-X", IPT_CHAIN], check=False)


def main() -> int:
    raw = sys.stdin.readline()
    if not raw:
        return 1
    msg = json.loads(raw)
    command = msg.get("command")

    if command == "enable":
        check_msg = {
            "version": 1,
            "origin": {"name": "custom-quarantine-host", "module": "active-response"},
            "command": "check_keys",
            "parameters": {"keys": ["host_quarantine"]},
        }
        sys.stdout.write(json.dumps(check_msg) + "\\n")
        sys.stdout.flush()
        reply_raw = sys.stdin.readline()
        if not reply_raw or json.loads(reply_raw).get("command") != "continue":
            write_ar_log("Przerwano kwarantannę hosta po weryfikacji check_keys")
            return 0
        apply_quarantine()
        write_ar_log(f"Włączono kwarantannę sieciową hosta (dozwolony tylko Manager {WAZUH_MANAGER_IP}:{WAZUH_MANAGER_PORT})")
    elif command == "disable":
        lift_quarantine()
        write_ar_log("Zdjęto kwarantannę sieciową hosta po wygaśnięciu stateful timeout")
    return 0


if __name__ == "__main__":
    sys.exit(main())
`;
  }

  return files;
}

function buildDetectionAndArFiles(answers) {
  return {
    ...buildDecoders(answers),
    ...buildSigmaRules(answers),
    ...buildActiveResponseScripts(answers)
  };
}

module.exports = { buildDetectionAndArFiles };
