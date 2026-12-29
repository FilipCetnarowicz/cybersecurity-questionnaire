#!/usr/bin/env bash
# Plik: system/firewall-rules.sh
# Konfiguracja zapory hostowej Ubuntu 26.04 LTS dla standalone serwera Wazuh 5.0
set -euo pipefail
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
# Ruch lokalny loopback (Manager <-> Indexer <-> Dashboard)
ufw allow in on lo
ufw allow from "10.20.10.0/24" to "10.20.30.10" port 22 proto tcp comment "Admin SSH"
ufw allow from "10.20.10.0/24" to "10.20.30.10" port 443 proto tcp comment "Wazuh Dashboard HTTPS"
ufw allow from "10.20.0.0/16" to "10.20.30.10" port 1517 proto tcp comment "Wazuh 5.0 Agents HTTPS"
ufw allow from "10.20.1.0/24" to "10.20.30.10" port 514 proto tcp comment "Remote Syslog TCP"
ufw --force enable
ufw status verbose
