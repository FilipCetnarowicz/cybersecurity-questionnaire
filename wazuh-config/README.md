# Konfiguracja IaC Wazuh 5.0 Standalone — `wazuh5-pentest-bench`

Katalog wygenerowany automatycznie z kwestionariusza `questionnaire-wazuh.html` w celu zestawienia z dotychczasową konfiguracją podczas testów penetracyjnych.

## Podsumowanie Architektury Docelowej

| Parametr | Wartość wygenerowana |
| --- | --- |
| **Platforma i OS** | Wazuh 5.0.0 Standalone (All-in-One) na **Ubuntu 26.04 LTS** (natywne pakiety APT, bez Dockera i bez Ansible) |
| **FQDN / IP zarządczy** | `wazuh-bench.lab.internal` / `10.20.30.10` |
| **Listener HTTPS agentów** | `10.20.30.10:1517` (TLS 1.3, grupy: `pq_hybrid_with_fallback`) |
| **Skala monitorowanej floty** | **36 hostów** (20 serwerów + 15 stacji roboczych + 1 lokalny agent SIEM) |
| **Zasoby VM i sterta JVM** | 8 vCPU, 16 GB RAM (`jvm.options`: `-Xms5g -Xmx5g`), dysk 250 GB (szacowane użycie: ~248 GB) |
| **Model tożsamości i RBAC** | `internal_only`, Manager API `rbac_mode: white`, rola audytora pentestu: `TAK` |
| **Retencja ISM** | Findings (`wazuh-findings-v5-*`): **90 dni** / Raw Events (`wazuh-events-v5-*`): **14 dni** (rollover `10gb`) |
| **Aktywne grupy agentów** | `wazuh-self`, `linux-servers`, `linux-dmz`, `windows-servers`, `windows-dc`, `windows-workstations` |
| **Active Response** | `WYŁĄCZONE (tryb pasywnej obserwacji pełnego kill-chainu)` |

## Hierarchia Infrastructure as Code w katalogu `wazuh-config/`

1. **Pliki główne 1:1 demonów i systemu** (`manager/`, `indexer/`, `dashboard/`, `system/`) — kopiowane bezpośrednio na docelowe ścieżki w `/etc/wazuh-*` (w tym `wazuh-manager-internal-options.conf` oraz `wazuh-indexer-security/config.yml`) i walidowane narzędziami `wazuh-manager-conf validate` oraz `wazuh-manager-apid -t`.
2. **Modularne grupy agentów i reguły detekcji** (`agents/groups/<grupa>/agent.conf`, `detection/decoders/*.yml`, `detection/sigma-rules/*.yml`, `active-response/*.py`).
3. **Ładunki REST API** (`api/manager/*.json`, `api/indexer/*.json`) — aplikowane automatycznie i bezinwazyjnie przez skrypty `scripts/08-apply-api-configs.sh` oraz `scripts/09-deploy-detections.sh`.
4. **Dokumentacja operacyjna poza Gitem**:
   - [`docs/SECRETS.md`](./docs/SECRETS.md) — procedura bezpiecznego wstrzyknięcia sekretów i certyfikatów poza GitHubem (**Bitwarden** oraz **HashiCorp Vault / CyberArk**).
   - [`docs/AGENTS-ENROLLMENT.md`](./docs/AGENTS-ENROLLMENT.md) — generowanie tokenów rejestracyjnych Wazuh 5.0, jednolinijkowce podpięcia hostów testowych Linux/Windows oraz bloki lokalnego `ossec.conf`.
   - [`docs/MANUAL-UI.md`](./docs/MANUAL-UI.md) — wyłącznie czynności weryfikacyjne i interaktywne w interfejsie Wazuh Dashboard.

## Szybkie Wdrożenie na Ubuntu 26.04 LTS

```bash
# 1. Przygotuj sekrety poza Gitem na serwerze docelowym wg instrukcji:
less docs/SECRETS.md

# 2. Sprawdź konfigurację w trybie symulacji:
./deploy.sh --dry-run

# 3. Wykonaj pełną instalację i konfigurację od zera (lub --reconfigure przy aktualizacji):
sudo ./deploy.sh --install
```
