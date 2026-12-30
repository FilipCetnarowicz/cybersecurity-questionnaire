#!/usr/bin/env bash
# Kompleksowy skrypt walidacji CI dla wygenerowanego katalogu wazuh-config/ oraz questionnaire-wazuh.html
# Sprawdza: synchronizację HTML, xmllint, rygorystyczny schemat Wazuh 5.0, YAML, JSON, py_compile, bash -n, shellcheck i brak sekretów.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET_DIR="${1:-${REPO_ROOT}/wazuh-config}"

PYTHON_BIN="python3"
if ! "${PYTHON_BIN}" -c "import yaml" >/dev/null 2>&1 && [[ -x /usr/bin/python3 ]]; then
  PYTHON_BIN="/usr/bin/python3"
fi

echo "=== [1/7] Weryfikacja synchronizacji questionnaire-wazuh.html ==="
node "${REPO_ROOT}/.github/scripts/build-html.js" --tool wazuh --check

if [[ ! -d "${TARGET_DIR}" ]]; then
  echo "[BŁĄD] Katalog docelowy nie istnieje: ${TARGET_DIR}" >&2
  exit 1
fi

echo "=== [2/7] Walidacja XML (xmllint) oraz rygorystycznych reguł schematu Wazuh 5.0 ==="
XML_COUNT=0
while IFS= read -r -d '' xml_file; do
  xmllint --noout "${xml_file}"
  XML_COUNT=$((XML_COUNT + 1))
done < <(find "${TARGET_DIR}" -type f \( -name "wazuh-manager.conf" -o -name "agent.conf" -o -name "local-agent-ossec.conf" \) -print0)
echo "[OK] Zwalidowano plików XML: ${XML_COUNT}"

"${PYTHON_BIN}" - "${TARGET_DIR}" <<'PYEOF'
import json
import pathlib
import sys
import xml.etree.ElementTree as ET
import yaml

target = pathlib.Path(sys.argv[1])

# 1. Sprawdzenie korzenia, dozwolonych sekcji i wyłączenia legacy w wazuh-manager.conf (Wazuh 5.0)
mgr_conf = target / "manager" / "wazuh-manager.conf"
tree = ET.parse(mgr_conf)
root = tree.getroot()
assert root.tag == "wazuh_config", f"Nieprawidłowy tag główny w wazuh-manager.conf: {root.tag} (wymagany <wazuh_config>)"

allowed_mgr_sections = {
    "global", "logging", "remote", "auth", "indexer",
    "vulnerability-detection", "task-manager", "wdb", "cluster"
}
for child in root:
    assert child.tag in allowed_mgr_sections, f"Niedozwolona sekcja w Wazuh 5.0 wazuh-manager.conf: <{child.tag}>"

legacy_enabled = root.findtext("./remote/legacy/enabled")
assert legacy_enabled == "no", f"W czystym Wazuh 5.0 <remote><legacy><enabled> musi wynosić 'no', znaleziono: {legacy_enabled}"
legacy_enroll = root.findtext("./auth/legacy_enrollment")
assert legacy_enroll == "no", f"W czystym Wazuh 5.0 <auth><legacy_enrollment> musi wynosić 'no', znaleziono: {legacy_enroll}"

wdb_el = root.find("wdb")
if wdb_el is not None:
    for bkp in wdb_el.findall("backup"):
        assert bkp.attrib.get("database") == "global", "Element <backup> w <wdb> musi posiadać atrybut database='global'"

# 2. Sprawdzenie wazuh-manager-internal-options.conf (oficjalna nazwa pliku w Wazuh 5.0 i dozwolone prefiksy)
internal_opts = target / "manager" / "wazuh-manager-internal-options.conf"
assert internal_opts.is_file(), "Brak pliku manager/wazuh-manager-internal-options.conf (wymagana nazwa w Wazuh 5.0)"
allowed_opt_prefixes = ("remoted.", "authd.", "analysisd.", "wazuh_db.", "monitord.", "fim.", "syscollector.", "sca.")
for raw_line in internal_opts.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    assert "=" in line, f"Nieprawidłowy wiersz w wazuh-manager-internal-options.conf: {line}"
    key = line.split("=", 1)[0].strip()
    assert key.startswith(allowed_opt_prefixes), f"Niedozwolona opcja w wazuh-manager-internal-options.conf: {key}"

# 3. Sprawdzenie api.yaml (https.use_ca == False) oraz opensearch_dashboards.yml (run_as == True)
api_yaml_path = target / "manager" / "api.yaml"
api_data = yaml.safe_load(api_yaml_path.read_text(encoding="utf-8"))
assert api_data.get("https", {}).get("use_ca") is False, "https.use_ca w api.yaml musi wynosić false w Wazuh 5.0"

dash_yaml_path = target / "dashboard" / "opensearch_dashboards.yml"
dash_data = yaml.safe_load(dash_yaml_path.read_text(encoding="utf-8"))
assert dash_data.get("wazuh_core.hosts", {}).get("default", {}).get("run_as") is True, (
    "wazuh_core.hosts.default.run_as w opensearch_dashboards.yml musi wynosić true"
)

# 4. Sprawdzenie kolejności DN RFC2253 w opensearch.yml oraz ścieżki wazuh-indexer-security/config.yml
os_yaml_path = target / "indexer" / "opensearch.yml"
os_data = yaml.safe_load(os_yaml_path.read_text(encoding="utf-8"))
for dn in os_data.get("plugins.security.authcz.admin_dn", []) + os_data.get("plugins.security.nodes_dn", []):
    assert dn.startswith("C=US,"), f"DN w opensearch.yml musi być w kolejności RFC2253 (C=US,...,CN=...), znaleziono: {dn}"

sec_cfg_path = target / "indexer" / "wazuh-indexer-security" / "config.yml"
assert sec_cfg_path.is_file(), "Brak pliku indexer/wazuh-indexer-security/config.yml"

# 5. Sprawdzenie typów ustawień w cluster-settings.json (sync_interval jako Integer)
cluster_settings_path = target / "api" / "indexer" / "cluster-settings.json"
cs_data = json.loads(cluster_settings_path.read_text(encoding="utf-8"))
sync_val = cs_data.get("persistent", {}).get("plugins.content_manager.catalog.sync_interval")
assert isinstance(sync_val, int) and sync_val > 0, (
    f"plugins.content_manager.catalog.sync_interval musi być liczbą całkowitą (int), znaleziono: {sync_val!r}"
)

# 6. Sprawdzenie Active Response monitora (jeśli wygenerowany — wymagany szablon {{ctx.alerts.0.related_doc_ids}})
ar_mon_path = target / "api" / "indexer" / "monitor-active-response-trigger.json"
if ar_mon_path.is_file():
    ar_mon = json.loads(ar_mon_path.read_text(encoding="utf-8"))
    assert ar_mon.get("monitor_type") == "doc_level_monitor", "Monitor Active Response musi mieć typ doc_level_monitor"
    for trig in ar_mon.get("triggers", []):
        for act in trig.get("document_level_trigger", {}).get("actions", []):
            tmpl = act.get("message_template", {}).get("source")
            assert tmpl == "{{ctx.alerts.0.related_doc_ids}}", f"Nieprawidłowy message_template AR: {tmpl}"

# 7. Sprawdzenie plików agent.conf (zakaz <anti_tampering> na Windows, tylko <batch> w <agent>, brak ignorowanego <active-response>, poprawne sregex)
for agent_conf in (target / "agents" / "groups").glob("*/agent.conf"):
    atree = ET.parse(agent_conf)
    aroot = atree.getroot()
    assert aroot.tag == "agent_config", f"Nieprawidłowy korzeń w {agent_conf}: {aroot.tag}"
    os_attr = aroot.attrib.get("os", "")
    if "Windows" in os_attr or agent_conf.parent.name.startswith("windows-"):
        assert aroot.find("anti_tampering") is None, f"Krytyczny błąd Wazuh 5.0: <anti_tampering> obecne w grupie Windows {agent_conf}"
    assert aroot.find("active-response") is None, f"Sekcja <active-response> jest ignorowana w centralnym agent.conf Wazuh 5.0: {agent_conf}"
    agent_block = aroot.find("agent")
    if agent_block is not None:
        for sub in agent_block:
            assert sub.tag == "batch", f"W agent.conf sekcja <agent> akceptuje wyłącznie <batch>, znaleziono <{sub.tag}> w {agent_conf}"
    for sregex_el in aroot.findall(".//*[@type='sregex']"):
        txt = sregex_el.text or ""
        if "$" in txt and ("key" in txt or "log" in txt or "swp" in txt):
            assert "\\." in txt, f"Brak ucieczki kropki (\\.) w wyrażeniu sregex '{txt}' w pliku {agent_conf}"

# 8. Walidacja dozwolonych tagów modułów chmurowych w local-agent-ossec.conf (jeśli włączony)
local_agent_path = target / "system" / "local-agent-ossec.conf"
if local_agent_path.is_file():
    ltree = ET.parse(local_agent_path)
    lroot = ltree.getroot()
    assert lroot.tag == "ossec_config", "Korzeniem local-agent-ossec.conf musi być <ossec_config>"
    ms_graph = lroot.find("ms-graph")
    if ms_graph is not None:
        auth = ms_graph.find("api_auth")
        assert auth is not None and auth.find("tenant_id") is not None and auth.find("secret_value") is not None, (
            "Moduł <ms-graph> wymaga oficjalnych tagów <tenant_id> oraz <secret_value>"
        )
    gh_mod = lroot.find("github")
    if gh_mod is not None:
        auth = gh_mod.find("api_auth")
        assert auth is not None and auth.find("org_name") is not None and auth.find("api_token") is not None, (
            "Moduł <github> wymaga oficjalnych tagów <org_name> oraz <api_token>"
        )

print("[OK] Reguły semantyczne schematu Wazuh 5.0 zweryfikowane bezbłędnie.")
PYEOF

echo "=== [3/7] Walidacja wszystkich plików YAML ==="
"${PYTHON_BIN}" - "${TARGET_DIR}" <<'PYEOF'
import pathlib
import sys
import yaml

target = pathlib.Path(sys.argv[1])
count = 0
for yf in list(target.rglob("*.yml")) + list(target.rglob("*.yaml")):
    docs = list(yaml.safe_load_all(yf.read_text(encoding="utf-8")))
    assert len(docs) >= 1, f"Pusty dokument YAML: {yf}"
    count += 1
print(f"[OK] Zwalidowano plików YAML: {count}")
PYEOF

echo "=== [4/7] Walidacja wszystkich plików JSON (jq) ==="
JSON_COUNT=0
while IFS= read -r -d '' jf; do
  jq empty "${jf}"
  JSON_COUNT=$((JSON_COUNT + 1))
done < <(find "${TARGET_DIR}" -type f -name "*.json" -print0)
echo "[OK] Zwalidowano plików JSON: ${JSON_COUNT}"

echo "=== [5/7] Walidacja skryptów Python Active Response ==="
PY_COUNT=0
while IFS= read -r -d '' pyf; do
  "${PYTHON_BIN}" -m py_compile "${pyf}"
  PY_COUNT=$((PY_COUNT + 1))
done < <(find "${TARGET_DIR}" -type f -name "*.py" -print0)
echo "[OK] Zwalidowano skryptów Python: ${PY_COUNT}"

echo "=== [6/7] Walidacja skryptów Bash (bash -n oraz ShellCheck) ==="
SH_FILES=()
while IFS= read -r -d '' shf; do
  bash -n "${shf}"
  SH_FILES+=("${shf}")
done < <(find "${TARGET_DIR}" -type f -name "*.sh" -print0)
shellcheck -x -S warning "${SH_FILES[@]}"
echo "[OK] Zwalidowano skryptów Bash (bash -n + ShellCheck): ${#SH_FILES[@]}"

echo "=== [7/7] Skanowanie braku jawnych haseł i kluczy prywatnych w repozytorium ==="
if grep -RInE -- '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' "${TARGET_DIR}"; then
  echo "[BŁĄD] Wykryto klucz prywatny PEM w katalogu wyjściowym!" >&2
  exit 1
fi
if grep -RInE -- '\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}' "${TARGET_DIR}"; then
  echo "[BŁĄD] Wykryto zaszyty na stałe hash bcrypt w plikach konfiguracyjnych!" >&2
  exit 1
fi
echo "[OK] Skan bezpieczeństwa: brak jawnych kluczy prywatnych i haseł w ${TARGET_DIR}."
