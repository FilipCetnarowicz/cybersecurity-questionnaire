#!/usr/bin/env bash
# Kompleksowy skrypt walidacji CI dla wygenerowanego katalogu wazuh-config/ oraz questionnaire-wazuh.html
# Sprawdza: synchronizację HTML, xmllint, schemat Wazuh 5.0, YAML, JSON, py_compile, bash -n, shellcheck i brak sekretów.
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
import pathlib
import sys
import xml.etree.ElementTree as ET
import yaml

target = pathlib.Path(sys.argv[1])

# 1. Sprawdzenie korzenia i dozwolonych sekcji w wazuh-manager.conf (Wazuh 5.0)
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

wdb_el = root.find("wdb")
if wdb_el is not None:
    for bkp in wdb_el.findall("backup"):
        assert bkp.attrib.get("database") == "global", "Element <backup> w <wdb> musi posiadać atrybut database='global'"

# 2. Sprawdzenie api.yaml (https.use_ca == False dla kompatybilności z Wazuh Dashboard 5.0)
api_yaml_path = target / "manager" / "api.yaml"
api_data = yaml.safe_load(api_yaml_path.read_text(encoding="utf-8"))
assert api_data.get("https", {}).get("use_ca") is False, "https.use_ca w api.yaml musi wynosić false w Wazuh 5.0"

# 3. Sprawdzenie plików agent.conf (zakaz <anti_tampering> na Windows, tylko <batch> w <agent>)
for agent_conf in (target / "agents" / "groups").glob("*/agent.conf"):
    atree = ET.parse(agent_conf)
    aroot = atree.getroot()
    assert aroot.tag == "agent_config", f"Nieprawidłowy korzeń w {agent_conf}: {aroot.tag}"
    os_attr = aroot.attrib.get("os", "")
    if "Windows" in os_attr or agent_conf.parent.name.startswith("windows-"):
        assert aroot.find("anti_tampering") is None, f"Krytyczny błąd Wazuh 5.0: <anti_tampering> obecne w grupie Windows {agent_conf}"
    agent_block = aroot.find("agent")
    if agent_block is not None:
        for sub in agent_block:
            assert sub.tag == "batch", f"W agent.conf sekcja <agent> akceptuje wyłącznie <batch>, znaleziono <{sub.tag}> w {agent_conf}"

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
