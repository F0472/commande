#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== CIBLAGE ERREUR 1303 : Invalid command '${CMD_NAME}' ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif (etat: ${status})."
  exit 1
fi

echo "--- 1. Blocs <command> et <active-response> actuels ---"
docker exec "$WAZUH_CONTAINER" python3 - "$CMD_NAME" <<'PYEOF'
import re, sys
cmd_name = sys.argv[1]
txt = open("/var/ossec/etc/ossec.conf", encoding="utf-8", errors="ignore").read()

for i, m in enumerate(re.finditer(r"<command>.*?</command>", txt, flags=re.DOTALL), 1):
    b = m.group(0)
    if cmd_name in b or "<name>" not in b or "<executable>" not in b:
        print(f"[command #{i}] {b.strip()}")

for i, m in enumerate(re.finditer(r"<active-response>.*?</active-response>", txt, flags=re.DOTALL), 1):
    b = m.group(0)
    if cmd_name in b or "<command>" not in b:
        print(f"[active-response #{i}] {b.strip()}")
PYEOF

echo "--- 2. Nettoyage et reinsertion propre du bloc ${CMD_NAME} ---"
docker exec -i "$WAZUH_CONTAINER" python3 - "$CMD_NAME" "$AR_EXEC" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

# Supprimer tout bloc <command> lie a cmd_name ou sans <name> valide
txt = re.sub(
    rf"\n\s*<command>(?:(?!</command>).)*?<name>\s*{re.escape(cmd_name)}\s*</name>.*?</command>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

# Supprimer tout bloc <active-response> lie a cmd_name
txt = re.sub(
    rf"\n\s*<active-response>(?:(?!</active-response>).)*?<command>\s*{re.escape(cmd_name)}\s*</command>.*?</active-response>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

clean_pair = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    f"    <command>{cmd_name}</command>\n"
    "    <location>local</location>\n"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx == -1:
    print("ERREUR : balise </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + clean_pair + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
open("/tmp/ossec.conf.bak", "wb").write(updated.encode("utf-8"))
print("OK : bloc <command> et <active-response> mis a jour pour", cmd_name)
PYEOF

echo "--- 3. Redemarrage du conteneur ---"
docker restart "$WAZUH_CONTAINER"
sleep 10
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- 4. Controle des erreurs 1303 / 1202 dans ossec.log ---"
docker exec "$WAZUH_CONTAINER" grep -i -E "1303|1202|custom-cve-remediate" /var/ossec/logs/ossec.log 2>&1 | tail -n 20 || true

echo "--- 5. Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$CMD_NAME" -u "$AGENT_ID" 2>&1 || true
