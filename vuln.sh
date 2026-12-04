#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== NETTOYAGE GLOBAL 1303 : ${CMD_NAME} ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif (${status})."
  exit 1
fi

echo "--- 1. Occurrences de ${CMD_NAME} et <active-response> dans ossec.conf ---"
docker exec "$WAZUH_CONTAINER" grep -n -E "${CMD_NAME}|<active-response>|</active-response>" /var/ossec/etc/ossec.conf 2>&1 || true

echo "--- 2. Suppression de tous les blocs lies a ${CMD_NAME} et reinsertion unique ---"
docker exec -i "$WAZUH_CONTAINER" python3 - "$CMD_NAME" "$AR_EXEC" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

open("/tmp/ossec.conf.bak", "wb").write(txt.encode("utf-8"))

# Supprimer tout bloc <command> contenant cmd_name
txt = re.sub(
    rf"<command>(?:(?!</command>).)*?{re.escape(cmd_name)}.*?</command>",
    "",
    txt,
    flags=re.DOTALL,
)

# Supprimer tout bloc <active-response> contenant cmd_name ou une balise <name>
def drop_bad_ar(m):
    b = m.group(0)
    if cmd_name in b or "<name>" in b:
        return ""
    return b

txt = re.sub(r"<active-response>.*?</active-response>", drop_bad_ar, txt, flags=re.DOTALL)

clean_block = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    "    <disabled>no</disabled>\n"
    f"    <command>{cmd_name}</command>\n"
    "    <location>local</location>\n"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx == -1:
    print("ERREUR : balise </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + clean_block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
print("OK : ossec.conf mis a jour avec un bloc unique pour", cmd_name)
PYEOF

echo "--- 3. Redemarrage de ${WAZUH_CONTAINER} ---"
docker restart "$WAZUH_CONTAINER"
sleep 10
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- 4. Dernieres erreurs 1303 / 1202 / 1230 dans ossec.log ---"
docker exec "$WAZUH_CONTAINER" grep -i -E "1303|1202|1230|${CMD_NAME}" /var/ossec/logs/ossec.log 2>&1 | tail -n 20 || true

echo "--- 5. Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$CMD_NAME" -u "$AGENT_ID" 2>&1 || true
