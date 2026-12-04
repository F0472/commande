#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== CORRECTION OSSEC.CONF ACTIVE RESPONSE ==="
echo "Conteneur : ${WAZUH_CONTAINER} | Commande : ${ACTIVE_RESPONSE_CMD} | Script : ${AR_EXECUTABLE} | Agent : ${AGENT_ID}"

if ! command -v docker >/dev/null 2>&1 || ! docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif."
  exit 1
fi

docker exec "$WAZUH_CONTAINER" cp -a /var/ossec/etc/ossec.conf /tmp/ossec.conf.bak 2>/dev/null || true

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"
txt = open(path, encoding="utf-8", errors="ignore").read()

txt = re.sub(rf"<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>", "", txt, flags=re.DOTALL)
txt = re.sub(rf"<active-response>.*?<command>{re.escape(cmd_name)}</command>.*?</active-response>", "", txt, flags=re.DOTALL)

pair_block = (
    f"\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    f"    <timeout_allowed>yes</timeout_allowed>\n"
    f"  </command>\n\n"
    f"  <active-response>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <command>{cmd_name}</command>\n"
    f"    <location>local</location>\n"
    f"  </active-response>\n"
)

if re.search(r"</ossec_config\s*>", txt):
    txt = re.sub(r"</ossec_config\s*>", pair_block + "</ossec_config>", txt, count=1)
else:
    txt = txt + "\n<ossec_config>" + pair_block + "</ossec_config>\n"

open(path, "w", encoding="utf-8").write(txt)
print("OK: ossec.conf mis a jour")
PYEOF

docker restart "$WAZUH_CONTAINER" && sleep 6

echo "--- Verification grep dans ossec.conf ---"
docker exec "$WAZUH_CONTAINER" grep -n -C 4 "$ACTIVE_RESPONSE_CMD" /var/ossec/etc/ossec.conf 2>&1 || true

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
