#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== REPARATION XML OSSEC.CONF & TEST AGENT_CONTROL ==="

if ! command -v docker >/dev/null 2>&1 || ! docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif."
  exit 1
fi

if docker exec "$WAZUH_CONTAINER" test -f /tmp/ossec.conf.bak 2>/dev/null; then
  docker exec "$WAZUH_CONTAINER" cp -a /tmp/ossec.conf.bak /var/ossec/etc/ossec.conf
  echo "Sauvegarde /tmp/ossec.conf.bak restauree."
fi

echo "--- Balises ossec_config dans ossec.conf ---"
docker exec "$WAZUH_CONTAINER" grep -n -E "<ossec_config|</ossec_config" /var/ossec/etc/ossec.conf 2>&1 || true

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

block = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <command>{cmd_name}</command>\n"
    "    <location>local</location>\n"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx != -1:
    txt = txt[:idx] + block + "\n" + txt[idx:]
    open(path, "wb").write(txt.encode("utf-8"))
    print("OK: bloc ajoute avant le dernier </ossec_config>")
else:
    print("ERREUR: </ossec_config> introuvable")
    raise SystemExit(1)
PYEOF

docker restart "$WAZUH_CONTAINER" && sleep 6

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
