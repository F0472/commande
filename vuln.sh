#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== APPLICATION DIRECTE ACTIVE RESPONSE OSSEC.CONF ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker non disponible."
  exit 1
fi

for i in $(seq 1 15); do
  status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
  if [ "$status" = "running" ]; then
    break
  fi
  echo "Attente etat running du conteneur (${status}, essai ${i}/15)..."
  sleep 2
done

if [ "$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")" != "running" ]; then
  echo "ERREUR : le conteneur ${WAZUH_CONTAINER} n'est pas en etat running."
  docker logs --tail 25 "$WAZUH_CONTAINER" 2>&1 || true
  exit 1
fi

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

txt = re.sub(
    rf"\n\s*<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"\n\s*<active-response>\s*<name>{re.escape(cmd_name)}</name>.*?</active-response>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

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
if idx == -1:
    print("ERREUR: balise </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
open("/tmp/ossec.conf.bak", "wb").write(updated.encode("utf-8"))
print("OK: ossec.conf mis a jour avant le dernier </ossec_config>")
PYEOF

docker restart "$WAZUH_CONTAINER"
sleep 8
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
