#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== CORRECTION ERREUR 1230 / 1303 / 1202 ACTIVE RESPONSE ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker non disponible."
  exit 1
fi

for i in $(seq 1 15); do
  status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
  if [ "$status" = "running" ]; then
    break
  fi
  echo "Attente etat running (${status}, essai ${i}/15)..."
  sleep 2
done

if [ "$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")" != "running" ]; then
  echo "ERREUR : le conteneur ${WAZUH_CONTAINER} n'est pas en etat running."
  exit 1
fi

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

# Supprimer anciens blocs custom-cve-remediate (command et active-response)
txt = re.sub(
    rf"\n\s*<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"\n\s*<active-response>(?:(?!</active-response>).)*?{re.escape(cmd_name)}.*?</active-response>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

# Retirer toute balise <name>...</name> eventuelle a l'interieur d'un <active-response> existant
def clean_ar(match):
    block = match.group(0)
    return re.sub(r"\s*<name>.*?</name>\s*", "\n    ", block, flags=re.DOTALL)

txt = re.sub(r"<active-response>.*?</active-response>", clean_ar, txt, flags=re.DOTALL)

# Syntaxe Wazuh valide : <name> uniquement dans <command>, <command> dans <active-response>
valid_block = (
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
    print("ERREUR: balise </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + valid_block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
open("/tmp/ossec.conf.bak", "wb").write(updated.encode("utf-8"))
print("OK: ossec.conf corrige (balise <name> retiree de <active-response>).")
PYEOF

docker restart "$WAZUH_CONTAINER"
sleep 10
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- Verification logs ossec.log (1230 / 1303 / 1202 / active-response) ---"
docker exec "$WAZUH_CONTAINER" grep -i -E "1230|1303|1202|active-response" /var/ossec/logs/ossec.log 2>&1 | tail -n 25 || true

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
