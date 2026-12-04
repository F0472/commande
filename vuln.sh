#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== REPARATION XML LIGNE 225 & TEST AGENT_CONTROL ==="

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

echo "--- Lignes 215 a 245 de /var/ossec/etc/ossec.conf ---"
docker exec "$WAZUH_CONTAINER" nl -ba /var/ossec/etc/ossec.conf 2>&1 | sed -n '215,245p' || true

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys, xml.etree.ElementTree as ET

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"
bak = "/tmp/ossec.conf.bak"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

# Nettoyer d'eventuels blocs custom-cve-remediate deja presents ou casses
txt = re.sub(
    rf"<command>\s*<name>{re.escape(cmd_name)}</name>.*?(?:</command>|$)",
    "",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"<active-response>.*?<command>{re.escape(cmd_name)}</command>.*?(?:</active-response>|$)",
    "",
    txt,
    flags=re.DOTALL,
)

# Fermer une eventuelle balise <command> ouverte sans fermeture pres de la fin
lines = txt.splitlines()
open_cmd_idx = None
for idx, l in enumerate(lines):
    if "<command>" in l and "</command>" not in l:
        open_cmd_idx = idx
    elif "</command>" in l:
        open_cmd_idx = None

if open_cmd_idx is not None and open_cmd_idx >= 210:
    has_closing_later = any("</command>" in l for l in lines[open_cmd_idx + 1 :])
    if not has_closing_later:
        lines.insert(open_cmd_idx + 1, "  </command>")
        txt = "\n".join(lines)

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

idx_end = txt.rfind("</ossec_config>")
if idx_end == -1:
    print("ERREUR: balise </ossec_config> introuvable")
    raise SystemExit(1)

candidate = txt[:idx_end] + block + "\n" + txt[idx_end:]

try:
    ET.fromstring(candidate)
    open(path, "wb").write(candidate.encode("utf-8"))
    open(bak, "wb").write(candidate.encode("utf-8"))
    print("OK: XML valide, ossec.conf et /tmp/ossec.conf.bak mis a jour.")
except ET.ParseError as e:
    print("ERREUR XML persistante:", e)
    raise SystemExit(1)
PYEOF

docker restart "$WAZUH_CONTAINER"
sleep 8
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
