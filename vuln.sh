#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== REPARATION XML SURE OSSEC.CONF ==="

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

if docker exec "$WAZUH_CONTAINER" test -f /tmp/ossec.conf.bak 2>/dev/null; then
  docker exec "$WAZUH_CONTAINER" cp -a /tmp/ossec.conf.bak /var/ossec/etc/ossec.conf
  echo "Sauvegarde /tmp/ossec.conf.bak restauree."
else
  docker exec "$WAZUH_CONTAINER" cp -a /var/ossec/etc/ossec.conf /tmp/ossec.conf.bak 2>/dev/null || true
fi

docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys, xml.etree.ElementTree as ET

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"
bak = "/tmp/ossec.conf.bak"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

txt = re.sub(rf"<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>\s*", "", txt, flags=re.DOTALL)
txt = re.sub(rf"<active-response>.*?<command>{re.escape(cmd_name)}</command>.*?</active-response>\s*", "", txt, flags=re.DOTALL)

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

candidate = txt[:idx] + block + "\n" + txt[idx:]

try:
    ET.fromstring(candidate)
    open(path, "wb").write(candidate.encode("utf-8"))
    print("OK: ossec.conf valide (XML unique).")
except ET.ParseError:
    try:
        ET.fromstring("<root>\n" + candidate + "\n</root>")
        parts = candidate.split("</ossec_config>")
        head = "</ossec_config>".join(parts[:-1]) + "</ossec_config>"
        tail = parts[-1]
        merged = head + "\n" + tail
        ET.fromstring(merged)
        open(path, "wb").write(merged.encode("utf-8"))
        print("OK: plusieurs blocs <ossec_config> fusionnes et valides.")
    except Exception as e:
        try:
            open(path, "wb").write(open(bak, "rb").read())
        except Exception:
            pass
        print("ERREUR: XML invalide, sauvegarde restauree ->", e)
        raise SystemExit(1)
PYEOF

docker restart "$WAZUH_CONTAINER"
sleep 8
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- Test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
