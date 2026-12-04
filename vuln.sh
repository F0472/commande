#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== TESTS & REPARATIONS ACTIVE RESPONSE (SANS IA) ==="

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
  docker logs --tail 25 "$WAZUH_CONTAINER" 2>&1 || true
  exit 1
fi

echo "--- Test 1 : verification du script dans /var/ossec/active-response/bin/ ---"
docker exec "$WAZUH_CONTAINER" bash -c "
  ls -la /var/ossec/active-response/bin/\"$AR_EXECUTABLE\" 2>&1 || true
  if [ -f /var/ossec/active-response/bin/\"$AR_EXECUTABLE\" ]; then
    chmod 0750 /var/ossec/active-response/bin/\"$AR_EXECUTABLE\" && chown root:wazuh /var/ossec/active-response/bin/\"$AR_EXECUTABLE\"
    echo 'Reparation droits OK sur $AR_EXECUTABLE'
  else
    echo 'ATTENTION : $AR_EXECUTABLE absent dans /var/ossec/active-response/bin/'
  fi
"

echo "--- Test 2 & Reparation : inspection et normalisation de ossec.conf ---"
docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

# Supprimer anciens blocs custom-cve-remediate pour eviter doublons ou mauvais placement
txt = re.sub(
    rf"\n\s*<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"\n\s*<active-response>(?:(?!</active-response>).)*?<command>{re.escape(cmd_name)}</command>.*?</active-response>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

# Reactiver d'eventuels blocs active-response desactives contenant ce nom
txt = re.sub(
    rf"(<active-response>(?:(?!</active-response>).)*?{re.escape(cmd_name)}.*?)<disabled>\s*yes\s*</disabled>",
    r"\1<disabled>no</disabled>",
    txt,
    flags=re.DOTALL | re.IGNORECASE,
)

block = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    f"    <command>{cmd_name}</command>\n"
    "    <location>local</location>\n"
    "    <disabled>no</disabled>\n"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx == -1:
    print("ERREUR: balise </ossec_config> introuvable dans ossec.conf")
    raise SystemExit(1)

updated = txt[:idx] + block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
open("/tmp/ossec.conf.bak", "wb").write(updated.encode("utf-8"))
print("Reparation ossec.conf OK (blocs command et active-response places dans ossec_config)")
PYEOF

echo "--- Test 3 : redemarrage du conteneur et attente stabilisation ---"
docker restart "$WAZUH_CONTAINER"
sleep 10
docker ps --filter "name=${WAZUH_CONTAINER}"

echo "--- Test 4 : verification logs ossec.log ---"
docker exec "$WAZUH_CONTAINER" grep -i -E "active-response|custom-cve-remediate|1226|error" /var/ossec/logs/ossec.log 2>&1 | tail -n 25 || true

echo "--- Test 5 : test agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true
