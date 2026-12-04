#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AR_LOCATION="${AR_LOCATION:-local}"
AR_RULES_ID="${AR_RULES_ID:-}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=================================================================="
echo "   REPARATION HYBRIDE ACTIVE RESPONSE WAZUH (1303 / EXECd -t)     "
echo "=================================================================="
echo "Conteneur  : ${WAZUH_CONTAINER}"
echo "Commande   : ${CMD_NAME}"
echo "Executable : ${AR_EXEC}"
echo "Location   : ${AR_LOCATION}"
echo "Rules ID   : ${AR_RULES_ID:-<aucun>}"
echo "Agent test : ${AGENT_ID}"
echo "=================================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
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
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif."
  exit 1
fi

echo ""
echo "[1/5] Recherche de '${CMD_NAME}' dans /var/ossec/etc/ossec.conf..."
docker exec "$WAZUH_CONTAINER" grep -n -B3 -A8 "$CMD_NAME" /var/ossec/etc/ossec.conf 2>&1 || true

echo ""
echo "[2/5] Verification du binaire dans /var/ossec/active-response/bin/..."
docker exec "$WAZUH_CONTAINER" bash -c '
  ls -la /var/ossec/active-response/bin/ 2>&1 || true
  if [ -f "/var/ossec/active-response/bin/'"$AR_EXEC"'" ]; then
    sed -i "s/\r$//" "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    chown root:wazuh "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    chmod 0750 "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    echo "OK executable pret : /var/ossec/active-response/bin/'"$AR_EXEC"'"
  else
    echo "ATTENTION : /var/ossec/active-response/bin/'"$AR_EXEC"' introuvable."
  fi
'

echo ""
echo "[3/5] Nettoyage et declaration propre de <command> et <active-response>..."
docker exec -i "$WAZUH_CONTAINER" python3 - "$CMD_NAME" "$AR_EXEC" "$AR_LOCATION" "$AR_RULES_ID" <<'PYEOF'
import re, sys

cmd_name, exec_name, loc, rules_id = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

open("/tmp/ossec.conf.bak", "wb").write(txt.encode("utf-8"))

# Supprimer anciens blocs command et active-response lies a cmd_name
txt = re.sub(
    rf"\n\s*<command>(?:(?!</command>).)*?<name>\s*{re.escape(cmd_name)}\s*</name>.*?</command>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"\n\s*<active-response>(?:(?!</active-response>).)*?<command>\s*{re.escape(cmd_name)}\s*</command>.*?</active-response>\s*",
    "\n",
    txt,
    flags=re.DOTALL,
)

# Retirer d'eventuelles balises <name> invalides a l'interieur de <active-response>
def clean_ar(m):
    return re.sub(r"\s*<name>.*?</name>\s*", "\n    ", m.group(0), flags=re.DOTALL)

txt = re.sub(r"<active-response>.*?</active-response>", clean_ar, txt, flags=re.DOTALL)

rules_line = f"    <rules_id>{rules_id}</rules_id>\n" if rules_id.strip() else ""

block = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    "    <disabled>no</disabled>\n"
    f"    <command>{cmd_name}</command>\n"
    f"    <location>{loc}</location>\n"
    f"{rules_line}"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx == -1:
    print("ERREUR : balise </ossec_config> introuvable dans ossec.conf")
    raise SystemExit(1)

updated = txt[:idx] + block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
print("OK : blocs <command> et <active-response> synchronises pour", cmd_name)
PYEOF

echo ""
echo "[4/5] Test configuration wazuh-execd -t et redemarrage du conteneur..."
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/wazuh-execd -t 2>&1 || true
docker restart "$WAZUH_CONTAINER"
sleep 10
docker ps --filter "name=${WAZUH_CONTAINER}"

echo ""
echo "[5/5] Verification ossec.log et test agent_control..."
docker exec "$WAZUH_CONTAINER" grep -i -E "1303|1202|1226|1230|execd|active-response" /var/ossec/logs/ossec.log 2>&1 | tail -n 25 || true
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$CMD_NAME" -u "$AGENT_ID" 2>&1 || true
