#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=================================================================="
echo "   MEGA DIAGNOSTIC & REPARATION ACTIVE RESPONSE WAZUH (SANS IA)   "
echo "=================================================================="
echo "Conteneur : ${WAZUH_CONTAINER}"
echo "Commande  : ${ACTIVE_RESPONSE_CMD}"
echo "Script AR : ${AR_EXECUTABLE}"
echo "Agent     : ${AGENT_ID}"
echo "=================================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR CRITIQUE : docker n'est pas installe ou inaccessible."
  exit 1
fi

echo ""
echo "[1/7] Verification de l'etat du conteneur..."
for i in $(seq 1 20); do
  status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
  if [ "$status" = "running" ]; then
    echo "Conteneur actif (running) apres ${i} verification(s)."
    break
  fi
  echo "Attente de l'etat running (actuel: ${status}, essai ${i}/20)..."
  sleep 2
done

if [ "$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")" != "running" ]; then
  echo "ERREUR CRITIQUE : le conteneur ${WAZUH_CONTAINER} n'est pas en cours d'execution."
  docker ps -a --filter "name=${WAZUH_CONTAINER}"
  docker logs --tail 40 "$WAZUH_CONTAINER" 2>&1 || true
  exit 1
fi

echo ""
echo "[2/7] Sauvegarde de securite de /var/ossec/etc/ossec.conf..."
TS="$(date +%Y%m%d_%H%M%S)"
docker exec "$WAZUH_CONTAINER" cp -a /var/ossec/etc/ossec.conf "/tmp/ossec.conf.pre_${TS}.bak" 2>/dev/null || true
docker exec "$WAZUH_CONTAINER" cp -a /var/ossec/etc/ossec.conf /tmp/ossec.conf.bak 2>/dev/null || true
echo "Sauvegardes creees : /tmp/ossec.conf.bak et /tmp/ossec.conf.pre_${TS}.bak"

echo ""
echo "[3/7] Inspection et reparation des scripts dans /var/ossec/active-response/bin/..."
docker exec "$WAZUH_CONTAINER" bash -c '
  mkdir -p /var/ossec/active-response/bin
  ls -la /var/ossec/active-response/bin/ 2>&1 || true
  for script in "'"$AR_EXECUTABLE"'" patch-CVE-2024-1234-openssl.sh; do
    if [ -f "/var/ossec/active-response/bin/$script" ]; then
      sed -i "s/\r$//" "/var/ossec/active-response/bin/$script" 2>/dev/null || true
      chown root:wazuh "/var/ossec/active-response/bin/$script" 2>/dev/null || true
      chmod 0750 "/var/ossec/active-response/bin/$script" 2>/dev/null || true
      echo "OK droits et fin de ligne : /var/ossec/active-response/bin/$script"
    fi
  done
  if [ ! -f "/var/ossec/active-response/bin/'"$AR_EXECUTABLE"'" ]; then
    cat <<'\''EOFAR'\'' > "/var/ossec/active-response/bin/'"$AR_EXECUTABLE"'"
#!/usr/bin/env bash
LOG_FILE="/var/ossec/logs/active-responses.log"
echo "$(date "+%Y/%m/%d %H:%M:%S") $0 $*" >> "$LOG_FILE"
exit 0
EOFAR
    chown root:wazuh "/var/ossec/active-response/bin/'"$AR_EXECUTABLE"'" 2>/dev/null || true
    chmod 0750 "/var/ossec/active-response/bin/'"$AR_EXECUTABLE"'" 2>/dev/null || true
    echo "Script de secours cree : /var/ossec/active-response/bin/'"$AR_EXECUTABLE"'"
  fi
'

echo ""
echo "[4/7] Audit des blocs <command> et <active-response> existants avant nettoyage..."
docker exec "$WAZUH_CONTAINER" python3 - <<'PYEOF'
import re
txt = open("/var/ossec/etc/ossec.conf", encoding="utf-8", errors="ignore").read()
cmds = re.findall(r"<command>.*?</command>", txt, flags=re.DOTALL)
ars = re.findall(r"<active-response>.*?</active-response>", txt, flags=re.DOTALL)
print(f"Blocs <command> trouves : {len(cmds)}")
print(f"Blocs <active-response> trouves : {len(ars)}")
for idx, ar in enumerate(ars, 1):
    if "<name>" in ar or "custom-cve-remediate" in ar:
        print(f"--- <active-response> #{idx} suspect ou cible ---")
        print(ar.strip())
PYEOF

echo ""
echo "[5/7] Nettoyage profond et injection propre dans /var/ossec/etc/ossec.conf..."
docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$AR_EXECUTABLE" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

# Supprimer tout ancien bloc <command> correspondant a cmd_name (y compris mal ferme)
txt = re.sub(
    rf"\n\s*<command>\s*<name>{re.escape(cmd_name)}</name>.*?(?:</command>|$)",
    "\n",
    txt,
    flags=re.DOTALL,
)

# Supprimer tout ancien bloc <active-response> contenant cmd_name ou une balise <name> invalide
def should_remove_ar(match):
    block = match.group(0)
    if cmd_name in block or "<name>" in block:
        return "\n"
    return block

txt = re.sub(r"\n\s*<active-response>.*?</active-response>\s*", should_remove_ar, txt, flags=re.DOTALL)

# Nettoyer d'eventuels <name> orphelins dans les blocs <active-response> restants
def clean_remaining_ar(match):
    block = match.group(0)
    return re.sub(r"\s*<name>.*?</name>\s*", "\n    ", block, flags=re.DOTALL)

txt = re.sub(r"<active-response>.*?</active-response>", clean_remaining_ar, txt, flags=re.DOTALL)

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
    print("ERREUR CRITIQUE : balise </ossec_config> introuvable dans ossec.conf")
    raise SystemExit(1)

updated = txt[:idx] + clean_pair + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
open("/tmp/ossec.conf.bak", "wb").write(updated.encode("utf-8"))
print("OK : ossec.conf nettoye et mis a jour proprement.")
PYEOF

echo ""
echo "Verification de la fin de /var/ossec/etc/ossec.conf :"
docker exec "$WAZUH_CONTAINER" tail -n 22 /var/ossec/etc/ossec.conf

echo ""
echo "[6/7] Redemarrage du conteneur ${WAZUH_CONTAINER} et verification des logs..."
docker restart "$WAZUH_CONTAINER"
sleep 12

for i in $(seq 1 15); do
  status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
  if [ "$status" = "running" ]; then
    break
  fi
  sleep 2
done

docker ps --filter "name=${WAZUH_CONTAINER}"

echo ""
echo "Dernieres lignes utiles de /var/ossec/logs/ossec.log :"
docker exec "$WAZUH_CONTAINER" grep -i -E "1202|1226|1230|1303|active-response|custom-cve-remediate|error|critical" /var/ossec/logs/ossec.log 2>&1 | tail -n 30 || true

echo ""
echo "[7/7] Test direct de agent_control sur l'agent ${AGENT_ID}..."
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true

echo ""
echo "Verification de /var/ossec/logs/active-responses.log :"
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
echo "=================================================================="
echo "                    FIN MEGA DIAGNOSTIC & FIX                     "
echo "=================================================================="
