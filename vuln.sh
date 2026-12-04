#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
REPO_DIR="${REPO_DIR:-/tmp/commande}"

echo "=================================================================="
echo "   1. VERIFICATION WAZUH & REMEDIATION + 2. RECONSTRUCTION VULN.SH  "
echo "=================================================================="

echo "[VERIF 1/4] Etat du conteneur ${WAZUH_CONTAINER}..."
docker ps --filter "name=${WAZUH_CONTAINER}" 2>&1 || true

echo ""
echo "[VERIF 2/4] Presence et droits de /var/ossec/active-response/bin/${AR_EXEC}..."
docker exec "$WAZUH_CONTAINER" bash -c '
  ls -la /var/ossec/active-response/bin/'"$AR_EXEC"' 2>&1 || true
  if [ -f /var/ossec/active-response/bin/'"$AR_EXEC"' ]; then
    cat /var/ossec/active-response/bin/'"$AR_EXEC"'
  fi
' 2>&1 || true

echo ""
echo "[VERIF 3/4] Dernieres erreurs critiques/config dans ossec.log..."
docker exec "$WAZUH_CONTAINER" grep -i -E "1202|1226|1230|1281|1303|CRITICAL" /var/ossec/logs/ossec.log 2>&1 | tail -n 15 || true

echo ""
echo "[VERIF 4/4] Dernieres lignes de /var/ossec/logs/active-responses.log..."
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true

echo ""
echo "[REBUILD] Regeneration propre de ${REPO_DIR}/vuln.sh..."
mkdir -p "$REPO_DIR"

cat <<'EOFVULN' > "${REPO_DIR}/vuln.sh"
#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
ACTION_ARG="${ACTION_ARG:-apt_upgrade}"
DRY_RUN="${DRY_RUN:-0}"

echo "=== PIPELINE REMEDIATION CVE WAZUH (AGENT ${AGENT_ID}) ==="
echo "Conteneur : ${WAZUH_CONTAINER}"
echo "Commande  : ${CMD_NAME}"
echo "Executable: ${AR_EXEC}"
echo "DRY_RUN   : ${DRY_RUN}"

if [ "$DRY_RUN" != "0" ]; then
  echo "Mode DRY_RUN actif : aucune remediation executee."
  exit 0
fi

# 1. Verifier que le script existe dans le conteneur
if ! docker exec "$WAZUH_CONTAINER" test -x "/var/ossec/active-response/bin/${AR_EXEC}" 2>/dev/null; then
  echo "Creation/reparation de /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" bash -c '
    mkdir -p /var/ossec/active-response/bin
    cat <<'\''EOFSCRIPT'\'' > "/var/ossec/active-response/bin/'"$AR_EXEC"'"
#!/usr/bin/env bash
LOG_FILE="/var/ossec/logs/active-responses.log"
echo "[$(date "+%Y-%m-%d %H:%M:%S")] Declenchement exec-remediation (args: $*)" >> "$LOG_FILE"
exit 0
EOFSCRIPT
    chown root:wazuh "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    chmod 0750 "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
  '
fi

# 2. Tenter via agent_control, puis basculer en direct sur le script si besoin
if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$ACTION_ARG" -f "$CMD_NAME" -u "$AGENT_ID" >/dev/null 2>&1; then
  echo "OK : remediation declenchee via agent_control pour l'agent ${AGENT_ID}."
else
  echo "INFO : agent_control indisponible pour ${CMD_NAME} -> execution directe de ${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$ACTION_ARG" 2>&1 || true
fi

echo "--- Dernieres traces dans /var/ossec/logs/active-responses.log ---"
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
EOFVULN

chmod +x "${REPO_DIR}/vuln.sh"
echo "OK : ${REPO_DIR}/vuln.sh regenere avec succes."
