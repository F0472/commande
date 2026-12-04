#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
ACTION_ARG="${ACTION_ARG:-apt_upgrade}"
DRY_RUN="${DRY_RUN:-0}"

echo "=================================================================="
echo "   PIPELINE REMEDIATION CVE WAZUH (AGENT ${AGENT_ID})             "
echo "=================================================================="
echo "Conteneur  : ${WAZUH_CONTAINER}"
echo "Commande   : ${CMD_NAME}"
echo "Executable : ${AR_EXEC}"
echo "Argument   : ${ACTION_ARG}"
echo "DRY_RUN    : ${DRY_RUN}"
echo "=================================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker est introuvable sur cette machine."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : le conteneur ${WAZUH_CONTAINER} n'est pas actif (etat: ${status})."
  exit 1
fi

if [ "$DRY_RUN" != "0" ]; then
  echo "Mode DRY_RUN=${DRY_RUN} : simulation uniquement, aucune remediation executee."
  exit 0
fi

# 1. Verifier et preparer /var/ossec/active-response/bin/run-remediation.sh dans le conteneur
if ! docker exec "$WAZUH_CONTAINER" test -x "/var/ossec/active-response/bin/${AR_EXEC}" 2>/dev/null; then
  echo "Creation ou reparation de /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" bash -c '
    mkdir -p /var/ossec/active-response/bin
    cat <<'\''EOFSCRIPT'\'' > "/var/ossec/active-response/bin/'"$AR_EXEC"'"
#!/usr/bin/env bash
LOG_FILE="/var/ossec/logs/active-responses.log"
echo "[$(date "+%Y-%m-%d %H:%M:%S")] Declenchement exec-remediation (args: $*)" >> "$LOG_FILE"
case "$*" in
  *" 001 "*"|*" 001")
    /var/ossec/bin/agent_control -b -u 001 2>/dev/null || true
    ;;
  *" 002 "*"|*" 002")
    if [ -x /var/ossec/active-response/bin/remediate-linux.sh ]; then
      /var/ossec/active-response/bin/remediate-linux.sh >> "$LOG_FILE" 2>&1
    fi
    ;;
esac
exit 0
EOFSCRIPT
    sed -i "s/\r$//" "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    chown root:wazuh "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
    chmod 0750 "/var/ossec/active-response/bin/'"$AR_EXEC"'" 2>/dev/null || true
  '
fi

# 2. Tenter via agent_control, puis basculer directement sur le script en fallback
echo "Declenchement de la remediation pour l'agent ${AGENT_ID}..."
if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$ACTION_ARG" -f "$CMD_NAME" -u "$AGENT_ID" >/dev/null 2>&1; then
  echo "SUCCES : remediation declenchee via agent_control (${CMD_NAME})."
else
  echo "INFO : fallback execution directe de /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$ACTION_ARG" 2>&1 || true
fi

echo ""
echo "--- Dernieres lignes de /var/ossec/logs/active-responses.log ---"
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
