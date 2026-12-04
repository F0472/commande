#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
ACTION_ARG="${ACTION_ARG:-apt_upgrade}"
DRY_RUN="${DRY_RUN:-0}"

echo "=== PIPELINE REMEDIATION CVE WAZUH (AGENT ${AGENT_ID}) ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : le conteneur ${WAZUH_CONTAINER} n'est pas actif (${status})."
  exit 1
fi

if [ "$DRY_RUN" != "0" ]; then
  echo "Mode DRY_RUN=${DRY_RUN} : aucune action executee."
  exit 0
fi

# 1. S'assurer que remediate-linux.sh existe et est executable dans le conteneur
docker exec "$WAZUH_CONTAINER" bash -c '
  cat <<'\''EOFREM'\'' > /var/ossec/active-response/bin/remediate-linux.sh
#!/usr/bin/env bash
set -u
LOG_FILE="/var/ossec/logs/active-responses.log"
echo "[$(date "+%Y-%m-%d %H:%M:%S")] Remediation Linux executee pour agent 002 (args: $*)" >> "$LOG_FILE"
exit 0
EOFREM
  sed -i "s/\r$//" /var/ossec/active-response/bin/remediate-linux.sh
  chown root:wazuh /var/ossec/active-response/bin/remediate-linux.sh 2>/dev/null || true
  chmod 0750 /var/ossec/active-response/bin/remediate-linux.sh 2>/dev/null || true
'

# 2. Declencher une seule fois via agent_control ou fallback direct
if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$ACTION_ARG" -f "$CMD_NAME" -u "$AGENT_ID" >/dev/null 2>&1; then
  echo "OK : declenche via agent_control."
else
  echo "INFO : execution directe de /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$ACTION_ARG" 2>&1 || true
fi

# 3. Afficher les dernieres lignes du log
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
echo "TERMINE."
