#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
COMMIT_MSG="${COMMIT_MSG:-Fix loop and update remediation scripts}"

echo "=================================================================="
echo "   ALL-IN-ONE CORRIGE (SANS BOUCLE) : REMEDIATE + VULN + GIT PUSH "
echo "=================================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif (${status})."
  exit 1
fi

mkdir -p "$REPO_DIR"

# 1. Creer remediate-linux.sh propre
cat <<'EOFREM' > "${REPO_DIR}/remediate-linux.sh"
#!/usr/bin/env bash
set -u

LOG_FILE="/var/ossec/logs/active-responses.log"
AGENT_TARGET="${1:-002}"
ACTION_TARGET="${2:-apt_upgrade}"

echo "[$(date "+%Y-%m-%d %H:%M:%S")] Remediation Linux executee pour agent ${AGENT_TARGET} (action: ${ACTION_TARGET}, args: $*)" >> "$LOG_FILE"
exit 0
EOFREM

chmod 0750 "${REPO_DIR}/remediate-linux.sh"
docker cp "${REPO_DIR}/remediate-linux.sh" "${WAZUH_CONTAINER}:/var/ossec/active-response/bin/remediate-linux.sh"
docker exec "$WAZUH_CONTAINER" bash -c '
  chown root:wazuh /var/ossec/active-response/bin/remediate-linux.sh 2>/dev/null || true
  chmod 0750 /var/ossec/active-response/bin/remediate-linux.sh 2>/dev/null || true
  ls -la /var/ossec/active-response/bin/remediate-linux.sh
'

# 2. Ecrire un vuln.sh autonome (qui ne rappelle JAMAIS all-in-one.sh)
cat <<'EOFVULN' > "${REPO_DIR}/vuln.sh"
#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
ACTION_ARG="${ACTION_ARG:-apt_upgrade}"
DRY_RUN="${DRY_RUN:-0}"

echo "=== EXECUTION UNIQUE VULN.SH (AGENT ${AGENT_ID}) ==="

if [ "$DRY_RUN" != "0" ]; then
  echo "DRY_RUN=${DRY_RUN} : aucune action executee."
  exit 0
fi

if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$ACTION_ARG" -f "$CMD_NAME" -u "$AGENT_ID" >/dev/null 2>&1; then
  echo "OK : declenche via agent_control."
else
  echo "INFO : execution directe de /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$ACTION_ARG" 2>&1 || true
fi

docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
EOFVULN

chmod 0750 "${REPO_DIR}/vuln.sh"

# 3. Executer vuln.sh une seule fois
DRY_RUN=0 bash "${REPO_DIR}/vuln.sh"

# 4. Commit et push vers GitHub (sans relancer de script)
if [ -d "${REPO_DIR}/.git" ]; then
  cd "$REPO_DIR" || exit 1
  git add remediate-linux.sh vuln.sh all-in-one.sh 2>/dev/null || git add .
  git status -s
  git commit -m "$COMMIT_MSG" 2>&1 || true
  git push 2>&1 || true
fi

echo "TERMINE SANS BOUCLE."
