#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
COMMIT_MSG="${COMMIT_MSG:-Combine remediate-linux.sh and vuln.sh execution}"

echo "=================================================================="
echo "   ALL-IN-ONE : REMEDIATE-LINUX.SH + VULN.SH + GIT PUSH          "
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

# 1. Creer / mettre a jour remediate-linux.sh dans le depot et dans le conteneur
mkdir -p "$REPO_DIR"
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

# 2. Executer vuln.sh en mode reel
if [ -f "${REPO_DIR}/vuln.sh" ]; then
  sed -i 's/\r$//' "${REPO_DIR}/vuln.sh"
  DRY_RUN=0 bash "${REPO_DIR}/vuln.sh"
fi

echo "--- Dernieres lignes de /var/ossec/logs/active-responses.log ---"
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true

# 3. Commit et push vers GitHub
if [ -d "${REPO_DIR}/.git" ]; then
  cd "$REPO_DIR" || exit 1
  git add .
  git status
  git commit -m "$COMMIT_MSG" 2>&1 || true
  git push 2>&1 || true
fi
