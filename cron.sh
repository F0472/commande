#!/usr/bin/env bash
set -u

REPO_DIR="${REPO_DIR:-/tmp/commande}"
VULN_SCRIPT="${VULN_SCRIPT:-${REPO_DIR}/vuln.sh}"
CRON_LOG="${CRON_LOG:-/tmp/vuln-5min.log}"
LOCK_FILE="${LOCK_FILE:-/tmp/vuln.lock}"

echo "=== CONFIGURATION CRON (TOUTES LES 5 MINUTES) ==="

if [ ! -f "$VULN_SCRIPT" ]; then
  echo "ERREUR : ${VULN_SCRIPT} est introuvable."
  exit 1
fi

sed -i 's/\r$//' "$VULN_SCRIPT"
chmod +x "$VULN_SCRIPT"

CRON_LINE="*/5 * * * * /usr/bin/flock -n ${LOCK_FILE} env DRY_RUN=0 /bin/bash ${VULN_SCRIPT} >> ${CRON_LOG} 2>&1"

# Nettoyer les anciennes lignes vuln.sh / cron.sh puis ajouter la ligne propre
(crontab -l 2>/dev/null | grep -vE "vuln\.sh|cron\.sh" || true; echo "$CRON_LINE") | crontab -

echo "Tache cron installee :"
crontab -l | grep "vuln.sh" || true

echo ""
echo "Test immediat d'une execution..."
/usr/bin/flock -n "$LOCK_FILE" env DRY_RUN=0 /bin/bash "$VULN_SCRIPT" >> "$CRON_LOG" 2>&1 || true
tail -n 15 "$CRON_LOG" 2>&1 || true
echo "TERMINE."
