#!/bin/bash
set -u

COMMANDE_DIR="${COMMANDE_DIR:-$HOME/commande}"
COMMANDE_REPO="${COMMANDE_REPO:-https://github.com/F0472/commande.git}"
CONTAINER="single-node-wazuh.manager-1"
LOG_FILE="/var/log/wazuh-openrouter-cve.log"
MODEL="${OPENROUTER_MODEL:-openai/gpt-4o-mini}"

# 1. Cloner ou synchroniser le depot commande proprement
if [ ! -d "$COMMANDE_DIR/.git" ]; then
  git clone "$COMMANDE_REPO" "$COMMANDE_DIR"
else
  git -C "$COMMANDE_DIR" fetch origin
  git -C "$COMMANDE_DIR" reset --hard origin/main
fi

RUN_SCRIPT="$COMMANDE_DIR/run.sh"
if [ ! -f "$RUN_SCRIPT" ]; then
  echo "Erreur : $RUN_SCRIPT introuvable." >&2
  exit 1
fi

sed -i 's/\r$//' "$RUN_SCRIPT"
chmod +x "$RUN_SCRIPT"

# 2. Recuperer OPENROUTER_API_KEY depuis l'environnement ou le conteneur Wazuh
if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  for p in /var/ossec/integrations/custom-openrouter.py /var/ossec/integartions/custom-openrouter.py; do
    if sudo docker exec "$CONTAINER" test -f "$p" 2>/dev/null; then
      KEY=$(sudo docker exec "$CONTAINER" sed -n 's/.*"\(sk-or-[^"]*\)".*/\1/p' "$p" 2>/dev/null | head -n 1)
      if [ -n "$KEY" ]; then
        export OPENROUTER_API_KEY="$KEY"
        break
      fi
    fi
  done
fi

if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  echo "[$(date '+%F %T')] ERREUR : OPENROUTER_API_KEY introuvable." | sudo tee -a "$LOG_FILE"
  exit 1
fi

# 3. Executer la logique de run.sh en evitant le blocage de /root/.bashrc
TMP_SCRIPT="/tmp/wazuh_cve_exec.sh"
{
  echo "#!/bin/bash"
  echo "set -u"
  echo "export CONTAINER=\"$CONTAINER\""
  echo "export LOG_FILE=\"$LOG_FILE\""
  echo "export MODEL=\"$MODEL\""
  echo "export OPENROUTER_API_KEY=\"$OPENROUTER_API_KEY\""
  sed -n '/^echo "\[$(date/,$p' "$RUN_SCRIPT"
} > "$TMP_SCRIPT"

chmod +x "$TMP_SCRIPT"
sudo bash "$TMP_SCRIPT"
rm -f "$TMP_SCRIPT"

# 4. Afficher le resultat du log
if [ -f "$LOG_FILE" ]; then
  echo "--- Contenu de $LOG_FILE ---"
  cat "$LOG_FILE"
fi
