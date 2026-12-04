#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
AGENT_ID="${AGENT_ID:-002}"
DRY_RUN="${DRY_RUN:-0}"
OPENROUTER_URL="${OPENROUTER_URL:-https://openrouter.ai/api/v1/chat/completions}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/auto}"
LOG_FILE="/var/ossec/logs/active-responses.log"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
AUTO_GIT_PUSH="${AUTO_GIT_PUSH:-1}"
COMMIT_MSG="${COMMIT_MSG:-Update vuln.sh with OpenRouter AI execution}"

echo "=== PIPELINE REMEDIATION CVE WAZUH IA (AGENT ${AGENT_ID}) ==="

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  echo "ERREUR : conteneur ${WAZUH_CONTAINER} non actif (${status})."
  exit 1
fi

OPENROUTER_API_KEY="${OPENROUTER_API_KEY:-$(docker exec "$WAZUH_CONTAINER" sed -n 's/.*"\(sk-or-[^"]*\)".*/\1/p' /var/ossec/integrations/custom-openrouter.py 2>/dev/null | head -n 1 || true)}"

if [ -z "$OPENROUTER_API_KEY" ]; then
  echo "ERREUR : cle OpenRouter introuvable dans l'environnement ni dans custom-openrouter.py."
  exit 1
fi

AGENT_INFO="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -i "$AGENT_ID" 2>&1 || true)"
RECENT_LOGS="$(docker exec "$WAZUH_CONTAINER" tail -n 25 "$LOG_FILE" 2>&1 || true)"

PROMPT="Tu es un administrateur systeme Wazuh autonome pour l'agent ${AGENT_ID}. Analyse l'etat ci-dessous et reponds UNIQUEMENT par une commande bash executable pour corriger ou mettre a jour l'agent ${AGENT_ID} (ou 'echo NO_ACTION' si aucune action n'est necessaire). Pas de markdown, pas d'explication.

Agent ${AGENT_ID}:
${AGENT_INFO}

Derniers logs active-responses:
${RECENT_LOGS}"

PAYLOAD="$(python3 -c '
import json, sys
model, prompt = sys.argv[1], sys.argv[2]
print(json.dumps({
    "model": model,
    "messages": [{"role": "user", "content": prompt}],
    "temperature": 0.1
}))
' "$OPENROUTER_MODEL" "$PROMPT")"

AI_CMD="$(curl -sS -X POST "$OPENROUTER_URL" \
  -H "Authorization: Bearer ${OPENROUTER_API_KEY}" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" | python3 -c '
import json, sys
data = json.load(sys.stdin)
txt = data["choices"][0]["message"]["content"].strip()
for prefix in ("```bash", "```sh", "```"):
    if txt.startswith(prefix):
        txt = txt[len(prefix):]
if txt.endswith("```"):
    txt = txt[:-3]
print(txt.strip())
' 2>&1 || true)"

echo "[$(date "+%Y-%m-%d %H:%M:%S")] Commande IA : ${AI_CMD}"

if [ "$DRY_RUN" != "0" ]; then
  echo "DRY_RUN=${DRY_RUN} : aucune execution lancee."
  exit 0
fi

if [ -n "$AI_CMD" ] && [ "$AI_CMD" != "echo NO_ACTION" ]; then
  docker exec "$WAZUH_CONTAINER" bash -lc "$AI_CMD" 2>&1 | docker exec -i "$WAZUH_CONTAINER" tee -a "$LOG_FILE" >/dev/null || true
fi

docker exec "$WAZUH_CONTAINER" tail -n 10 "$LOG_FILE" 2>&1 || true

if [ "$AUTO_GIT_PUSH" = "1" ] && [ -d "${REPO_DIR}/.git" ]; then
  (
    cd "$REPO_DIR" || exit 0
    git add vuln.sh
    git commit -m "$COMMIT_MSG" >/dev/null 2>&1 || true
    git push >/dev/null 2>&1 || true
  )
fi

echo "TERMINE."
