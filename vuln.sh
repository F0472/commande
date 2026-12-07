#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
AGENT_ID="${AGENT_ID:-002}"
DRY_RUN="${DRY_RUN:-0}"
OPENROUTER_URL="${OPENROUTER_URL:-https://openrouter.ai/api/v1/chat/completions}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/auto}"
MAX_TOKENS="${MAX_TOKENS:-512}"
LOG_FILE="/var/ossec/logs/active-responses.log"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
AUTO_GIT_PUSH="${AUTO_GIT_PUSH:-0}"
COMMIT_MSG="${COMMIT_MSG:-Fix AI response parsing and max_tokens in vuln.sh}"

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

PROMPT="Tu es un administrateur systeme Wazuh autonome pour l'agent ${AGENT_ID}. Analyse l'etat ci-dessous et reponds UNIQUEMENT par une seule ligne de commande bash executable pour corriger ou mettre a jour l'agent ${AGENT_ID} (ou 'echo NO_ACTION' si aucune action n'est necessaire). Aucun markdown, aucun commentaire, aucun traceback.

Agent ${AGENT_ID}:
${AGENT_INFO}

Derniers logs active-responses:
${RECENT_LOGS}"

PAYLOAD="$(python3 -c '
import json, sys
model, prompt, max_tokens = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({
    "model": model,
    "max_tokens": max_tokens,
    "messages": [{"role": "user", "content": prompt}],
    "temperature": 0.1
}))
' "$OPENROUTER_MODEL" "$PROMPT" "$MAX_TOKENS")"

RAW_RESP="$(curl -sS -X POST "$OPENROUTER_URL" \
  -H "Authorization: Bearer ${OPENROUTER_API_KEY}" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>&1 || true)"

AI_CMD="$(python3 -c '
import json, sys
raw = sys.argv[1]
try:
    data = json.loads(raw)
except Exception:
    print("INVALID_JSON")
    sys.exit(0)

if not isinstance(data, dict) or not data.get("choices"):
    err = data.get("error", data) if isinstance(data, dict) else raw
    print("API_ERROR:" + json.dumps(err))
    sys.exit(0)

msg = data["choices"][0].get("message", {})
txt = (msg.get("content") or "").strip()
for prefix in ("```bash", "```sh", "```"):
    if txt.startswith(prefix):
        txt = txt[len(prefix):]
if txt.endswith("```"):
    txt = txt[:-3]
txt = txt.strip().splitlines()[0].strip() if txt.strip() else "echo NO_ACTION"
print(txt)
' "$RAW_RESP")"

echo "[$(date "+%Y-%m-%d %H:%M:%S")] Commande IA : ${AI_CMD}"

case "$AI_CMD" in
  INVALID_JSON|API_ERROR:*|*"Traceback"*|*"KeyError"*|*"File \"<string>\""*)
    echo "ERREUR OPENROUTER / PARSING : ${AI_CMD}"
    echo "Reponse brute : ${RAW_RESP}"
    echo "TERMINE."
    exit 1
    ;;
esac

if [ "$DRY_RUN" != "0" ]; then
  echo "DRY_RUN=${DRY_RUN} : aucune execution lancee."
  echo "TERMINE."
  exit 0
fi

if [ -n "$AI_CMD" ] && [ "$AI_CMD" != "echo NO_ACTION" ] && [ "$AI_CMD" != "NO_ACTION" ]; then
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
