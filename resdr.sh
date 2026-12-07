cat <<'EOF' > /tmp/commande/resdr.sh
#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
AGENT_ID="${AGENT_ID:-002}"
DRY_RUN="${DRY_RUN:-0}"
OPENROUTER_URL="${OPENROUTER_URL:-https://openrouter.ai/api/v1/chat/completions}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/auto}"
MAX_TOKENS="${MAX_TOKENS:-2048}"
REASONING_EFFORT="${REASONING_EFFORT:-none}"
LOG_FILE="/var/ossec/logs/active-responses.log"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
AUTO_GIT_PUSH="${AUTO_GIT_PUSH:-0}"
COMMIT_MSG="${COMMIT_MSG:-Auto-update resdr.sh from pipeline}"
LOCK_FILE="${LOCK_FILE:-/tmp/resdr.lock}"
RUN_TESTS=0

for arg in "$@"; do
  case "$arg" in
    --test)
      RUN_TESTS=1
      ;;
  esac
done

log_msg() {
  echo "[$(date "+%Y-%m-%d %H:%M:%S")] $*"
}

push_git_if_enabled() {
  if [ "$AUTO_GIT_PUSH" = "1" ] && [ -d "${REPO_DIR}/.git" ]; then
    (
      cd "$REPO_DIR" || exit 0
      sed -i 's/\r$//' resdr.sh 2>/dev/null || true
      if [ -n "$(git status --porcelain resdr.sh 2>/dev/null || true)" ]; then
        git add resdr.sh
        git commit -m "$COMMIT_MSG" >/dev/null 2>&1 || true
        git push >/dev/null 2>&1 && log_msg "Git : resdr.sh pousse sur le depot distant." || log_msg "Git : echec du push (verifier identifiants/remote)."
      fi
    )
  fi
}

extract_ai_cmd() {
  local raw_json="$1"
  python3 -c '
import json, re, sys

raw = sys.argv[1] if len(sys.argv) > 1 else ""
if not raw or not raw.strip():
    print("EMPTY_RESPONSE")
    sys.exit(0)

try:
    data = json.loads(raw)
except Exception:
    print("INVALID_JSON")
    sys.exit(0)

if not isinstance(data, dict) or not data.get("choices"):
    err = data.get("error", data) if isinstance(data, dict) else raw
    print("API_ERROR:" + json.dumps(err, ensure_ascii=True))
    sys.exit(0)

msg = data["choices"][0].get("message") or {}
content = msg.get("content")
reasoning = msg.get("reasoning")

source_txt = ""
if isinstance(content, str) and content.strip():
    source_txt = content.strip()
elif isinstance(reasoning, str) and reasoning.strip():
    if "echo NO_ACTION" in reasoning or "NO_ACTION" in reasoning:
        source_txt = "echo NO_ACTION"
    elif any(k in reasoning.lower() for k in ("no issue", "no action", "no explicit issue")):
        source_txt = "echo NO_ACTION"
    else:
        for ln in reversed([l.strip() for l in reasoning.splitlines() if l.strip()]):
            if not ln.lower().startswith(("we need", "let'\''s", "need ", "the prompt", "agent ", "now ", "so ")):
                source_txt = ln
                break

if not source_txt:
    print("EMPTY_CONTENT")
    sys.exit(0)

txt = source_txt.strip()
txt = re.sub(r"^```(?:bash|sh)?\s*\n?", "", txt, flags=re.IGNORECASE)
txt = re.sub(r"\n?```\s*$", "", txt)
txt = txt.strip()

lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
if not lines:
    print("EMPTY_CMD")
    sys.exit(0)

cmd = lines[0]
forbidden = ("Traceback", "KeyError", "File \"<string>\"", "syntax error", "Error in sys.excepthook")
if any(tok in cmd for tok in forbidden):
    print("BLOCKED_TRACEBACK")
    sys.exit(0)

print(cmd)
' "$raw_json" 2>/dev/null || echo "PARSER_FAILURE"
}

is_safe_command() {
  local cmd="$1"
  case "$cmd" in
    ""|"NO_ACTION"|"echo NO_ACTION"|"echo 'NO_ACTION'"|'echo "NO_ACTION"'|\
    "INVALID_JSON"|"EMPTY_RESPONSE"|"EMPTY_CONTENT"|"EMPTY_CMD"|"PARSER_FAILURE"|"BLOCKED_TRACEBACK"|API_ERROR:*)
      return 1
      ;;
    *"Traceback"*|*"KeyError"*|*"File \"<string>\""*|*"syntax error"*|*"most recent call last"*)
      return 1
      ;;
    *)
      return 0
      ;;
  esac
}

run_self_tests() {
  echo "=== TESTS DE VALIDATION resdr.sh ==="
  local out

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":"```bash\necho TEST_OK\n```"}}]}')"
  [ "$out" = "echo TEST_OK" ] || { echo "ECHEC test 1: $out"; return 1; }
  echo "[OK] Test 1 : extraction commande propre depuis markdown"

  out="$(extract_ai_cmd '{"error":{"code":402,"message":"Insufficient credits"}}')"
  case "$out" in API_ERROR:*) ;; *) echo "ECHEC test 2: $out"; return 1;; esac
  is_safe_command "$out" && { echo "ECHEC test 2 safe: $out"; return 1; }
  echo "[OK] Test 2 : blocage propre sur erreur API (ex. 402)"

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":"Traceback (most recent call last):\n  File \"<string>\", line 4"}}]}')"
  [ "$out" = "BLOCKED_TRACEBACK" ] || { echo "ECHEC test 3: $out"; return 1; }
  is_safe_command "$out" && { echo "ECHEC test 3 safe: $out"; return 1; }
  echo "[OK] Test 3 : blocage strict d un Traceback"

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":null,"reasoning":"No issue found on agent 002."}}]}')"
  [ "$out" = "echo NO_ACTION" ] || { echo "ECHEC test 4: $out"; return 1; }
  is_safe_command "$out" && { echo "ECHEC test 4 safe: $out"; return 1; }
  echo "[OK] Test 4 : repli propre sur NO_ACTION dans reasoning"

  if command -v docker >/dev/null 2>&1; then
    local st
    st="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
    echo "[INFO] Conteneur ${WAZUH_CONTAINER} : ${st}"
  fi

  echo "=== TOUS LES TESTS UNITAIRES SONT PASSES ==="
  return 0
}

if [ "$RUN_TESTS" = "1" ]; then
  run_self_tests
  exit $?
fi

if command -v flock >/dev/null 2>&1 && [ -z "${RESDR_LOCKED:-}" ]; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    log_msg "INFO : une autre instance de resdr.sh est deja en cours, sortie."
    exit 0
  fi
  export RESDR_LOCKED=1
fi

echo "=== PIPELINE REMEDIATION CVE WAZUH IA - resdr.sh (AGENT ${AGENT_ID}) ==="

push_git_if_enabled

if ! command -v docker >/dev/null 2>&1; then
  log_msg "ERREUR : docker introuvable."
  exit 1
fi

status="$(docker inspect -f '{{.State.Status}}' "$WAZUH_CONTAINER" 2>/dev/null || echo "missing")"
if [ "$status" != "running" ]; then
  log_msg "ERREUR : conteneur ${WAZUH_CONTAINER} non actif (${status})."
  exit 1
fi

OPENROUTER_API_KEY="${OPENROUTER_API_KEY:-$(docker exec "$WAZUH_CONTAINER" sed -n 's/.*"\(sk-or-[^"]*\)".*/\1/p' /var/ossec/integrations/custom-openrouter.py 2>/dev/null | head -n 1 || true)}"

if [ -z "$OPENROUTER_API_KEY" ]; then
  log_msg "ERREUR : cle OpenRouter introuvable dans l environnement ni dans custom-openrouter.py."
  exit 1
fi

AGENT_INFO="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -i "$AGENT_ID" 2>/dev/null || true)"
RECENT_LOGS="$(docker exec "$WAZUH_CONTAINER" tail -n 25 "$LOG_FILE" 2>/dev/null || true)"

PROMPT="Tu es un administrateur systeme Wazuh autonome pour l agent ${AGENT_ID}. Analyse l etat ci-dessous et reponds UNIQUEMENT par une seule ligne de commande bash executable pour corriger ou mettre a jour l agent ${AGENT_ID} (ou 'echo NO_ACTION' si aucune action n est necessaire). Aucun markdown, aucun commentaire, aucun traceback.

Agent ${AGENT_ID}:
${AGENT_INFO}

Derniers logs active-responses:
${RECENT_LOGS}"

PAYLOAD="$(python3 -c '
import json, sys
model, prompt, max_tokens, effort = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
payload = {
    "model": model,
    "max_tokens": max_tokens,
    "messages": [{"role": "user", "content": prompt}],
    "temperature": 0.1
}
if effort and effort != "default":
    payload["reasoning"] = {"effort": effort}
print(json.dumps(payload))
' "$OPENROUTER_MODEL" "$PROMPT" "$MAX_TOKENS" "$REASONING_EFFORT" 2>/dev/null)"

RAW_RESP="$(curl -sS --max-time 30 -X POST "$OPENROUTER_URL" \
  -H "Authorization: Bearer ${OPENROUTER_API_KEY}" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>/dev/null || true)"

AI_CMD="$(extract_ai_cmd "$RAW_RESP")"
log_msg "Commande IA : ${AI_CMD}"

case "$AI_CMD" in
  INVALID_JSON|EMPTY_RESPONSE|EMPTY_CONTENT|EMPTY_CMD|PARSER_FAILURE|BLOCKED_TRACEBACK|API_ERROR:*)
    log_msg "ERREUR OPENROUTER / PARSING : ${AI_CMD}"
    log_msg "Reponse brute : ${RAW_RESP}"
    echo "TERMINE."
    exit 1
    ;;
esac

if [ "$DRY_RUN" != "0" ]; then
  log_msg "DRY_RUN=${DRY_RUN} : aucune execution lancee."
  echo "TERMINE."
  exit 0
fi

if is_safe_command "$AI_CMD"; then
  docker exec "$WAZUH_CONTAINER" bash -lc "$AI_CMD" 2>&1 | docker exec -i "$WAZUH_CONTAINER" tee -a "$LOG_FILE" >/dev/null || true
else
  log_msg "INFO : aucune commande executee (${AI_CMD})."
fi

docker exec "$WAZUH_CONTAINER" tail -n 10 "$LOG_FILE" 2>/dev/null || true

echo "TERMINE."
EOF
sed -i 's/\r$//' /tmp/commande/resdr.sh && chmod 0750 /tmp/commande/resdr.sh && bash /tmp/commande/resdr.sh --test && MAX_TOKENS=2048 DRY_RUN=0 AUTO_GIT_PUSH=1 COMMIT_MSG="Update resdr.sh with auto git push and hardened reasoning" bash /tmp/commande/resdr.sh
