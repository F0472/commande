#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
AGENT_ID="${AGENT_ID:-002}"
DRY_RUN="${DRY_RUN:-0}"
OPENROUTER_URL="${OPENROUTER_URL:-https://openrouter.ai/api/v1/chat/completions}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/auto}"
MAX_TOKENS="${MAX_TOKENS:-2048}"
REASONING_EFFORT="${REASONING_EFFORT:-none}"
WAZUH_API_URL="${WAZUH_API_URL:-}"
WAZUH_API_USER="${WAZUH_API_USER:-wazuh-wui}"
WAZUH_API_PASS="${WAZUH_API_PASS:-}"
LOG_FILE="/var/ossec/logs/active-responses.log"
REPO_DIR="${REPO_DIR:-/tmp/commande}"
AUTO_GIT_PUSH="${AUTO_GIT_PUSH:-0}"
COMMIT_MSG="${COMMIT_MSG:-Final autonomous Wazuh CVE remediation script}"
LOCK_FILE="${LOCK_FILE:-/tmp/final.lock}"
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

fetch_wazuh_cves() {
  python3 -c '
import json, os, subprocess, sys, urllib.request, urllib.error, ssl

container = sys.argv[1]
agent_id = sys.argv[2]
api_url = os.environ.get("WAZUH_API_URL", "").strip()
api_user = os.environ.get("WAZUH_API_USER", "").strip()
api_pass = os.environ.get("WAZUH_API_PASS", "").strip()

def docker_sh(cmd):
    p = subprocess.run(
        ["docker", "exec", container, "bash", "-lc", cmd],
        capture_output=True, text=True, timeout=15
    )
    return p.stdout.strip()

if not api_url:
    ip = docker_sh("hostname -I | awk '\''{print $1}'\''") or "127.0.0.1"
    api_url = f"https://{ip}:55000"

if not api_user or not api_pass:
    creds = docker_sh(
        "python3 -c '\''import glob, re; "
        "files = glob.glob(\"/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml\") + glob.glob(\"/etc/wazuh-dashboard/opensearch_dashboards.yml\"); "
        "txt = \"\\n\".join(open(f).read() for f in files if __import__(\"os\").path.exists(f)); "
        "u = re.search(r\"username:\\s*[\x27\"]?([^\\s\x27\"]+)\", txt); "
        "p = re.search(r\"password:\\s*[\x27\"]?([^\\s\x27\"]+)\", txt); "
        "print((u.group(1) if u else \"wazuh-wui\") + \"|\" + (p.group(1) if p else \"\"))'\''"
    )
    if "|" in creds:
        u_det, p_det = creds.split("|", 1)
        if not api_user:
            api_user = u_det or "wazuh-wui"
        if not api_pass:
            api_pass = p_det

ctx = ssl._create_unverified_context()

def req_json(url, method="GET", token=None, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(r, context=ctx, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))

cves_out = []
try:
    if api_pass:
        auth = req_json(f"{api_url.rstrip(\"/\")}/security/user/authenticate", method="POST", body={"username": api_user, "password": api_pass})
        token = (auth.get("data") or {}).get("token")
        if token:
            for endpoint in (
                f"{api_url.rstrip(\"/\")}/vulnerability/{agent_id}?limit=15&sort=-cvss3_score",
                f"{api_url.rstrip(\"/\")}/experimental/syscollector/{agent_id}/packages?limit=10"
            ):
                try:
                    res = req_json(endpoint, token=token)
                    items = ((res.get("data") or {}).get("affected_items")) or []
                    if items and "/vulnerability/" in endpoint:
                        for it in items[:15]:
                            cve = it.get("cve") or it.get("id") or "CVE"
                            pkg = it.get("name") or ""
                            ver = it.get("version") or ""
                            sev = it.get("severity") or ""
                            title = (it.get("title") or "")[:90]
                            cves_out.append(f"- {cve} | pkg={pkg} {ver} | sev={sev} | {title}")
                        break
                except Exception:
                    pass
except Exception:
    pass

if not cves_out:
    raw_logs = docker_sh(
        f"grep -iE \"cve-|vulnerability|agent.*{agent_id}|{agent_id}.*cve\" /var/ossec/logs/alerts/alerts.log 2>/dev/null | tail -n 15 || true"
    )
    if raw_logs:
        cves_out.append(raw_logs)

print("\n".join(cves_out) if cves_out else "Aucune CVE active trouvee pour l agent " + agent_id)
' "$WAZUH_CONTAINER" "$AGENT_ID" 2>/dev/null || echo "CVE_FETCH_UNAVAILABLE"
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
    elif any(k in reasoning.lower() for k in ("no issue", "no action", "no explicit issue", "no cve")):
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
  echo "=== TESTS DE VALIDATION final.sh ==="
  local out

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":"```bash\napt-get update && apt-get install -y --only-upgrade openssl\n```"}}]}')"
  [ "$out" = "apt-get update && apt-get install -y --only-upgrade openssl" ] || { echo "ECHEC test 1: $out"; return 1; }
  echo "[OK] Test 1 : extraction commande remediation propre"

  out="$(extract_ai_cmd '{"error":{"code":402,"message":"Insufficient credits"}}')"
  case "$out" in API_ERROR:*) ;; *) echo "ECHEC test 2: $out"; return 1;; esac
  is_safe_command "$out" && { echo "ECHEC test 2 safe: $out"; return 1; }
  echo "[OK] Test 2 : blocage propre sur erreur API"

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":"Traceback (most recent call last):\n  File \"<string>\", line 4"}}]}')"
  [ "$out" = "BLOCKED_TRACEBACK" ] || { echo "ECHEC test 3: $out"; return 1; }
  is_safe_command "$out" && { echo "ECHEC test 3 safe: $out"; return 1; }
  echo "[OK] Test 3 : blocage strict d un Traceback"

  out="$(extract_ai_cmd '{"choices":[{"message":{"content":null,"reasoning":"No issue found on agent 002."}}]}')"
  [ "$out" = "echo NO_ACTION" ] || { echo "ECHEC test 4: $out"; return 1; }
  is_safe_command "$out" && { echo "ECHEC test 4 safe: $out"; return 1; }
  echo "[OK] Test 4 : repli propre sur NO_ACTION"

  echo "=== TOUS LES TESTS UNITAIRES SONT PASSES ==="
  return 0
}

if [ "$RUN_TESTS" = "1" ]; then
  run_self_tests
  exit $?
fi

if command -v flock >/dev/null 2>&1 && [ -z "${FINAL_LOCKED:-}" ]; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    log_msg "INFO : une autre instance de final.sh est deja en cours, sortie."
    exit 0
  fi
  export FINAL_LOCKED=1
fi

echo "=== PIPELINE FINAL REMEDIATION CVE WAZUH IA - final.sh (AGENT ${AGENT_ID}) ==="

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
  log_msg "ERREUR : cle OpenRouter introuvable."
  exit 1
fi

AGENT_INFO="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -i "$AGENT_ID" 2>/dev/null || true)"
RECENT_LOGS="$(docker exec "$WAZUH_CONTAINER" tail -n 20 "$LOG_FILE" 2>/dev/null || true)"
CVE_LIST="$(fetch_wazuh_cves)"

PROMPT="Tu es un administrateur systeme Wazuh autonome pour l agent ${AGENT_ID}. Analyse l etat de l agent et ses CVE ci-dessous et reponds UNIQUEMENT par une seule ligne de commande bash executable pour corriger ou mettre a jour l agent ${AGENT_ID} face aux CVE detectees (ou 'echo NO_ACTION' si aucune action n est necessaire). Aucun markdown, aucun commentaire, aucun traceback.

Agent ${AGENT_ID}:
${AGENT_INFO}

CVE / Vulnerabilites detectees via Wazuh pour l agent ${AGENT_ID}:
${CVE_LIST}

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

if [ "$AUTO_GIT_PUSH" = "1" ] && [ -d "${REPO_DIR}/.git" ]; then
  (
    cd "$REPO_DIR" || exit 0
    cp -f /tmp/commande/final.sh /tmp/commande/resdr.sh 2>/dev/null || true
    git add final.sh resdr.sh 2>/dev/null || true
    git commit -m "$COMMIT_MSG" >/dev/null 2>&1 || true
    git push >/dev/null 2>&1 || true
  )
fi

echo "TERMINE."
