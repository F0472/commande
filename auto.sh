#!/bin/bash
set -u

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASS="${INDEXER_PASS:-SecretPassword}"
MANAGER_CONTAINER="${MANAGER_CONTAINER:-single-node-wazuh.manager-1}"
LOG_FILE="${LOG_FILE:-/var/log/wazuh-openrouter-cve.log}"
MODEL="${OPENROUTER_MODEL:-openai/gpt-4o-mini}"
SEVERITY_FILTER="${SEVERITY_FILTER:-Critical}"

log_line() {
  echo "[$(date '+%F %T')] $1" | sudo tee -a "$LOG_FILE" >/dev/null
}

if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  for p in /var/ossec/integrations/custom-openrouter.py /var/ossec/integartions/custom-openrouter.py; do
    if sudo docker exec "$MANAGER_CONTAINER" test -f "$p" 2>/dev/null; then
      KEY=$(sudo docker exec "$MANAGER_CONTAINER" sed -n 's/.*"\(sk-or-[^"]*\)".*/\1/p' "$p" 2>/dev/null | head -n 1)
      if [ -n "$KEY" ]; then
        export OPENROUTER_API_KEY="$KEY"
        break
      fi
    fi
  done
fi

if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  log_line "ERREUR : OPENROUTER_API_KEY introuvable."
  exit 1
fi

log_line "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="

AGENTS_LIST=$(sudo docker exec "$MANAGER_CONTAINER" /var/ossec/bin/agent_control -l 2>/dev/null || true)

QUERY_JSON=$(cat <<EOF
{
  "size": 200,
  "query": {
    "term": {
      "vulnerability.severity": "$SEVERITY_FILTER"
    }
  }
}
EOF
)

VULN_RAW=$(curl -k -s -u "$INDEXER_USER:$INDEXER_PASS" \
  -X POST "$INDEXER_URL/wazuh-states-vulnerabilities-*/_search" \
  -H 'Content-Type: application/json' \
  -d "$QUERY_JSON" 2>/dev/null || true)

if [ -z "$VULN_RAW" ]; then
  log_line "ERREUR : Impossible de joindre $INDEXER_URL/wazuh-states-vulnerabilities-*/_search."
  exit 1
fi

VULN_SUMMARY=$(python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    if data.get("error"):
        print("INDEXER_ERROR:", json.dumps(data["error"]))
        sys.exit(0)
    hits = data.get("hits", {}).get("hits", [])
    lines = []
    for h in hits[:100]:
        src = h.get("_source", {})
        agent = src.get("agent", {})
        vuln = src.get("vulnerability", {})
        pkg = src.get("package", {})
        lines.append(
            f"agent_id={agent.get(\"id\", \"?\")} agent_name={agent.get(\"name\", \"?\")} "
            f"cve={vuln.get(\"id\", \"?\")} sev={vuln.get(\"severity\", \"?\")} "
            f"pkg={pkg.get(\"name\", \"?\")} ver={pkg.get(\"version\", \"?\")}"
        )
    print("\n".join(lines))
except Exception as e:
    print("PARSE_ERROR:", str(e))
' <<< "$VULN_RAW" 2>&1)

if [ -z "$VULN_SUMMARY" ] || printf '%s' "$VULN_SUMMARY" | grep -qE "^(INDEXER_ERROR|PARSE_ERROR):"; then
  log_line "Aucune CVE $SEVERITY_FILTER exploitable retournee (${VULN_SUMMARY:-vide})."
  log_line "=== Fin traitement ==="
  exit 0
fi

PROMPT_TEXT="Voici les agents Wazuh :\n${AGENTS_LIST}\n\nVoici les vulnerabilites (${SEVERITY_FILTER}) depuis wazuh-states-vulnerabilities-* :\n${VULN_SUMMARY}\n\nDonne une decision courte et actionnable par agent (ex: apt_upgrade, windows_update, defender_update, none) sur une seule ligne."

PAYLOAD=$(python3 -c '
import json, sys
model = sys.argv[1]
prompt = sys.argv[2].replace("\\n", "\n")
print(json.dumps({
    "model": model,
    "messages": [
        {"role": "system", "content": "Tu es un assistant SOC/SecOps concis. Reponds en une ligne claire par agent."},
        {"role": "user", "content": prompt}
    ],
    "temperature": 0.1
}))
' "$MODEL" "$PROMPT_TEXT")

RESPONSE=$(curl -s -X POST "https://openrouter.ai/api/v1/chat/completions" \
  -H "Authorization: Bearer $OPENROUTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>/dev/null || true)

DECISION=$(python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    if "error" in data:
        print("API_ERROR: " + str(data["error"].get("message", data["error"])))
    else:
        msg = data["choices"][0]["message"]["content"].strip().replace("\n", " | ")
        print(msg)
except Exception as e:
    print("RESPONSE_PARSE_ERROR: " + str(e))
' <<< "$RESPONSE")

log_line "Decision -> $DECISION"
log_line "=== Fin traitement ==="
cat "$LOG_FILE"
