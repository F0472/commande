#!/bin/bash
set -u

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASS="${INDEXER_PASS:-SecretPassword}"
CONTAINER="${CONTAINER:-single-node-wazuh.manager-1}"
LOG_FILE="${LOG_FILE:-/var/log/wazuh-openrouter-cve.log}"
MODEL="${MODEL:-openai/gpt-4o-mini}"
SEVERITY_FILTER="${SEVERITY_FILTER:-Critical}"

log_line() {
  echo "[$(date '+%F %T')] $1" | sudo tee -a "$LOG_FILE" >/dev/null
}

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
  log_line "ERREUR : OPENROUTER_API_KEY introuvable."
  exit 1
fi

log_line "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="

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

CVE_DATA=$(python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    if data.get("error"):
        sys.exit(0)
    hits = data.get("hits", {}).get("hits", [])
    out = []
    for h in hits[:100]:
        src = h.get("_source", {})
        agent = src.get("agent", {})
        vuln = src.get("vulnerability", {})
        pkg = src.get("package", {})
        out.append(
            f"agent_id={agent.get(\"id\", \"?\")} agent_name={agent.get(\"name\", \"?\")} "
            f"cve={vuln.get(\"id\", \"?\")} sev={vuln.get(\"severity\", \"?\")} "
            f"pkg={pkg.get(\"name\", \"?\")} ver={pkg.get(\"version\", \"?\")}"
        )
    print("\n".join(out))
except Exception:
    pass
' <<< "$VULN_RAW" 2>/dev/null || true)

if [ -z "$CVE_DATA" ]; then
  log_line "Aucune CVE $SEVERITY_FILTER trouvee dans l'indexer Wazuh."
  log_line "=== Fin traitement ==="
  exit 0
fi

PAYLOAD=$(CVE_DATA="$CVE_DATA" MODEL="$MODEL" python3 - << 'PY'
import json, os

cve_text = os.environ.get("CVE_DATA", "")[-4000:]
model = os.environ.get("MODEL", "openai/gpt-4o-mini")

prompt = (
    "Analyse ces vulnerabilites Wazuh pour l'agent 001 (Windows) "
    "et l'agent 002 (Linux). Reponds UNIQUEMENT avec un JSON valide:\n"
    '{"agent_001":"none|windows_update|defender_update","agent_002":"none|apt_upgrade","raison":"courte explication"}\n\n'
    f"Vulnerabilites:\n{cve_text}"
)

print(json.dumps({
    "model": model,
    "temperature": 0,
    "messages": [{"role": "user", "content": prompt}]
}))
PY
)

RESP=$(curl -sS https://openrouter.ai/api/v1/chat/completions \
  -H "Authorization: Bearer $OPENROUTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>/dev/null || true)

ACTION_002=$(echo "$RESP" | python3 -c 'import sys,json,re; d=json.load(sys.stdin); txt=d["choices"][0]["message"]["content"]; m=re.search(r"\{.*\}", txt, re.S); obj=json.loads(m.group(0)) if m else {}; print(obj.get("agent_002","none"))' 2>/dev/null || echo "none")
ACTION_001=$(echo "$RESP" | python3 -c 'import sys,json,re; d=json.load(sys.stdin); txt=d["choices"][0]["message"]["content"]; m=re.search(r"\{.*\}", txt, re.S); obj=json.loads(m.group(0)) if m else {}; print(obj.get("agent_001","none"))' 2>/dev/null || echo "none")

log_line "Decision -> 002 (Linux): $ACTION_002 | 001 (Windows): $ACTION_001"

if [ "$ACTION_002" = "apt_upgrade" ]; then
  sudo docker exec "$CONTAINER" /var/ossec/bin/agent_control -b -u 002 >/dev/null || true
  log_line "Action declenchee sur agent 002 ($ACTION_002)."
fi

if [ "$ACTION_001" = "windows_update" ] || [ "$ACTION_001" = "defender_update" ]; then
  sudo docker exec "$CONTAINER" /var/ossec/bin/agent_control -b -u 001 >/dev/null || true
  log_line "Action declenchee sur agent 001 ($ACTION_001)."
fi

log_line "=== Fin traitement ==="
cat "$LOG_FILE"
