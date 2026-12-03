#!/bin/bash
set -u

CONTAINER="single-node-wazuh.manager-1"
LOG_FILE="/var/log/wazuh-openrouter-cve.log"
MODEL="${OPENROUTER_MODEL:-openai/gpt-4o-mini}"

# 1. Recuperer OPENROUTER_API_KEY depuis l'environnement ou le conteneur Wazuh
if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  for f in /etc/environment "$HOME/.bashrc" "$HOME/.profile" /root/.bashrc; do
    [ -f "$f" ] && . "$f" 2>/dev/null || true
  done
fi

if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  for p in /var/ossec/integrations/custom-openrouter.py /var/ossec/integartions/custom-openrouter.py; do
    if sudo docker exec "$CONTAINER" test -f "$p" 2>/dev/null; then
      KEY=$(sudo docker exec "$CONTAINER" sed -n 's/.*"\(sk-or-[^"]*\)".*/\1/p' "$p" | head -n 1)
      [ -n "$KEY" ] && export OPENROUTER_API_KEY="$KEY" && break
    fi
  done
fi

: "${OPENROUTER_API_KEY:?OPENROUTER_API_KEY introuvable}"

echo "[$(date '+%F %T')] === Analyse CVE Wazuh via OpenRouter ===" | sudo tee -a "$LOG_FILE" >/dev/null

# 2. Lire les alertes / CVE recentes du manager Wazuh
CVE_DATA=$(sudo docker exec "$CONTAINER" grep -iE "CVE-|vulnerability" /var/ossec/logs/alerts/alerts.log 2>/dev/null | tail -n 40 || true)

if [ -z "$CVE_DATA" ]; then
  echo "[$(date '+%F %T')] Aucune alerte CVE/vulnerability trouvee." | sudo tee -a "$LOG_FILE" >/dev/null
  tail -n 20 "$LOG_FILE"
  exit 0
fi

# 3. Demander a OpenRouter la decision par agent (001=Windows, 002=Linux)
PAYLOAD=$(python3 - << 'PY'
import json, os

cve_text = os.environ.get("CVE_DATA", "")[-4000:]
model = os.environ.get("MODEL", "openai/gpt-4o-mini")

prompt = (
    "Analyse ces alertes Wazuh de vulnerabilites/CVE pour l'agent 001 (Windows) "
    "et l'agent 002 (Linux). Reponds UNIQUEMENT en JSON valide:\n"
    '{"agent_001":"none|windows_update|defender_update","agent_002":"none|apt_upgrade","raison":"courte explication"}\n\n'
    f"Logs:\n{cve_text}"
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
  -d "$PAYLOAD")

ACTION_002=$(echo "$RESP" | python3 -c 'import sys,json,re; d=json.load(sys.stdin); txt=d["choices"][0]["message"]["content"]; m=re.search(r"\{.*\}", txt, re.S); obj=json.loads(m.group(0)) if m else {}; print(obj.get("agent_002","none"))' 2>/dev/null || echo "none")
ACTION_001=$(echo "$RESP" | python3 -c 'import sys,json,re; d=json.load(sys.stdin); txt=d["choices"][0]["message"]["content"]; m=re.search(r"\{.*\}", txt, re.S); obj=json.loads(m.group(0)) if m else {}; print(obj.get("agent_001","none"))' 2>/dev/null || echo "none")

echo "[$(date '+%F %T')] Decision -> 002 (Linux): $ACTION_002 | 001 (Windows): $ACTION_001" | sudo tee -a "$LOG_FILE" >/dev/null

# 4. Declencher la remediation sur les agents concernes
if [ "$ACTION_002" = "apt_upgrade" ]; then
  sudo docker exec "$CONTAINER" /var/ossec/bin/agent_control -b -u 002 2>/dev/null || true
fi

if [ "$ACTION_001" = "windows_update" ] || [ "$ACTION_001" = "defender_update" ]; then
  sudo docker exec "$CONTAINER" /var/ossec/bin/agent_control -b -u 001 2>/dev/null || true
fi

tail -n 20 "$LOG_FILE"
