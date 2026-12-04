#!/usr/bin/env bash
set -u

# Chargement de la configuration locale si présente
for cfg in "/etc/wazuh-vuln.env" "./vuln.env"; do
  if [[ -f "$cfg" ]]; then
    # shellcheck disable=SC1090
    source "$cfg"
  fi
done

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
INDEX_PATTERN="${INDEX_PATTERN:-wazuh-states-vulnerabilities-*}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASS="${INDEXER_PASS:-SecretPassword}"
SEVERITY_TARGET="${SEVERITY_TARGET:-Critical}"

OPENROUTER_API_KEY="${OPENROUTER_API_KEY:-}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/auto}"
DRY_RUN="${DRY_RUN:-0}"

LOG_FILE="${LOG_FILE:-/var/log/wazuh-openrouter-cve.log}"
if ! touch "$LOG_FILE" 2>/dev/null; then
  LOG_FILE="./wazuh-openrouter-cve.log"
  touch "$LOG_FILE"
fi

log() {
  local ts
  ts="$(date '+%Y-%m-%d %H:%M:%S')"
  printf '[%s] %s\n' "$ts" "$*" \vert{} tee -a "$LOG_FILE"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log "ERREUR : commande requise introuvable -> $1"
    exit 1
  fi
}

require_cmd curl
require_cmd jq

log "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="

# 1. Vérification de l'index et des sévérités disponibles
agg_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H 'Content-Type: application/json' \
  -d '{"size":0,"aggs":{"sev":{"terms":{"field":"vulnerability.severity","size":10}}}}' 2>&1)" || {
  log "ERREUR : impossible d'interroger l'Indexer (${INDEXER_URL}) :${agg_resp}"
  exit 1
}

total_docs="$(printf '\%s' "$agg_resp" | jq -r '.hits.total.value // 0')"
sev_summary="$(printf '\%s' "$agg_resp" | jq -r '[.aggregations.sev.buckets[]? | "\(.key)=\(.doc_count)"] | join(", ")')"
log "Index ${INDEX_PATTERN} : total=${total_docs} \vert{} repartition=[${sev_summary}]"

# 2. Récupération des vulnérabilités de la sévérité cible
cve_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H 'Content-Type: application/json' \
  -d "$(jq -n --arg sev "$SEVERITY_TARGET" '{
    size: 50,
    _source: ["agent.id", "agent.name", "vulnerability.id", "vulnerability.severity", "package.name", "package.version"],
    query: {
      term: {
        "vulnerability.severity": $sev
      }
    }
  }')")"

cve_count="$(printf '\%s' "$cve_resp" | jq -r '.hits.hits | length')"
if [[ "$cve_count" -eq 0 ]]; then
  log "Aucune CVE ${SEVERITY_TARGET} trouvee dans l'indexer Wazuh."
  log "=== Fin traitement ==="
  exit 0
fi

cves_compact="$(printf '\%s' "$cve_resp" | jq -c '[.hits.hits[]._source]')"
log "Trouve ${cve_count} CVE${SEVERITY_TARGET}. Apercu : $(printf '\%s' "$cves_compact" | jq -c '.[0:5]')"

# 3. Décision via OpenRouter (ou simulation si DRY_RUN=1 ou clé absente)
if [[ "$DRY_RUN" == "1" \vert{}\vert{} -z "$OPENROUTER_API_KEY" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    log "Mode DRY_RUN=1 actif : appel OpenRouter et remediation ignores."
  else
    log "OPENROUTER_API_KEY non definie : generation d'un plan local de test sans execution."
  fi
  printf '%s' "$cves_compact" | jq -c '
    group_by(.agent.id // "unknown") | map({
      agent_id: (.[0].agent.id // "unknown"),
      agent_name: (.[0].agent.name // "unknown"),
      cve_count: length,
      cves: [.[].vulnerability.id],
      action: (if ((.[0].agent.name // "") | test("win"; "i")) then "windows_update" else "apt_upgrade" end)
    })
  ' | while IFS= read -r item; do
    log "Plan propose -> ${item}"
  done
  log "=== Fin traitement ==="
  exit 0
fi

prompt_content="$(jq -n --argjson cves "$cves_compact" '
  "Analyse ces CVE Critical Wazuh et reponds UNIQUEMENT avec un objet JSON valide de la forme {\"decisions\":[{\"agent_id\":\"...\",\"agent_name\":\"...\",\"action\":\"none|apt_upgrade|windows_update|defender_update\",\"reason\":\"...\"}]}. Ne mets pas de markdown.\nCVE: " + ($cves | tojson)
')"

or_payload="$(jq -n --arg model "$OPENROUTER_MODEL" --arg content "$prompt_content" '{
  model: $model,
  messages: [
    {role: "system", content: "Tu es un assistant SOC qui produit uniquement du JSON strict sans texte autour."},
    {role: "user", content: $content}
  ],
  temperature: 0
}')"

or_resp="$(curl -sS -X POST "https://openrouter.ai/api/v1/chat/completions" \
  -H "Authorization: Bearer ${OPENROUTER_API_KEY}" \
  -H "Content-Type: application/json" \
  -d "$or_payload")" || {
  log "ERREUR : appel OpenRouter en echec."
  exit 1
}

raw_decision="$(printf '\%s' "$or_resp" | jq -r '.choices[0].message.content // empty')"
clean_decision="$(printf '\%s' "$raw_decision" | sed -e 's/^```json[[:space:]]*//' -e 's/^```[[:space:]]*//' -e 's/[[:space:]]*```$//')"

if ! printf '%s' "$clean_decision" | jq -e '.decisions | type == "array"' >/dev/null 2>&1; then
  log "ERREUR : reponse OpenRouter non conforme au JSON attendu : ${raw_decision}"
  log "=== Fin traitement ==="
  exit 1
fi

log "Decisions OpenRouter : ${clean_decision}"

# 4. Exécution / journalisation des actions par agent
printf '%s' "$clean_decision" | jq -c '.decisions[]' | while IFS= read -r dec; do
  aid="$(printf '%s' "$dec" | jq -r '.agent_id // ""')"
  aname="$(printf '%s' "$dec" | jq -r '.agent_name // ""')"
  act="$(printf '%s' "$dec" | jq -r '.action // "none"')"
  reason="$(printf '%s' "$dec" | jq -r '.reason // ""')"
  log "Decision -> agent_id=${aid} (${aname}) | action=${act} | raison=${reason}"
done

log "=== Fin traitement ==="
