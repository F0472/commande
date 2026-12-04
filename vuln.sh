#!/usr/bin/env bash
set -u

for cfg in "/etc/wazuh-vuln.env" "./vuln.env"; do
  if [ -f "$cfg" ]; then
    . "$cfg"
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

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"

LOG_FILE="${LOG_FILE:-/tmp/wazuh-openrouter-cve.log}"
if ! touch "$LOG_FILE" 2>/dev/null; then
  LOG_FILE="/tmp/wazuh-openrouter-cve.log"
  touch "$LOG_FILE"
fi

log() {
  msg="$(printf '[%s] %s\n' "$(date '+\%Y-\%m-\%d \%H:\%M:\%S')" "$*")"
  printf '%s\n' "$msg"
  printf '%s\n' "$msg" >> "$LOG_FILE"
}

run_diagnostics() {
  log "=== DIAGNOSTIC ==="
  log "ENV: URL=${INDEXER_URL} | INDEX=${INDEX_PATTERN} \vert{} USER=${INDEXER_USER} | SEV=${SEVERITY_TARGET} \vert{} DRY_RUN=${DRY_RUN} | KEY_SET=$([ -n "$OPENROUTER_API_KEY" ] && echo yes || echo no)"

  for cmd in curl jq docker; do
    if command -v "$cmd" >/dev/null 2>&1; then
      log "CMD $cmd : OK ($(command -v "$cmd"))"
    else
      log "CMD $cmd : ABSENT"
    fi
  done

  if command -v docker >/dev/null 2>&1; then
    if docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
      log "DOCKER container ${WAZUH_CONTAINER} : RUNNING"
    else
      log "DOCKER container ${WAZUH_CONTAINER} : NOT RUNNING (containers:$(docker ps --format '{{.Names}}' | tr '\n' ','))"
    fi
  fi

  http_code="$(curl -k -sS -o /tmp/indexer_diag_body.txt -w '%{http_code}' \
    -u "${INDEXER_USER}:${INDEXER_PASS}" \
    -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
    -H 'Content-Type: application/json' \
    -d '{"size":0,"aggs":{"sev":{"terms":{"field":"vulnerability.severity","size":10}}}}' 2>/tmp/indexer_diag_err.txt)"
  curl_rc=$?

  log "INDEXER curl_rc=${curl_rc} \vert{} http_code=${http_code}"
  if [ -s /tmp/indexer_diag_err.txt ]; then
    log "INDEXER stderr: $(head -c 300 /tmp/indexer_diag_err.txt)"
  fi
  if [ -s /tmp/indexer_diag_body.txt ]; then
    log "INDEXER body (300 chars): $(head -c 300 /tmp/indexer_diag_body.txt)"
  fi
  log "=== FIN DIAGNOSTIC ==="
}

log "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="
run_diagnostics

agg_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H 'Content-Type: application/json' \
  -d '{"size":0,"aggs":{"sev":{"terms":{"field":"vulnerability.severity","size":10}}}}' 2>&1)"

if ! printf '%s' "$agg_resp" | jq -e '.aggregations.sev.buckets' >/dev/null 2>&1; then
  log "ERREUR reponse Indexer (json invalide) : $(printf '\%s' "$agg_resp" | head -c 400)"
  log "=== Fin traitement ==="
  exit 1
fi

total_docs="$(printf '\%s' "$agg_resp" | jq -r '.hits.total.value // 0')"
sev_summary="$(printf '\%s' "$agg_resp" | jq -r '[.aggregations.sev.buckets[] | "\(.key)=\(.doc_count)"] | join(", ")')"
log "Index ${INDEX_PATTERN} : total=${total_docs} \vert{} repartition=[${sev_summary}]"

cve_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H 'Content-Type: application/json' \
  -d "{\"size\":50,\"_source\":[\"agent.id\",\"agent.name\",\"vulnerability.id\",\"vulnerability.severity\",\"package.name\"],\"query\":{\"term\":{\"vulnerability.severity\":\"${SEVERITY_TARGET}\"}}}")"

if ! printf '%s' "$cve_resp" | jq -e '.hits.hits' >/dev/null 2>&1; then
  log "ERREUR requete CVE : $(printf '\%s' "$cve_resp" | head -c 400)"
  log "=== Fin traitement ==="
  exit 1
fi

cve_count="$(printf '\%s' "$cve_resp" | jq -r '.hits.hits | length')"
if [ "$cve_count" -eq 0 ]; then
  log "Aucune CVE ${SEVERITY_TARGET} trouvee dans l'indexer Wazuh."
  log "=== Fin traitement ==="
  exit 0
fi

cves_compact="$(printf '\%s' "$cve_resp" | jq -c '[.hits.hits[]._source]')"
log "Trouve ${cve_count} CVE${SEVERITY_TARGET}."

if [ "$DRY_RUN" = "1" ]; then
  log "Mode DRY_RUN=1 : simulation uniquement."
  printf '%s' "$cves_compact" | jq -c '
    group_by(.agent.id // "unknown") | map({
      agent_id: (.[0].agent.id // "unknown"),
      agent_name: (.[0].agent.name // "unknown"),
      cve_count: length,
      cves: [.[].vulnerability.id]
    })
  ' | while IFS= read -r item; do
    log "Agent cible -> ${item}"
  done
  log "=== Fin traitement ==="
  exit 0
fi

if [ -z "$OPENROUTER_API_KEY" ]; then
  log "INFO : OPENROUTER_API_KEY vide -> arret avant appel OpenRouter."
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
  -d "$or_payload" 2>&1)"

if ! printf '%s' "$or_resp" | jq -e '.choices[0].message.content' >/dev/null 2>&1; then
  log "ERREUR appel OpenRouter : $(printf '\%s' "$or_resp" | head -c 400)"
  log "=== Fin traitement ==="
  exit 1
fi

raw_decision="$(printf '\%s' "$or_resp" | jq -r '.choices[0].message.content // empty')"
clean_decision="$(printf '\%s' "$raw_decision" | sed -e 's/^```json[[:space:]]*//' -e 's/^```[[:space:]]*//' -e 's/[[:space:]]*```$//')"

if ! printf '%s' "$clean_decision" | jq -e '.decisions | type == "array"' >/dev/null 2>&1; then
  log "ERREUR reponse OpenRouter non conforme : $(printf '%s' "$raw_decision" | head -c 400)"
  log "=== Fin traitement ==="
  exit 1
fi

printf '%s' "$clean_decision" | jq -c '.decisions[]' | while IFS= read -r dec; do
  aid="$(printf '%s' "$dec" | jq -r '.agent_id // ""')"
  aname="$(printf '%s' "$dec" | jq -r '.agent_name // ""')"
  act="$(printf '%s' "$dec" | jq -r '.action // "none"')"
  reason="$(printf '%s' "$dec" | jq -r '.reason // ""')"
  log "Decision -> agent_id=${aid} (${aname}) | action=${act} | raison=${reason}"

  if [ "$act" != "none" ] && [ -n "$aid" ] && [ "$aid" != "000" ]; then
    if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$act" -f "$ACTIVE_RESPONSE_CMD" -u "$aid" >/dev/null 2>&1; then
      log "Active Response envoye -> agent=${aid} cmd=${ACTIVE_RESPONSE_CMD} arg=${act}"
    else
      log "ERREUR Active Response -> agent=${aid}"
    fi
  fi
done

log "=== Fin traitement ==="
