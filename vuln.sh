#!/usr/bin/env bash
set -u

if [ "${_VULN_SELF_CLEANED:-0}" != "1" ] && command -v python3 >/dev/null 2>&1 && [ -f "$0" ]; then
  if python3 -c '
import sys
p = sys.argv[1]
raw = open(p, "rb").read()
txt = raw.decode("utf-8", errors="ignore")
clean = txt.replace("\r", "").replace("\\\\vert{}", "|").replace("\\vert{}", "|").replace("\x16", "|").replace("\\\\%", "%").replace("\\%", "%")
if clean != txt:
    open(p, "w", encoding="utf-8").write(clean)
    sys.exit(10)
sys.exit(0)
' "$0"; then
    :
  else
    rc=$?
    if [ "$rc" -eq 10 ]; then
      export _VULN_SELF_CLEANED=1
      exec bash "$0" "$@"
    fi
  fi
fi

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
KEY_SOURCE_FILE="${KEY_SOURCE_FILE:-/var/ossec/integrations/custom-openrouter.py}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"

if [ -z "$OPENROUTER_API_KEY" ] && command -v docker >/dev/null 2>&1; then
  OPENROUTER_API_KEY="$(docker exec "$WAZUH_CONTAINER" grep -oE 'sk-or-[A-Za-z0-9_-]+' "$KEY_SOURCE_FILE" 2>/dev/null | head -n 1 || true)"
fi

LOG_FILE="${LOG_FILE:-/tmp/wazuh-openrouter-cve.log}"
if ! touch "$LOG_FILE" 2>/dev/null; then
  LOG_FILE="/tmp/wazuh-openrouter-cve.log"
  touch "$LOG_FILE"
fi

log() {
  ts="$(date '+%Y-%m-%d %H:%M:%S')"
  line="[${ts}]$*"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$LOG_FILE"
}

run_full_tests() {
  log "=== DEBUT SUITE DE TESTS ==="
  log "TEST 0 - ENV: DRY_RUN=${DRY_RUN} \vert{} MODEL=${OPENROUTER_MODEL} | CONTAINER=${WAZUH_CONTAINER} \vert{} CMD=${ACTIVE_RESPONSE_CMD} | KEY_SET=$([ -n "$OPENROUTER_API_KEY" ] && echo yes || echo no)"

  if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
    log "TEST 1 - DOCKER: conteneur ${WAZUH_CONTAINER} ACTIF"

    agents_out="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -l 2>&1 || true)"
    log "TEST 2 - AGENTS (agent_control -l):"
    printf '%s\n' "$agents_out" | while IFS= read -r l; do
      [ -n "$l" ] && log "  [AGENTS] $l"
    done

    ar_bin_out="$(docker exec "$WAZUH_CONTAINER" ls -la /var/ossec/active-response/bin/ 2>&1 || true)"
    log "TEST 3 - AR BIN (/var/ossec/active-response/bin/):"
    printf '%s\n' "$ar_bin_out" | while IFS= read -r l; do
      [ -n "$l" ] && log "  [AR_BIN] $l"
    done

    ossec_match="$(docker exec "$WAZUH_CONTAINER" grep -n -C 4 -E "custom-cve-remediate|active-response|<command>" /var/ossec/etc/ossec.conf 2>&1 || true)"
    log "TEST 4 - OSSEC.CONF (active-response / command):"
    if [ -n "$ossec_match" ]; then
      printf '%s\n' "$ossec_match" | head -n 45 | while IFS= read -r l; do
        log "  [OSSEC_CONF] $l"
      done
    else
      log "  [OSSEC_CONF] AUCUNE correspondance trouvee"
    fi

    ar_test_out="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b apt_upgrade -f "$ACTIVE_RESPONSE_CMD" -u 002 2>&1)"
    ar_test_rc=$?
    log "TEST 5 - AGENT_CONTROL DIRECT (rc=${ar_test_rc}):${ar_test_out}"

    ossec_log_tail="$(docker exec "$WAZUH_CONTAINER" tail -n 15 /var/ossec/logs/ossec.log 2>&1 || true)"
    log "TEST 6 - OSSEC.LOG (15 dernieres lignes):"
    printf '%s\n' "$ossec_log_tail" | while IFS= read -r l; do
      [ -n "$l" ] && log "  [OSSEC_LOG] $l"
    done
  else
    log "TEST 1 - DOCKER: conteneur ${WAZUH_CONTAINER} NON TROUVE ou docker indisponible"
  fi

  or_net_code="$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 8 https://openrouter.ai/api/v1/models 2>&1 || true)"
  log "TEST 7 - RESEAU OPENROUTER (/api/v1/models): http_code=${or_net_code}"

  log "=== FIN SUITE DE TESTS ==="
}

log "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="
run_full_tests

agg_json='{"size":0,"aggs":{"sev":{"terms":{"field":"vulnerability.severity","size":10}}}}'
agg_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H "Content-Type: application/json" \
  -d "$agg_json" 2>&1)"

if ! printf '%s' "$agg_resp" | jq -e '.aggregations.sev.buckets' >/dev/null 2>&1; then
  log "ERREUR reponse Indexer : $(printf '\%s' "$agg_resp" | head -c 400)"
  log "=== Fin traitement ==="
  exit 1
fi

total_docs="$(printf '\%s' "$agg_resp" | jq -r '.hits.total.value // 0')"
sev_summary="$(printf '\%s' "$agg_resp" | jq -r '[.aggregations.sev.buckets[] | (.key + "=" + (.doc_count | tostring))] | join(", ")')"
log "Index ${INDEX_PATTERN} : total=${total_docs} / repartition=[${sev_summary}]"

cve_query="{\"size\":50,\"_source\":[\"agent.id\",\"agent.name\",\"vulnerability.id\",\"vulnerability.severity\",\"package.name\"],\"query\":{\"term\":{\"vulnerability.severity\":\"${SEVERITY_TARGET}\"}}}"
cve_resp="$(curl -k -sS -u "${INDEXER_USER}:${INDEXER_PASS}" \
  -X POST "${INDEXER_URL}/${INDEX_PATTERN}/_search" \
  -H "Content-Type: application/json" \
  -d "$cve_query" 2>&1)"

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
  log "ERREUR : OPENROUTER_API_KEY introuvable."
  log "=== Fin traitement ==="
  exit 1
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
  log "Decision -> agent_id=${aid} (${aname}) / action=${act} / raison=${reason}"

  if [ "$act" != "none" ] && [ -n "$aid" ] && [ "$aid" != "000" ]; then
    ar_out="$(docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$act" -f "$ACTIVE_RESPONSE_CMD" -u "$aid" 2>&1)"
    ar_rc=$?
    if [ "$ar_rc" -eq 0 ]; then
      log "Active Response envoye -> agent=${aid} cmd=${ACTIVE_RESPONSE_CMD} arg=${act} (${ar_out})"
    else
      log "ERREUR Active Response -> agent=${aid} rc=${ar_rc} msg=${ar_out}"
    fi
  fi
done

log "=== Fin traitement ==="
