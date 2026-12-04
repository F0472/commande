#!/usr/bin/env bash
set -u

if [ "${_VULN_SELF_CLEANED:-0}" != "1" ] && command -v python3 >/dev/null 2>&1 && [ -f "$0" ]; then
  if python3 - "$0" <<'PYEOF'
import sys

p = sys.argv[1]
raw = open(p, "rb").read()
txt = raw.decode("utf-8", errors="ignore")

clean = (
    txt.replace("\r", "")
    .replace(r"\\vert{}", "|")
    .replace(r"\vert{}", "|")
    .replace("\x16", "|")
    .replace(r"\\%", "%")
    .replace(r"\%", "%")
)

if clean != txt:
    open(p, "w", encoding="utf-8").write(clean)
    sys.exit(10)
sys.exit(0)
PYEOF
  then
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
AR_EXECUTABLE="${AR_EXECUTABLE:-run-remediation.sh}"
AUTO_FIX_OSSEC="${AUTO_FIX_OSSEC:-1}"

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

verify_and_fix_ossec() {
  log "=== VERIFICATION & CORRECTION OSSEC / ACTIVE RESPONSE ==="

  if [ -z "$OPENROUTER_API_KEY" ] && command -v docker >/dev/null 2>&1; then
    OPENROUTER_API_KEY="$(docker exec "$WAZUH_CONTAINER" grep -oE 'sk-or-[A-Za-z0-9_-]+' "$KEY_SOURCE_FILE" 2>/dev/null | head -n 1 || true)"
  fi
  log "Cle OpenRouter : $([ -n "$OPENROUTER_API_KEY" ] && echo "OK" || echo "ABSENTE")"

  if ! command -v docker >/dev/null 2>&1 || ! docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
    log "Conteneur ${WAZUH_CONTAINER} non actif : verification ossec.conf ignoree"
    log "=== FIN VERIFICATION OSSEC ==="
    return 0
  fi

  chosen_exec="$AR_EXECUTABLE"
  if ! docker exec "$WAZUH_CONTAINER" test -x "/var/ossec/active-response/bin/${chosen_exec}" 2>/dev/null; then
    fallback_exec="$(docker exec "$WAZUH_CONTAINER" sh -c 'for f in /var/ossec/active-response/bin/*; do [ -f "$f" ] && [ -x "$f" ] && basename "$f" && break; done' 2>/dev/null || true)"
    if [ -n "$fallback_exec" ]; then
      chosen_exec="$fallback_exec"
    fi
  fi

  docker exec "$WAZUH_CONTAINER" cp -a /var/ossec/etc/ossec.conf /tmp/ossec.conf.bak 2>/dev/null || true

  fix_status="$(docker exec -i "$WAZUH_CONTAINER" python3 - "$ACTIVE_RESPONSE_CMD" "$chosen_exec" <<'PYEOF'
import re, sys, xml.etree.ElementTree as ET

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"
bak = "/tmp/ossec.conf.bak"

orig = open(path, encoding="utf-8").read()
txt = orig
changed = False

# 1. S'assurer que <command> existe avec <name> et <executable>
cmd_pattern = re.compile(
    rf"<command>\s*<name>{re.escape(cmd_name)}</name>.*?</command>",
    re.DOTALL,
)
cmd_block = (
    f"  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    f"    <timeout_allowed>yes</timeout_allowed>\n"
    f"  </command>"
)

if not cmd_pattern.search(txt):
    if "</ossec_config>" in txt:
        txt = txt.replace("</ossec_config>", cmd_block + "\n\n</ossec_config>", 1)
        changed = True

# 2. S'assurer que <active-response> existe avec <name> et <command>
ar_pattern = re.compile(
    rf"<active-response>.*?<command>{re.escape(cmd_name)}</command>.*?</active-response>",
    re.DOTALL,
)
ar_block = (
    f"  <active-response>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <command>{cmd_name}</command>\n"
    f"    <location>local</location>\n"
    f"  </active-response>"
)

m = ar_pattern.search(txt)
if not m:
    if "</ossec_config>" in txt:
        txt = txt.replace("</ossec_config>", ar_block + "\n\n</ossec_config>", 1)
        changed = True
else:
    ar_txt = m.group(0)
    if f"<name>{cmd_name}</name>" not in ar_txt:
        new_ar_txt = ar_txt.replace(
            "<active-response>",
            f"<active-response>\n    <name>{cmd_name}</name>",
            1,
        )
        txt = txt[:m.start()] + new_ar_txt + txt[m.end():]
        changed = True

if changed:
    open(path, "w", encoding="utf-8").write(txt)
    try:
        ET.parse(path)
        print("UPDATED_VALID")
    except Exception as e:
        try:
            open(path, "w", encoding="utf-8").write(open(bak, encoding="utf-8").read())
        except Exception:
            pass
        print(f"INVALID_XML_RESTORED:{e}")
else:
    try:
        ET.parse(path)
        print("ALREADY_OK_VALID")
    except Exception as e:
        print(f"ALREADY_OK_XML_WARN:{e}")
PYEOF
)"

  log "Etat ossec.conf (${ACTIVE_RESPONSE_CMD}) :${fix_status}"

  if printf '%s' "$fix_status" | grep -q "^UPDATED_VALID"; then
    if [ "${AUTO_FIX_OSSEC}" = "1" ]; then
      docker restart "$WAZUH_CONTAINER" >/dev/null 2>&1 || true
      sleep 5
      log "Conteneur ${WAZUH_CONTAINER} redemarre apres correction de ossec.conf"
    fi
  fi

  log "=== FIN VERIFICATION OSSEC ==="
}

log "=== Debut analyse CVE Wazuh Indexer (9200) via OpenRouter ==="
verify_and_fix_ossec
log "CONFIG: KEY_SET=$([ -n "$OPENROUTER_API_KEY" ] && echo yes || echo no) | DRY_RUN=${DRY_RUN} | CONTAINER=${WAZUH_CONTAINER} \vert{} CMD=${ACTIVE_RESPONSE_CMD}"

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
