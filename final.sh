#!/usr/bin/env bash
set -uo pipefail

AGENT_ID="${AGENT_ID:-002}"
DRY_RUN="${DRY_RUN:-0}"
AUTO_GIT_PUSH="${AUTO_GIT_PUSH:-0}"
SUDO_PASS="${SUDO_PASS:-user}"
WAZUH_API_URL="${WAZUH_API_URL:-https://10.200.192.130:55000}"
WAZUH_INDEXER_URL="${WAZUH_INDEXER_URL:-https://10.200.192.130:9200}"
WAZUH_USER="${WAZUH_USER:-admin}"
WAZUH_PASS="${WAZUH_PASS:-SecretPassword}"
OPENROUTER_MODEL="${OPENROUTER_MODEL:-openrouter/free}"
PERSIST_KEY_FILE="${PERSIST_KEY_FILE:-$HOME/.openrouter.key}"
KEY_FILE="${KEY_FILE:-/tmp/openrouter.key}"
LOG_FILE="${LOG_FILE:-/tmp/vuln-5min.log}"
RECAP_FILE="${RECAP_FILE:-/tmp/recap-002.md}"
LOCK_FILE="${LOCK_FILE:-/tmp/final-002.lock}"
RAW_URL="https://raw.githubusercontent.com/F0472/commande/main/final.sh"

mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$RECAP_FILE")" "$(dirname "$KEY_FILE")" "$(dirname "$PERSIST_KEY_FILE")" "$(dirname "$LOCK_FILE")"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    printf '[%s] INFO : une instance de final.sh tourne deja, sortie propre.\n' "$(date '+\%Y-\%m-\%d \%H:\%M:\%S')" >> "$LOG_FILE"
    exit 0
fi

log_msg() {
    local line
    line="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    printf '%s\n' "$line" >> "$LOG_FILE"
    if [ -t 1 ]; then
        printf '%s\n' "$line"
    fi
}

clean_key_string() {
    python3 - "$1" <<'PY'
import re, sys
raw = sys.argv[1] if len(sys.argv) > 1 else ""
sys.stdout.write(re.sub(r"[^A-Za-z0-9._-]", "", raw))
PY
}

save_key_everywhere() {
    local clean_key
    clean_key="$(clean_key_string "$1")"
    [ -z "$clean_key" ] && return 1

    printf '%s\n' "$clean_key" > "$PERSIST_KEY_FILE"
    chmod 600 "$PERSIST_KEY_FILE"
    printf '%s\n' "$clean_key" > "$KEY_FILE"
    chmod 600 "$KEY_FILE"
    OPENROUTER_API_KEY="$clean_key"
    export OPENROUTER_API_KEY
    return 0
}

prompt_key_if_tty() {
    if [ -r /dev/tty ] && [ -w /dev/tty ]; then
        local entered=""
        printf 'Entre ta cle API OpenRouter (sk-or-...) : ' > /dev/tty
        IFS= read -r entered < /dev/tty || true
        if [ -n "$entered" ]; then
            save_key_everywhere "$entered" && log_msg "INFO : cle OpenRouter nettoyee et enregistree dans $PERSIST_KEY_FILE et$KEY_FILE."
            return 0
        fi
    fi
    return 1
}

resolve_openrouter_key() {
    if [[ "${1:-}" == "--set-key" ]]; then
        prompt_key_if_tty || true
    fi

    if [ -n "${OPENROUTER_API_KEY:-}" ]; then
        save_key_everywhere "$OPENROUTER_API_KEY" && return 0
    fi

    for candidate in "$PERSIST_KEY_FILE" "$KEY_FILE"; do
        if [ -f "$candidate" ]; then
            local from_file
            from_file="$(clean_key_string "$(cat "$candidate" 2>/dev/null || true)")"
            if [ -n "$from_file" ]; then
                save_key_everywhere "$from_file" && return 0
            fi
        fi
    done

    for env_file in "$HOME/.bashrc" "$HOME/.profile" "/etc/environment"; do
        if [ -f "$env_file" ]; then
            local from_env
            from_env="$(grep -E 'OPENROUTER_API_KEY=' "$env_file" 2>/dev/null | tail -n 1 | cut -d'=' -f2- || true)"
            from_env="$(clean_key_string "$from_env")"
            if [ -n "$from_env" ]; then
                save_key_everywhere "$from_env" && return 0
            fi
        fi
    done

    if [[ "${1:-}" != "--no-prompt" ]]; then
        prompt_key_if_tty || true
    fi
}

call_openrouter() {
    local prompt_text="$1"
    python3 - "$OPENROUTER_API_KEY" "$OPENROUTER_MODEL" "$prompt_text" <<'PY'
import json, sys, urllib.error, urllib.request

api_key, primary_model, prompt = sys.argv[1], sys.argv[2], sys.argv[3]
models = []
for m in [
    primary_model,
    "openrouter/free",
    "meta-llama/llama-3.3-70b-instruct:free",
    "qwen/qwen-2.5-72b-instruct:free",
    "mistralai/mistral-small-3.1-24b-instruct:free",
]:
    if m and m not in models:
        models.append(m)

last_err = "UNKNOWN_ERROR"
for model in models:
    payload = json.dumps({
        "model": model,
        "temperature": 0.1,
        "messages": [{"role": "user", "content": prompt}]
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://github.com/F0472/commande",
            "X-Title": "Wazuh-CVE-Remediation-002"
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        choices = data.get("choices") or []
        content = ""
        if choices:
            msg = choices[0].get("message") or {}
            content = (msg.get("content") or "").strip()
        lines = [l for l in content.splitlines() if not l.strip().startswith("```")]
        clean = "\n".join(lines).strip()
        if clean:
            print(clean)
            sys.exit(0)
        last_err = f"EMPTY_CONTENT ({model})"
    except urllib.error.HTTPError as e:
        body_err = ""
        try:
            body_err = e.read().decode("utf-8", errors="ignore")[:200]
        except Exception:
            pass
        last_err = f"HTTP_{e.code} ({model}): {body_err}"
    except Exception as e:
        last_err = f"EXC ({model}): {e}"

sys.stderr.write(last_err + "\n")
sys.exit(2)
PY
}

write_ai_recap() {
    local status_text="$1"
    local cmd_text="$2"
    local out_text="$3"
    local cves_text="$4"
    local stamp
    stamp="$(date '+%Y-%m-%d %H:%M:%S')"
    local recap_body=""

    if [ -n "${OPENROUTER_API_KEY:-}" ]; then
        local recap_prompt
        recap_prompt="Redige un recapitulatif clair, precis et concis en francais de l'intervention sur l'agent Linux $AGENT_ID :
- Date : $stamp
- Statut : $status_text
- Commande IA : $cmd_text
- Resultat / sortie : $out_text
- CVE examinees :
${cves_text:-Aucune CVE remontee}

Format attendu : 3 a 6 lignes maximum, sans bloc de code."

        if ! recap_body="$(call_openrouter "$recap_prompt" 2>/dev/null)"; then
            recap_body="Resume auto : statut=$status_text | commande=$cmd_text | resultat=$out_text"
        fi
    else
        recap_body="Resume local (OPENROUTER_API_KEY absente) : statut=$status_text | commande=$cmd_text | resultat=$out_text"
    fi

    python3 - "$RECAP_FILE" "$AGENT_ID" "$stamp" "$recap_body" <<'PY'
import sys
recap_file, agent_id, stamp, body = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(recap_file, "a", encoding="utf-8") as f:
    f.write(f"## Recap agent {agent_id} - {stamp}\n{body}\n\n---\n")
PY
    log_msg "INFO : recapitulatif IA mis a jour dans $RECAP_FILE."
}

run_cmd_as_root() {
    local cmd="$1"
    if sudo -n true 2>/dev/null; then
        sudo -n env DEBIAN_FRONTEND=noninteractive bash -s <<EOF 2>&1
$cmd
EOF
    elif [ -n "${SUDO_PASS:-}" ] && printf '%s\n' "$SUDO_PASS" | sudo -S -k true >/dev/null 2>&1; then
        printf '%s\n' "$SUDO_PASS" | sudo -S env DEBIAN_FRONTEND=noninteractive bash -s <<EOF 2>&1
$cmd
EOF
    else
        DEBIAN_FRONTEND=noninteractive bash -s <<EOF 2>&1
$cmd
EOF
    fi
}

if [[ "${1:-}" == "--self-update" ]]; then
    if curl -fsSL "$RAW_URL" -o /tmp/final.sh.new 2>/dev/null && grep -q "PIPELINE FINAL REMEDIATION" /tmp/final.sh.new; then
        sed -i 's/\r$//' /tmp/final.sh.new
        mv /tmp/final.sh.new /tmp/final.sh
        chmod +x /tmp/final.sh
    else
        rm -f /tmp/final.sh.new
        log_msg "WARN : auto-update GitHub impossible."
    fi
fi

if [[ "${1:-}" == "--schedule" ]]; then
    (crontab -l 2>/dev/null | grep -v "final.sh"; echo "*/5 * * * * /bin/bash /tmp/final.sh --self-update --no-prompt >/dev/null 2>&1") | crontab -
    log_msg "INFO : tache cron activee toutes les 5 minutes."
fi

log_msg "=== PIPELINE FINAL REMEDIATION CVE WAZUH IA - final.sh (AGENT $AGENT_ID) ==="

resolve_openrouter_key "${1:-}"
if [ -n "${OPENROUTER_API_KEY:-}" ]; then
    log_msg "INFO : OPENROUTER_API_KEY chargee (${#OPENROUTER_API_KEY} caracteres, sauvegardee dans $PERSIST_KEY_FILE)."
else
    log_msg "WARN : OPENROUTER_API_KEY absente. Lance le script dans un terminal interactif pour la saisir."
fi

CVE_OUTPUT="$(python3 - "$WAZUH_API_URL" "$WAZUH_INDEXER_URL" "$WAZUH_USER" "$WAZUH_PASS" "$AGENT_ID" <<'PY'
import base64, json, ssl, sys, urllib.request

api_url, idx_url, user, pwd, agent_id = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
ctx = ssl._create_unverified_context()
auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()

items = []
resolved_agent = agent_id

try:
    req_auth = urllib.request.Request(f"{api_url}/security/user/authenticate", headers={"Authorization": f"Basic {auth}"}, method="POST")
    with urllib.request.urlopen(req_auth, context=ctx, timeout=15) as r:
        token = json.loads(r.read().decode())["data"]["token"]

    req_vuln = urllib.request.Request(f"{api_url}/vulnerability/{resolved_agent}", headers={"Authorization": f"Bearer {token}"}, method="GET")
    with urllib.request.urlopen(req_vuln, context=ctx, timeout=20) as r:
        items = json.loads(r.read().decode()).get("data", {}).get("affected_items", []) or []

    if not items:
        req_agents = urllib.request.Request(f"{api_url}/agents?limit=20", headers={"Authorization": f"Bearer {token}"}, method="GET")
        with urllib.request.urlopen(req_agents, context=ctx, timeout=15) as r:
            agents = json.loads(r.read().decode()).get("data", {}).get("affected_items", []) or []
        for ag in agents:
            aid = str(ag.get("id", ""))
            if aid and aid != "000" and aid != resolved_agent:
                req_v2 = urllib.request.Request(f"{api_url}/vulnerability/{aid}", headers={"Authorization": f"Bearer {token}"}, method="GET")
                with urllib.request.urlopen(req_v2, context=ctx, timeout=15) as r2:
                    it2 = json.loads(r2.read().decode()).get("data", {}).get("affected_items", []) or []
                if it2:
                    items = it2
                    resolved_agent = aid
                    break
except Exception as e:
    sys.stderr.write(f"API_ERR:{e}\n")

if not items:
    try:
        query = json.dumps({
            "size": 15,
            "query": {
                "bool": {
                    "should": [
                        {"term": {"agent.id": resolved_agent}},
                        {"wildcard": {"rule.description": "*CVE*"}}
                    ],
                    "minimum_should_match": 1
                }
            }
        }).encode("utf-8")
        req_idx = urllib.request.Request(
            f"{idx_url}/wazuh-states-vulnerabilities-*/_search",
            data=query,
            headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req_idx, context=ctx, timeout=15) as r:
            hits = json.loads(r.read().decode()).get("hits", {}).get("hits", [])
        for h in hits:
            src = h.get("_source", {})
            vuln = src.get("vulnerability", {})
            pkg = src.get("package", {})
            cve_id = vuln.get("id") or vuln.get("cve") or "CVE-UNKNOWN"
            name = pkg.get("name") or src.get("data", {}).get("vulnerability", {}).get("package", {}).get("name") or "pkg"
            ver = pkg.get("version") or ""
            sev = vuln.get("severity") or ""
            items.append({"cve": cve_id, "name": name, "version": ver, "severity": sev})
    except Exception as e:
        sys.stderr.write(f"IDX_ERR:{e}\n")

print(f"AGENT_USED={resolved_agent}")
for it in items[:15]:
    print(f"{it.get('cve')} | {it.get('name')} {it.get('version')} | severity={it.get('severity')}")
PY
)"

USED_AGENT="$(printf '%s\n' "$CVE_OUTPUT" | awk -F= '/^AGENT_USED=/{print $2}' | head -n 1)"
[ -n "$USED_AGENT" ] && AGENT_ID="$USED_AGENT"
CVE_LIST="$(printf '%s\n' "$CVE_OUTPUT" | grep -v '^AGENT_USED=')"

if [ -z "$CVE_LIST" ]; then
    log_msg "INFO : aucune CVE remontee ou API non accessible (agent cible=$AGENT_ID)."
    log_msg "Commande IA : echo NO_ACTION"
    log_msg "INFO : aucune commande executee (echo NO_ACTION)."
    write_ai_recap "Aucune CVE ou API non accessible" "echo NO_ACTION" "Aucune commande executee" ""
    log_msg "TERMINE."
    exit 0
fi

CVE_COUNT="$(printf '%s\n' "$CVE_LIST" | wc -l)"
log_msg "INFO : $CVE_COUNT CVE recuperees pour l'agent $AGENT_ID."

CMD_TO_RUN="echo NO_ACTION"
if [ -n "${OPENROUTER_API_KEY:-}" ]; then
    PROMPT="Tu es un administrateur systeme Linux senior avec les pleins pouvoirs root sur la machine (agent $AGENT_ID). Voici les $CVE_COUNT CVE detectees :
$CVE_LIST

Consignes strictes :
1. Propose directement une commande bash non-interactive pour mettre a jour les paquets listes (ex: apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y <paquets> ou apt-get upgrade -y).
2. Ne renvoie 'echo NO_ACTION' QUE si aucun nom de paquet n'est exploitable.
3. Renvoie UNIQUEMENT la commande shell brute, sur une ou deux lignes, sans markdown, sans explication, sans question."

    if ! RAW_AI_CMD="$(call_openrouter "$PROMPT" 2>>"$LOG_FILE")"; then
        log_msg "ERREUR : appel OpenRouter echoue sur tous les modeles."
        write_ai_recap "Erreur appel OpenRouter" "N/A" "Appel API OpenRouter echoue" "$CVE_LIST"
        log_msg "TERMINE."
        exit 1
    fi

    CMD_TO_RUN="$(printf '%s\n' "$RAW_AI_CMD" | sed '/^[[:space:]]*$/d' | head -n 20)"
    [ -z "$CMD_TO_RUN" ] && CMD_TO_RUN="echo NO_ACTION"
fi

log_msg "Commande IA : $CMD_TO_RUN"

if [[ "$CMD_TO_RUN" == "echo NO_ACTION" || "$CMD_TO_RUN" == "NO_ACTION" ]]; then
    log_msg "INFO : aucune commande executee (echo NO_ACTION)."
    write_ai_recap "Aucune action requise" "$CMD_TO_RUN" "Aucune commande executee" "$CVE_LIST"
    log_msg "TERMINE."
    exit 0
fi

if [[ "$DRY_RUN" == "1" ]]; then
    log_msg "INFO : DRY_RUN=1, commande non executee."
    write_ai_recap "DRY_RUN=1 (simulation)" "$CMD_TO_RUN" "Commande non executee" "$CVE_LIST"
    log_msg "TERMINE."
    exit 0
fi

EXEC_OUT="$(run_cmd_as_root "$CMD_TO_RUN")"
EXEC_RC=$?

log_msg "SORTIE (code=$EXEC_RC) : $EXEC_OUT"
if [ "$EXEC_RC" -eq 0 ]; then
    write_ai_recap "Commande executee avec succes" "$CMD_TO_RUN" "$EXEC_OUT" "$CVE_LIST"
else
    write_ai_recap "Erreur execution commande (code $EXEC_RC)" "$CMD_TO_RUN" "$EXEC_OUT" "$CVE_LIST"
fi

log_msg "TERMINE."
