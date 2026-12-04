#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== NETTOYAGE DEFINITIF OSSEC.CONF + TEST AGENT_CONTROL + FALLBACK DIRECT ==="

docker exec -i "$WAZUH_CONTAINER" python3 - "$CMD_NAME" "$AR_EXEC" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

open("/tmp/ossec.conf.bak", "wb").write(txt.encode("utf-8"))

# 1. Supprimer tout bloc <active-response> qui n'a pas de <command> ou qui concerne cmd_name
def filter_ar(match):
    block = match.group(0)
    if "<command>" not in block or cmd_name in block or "<name>" in block:
        return "\n"
    return block

txt = re.sub(r"\n?[ \t]*<active-response>.*?</active-response>[ \t]*\n?", filter_ar, txt, flags=re.DOTALL)

# 2. Supprimer tout ancien bloc <command> pour cmd_name
txt = re.sub(
    rf"\n?[ \t]*<command>(?:(?!</command>).)*?<name>\s*{re.escape(cmd_name)}\s*</name>.*?</command>[ \t]*\n?",
    "\n",
    txt,
    flags=re.DOTALL,
)

# 3. Injecter un couple <command> + <active-response> complet avant le dernier </ossec_config>
valid_pair = (
    "\n  <command>\n"
    f"    <name>{cmd_name}</name>\n"
    f"    <executable>{exec_name}</executable>\n"
    "    <timeout_allowed>yes</timeout_allowed>\n"
    "  </command>\n\n"
    "  <active-response>\n"
    "    <disabled>no</disabled>\n"
    f"    <command>{cmd_name}</command>\n"
    "    <location>local</location>\n"
    "  </active-response>\n"
)

idx = txt.rfind("</ossec_config>")
if idx == -1:
    print("ERREUR : </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + valid_pair + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
print("OK : ossec.conf nettoye sans blocs <active-response> orphelins.")
PYEOF

docker restart "$WAZUH_CONTAINER"
sleep 12

echo "--- Verification logs apres 13:31:31 ---"
docker exec "$WAZUH_CONTAINER" grep -i -E "1303|1281|1202|1230|custom-cve-remediate|Started" /var/ossec/logs/ossec.log 2>&1 | tail -n 20 || true

echo "--- Test agent_control ---"
if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$CMD_NAME" -u "$AGENT_ID" 2>&1; then
  echo "SUCCES : agent_control a accepte ${CMD_NAME}."
else
  echo "INFO : fallback execution directe du script /var/ossec/active-response/bin/${AR_EXEC}..."
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$TEST_ACTION" 2>&1 || true
  docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true
fi
