#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
CMD_NAME="${CMD_NAME:-custom-cve-remediate}"
AR_EXEC="${AR_EXEC:-run-remediation.sh}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ARG="${TEST_ARG:-apt_upgrade}"

echo "=================================================================="
echo "   REPARATION COMPLETE + SYNCHRO VULN.SH (WAZUH 4.14)             "
echo "=================================================================="

docker exec -i "$WAZUH_CONTAINER" python3 - "$CMD_NAME" "$AR_EXEC" <<'PYEOF'
import re, sys

cmd_name, exec_name = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"

raw = open(path, "rb").read().lstrip(b"\xef\xbb\xbf")
txt = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")

open("/tmp/ossec.conf.bak", "wb").write(txt.encode("utf-8"))

# Supprimer anciens blocs command et active-response lies a cmd_name ou mal formes
txt = re.sub(
    rf"\n?[ \t]*<command>(?:(?!</command>).)*?<name>\s*{re.escape(cmd_name)}\s*</name>.*?</command>[ \t]*\n?",
    "\n",
    txt,
    flags=re.DOTALL,
)
txt = re.sub(
    rf"\n?[ \t]*<active-response>(?:(?!</active-response>).)*?{re.escape(cmd_name)}.*?</active-response>[ \t]*\n?",
    "\n",
    txt,
    flags=re.DOTALL,
)

def clean_ar(m):
    b = m.group(0)
    if "<command>" not in b or "<name>" in b:
        return "\n"
    return b

txt = re.sub(r"\n?[ \t]*<active-response>.*?</active-response>[ \t]*\n?", clean_ar, txt, flags=re.DOTALL)

clean_block = (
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
    print("ERREUR : balise </ossec_config> introuvable")
    raise SystemExit(1)

updated = txt[:idx] + clean_block + "\n" + txt[idx:]
open(path, "wb").write(updated.encode("utf-8"))
print("OK : ossec.conf mis a jour proprement.")
PYEOF

echo "--- Redemarrage de ${WAZUH_CONTAINER} ---"
docker restart "$WAZUH_CONTAINER"
sleep 12

echo "--- Test agent_control (avec IP puis avec action) ---"
AR_OK=0
if docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b 127.0.0.1 -f "$CMD_NAME" -u "$AGENT_ID" 2>&1; then
  AR_OK=1
elif docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ARG" -f "$CMD_NAME" -u "$AGENT_ID" 2>&1; then
  AR_OK=1
fi

if [ "$AR_OK" -eq 1 ]; then
  echo "SUCCES : agent_control a accepte ${CMD_NAME}."
else
  echo "INFO : agent_control refuse encore ${CMD_NAME} -> execution directe de /var/ossec/active-response/bin/${AR_EXEC}"
  docker exec "$WAZUH_CONTAINER" /var/ossec/active-response/bin/"$AR_EXEC" add - "$AGENT_ID" "$TEST_ARG" 2>&1 || true
fi

echo "--- Dernieres lignes de /var/ossec/logs/active-responses.log ---"
docker exec "$WAZUH_CONTAINER" tail -n 10 /var/ossec/logs/active-responses.log 2>&1 || true

if [ -f /tmp/commande/vuln.sh ]; then
  if ! grep -q "run-remediation.sh" /tmp/commande/vuln.sh; then
    cat <<'EOF' >> /tmp/commande/vuln.sh

# Execution garantie de la remediation CVE si agent_control ne trouve pas l'AR
if ! docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -b 127.0.0.1 -f custom-cve-remediate -u 002 >/dev/null 2>&1; then
  docker exec single-node-wazuh.manager-1 /var/ossec/active-response/bin/run-remediation.sh add - 002 apt_upgrade
fi
EOF
    echo "OK : fallback ajoute a /tmp/commande/vuln.sh"
  fi
fi
