#!/usr/bin/env bash
set -u

WAZUH_CONTAINER="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
ACTIVE_RESPONSE_CMD="${ACTIVE_RESPONSE_CMD:-custom-cve-remediate}"
AGENT_ID="${AGENT_ID:-002}"
TEST_ACTION="${TEST_ACTION:-apt_upgrade}"

echo "=== DIAGNOSTIC ACTIVE RESPONSE (SANS IA / SANS MODIFICATION) ==="
echo "Conteneur : ${WAZUH_CONTAINER} | Commande : ${ACTIVE_RESPONSE_CMD} | Agent : ${AGENT_ID}"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : docker non disponible sur cet hote."
  exit 1
fi

if ! docker ps --format '{{.Names}}' | grep -q "^${WAZUH_CONTAINER}$"; then
  echo "ERREUR : le conteneur ${WAZUH_CONTAINER} n'est pas actif."
  docker ps -a --format "table {{.Names}}\t{{.Status}}"
  exit 1
fi

echo "--- 1. Etat des agents ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -l 2>&1 || true

echo "--- 2. Binaires / scripts dans /var/ossec/active-response/bin/ ---"
docker exec "$WAZUH_CONTAINER" ls -la /var/ossec/active-response/bin/ 2>&1 || true

echo "--- 3. Blocs <command> et <active-response> dans /var/ossec/etc/ossec.conf ---"
docker exec "$WAZUH_CONTAINER" python3 - <<'PYEOF'
import os, re, xml.etree.ElementTree as ET

path = "/var/ossec/etc/ossec.conf"
if not os.path.exists(path):
    print("Fichier introuvable:", path)
    raise SystemExit(0)

txt = open(path, encoding="utf-8", errors="ignore").read()
for tag in ("command", "active-response"):
    blocks = re.findall(rf"<{tag}>.*?</{tag}>", txt, re.DOTALL)
    print(f"[{tag}] total={len(blocks)}")
    for idx, b in enumerate(blocks[-6:], 1):
        print(f"  #{idx}: {b.strip()}")

print("\n--- 4. Verification XML et fichiers <include> ---")
try:
    root = ET.fromstring(txt)
    print("XML ossec.conf : VALIDE (racine =", root.tag + ")")
    for elem in root.iter():
        if elem.tag == "include" and elem.text:
            inc = elem.text.strip()
            full = inc if inc.startswith("/") else os.path.join("/var/ossec/etc", inc)
            print("  include:", full, "| exists=", os.path.exists(full))
            if os.path.exists(full):
                itxt = open(full, encoding="utf-8", errors="ignore").read()
                if "remediate" in itxt or "active-response" in itxt or "<command>" in itxt:
                    print("   -> contient des mots-cles AR/command")
except Exception as e:
    print("XML ossec.conf : INVALIDE ->", e)
PYEOF

echo "--- 5. Test direct agent_control ---"
docker exec "$WAZUH_CONTAINER" /var/ossec/bin/agent_control -b "$TEST_ACTION" -f "$ACTIVE_RESPONSE_CMD" -u "$AGENT_ID" 2>&1 || true

echo "--- 6. Dernieres lignes de /var/ossec/logs/ossec.log ---"
docker exec "$WAZUH_CONTAINER" tail -n 25 /var/ossec/logs/ossec.log 2>&1 || true

echo "=== FIN DIAGNOSTIC ==="
