#!/bin/bash
echo "=== 1. XML ossec.conf ==="
python3 -c 'import os, xml.etree.ElementTree as ET; ET.parse(os.path.expanduser("~/ossec.conf.edit")); print("XML OK")' 2>&1 || true

echo "=== 2. Services Wazuh ==="
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status | grep -E "wazuh-db|wazuh-analysisd|wazuh-remoted|wazuh-execd|wazuh-authd|wazuh-apid"

echo "=== 3. Script run-remediation.sh & conf ==="
sudo docker exec single-node-wazuh.manager-1 ls -la /var/ossec/active-response/bin/run-remediation.sh
sudo docker exec single-node-wazuh.manager-1 grep -c "exec-remediation" /var/ossec/etc/ossec.conf || true

echo "=== 4. Agents ==="
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l

echo "=== 5. Dernieres erreurs / active-responses ==="
sudo docker exec single-node-wazuh.manager-1 tail -n 15 /var/ossec/logs/ossec.log
sudo docker exec single-node-wazuh.manager-1 tail -n 10 /var/ossec/logs/active-responses.log 2>/dev/null || true
