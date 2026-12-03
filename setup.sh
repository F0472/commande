#!/bin/bash
set -e

# 1. Créer run-remediation.sh (0750, root:wazuh) dans le conteneur Wazuh
sudo docker exec single-node-wazuh.manager-1 sh -c 'cat << "EOF" > /var/ossec/active-response/bin/run-remediation.sh
#!/bin/sh
L=$(ls -1t /var/ossec/active-response/bin/*.sh 2>/dev/null | grep -v run-remediation | head -n1)
[ -n "$L" ] && sh "$L" >> /var/ossec/logs/active-responses.log 2>&1
exit 0
EOF
chmod 750 /var/ossec/active-response/bin/run-remediation.sh
chown root:wazuh /var/ossec/active-response/bin/run-remediation.sh'

# 2. Nettoyer ossec.conf et ajouter exec-remediation (niveau 3+, agents 002 et 001)
sudo cp ~/ossec.conf.bak ~/ossec.conf.edit
sudo chown "$USER":"$USER" ~/ossec.conf.edit

python3 - << 'EOF'
import os, re, xml.etree.ElementTree as ET

p = os.path.expanduser("~/ossec.conf.edit")
s = re.sub(r"</?ossec_config>", "", open(p).read()).replace("</agent>", "</agent_id>").strip()

b = """
  <command>
    <name>exec-remediation</name>
    <executable>run-remediation.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>
  <active-response>
    <command>exec-remediation</command>
    <location>defined-agent</location>
    <agent_id>002</agent_id>
    <level>3</level>
  </active-response>
  <active-response>
    <command>exec-remediation</command>
    <location>defined-agent</location>
    <agent_id>001</agent_id>
    <level>3</level>
  </active-response>
"""

open(p, "w").write("<ossec_config>\n" + s + b + "</ossec_config>\n")
ET.parse(p)
print("XML OK")
EOF

# 3. Copier dans le conteneur et redémarrer Wazuh
sudo docker cp ~/ossec.conf.edit single-node-wazuh.manager-1:/var/ossec/etc/ossec.conf
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
