#!/bin/bash
set -e

sudo docker exec single-node-wazuh.manager-1 sh -c 'cat << "EOF" > /var/ossec/active-response/bin/run-remediation.sh
#!/bin/sh
LOG="/var/ossec/logs/active-responses.log"
echo "[$(date "+%F %T")] Declenchement exec-remediation (args: $*)" >> "$LOG"
case "$*" in
  *" 001 "*|*" 001")
    /var/ossec/bin/agent_control -b -u 001 2>/dev/null || true
    ;;
  *" 002 "*|*" 002")
    if [ -x /var/ossec/active-response/bin/remediate-linux.sh ]; then
      /var/ossec/active-response/bin/remediate-linux.sh >> "$LOG" 2>&1
    fi
    ;;
esac
exit 0
EOF
chmod 750 /var/ossec/active-response/bin/run-remediation.sh
chown root:wazuh /var/ossec/active-response/bin/run-remediation.sh'

echo "run-remediation.sh mis a jour dans le conteneur."
