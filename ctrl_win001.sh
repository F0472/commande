#!/usr/bin/env bash
set -euo pipefail

rm -rf /tmp/commande
git clone -q https://github.com/F0472/commande.git /tmp/commande
sed -i 's/\r$//' /tmp/commande/final.sh /tmp/commande/ctrl_win001.sh

# 1. Test immediat de l'agent 001
AGENT_ID=001 MAX_TOKENS=2048 DRY_RUN=0 AUTO_GIT_PUSH=0 bash /tmp/commande/final.sh | tee -a /tmp/vuln-001.log

# 2. Planification cron toutes les 5 minutes pour l'agent 001
(
  crontab -l 2>/dev/null | grep -v "AGENT_ID=001"
  echo '*/5 * * * * rm -rf /tmp/commande && git clone -q https://github.com/F0472/commande.git /tmp/commande && sed -i "s/\r$//" /tmp/commande/final.sh && AGENT_ID=001 MAX_TOKENS=2048 DRY_RUN=0 AUTO_GIT_PUSH=0 bash /tmp/commande/final.sh >> /tmp/vuln-001.log 2>&1'
) | crontab -

crontab -l | grep "AGENT_ID=001"
