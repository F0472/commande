#!/usr/bin/env bash
(crontab -l 2>/dev/null | grep -v "vuln.sh" | grep -v "resdr.sh" | grep -v "final.sh"; echo '*/5 * * * * rm -rf /tmp/commande && git clone -q https://github.com/F0472/commande.git /tmp/commande && sed -i "s/\r$//" /tmp/commande/final.sh && MAX_TOKENS=2048 DRY_RUN=0 AUTO_GIT_PUSH=0 bash /tmp/commande/final.sh >> /tmp/vuln-5min.log 2>&1') | crontab - && crontab -l
