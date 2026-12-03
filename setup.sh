#!/bin/bash
set -u

LOG_FILE="/var/log/wazuh-remediation-linux.log"
echo "[$(date '+%F %T')] === Debut remediation Linux ===" | tee -a "$LOG_FILE"

# 1. Mise a jour des paquets de securite (Debian/Ubuntu)
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq >> "$LOG_FILE" 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq >> "$LOG_FILE" 2>&1 || true
fi

# 2. Durcissement parametres noyau / reseau
sysctl -w net.ipv4.conf.all.accept_redirects=0 >> "$LOG_FILE" 2>&1 || true
sysctl -w net.ipv4.conf.all.send_redirects=0 >> "$LOG_FILE" 2>&1 || true
sysctl -w net.ipv4.tcp_syncookies=1 >> "$LOG_FILE" 2>&1 || true

cat << 'EOF' > /etc/sysctl.d/99-wazuh-hardening.conf
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
EOF
sysctl --system >> "$LOG_FILE" 2>&1 || true

# 3. Desactivation de root en SSH si sshd est installe
if [ -f /etc/ssh/sshd_config ]; then
  cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.bak 2>/dev/null || true
  if grep -qE "^#?PermitRootLogin" /etc/ssh/sshd_config; then
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
  else
    echo "PermitRootLogin no" >> /etc/ssh/sshd_config
  fi
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# 4. Installation dans le dossier active-response de l'agent Wazuh si present
if [ -d /var/ossec/active-response/bin ]; then
  cp "$0" /var/ossec/active-response/bin/remediate-linux.sh
  chmod 750 /var/ossec/active-response/bin/remediate-linux.sh
  chown root:wazuh /var/ossec/active-response/bin/remediate-linux.sh 2>/dev/null || true
fi

echo "[$(date '+%F %T')] === Fin remediation Linux ===" | tee -a "$LOG_FILE"
