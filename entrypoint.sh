#!/bin/sh
set -eu

ssh-keygen -A >/dev/null 2>&1 || true
usermod -p '*' relay >/dev/null 2>&1 || true

mkdir -p /run/sshd /run/relay /data /home/relay/.ssh
touch /home/relay/.ssh/authorized_keys
chmod 700 /home/relay/.ssh
chmod 600 /home/relay/.ssh/authorized_keys
chown -R relay:relay /home/relay/.ssh

# Start OpenSSH listener strictly on 127.0.0.1:2222 outside /etc/ssh volume shadowing
/usr/sbin/sshd -t -f /usr/local/etc/sshd_config
/usr/sbin/sshd -f /usr/local/etc/sshd_config

exec uvicorn app:app --host 0.0.0.0 --port 8080 --proxy-headers --forwarded-allow-ips="*" --no-access-log --log-level warning
