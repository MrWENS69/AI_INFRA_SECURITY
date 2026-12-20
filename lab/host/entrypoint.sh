#!/bin/sh
# no systemd in the container: start the services directly
[ -n "$AUTHORIZED_KEY" ] && { printf '%s\n' "$AUTHORIZED_KEY"; cat /etc/lab-old.pub /etc/lab-ci.pub; } \
  > /home/lab/.ssh/authorized_keys \
  && chown -R lab:lab /home/lab/.ssh && chmod 600 /home/lab/.ssh/authorized_keys
/usr/sbin/sshd -e
nginx
nc -lk -p 6379 >/dev/null 2>&1 &                      # a "Redis" on all interfaces
python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 &   # the app, running as root
exec sleep infinity
