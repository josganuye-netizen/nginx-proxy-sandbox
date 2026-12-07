#!/bin/sh
nginx -c /app/nginx.conf

# Setup & jalankan Dropbear SSH lokal di port 22
mkdir -p /etc/dropbear
[ ! -f /etc/dropbear/dropbear_rsa_host_key ] && dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key >/dev/null 2>&1
[ ! -f /etc/dropbear/dropbear_ecdsa_host_key ] && dropbearkey -t ecdsa -f /etc/dropbear/dropbear_ecdsa_host_key >/dev/null 2>&1
grep -qxF "/bin/false" /etc/shells || echo "/bin/false" >> /etc/shells
dropbear -R -p 127.0.0.1:2222

# Restore user SSH jika container restart
python3 -c '
import json, os, subprocess
if os.path.exists("/app/ssh_users.json"):
    for u in json.load(open("/app/ssh_users.json")):
        subprocess.run(["useradd", "-M", "-s", "/bin/false", u["user"]], stderr=subprocess.DEVNULL)
        subprocess.run(["chpasswd"], input=f"{u[\"user\"]}:{u[\"pass\"]}".encode(), stderr=subprocess.DEVNULL)
'

while true; do
  xray run -c /app/config.json
  sleep 1
done &

if [ -n "$CF_TOKEN" ]; then
  cloudflared tunnel --no-autoupdate run --token "$CF_TOKEN" &
fi

python3 /app/app.py &
sleep 1

nohup bash -c "while true; do /usr/local/bin/badvpn-udpgw --listen-addr 127.0.0.1:7300 --max-clients 512 --max-connections-for-client 10; sleep 1; done" > /tmp/udpgw.log 2>&1 &

exec python3 /app/proxy_wrapper.py
