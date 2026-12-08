#!/usr/bin/env bash
set -e
apt-get update -y
apt-get install -y git curl wget unzip python3 nginx dropbear iproute2 cmake build-essential

ln -sf /usr/sbin/nginx /usr/bin/nginx
ln -sf /usr/sbin/dropbear /usr/bin/dropbear
ln -sf /usr/sbin/useradd /usr/bin/useradd
ln -sf /usr/sbin/userdel /usr/bin/userdel
ln -sf /usr/sbin/chpasswd /usr/bin/chpasswd
grep -qxF '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells
mkdir -p /etc/dropbear /var/log/nginx

if ! command -v xray >/dev/null 2>&1; then
  curl -fSL https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip -o /tmp/xray.zip
  unzip -qo /tmp/xray.zip xray -d /usr/bin/
  chmod +x /usr/bin/xray && rm -f /tmp/xray.zip
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  curl -fSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /usr/bin/cloudflared
  chmod +x /usr/bin/cloudflared
fi

if ! command -v badvpn-udpgw >/dev/null 2>&1; then
  git clone --depth 1 https://github.com/ambrop72/badvpn.git /tmp/badvpn
  mkdir -p /tmp/badvpn/build && cd /tmp/badvpn/build
  cmake .. -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1
  make -j"$(nproc)" && cp udpgw/badvpn-udpgw /usr/bin/
  chmod +x /usr/bin/badvpn-udpgw && rm -rf /tmp/badvpn
fi

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p /app
if [ "$SRC_DIR" != "/app" ]; then
  cp -rf "$SRC_DIR"/* /app/
fi

sed -i 's/\\"/'\''/g; s/{u\[user\]}/{u.get("user","")}/g; s/{u\[pass\]}/{u.get("pass","")}/g' /app/start.sh
chmod +x /app/start.sh /app/install.sh
nohup /app/start.sh >/tmp/start.log 2>&1 &

if [ -n "$CF_TOKEN" ]; then
  printf '%s' "$CF_TOKEN" > /app/cf_token
  pkill -9 -f "cloudflared tunnel" 2>/dev/null || true
  nohup bash -c 'while true; do cloudflared tunnel --no-autoupdate run --token "$(cat /app/cf_token)"; sleep 2; done' >/tmp/cf.log 2>&1 &
fi

echo "Deploy selesai! Panel aktif di port 2053 dan wrapper di port 8080."
