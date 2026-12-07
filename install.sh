#!/usr/bin/env bash
set -e
apt-get update -y
apt-get install -y git curl wget unzip python3 nginx dropbear iproute2 cmake build-essential

if ! command -v xray >/dev/null 2>&1; then
    wget -qO /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip
    unzip -qo /tmp/xray.zip xray -d /usr/local/bin/
    chmod +x /usr/local/bin/xray && rm -f /tmp/xray.zip
fi

if ! command -v cloudflared >/dev/null 2>&1; then
    wget -qO /usr/local/bin/cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
    chmod +x /usr/local/bin/cloudflared
fi

if ! command -v badvpn-udpgw >/dev/null 2>&1; then
    git clone --depth 1 https://github.com/ambrop72/badvpn.git /tmp/badvpn
    mkdir -p /tmp/badvpn/build && cd /tmp/badvpn/build
    cmake .. -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1
    make -j$(nproc) && cp udpgw/badvpn-udpgw /usr/local/bin/
    chmod +x /usr/local/bin/badvpn-udpgw && rm -rf /tmp/badvpn
fi

mkdir -p /app && cp -rf "$(dirname "$0")"/* /app/
chmod +x /app/start.sh /app/install.sh
nohup /app/start.sh > /tmp/start.log 2>&1 &

if [ -n "$CF_TOKEN" ]; then
    pkill -f cloudflared 2>/dev/null || true
    nohup bash -c "while true; do cloudflared tunnel --no-autoupdate run --token \"$CF_TOKEN\"; sleep 2; done" > /tmp/cf.log 2>&1 &
fi
echo "Deploy selesai! Panel aktif di port 2053 dan Wrapper di port 8080."
