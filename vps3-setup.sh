#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# CeylonProxy — VPS3 Xray Setup (VLESS+TCP+TLS:8443 & VLESS+REALITY:443)
# Server : 139.180.139.10 (Vultr)
# Run as : root
# ═══════════════════════════════════════════════════════════════════════════════
set -euo pipefail

SERVER_IP="${1:-139.180.139.10}"
UUID="${2:-0de837a7-ec3d-42db-bf72-a7d93d643405}"
XRAY_VER="26.7.28"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  CeylonProxy · VPS3 · SLT Zoom VLESS TLS + REALITY   ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ─── 1. System updates & dependencies ─────────────────────────────────────────
echo "[1/7] Installing dependencies..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl unzip wget ufw openssl

# ─── 2. Network optimizations (BBR + TFO) ────────────────────────────────────
echo "[2/7] Applying BBR & TCP optimizations..."
cat > /etc/sysctl.d/99-ceylonproxy.conf << 'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
sysctl -p /etc/sysctl.d/99-ceylonproxy.conf >/dev/null 2>&1 || true

# ─── 3. Install Xray ──────────────────────────────────────────────────────────
echo "[3/7] Installing Xray v${XRAY_VER}..."
mkdir -p /usr/local/bin /usr/local/etc/xray /var/log/xray

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  XRAY_ARCH="linux-64";;
  aarch64) XRAY_ARCH="linux-arm64-v8a";;
  *)       XRAY_ARCH="linux-64";;
esac

XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VER}/Xray-${XRAY_ARCH}.zip"
wget -q -O /tmp/xray.zip "$XRAY_URL"
unzip -q -o /tmp/xray.zip -d /tmp/xray-bin
mv -f /tmp/xray-bin/xray /usr/local/bin/xray
mv -f /tmp/xray-bin/geoip.dat /tmp/xray-bin/geosite.dat /usr/local/bin/
chmod +x /usr/local/bin/xray
rm -rf /tmp/xray.zip /tmp/xray-bin

echo "  Xray: $(/usr/local/bin/xray version 2>&1 | head -1)"

# ─── 4. Generate TLS Cert (for 8443) & REALITY Keys (for 443) ─────────────────
echo "[4/7] Generating TLS certificate & REALITY keypair..."
openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
  -keyout /usr/local/etc/xray/cert.key \
  -out /usr/local/etc/xray/cert.crt \
  -subj "/CN=zoom.us" \
  -addext "subjectAltName=DNS:zoom.us,DNS:www.zoom.us,IP:${SERVER_IP}" \
  >/dev/null 2>&1

chmod 600 /usr/local/etc/xray/cert.key

KEYS_OUTPUT=$(/usr/local/bin/xray x25519)
PRIVATE_KEY=$(echo "$KEYS_OUTPUT" | grep -iE 'Private' | awk -F': ' '{print $2}' | tr -d '[:space:]')
PUBLIC_KEY=$(echo "$KEYS_OUTPUT" | grep -iE 'Public|Password' | awk -F': ' '{print $2}' | tr -d '[:space:]')
SHORT_ID=$(openssl rand -hex 8)

# ─── 5. Write Xray Config (Port 8443 TLS + Port 443 REALITY) ──────────────────
echo "[5/7] Writing Xray config..."
cat > /usr/local/etc/xray/config.json << XRAYEOF
{
  "log": {
    "loglevel": "warning",
    "access": "/var/log/xray/access.log",
    "error": "/var/log/xray/error.log"
  },
  "dns": {
    "servers": [
      "https+local://1.1.1.1/dns-query",
      "https+local://8.8.8.8/dns-query"
    ],
    "queryStrategy": "UseIPv4"
  },
  "inbounds": [
    {
      "tag": "vless-tls-8443",
      "listen": "0.0.0.0",
      "port": 8443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${UUID}",
            "level": 0,
            "email": "slt-zoom-tls@ceylonproxy"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {
              "certificateFile": "/usr/local/etc/xray/cert.crt",
              "keyFile": "/usr/local/etc/xray/cert.key"
            }
          ]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": false
      }
    },
    {
      "tag": "vless-reality-443",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${UUID}",
            "flow": "xtls-rprx-vision",
            "level": 0,
            "email": "slt-zoom-reality@ceylonproxy"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "zoom.us:443",
          "xver": 0,
          "serverNames": ["zoom.us", "www.zoom.us"],
          "privateKey": "${PRIVATE_KEY}",
          "shortIds": ["${SHORT_ID}", ""]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": false
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": { "domainStrategy": "UseIPv4" }
    },
    {
      "tag": "blocked",
      "protocol": "blackhole"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "outboundTag": "blocked",
        "ip": ["geoip:private"]
      },
      {
        "type": "field",
        "outboundTag": "direct",
        "network": "tcp,udp"
      }
    ]
  }
}
XRAYEOF

/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json

# ─── 6. Systemd service ───────────────────────────────────────────────────────
echo "[6/7] Installing systemd service..."
cat > /etc/systemd/system/xray.service << 'EOF'
[Unit]
Description=Xray Service (CeylonProxy VPS3)
Documentation=https://github.com/xtls
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable xray
systemctl restart xray

# ─── 7. Firewall ──────────────────────────────────────────────────────────────
echo "[7/7] Configuring UFW firewall..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
fi

sleep 2
systemctl is-active --quiet xray

CERT_SHA256=$(openssl x509 -in /usr/local/etc/xray/cert.crt -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
TLS_LINK="vless://${UUID}@${SERVER_IP}:8443?type=tcp&encryption=none&security=tls&sni=zoom.us&fp=chrome&alpn=h2%2Chttp%2F1.1&pcs=${CERT_SHA256}#SLT-Zoom-TLS-8443"
REALITY_LINK="vless://${UUID}@${SERVER_IP}:443?type=tcp&security=reality&sni=zoom.us&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&fp=chrome&spx=%2F&flow=xtls-rprx-vision#SLT-Zoom-REALITY-443"

echo ""
echo "════════════════════════════════════════════════════════"
echo "  STATUS: Xray is RUNNING"
echo "  IP    : ${SERVER_IP}"
echo "  UUID  : ${UUID}"
echo "  PBK   : ${PUBLIC_KEY}"
echo "  SID   : ${SHORT_ID}"
echo "════════════════════════════════════════════════════════"
echo ""
echo "TLS_LINK=${TLS_LINK}"
echo "REALITY_LINK=${REALITY_LINK}"
