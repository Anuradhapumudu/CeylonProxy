#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# CeylonProxy — VPS2 Xray REALITY Setup for SLT Zoom Package
# Server : 207.148.74.129  (Vultr)
# Run as : root
# ═══════════════════════════════════════════════════════════════════════════════
set -e

# ─── Pre-baked credentials (generated offline) ────────────────────────────────
UUID="0849472c-aafc-48a7-85ab-801e81a8125d"
PRIVATE_KEY="cAkJ_ZAkEt9ghyeK2ewLJeSKwy7zoef6p_YsukqJpFw"
PUBLIC_KEY="eSWgWC4pybrRT-tn4ufCMH7dTx9LjwfoIpOnxwfSAAc"
SHORT_ID="7fe24ffc4b191de9"
SERVER_IP="207.148.74.129"
XRAY_VER="26.7.28"

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║  CeylonProxy · VPS2 · SLT Zoom VLESS Setup  ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

# ─── 1. System updates & dependencies ─────────────────────────────────────────
echo "[1/7] Updating system..."
apt-get update -qq
apt-get install -y -qq curl unzip wget ufw 2>/dev/null || yum install -y -q curl unzip wget 2>/dev/null || true

# ─── 2. Install Xray ──────────────────────────────────────────────────────────
echo "[2/7] Installing Xray v${XRAY_VER}..."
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

echo "  Xray version: $(/usr/local/bin/xray version 2>&1 | head -1)"

# ─── 3. Write Xray VLESS+REALITY config ──────────────────────────────────────
echo "[3/7] Writing Xray config..."
cat > /usr/local/etc/xray/config.json << XRAYEOF
{
  "log": {
    "loglevel": "warning",
    "access": "/var/log/xray/access.log",
    "error":  "/var/log/xray/error.log"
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
      "tag": "vless-reality-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${UUID}",
            "flow": "xtls-rprx-vision",
            "level": 0,
            "email": "slt-zoom@ceylonproxy"
          }
        ],
        "decryption": "none",
        "fallbacks": []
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
        },
        "tcpSettings": {
          "acceptProxyProtocol": false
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

echo "  Config written to /usr/local/etc/xray/config.json"

# ─── 4. Validate config ────────────────────────────────────────────────────────
echo "[4/7] Validating Xray config..."
if /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json 2>&1; then
  echo "  ✓ Config is valid"
else
  echo "  ✗ Config validation failed! Check above errors."
  exit 1
fi

# ─── 5. Install as systemd service ────────────────────────────────────────────
echo "[5/7] Installing systemd service..."
cat > /etc/systemd/system/xray.service << 'EOF'
[Unit]
Description=Xray Service (CeylonProxy VPS2)
Documentation=https://github.com/xtls
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable xray
systemctl restart xray
sleep 2

if systemctl is-active --quiet xray; then
  echo "  ✓ Xray is running"
else
  echo "  ✗ Xray failed to start. Check: journalctl -u xray -n 30"
  exit 1
fi

# ─── 6. Configure firewall (UFW) ──────────────────────────────────────────────
echo "[6/7] Configuring firewall..."
ufw --force reset >/dev/null 2>&1 || true
ufw default deny incoming >/dev/null 2>&1
ufw default allow outgoing >/dev/null 2>&1
ufw allow 22/tcp   comment "SSH"     >/dev/null 2>&1
ufw allow 443/tcp  comment "VLESS-REALITY" >/dev/null 2>&1
ufw --force enable >/dev/null 2>&1
echo "  ✓ Firewall configured (22/tcp + 443/tcp open)"

# ─── 7. Print results ─────────────────────────────────────────────────────────
VLESS_LINK="vless://${UUID}@${SERVER_IP}:443?type=tcp&security=reality&sni=zoom.us&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&fp=chrome&spx=%2F&flow=xtls-rprx-vision#SLT-Zoom-VPS2"

echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║                    ✓  SETUP COMPLETE                            ║"
echo "╠══════════════════════════════════════════════════════════════════╣"
echo "║  Protocol    : VLESS + REALITY + XTLS-Vision                   ║"
echo "║  Server      : ${SERVER_IP}                              ║"
echo "║  Port        : 443                                              ║"
echo "║  UUID        : ${UUID}     ║"
echo "║  SNI / dest  : zoom.us                                          ║"
echo "║  PublicKey   : ${PUBLIC_KEY}  ║"
echo "║  ShortID     : ${SHORT_ID}                          ║"
echo "║  Flow        : xtls-rprx-vision                                 ║"
echo "║  Fingerprint : chrome                                           ║"
echo "╠══════════════════════════════════════════════════════════════════╣"
echo "║  Share Link (import into Hiddify / v2rayNG / NekoBox):          ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""
echo "$VLESS_LINK"
echo ""
echo "══════════════════════════════════════════════════════════════════"
echo " QR code: run 'qrencode -t ANSIUTF8 \"$VLESS_LINK\"' or import link"
echo "══════════════════════════════════════════════════════════════════"

