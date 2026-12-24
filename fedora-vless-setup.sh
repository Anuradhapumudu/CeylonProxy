#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# CeylonProxy — Fedora Full System-Wide VLESS TUN Client Setup
# Server : 139.180.189.16:8443 (VLESS + TCP + TLS, SNI: zoom.us)
# Target : Fedora Linux (x86_64) with SELinux, firewalld, systemd-resolved
# ═══════════════════════════════════════════════════════════════════════════════
set -euo pipefail

VPS_IP="139.180.189.16"
VPS_PORT="8443"
UUID="d902a36a-23cc-42fd-a68f-34a446f16fec"
CERT_SHA256="4f7c380535720a0e8cc499250e31a50893b21d0f0c8c288260418d97f803818c"
XRAY_VER="26.7.28"
TARGET_USER="${1:-pumudu}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo bash fedora-vless-setup.sh)"
  exit 1
fi

echo "[1/6] Creating directories..."
mkdir -p /usr/local/bin /usr/local/libexec /usr/local/etc/xray /var/log/xray

echo "[2/6] Installing Xray-core v${XRAY_VER}..."
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  XRAY_ARCH="linux-64"; T2S_ARCH="linux-amd64" ;;
  aarch64) XRAY_ARCH="linux-arm64-v8a"; T2S_ARCH="linux-arm64" ;;
  *)       echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

if [[ ! -x /usr/local/bin/xray ]]; then
  curl -fSL --retry 3 -o /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VER}/Xray-${XRAY_ARCH}.zip"
  unzip -q -o /tmp/xray.zip -d /tmp/xray-bin
  install -m 755 /tmp/xray-bin/xray /usr/local/bin/xray
  install -m 644 /tmp/xray-bin/geoip.dat /usr/local/bin/geoip.dat
  install -m 644 /tmp/xray-bin/geosite.dat /usr/local/bin/geosite.dat
  rm -rf /tmp/xray.zip /tmp/xray-bin
else
  echo "  Xray already installed, skipping download."
fi

echo "[3/6] Installing tun2socks..."
if [[ ! -x /usr/local/bin/tun2socks ]]; then
  T2S_URL=$(curl -fsSL https://api.github.com/repos/xjasonlyu/tun2socks/releases/latest \
    | python3 -c "import sys, json; assets=json.load(sys.stdin)['assets']; print([a['browser_download_url'] for a in assets if '${T2S_ARCH}.zip' in a['name']][0])")
  curl -fSL --retry 3 -o /tmp/tun2socks.zip "$T2S_URL"
  unzip -q -o /tmp/tun2socks.zip -d /tmp/t2s-bin
  install -m 755 "/tmp/t2s-bin/tun2socks-${T2S_ARCH}" /usr/local/bin/tun2socks
  rm -rf /tmp/tun2socks.zip /tmp/t2s-bin
else
  echo "  tun2socks already installed, skipping download."
fi

echo "[4/6] Writing Xray client config (/usr/local/etc/xray/config.json)..."
cat > /usr/local/etc/xray/config.json << EOF
{
  "log": {
    "loglevel": "warning",
    "error": "/var/log/xray/client-error.log"
  },
  "dns": {
    "servers": [
      "https://1.1.1.1/dns-query",
      "https://8.8.8.8/dns-query"
    ],
    "queryStrategy": "UseIPv4",
    "disableCache": false
  },
  "inbounds": [
    {
      "tag": "socks-in",
      "port": 10808,
      "listen": "127.0.0.1",
      "protocol": "socks",
      "settings": { "auth": "noauth", "udp": true },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": false
      }
    },
    {
      "tag": "http-in",
      "port": 10809,
      "listen": "127.0.0.1",
      "protocol": "http"
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "${VPS_IP}",
            "port": ${VPS_PORT},
            "users": [
              {
                "id": "${UUID}",
                "flow": "",
                "encryption": "none"
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "serverName": "zoom.us",
          "allowInsecure": false,
          "pinnedPeerCertSha256": "${CERT_SHA256}",
          "fingerprint": "chrome",
          "alpn": ["h2", "http/1.1"]
        },
        "sockopt": {
          "tcpFastOpen": true,
          "tcpKeepAliveInterval": 30
        }
      },
      "mux": { "enabled": false, "concurrency": -1 }
    },
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": { "domainStrategy": "UseIPv4" }
    },
    {
      "tag": "blocked",
      "protocol": "blackhole"
    },
    {
      "tag": "dns-out",
      "protocol": "dns"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "inboundTag": ["socks-in"],
        "port": 53,
        "outboundTag": "dns-out"
      },
      {
        "type": "field",
        "network": "udp",
        "port": 443,
        "outboundTag": "blocked"
      },
      {
        "type": "field",
        "outboundTag": "direct",
        "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
      },
      {
        "type": "field",
        "outboundTag": "direct",
        "domain": ["localhost", "*.local"]
      }
    ]
  }
}
EOF

/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json

echo "[5/6] Installing TUN helper, systemd services, and vpn-on/off/status commands..."
cat > /usr/local/libexec/ceylonproxy-tun.sh << 'TUNEOF'
#!/usr/bin/env bash
set -euo pipefail

VPS_IP="139.180.189.16"
STATE_FILE="/run/ceylonproxy-tun.state"

cleanup() {
  ip route del 0.0.0.0/1 dev tun0 2>/dev/null || true
  ip route del 128.0.0.0/1 dev tun0 2>/dev/null || true
  if [[ -f "$STATE_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$STATE_FILE" || true
    if [[ -n "${ORIG_GW:-}" && -n "${ORIG_DEV:-}" ]]; then
      ip route del "${VPS_IP}/32" via "$ORIG_GW" dev "$ORIG_DEV" 2>/dev/null || true
    elif [[ -n "${ORIG_DEV:-}" ]]; then
      ip route del "${VPS_IP}/32" dev "$ORIG_DEV" 2>/dev/null || true
    fi
    if [[ -n "${ORIG_DEV:-}" ]]; then
      resolvectl default-route "$ORIG_DEV" true >/dev/null 2>&1 || true
    fi
    rm -f "$STATE_FILE"
  else
    ip route del "${VPS_IP}/32" 2>/dev/null || true
  fi
  firewall-cmd --zone=trusted --remove-interface=tun0 >/dev/null 2>&1 || true
  ip link del tun0 2>/dev/null || true
  resolvectl flush-caches >/dev/null 2>&1 || true
}

case "${1:-}" in
  start)
    # Wait for xray SOCKS5 port 10808
    for _ in $(seq 1 20); do
      if ss -tln | grep -q '127.0.0.1:10808'; then
        break
      fi
      sleep 0.25
    done

    ORIG_ROUTE=$(ip -4 route show default | grep -v "dev tun0" | head -n1 || true)
    if [[ -z "$ORIG_ROUTE" ]]; then
      echo "No active default IPv4 route found." >&2
      exit 1
    fi

    ORIG_GW=$(echo "$ORIG_ROUTE" | awk '{for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}')
    ORIG_DEV=$(echo "$ORIG_ROUTE" | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')

    cat > "$STATE_FILE" << STATE
ORIG_GW="${ORIG_GW}"
ORIG_DEV="${ORIG_DEV}"
STATE

    ip link del tun0 2>/dev/null || true
    ip tuntap add mode tun dev tun0
    ip addr add 198.18.0.1/15 dev tun0
    ip link set dev tun0 mtu 1500 up

    # Direct host route to VPS so Xray traffic never loops into tun0
    if [[ -n "$ORIG_GW" ]]; then
      ip route replace "${VPS_IP}/32" via "$ORIG_GW" dev "$ORIG_DEV"
    else
      ip route replace "${VPS_IP}/32" dev "$ORIG_DEV"
    fi

    # Allow tun0 in firewalld & loose reverse-path filtering
    firewall-cmd --zone=trusted --add-interface=tun0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.tun0.rp_filter=2 >/dev/null 2>&1 || true

    # Route all non-local IPv4 traffic through tun0 (keeps LAN /24 & VPS /32 intact)
    ip route replace 0.0.0.0/1 dev tun0 metric 10
    ip route replace 128.0.0.0/1 dev tun0 metric 10

    # Route DNS exclusively via tun0 (intercepted by Xray cached DoH dns-out)
    resolvectl default-route "$ORIG_DEV" false >/dev/null 2>&1 || true
    resolvectl dns tun0 1.1.1.1 8.8.8.8 >/dev/null 2>&1 || true
    resolvectl domain tun0 "~." >/dev/null 2>&1 || true
    resolvectl flush-caches >/dev/null 2>&1 || true

    exec /usr/local/bin/tun2socks --device tun0 --mtu 1500 --proxy socks5://127.0.0.1:10808 --loglevel warn --tcp-sndbuf 4m --tcp-rcvbuf 4m --udp-timeout 30s
    ;;
  stop)
    cleanup
    ;;
  *)
    echo "Usage: $0 {start|stop}"
    exit 1
    ;;
esac
TUNEOF
chmod 755 /usr/local/libexec/ceylonproxy-tun.sh

cat > /etc/systemd/system/xray-client.service << 'EOF'
[Unit]
Description=CeylonProxy Xray VLESS Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/ceylonproxy-tun.service << 'EOF'
[Unit]
Description=CeylonProxy Full-System TUN VPN (tun2socks)
After=network-online.target xray-client.service
Requires=xray-client.service

[Service]
Type=simple
ExecStart=/usr/local/libexec/ceylonproxy-tun.sh start
ExecStopPost=/usr/local/libexec/ceylonproxy-tun.sh stop
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/vpn-on << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then
  exec sudo /usr/local/bin/vpn-on "$@"
fi
systemctl start xray-client.service
systemctl start ceylonproxy-tun.service
sleep 2
echo "CeylonProxy TUN VPN: ON"
PUB_IP=$(curl -s --max-time 6 https://api.ipify.org || echo "checking...")
echo "Public IP: ${PUB_IP}"
EOF

cat > /usr/local/bin/vpn-off << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then
  exec sudo /usr/local/bin/vpn-off "$@"
fi
systemctl stop ceylonproxy-tun.service 2>/dev/null || true
systemctl stop xray-client.service 2>/dev/null || true
echo "CeylonProxy TUN VPN: OFF"
EOF

cat > /usr/local/bin/vpn-status << 'EOF'
#!/usr/bin/env bash
XRAY_STATE=$(systemctl is-active xray-client.service 2>/dev/null || true)
TUN_STATE=$(systemctl is-active ceylonproxy-tun.service 2>/dev/null || true)
echo "xray-client     : ${XRAY_STATE}"
echo "ceylonproxy-tun : ${TUN_STATE}"
if ip link show tun0 >/dev/null 2>&1; then
  echo "tun0 interface  : UP"
else
  echo "tun0 interface  : DOWN"
fi
PUB_IP=$(curl -s --max-time 6 https://api.ipify.org || echo "unreachable")
echo "Public IP       : ${PUB_IP}"
EOF

chmod 755 /usr/local/bin/vpn-on /usr/local/bin/vpn-off /usr/local/bin/vpn-status

# Auto-refresh TUN routes when Wi-Fi/Ethernet reconnects or wakes from sleep
mkdir -p /etc/NetworkManager/dispatcher.d
cat > /etc/NetworkManager/dispatcher.d/99-ceylonproxy-tun << 'NMEOF'
#!/usr/bin/env bash
IFACE="${1:-}"
ACTION="${2:-}"
if [[ "$IFACE" != "tun0" && ( "$ACTION" == "up" || "$ACTION" == "dhcp4-change" ) ]]; then
  if systemctl is-active --quiet ceylonproxy-tun.service; then
    systemctl restart ceylonproxy-tun.service &
  fi
fi
NMEOF
chmod 755 /etc/NetworkManager/dispatcher.d/99-ceylonproxy-tun

# Allow target user to toggle vpn-on/vpn-off without typing sudo password
cat > /etc/sudoers.d/ceylonproxy-vpn << EOF
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/vpn-on, /usr/local/bin/vpn-off
EOF
chmod 440 /etc/sudoers.d/ceylonproxy-vpn
visudo -cf /etc/sudoers.d/ceylonproxy-vpn

echo "[6/6] Fixing SELinux contexts & reloading systemd..."
restorecon -Rv /usr/local/bin/xray /usr/local/bin/tun2socks /usr/local/libexec/ceylonproxy-tun.sh /usr/local/bin/vpn-on /usr/local/bin/vpn-off /usr/local/bin/vpn-status /usr/local/etc/xray >/dev/null 2>&1 || true
chcon -t bin_t /usr/local/bin/xray /usr/local/bin/tun2socks /usr/local/libexec/ceylonproxy-tun.sh /usr/local/bin/vpn-on /usr/local/bin/vpn-off /usr/local/bin/vpn-status 2>/dev/null || true
systemctl daemon-reload

echo ""
echo "Setup complete! Binaries:"
/usr/local/bin/xray version | head -1
/usr/local/bin/tun2socks --version
