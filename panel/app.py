#!/usr/bin/env python3
"""
CeylonProxy — Web Management Panel for Xray (VLESS/Trojan/REALITY)
A lightweight 3X-UI alternative with WireGuard VPN integration.
Compatible with Xray-core v26.7.28+ (YY.M.D versioning).
Note: allowInsecure was removed in Xray v26.6.1 — it is NOT used here.
"""

import os
import sys
import json
import uuid
import urllib.parse
import time
import sqlite3
import ssl
import hashlib
import secrets
import subprocess
import logging
import threading
import shutil
from contextlib import closing
from datetime import datetime, timedelta
from functools import wraps

if __package__:
    from . import monitor
else:
    import monitor

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, flash
)

# ─── Configuration ──────────────────────────────────────────────────────────
app = Flask(__name__, static_folder='static', template_folder='templates')
# Secret key is loaded from DB in main() to persist across restarts
app.secret_key = secrets.token_hex(32)

# Enable gzip compression
try:
    from flask_compress import Compress
    Compress(app)
except ImportError:
    pass  # flask-compress not installed, skip

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'panel.db')
XRAY_CONFIG = '/usr/local/etc/xray/config.json'
XRAY_BIN = '/usr/local/bin/xray'
LOG_FILE = '/var/log/ceylonproxy-panel.log'

log_target = LOG_FILE if os.path.exists(LOG_FILE) else os.path.dirname(LOG_FILE)
logging.basicConfig(
    filename=LOG_FILE if os.access(log_target, os.W_OK) else None,
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

# ─── Database ───────────────────────────────────────────────────────────────
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA cache_size=2000")
    return db


def init_db():
    db = get_db()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS inbounds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remark TEXT NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'vless',
            enable INTEGER DEFAULT 1,
            tls_type TEXT DEFAULT 'tls',
            sni TEXT DEFAULT '',
            cert_path TEXT DEFAULT '',
            key_path TEXT DEFAULT '',
            settings_json TEXT DEFAULT '{}',
            stream_json TEXT DEFAULT '{}',
            transport TEXT DEFAULT 'tcp',
            profile TEXT NOT NULL DEFAULT 'standard',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inbound_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            client_id TEXT NOT NULL,
            password TEXT DEFAULT '',
            flow TEXT DEFAULT '',
            enable INTEGER DEFAULT 1,
            total_gb INTEGER DEFAULT 0,
            expiry_time INTEGER DEFAULT 0,
            upload INTEGER DEFAULT 0,
            download INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS clients_inbound_idx ON clients(inbound_id);
        CREATE INDEX IF NOT EXISTS clients_id_idx ON clients(client_id);
    ''')

    columns = {row['name'] for row in db.execute("PRAGMA table_info(inbounds)")}
    if 'transport' not in columns:
        db.execute("ALTER TABLE inbounds ADD COLUMN transport TEXT DEFAULT 'tcp'")
    if 'profile' not in columns:
        db.execute("ALTER TABLE inbounds ADD COLUMN profile TEXT NOT NULL DEFAULT 'standard'")

    # Create default admin if not exists
    admin = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if not admin:
        pw_hash = hash_password('admin')
        db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                   ('admin', pw_hash))
        logger.info("Default admin user created")

    # Default settings
    defaults = {
        'panel_port': '8443',
        'panel_domain': '',
        'panel_cert': '',
        'panel_key': '',
        'xray_dns': '1.1.1.1,8.8.8.8',
        'domain_strategy': 'IPIfNonMatch',
    }
    for k, v in defaults.items():
        existing = db.execute("SELECT key FROM settings WHERE key=?", (k,)).fetchone()
        if not existing:
            db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, v))

    db.commit()
    db.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{h}"


def verify_password(stored, password):
    try:
        salt, h = stored.split(':')
        return hashlib.sha256((salt + password).encode()).hexdigest() == h
    except Exception:
        return False


def get_setting(key, default=''):
    db = get_db()
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    db.close()
    return row['value'] if row else default


def set_setting(key, value):
    db = get_db()
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
    db.commit()
    db.close()


# ─── Auth ───────────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            if request.path.startswith('/api/') or request.is_json:
                return jsonify({'success': False, 'msg': 'Not authenticated'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ─── Xray Config Generation ────────────────────────────────────────────────
def _build_direct_ips():
    """Build list of IPs that must bypass the WG tunnel (prevent routing loops)."""
    ips = ["geoip:private"]
    # Server's own IP
    server_ip = get_server_ip()
    if server_ip and server_ip != '0.0.0.0':
        ips.append(server_ip)
    # WireGuard endpoint IP
    try:
        wg_out = subprocess.run(['wg', 'show', 'wg0', 'endpoints'],
                                capture_output=True, text=True, timeout=3)
        if wg_out.returncode == 0 and wg_out.stdout.strip():
            ep = wg_out.stdout.strip().split('\t')[-1]  # pubkey\tIP:port
            ep_ip = ep.rsplit(':', 1)[0]
            if ep_ip and '.' in ep_ip:
                ips.append(ep_ip)
    except Exception:
        pass
    return ips


def _build_direct_domains(panel_domain):
    """Build list of domains that must bypass the WG tunnel."""
    domains = ["duckdns.org"]
    if panel_domain:
        domains.append(panel_domain)
    return domains


def _load_inbounds(db, *, enabled_only=False, compact=False):
    """Load the tree in two queries under the caller's read transaction."""
    columns = 'id,remark,port,protocol,enable,tls_type,sni,cert_path,key_path,transport,profile' if compact else '*'
    where = ' WHERE enable=1' if enabled_only else ''
    groups = {row['id']: dict(row, clients=[]) for row in db.execute(
        f'SELECT {columns} FROM inbounds{where} ORDER BY id'
    )}
    if not groups:
        return []
    columns = ('id,inbound_id,email,enable,total_gb,expiry_time,upload,download,created_at'
               if compact else '*')
    for row in db.execute(f'SELECT {columns} FROM clients{where} ORDER BY id'):
        group = groups.get(row['inbound_id'])
        if group is not None:
            group['clients'].append(dict(row))
    for group in groups.values():
        group['client_count'] = len(group['clients'])
    return list(groups.values())


VISION = 'xtls-rprx-vision'


def _vless_flow(inbound, client):
    # A flow must agree across Xray, QR links, subscriptions and client JSON.
    if inbound.get('profile') == 'throughput':
        return VISION
    if inbound.get('tls_type') == 'reality':
        return client.get('flow') or VISION
    return client.get('flow') or ''


def _bbr_allowed():
    """Only request a per-listener algorithm already permitted by the Linux host."""
    try:
        with open('/proc/sys/net/ipv4/tcp_allowed_congestion_control') as f:
            return 'bbr' in f.read().split()
    except OSError:
        return False


def _profile_error(data, profile, tls_type='tls'):
    if profile == 'standard':
        return None
    if profile != 'throughput':
        return 'Unknown connection profile'
    if (data.get('protocol', 'vless') not in ('vless', 'trojan')
            or data.get('transport', 'tcp') != 'tcp' or tls_type != 'tls'):
        return 'Throughput requires VLESS or Trojan over TCP with TLS.'
    cert = data.get('cert_path') or get_setting('panel_cert')
    key = data.get('key_path') or get_setting('panel_key')
    if not cert or not key:
        return 'Configure a TLS certificate and key first or choose Standard.'
    name = data.get('sni') or get_setting('panel_domain')
    if (not isinstance(name, str) or not name or any(c.isspace() or c in '/?#@&' for c in name)):
        return 'Enter the server name covered by your certificate.'
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key, password='')
    except (OSError, ValueError, TypeError):
        return 'Cannot load the TLS certificate and key. Check the files and key pair.'
    return None


def _tune_tcp(inbound_cfg, bbr):
    stream = inbound_cfg['streamSettings']
    if stream['network'] != 'tcp' or stream['security'] != 'tls':
        raise ValueError('The throughput profile requires TCP with TLS.')
    # Keep protocol sniffing for the routing rules, but preserve client-resolved IPs.
    inbound_cfg['sniffing']['routeOnly'] = True
    stream['tlsSettings']['enableSessionResumption'] = True
    # Use ordinary TCP and host timeout defaults instead of forcing MPTCP or a
    # 10-second TCP user timeout on connections that may change mobile networks.
    stream['sockopt'] = {'tcpFastOpen': True}
    if bbr:
        stream['sockopt']['tcpcongestion'] = 'bbr'


def generate_xray_config():
    """Read one consistent snapshot before doing network or service checks."""
    with closing(get_db()) as db:
        db.execute('BEGIN')
        inbounds = _load_inbounds(db, enabled_only=True)
        settings = dict(db.execute('SELECT key, value FROM settings'))
    dns_servers = settings.get('xray_dns', '1.1.1.1,8.8.8.8').split(',')

    config = {
        "log": {
            "loglevel": "warning",
            "access": "/var/log/xray/access.log",
            "error": "/var/log/xray/error.log"
        },
        "dns": {
            "servers": [
                {"address": "https+local://1.1.1.1/dns-query"},
                {"address": "https+local://8.8.8.8/dns-query"},
            ] if dns_servers == ['1.1.1.1', '8.8.8.8'] else [s.strip() for s in dns_servers],
            "queryStrategy": "UseIPv4",
            "tag": "dns-out"
        },
        "routing": {
            "domainStrategy": settings.get('domain_strategy', 'IPIfNonMatch'),
            "rules": [
                # Block bittorrent
                {"type": "field", "outboundTag": "blocked", "protocol": ["bittorrent"]},
                # Block private-range egress (3x-ui v3.6.0 security hardening)
                {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]},
                # Prevent routing loops — server's own IP must go direct
                {"type": "field", "outboundTag": "direct", "ip": _build_direct_ips()},
                # Prevent routing loops — server's own domain must go direct
                {"type": "field", "outboundTag": "direct", "domain": _build_direct_domains(settings.get("panel_domain"))},
            ]
        },
        "inbounds": [],
        "outbounds": []
    }

    # Build outbound — bind to WG interface if active (safe: WG doesn't change default route)
    wg_ip = None
    try:
        wg_check = subprocess.run(['ip', 'addr', 'show', 'wg0'], capture_output=True, text=True, timeout=3)
        if wg_check.returncode == 0:
            for line in wg_check.stdout.split('\n'):
                if 'inet ' in line:
                    wg_ip = line.strip().split()[1].split('/')[0]
                    break
    except Exception:
        pass

    direct_outbound = {
        "protocol": "freedom",
        "tag": "direct",
        "settings": {"domainStrategy": "UseIPv4"},
        "sendThrough": "0.0.0.0"
    }
    if wg_ip:
        # Only route through WG if peer has a recent handshake (tunnel is alive)
        try:
            hs_out = subprocess.run(['wg', 'show', 'wg0', 'latest-handshakes'],
                                    capture_output=True, text=True, timeout=3)
            hs_time = int(hs_out.stdout.strip().split('\t')[-1]) if hs_out.stdout.strip() else 0
            wg_alive = hs_time > 0 and (int(time.time()) - hs_time) < 180  # 3 minute threshold
        except Exception:
            wg_alive = False
        if wg_alive:
            direct_outbound["streamSettings"] = {"sockopt": {"mark": 2}}

    config["outbounds"] = [
        direct_outbound,
        {"protocol": "blackhole", "tag": "blocked"}
    ]

    bbr = any(ib['profile'] == 'throughput' for ib in inbounds) and _bbr_allowed()
    for ib in inbounds:
        clients_rows = ib['clients']

        if ib['protocol'] == 'vless':
            clients = []
            for c in clients_rows:
                client = {"id": c['client_id'], "email": c['email']}
                flow = _vless_flow(ib, c)
                if flow:
                    client["flow"] = flow
                clients.append(client)

            transport = dict(ib).get('transport', 'tcp')
            tls_type = ib['tls_type'] or 'none'

            # ── REALITY inbound (Xray v26.x compatible) ──────────────
            if tls_type == 'reality':
                settings_extra = json.loads(ib['settings_json'] or '{}')
                reality_dest  = settings_extra.get('reality_dest', 'zoom.us:443')
                private_key   = settings_extra.get('reality_private_key', '')
                short_ids     = settings_extra.get('reality_short_ids', [''])
                server_names  = settings_extra.get('reality_server_names',
                                                   [reality_dest.split(':')[0]])
                inbound_cfg = {
                    "port": ib['port'],
                    "protocol": "vless",
                    "tag": f"inbound-{ib['id']}",
                    "settings": {
                        "clients": clients,
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "show": False,
                            "dest": reality_dest,
                            "xver": 0,
                            "serverNames": server_names,
                            "privateKey": private_key,
                            "minClientVer": "",
                            "maxClientVer": "",
                            "maxTimeDiff": 0,
                            "shortIds": short_ids
                        },
                        "sockopt": {
                            "tcpFastOpen": True,
                            "tcpKeepAliveInterval": 30,
                            "tcpKeepAliveIdle": 60,
                            "tcpMptcp": True
                        }
                    },
                    "sniffing": {
                        "enabled": True,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": True
                    }
                }

            # ── Standard VLESS+TLS / VLESS+none inbound ──────────────
            else:
                inbound_cfg = {
                    "port": ib['port'],
                    "protocol": "vless",
                    "tag": f"inbound-{ib['id']}",
                    "settings": {
                        "clients": clients,
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": transport,
                        "security": tls_type,
                        "sockopt": {
                            "tcpFastOpen": True,
                            "tproxy": "off",
                            "tcpKeepAliveInterval": 30,
                            "tcpKeepAliveIdle": 60,
                            "tcpUserTimeout": 10000,
                            "tcpMptcp": True
                        }
                    },
                    "sniffing": {
                        "enabled": True,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": True
                    }
                }

                # TLS settings — no allowInsecure (removed in Xray v26.6.1)
                cert = ib['cert_path'] or settings.get('panel_cert')
                key = ib['key_path'] or settings.get('panel_key')

                if tls_type == 'tls' and cert and key:
                    inbound_cfg["streamSettings"]["tlsSettings"] = {
                        "serverName": ib['sni'] or "",
                        "minVersion": "1.2",
                        "maxVersion": "1.3",
                        "rejectUnknownSni": False,
                        "certificates": [{
                            "certificateFile": cert,
                            "keyFile": key
                        }],
                        "alpn": ["h2", "http/1.1"],
                    }
                else:
                    inbound_cfg["streamSettings"]["security"] = "none"

                if transport == 'ws':
                    inbound_cfg["streamSettings"]["wsSettings"] = {
                        "path": "/xray",
                        "headers": {
                            "Host": ib['sni'] or "teams.microsoft.com"
                        }
                    }
                elif transport == 'tcp':
                    inbound_cfg["streamSettings"]["tcpSettings"] = {
                        "acceptProxyProtocol": False,
                        "header": {"type": "none"}
                    }
                elif transport == 'xhttp':
                    # XHTTP transport ("Beyond REALITY") — Xray v26.x
                    inbound_cfg["streamSettings"]["xhttpSettings"] = {
                        "path": "/xray",
                        "host": ib['sni'] or "",
                        "maxConnections": 3  # Reduced in v26.7.28 for anti-detection
                    }

        elif ib['protocol'] == 'trojan':
            clients = []
            for c in clients_rows:
                clients.append({
                    "password": c['password'] or c['client_id'],
                    "email": c['email']
                })

            transport = dict(ib).get('transport', 'tcp')
            inbound_cfg = {
                "port": ib['port'],
                "protocol": "trojan",
                "tag": f"inbound-{ib['id']}",
                "settings": {"clients": clients},
                "streamSettings": {
                    "network": transport,
                    "security": "tls",
                    "sockopt": {"tcpFastOpen": True, "tproxy": "off"}
                },
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"]
                }
            }

            cert = ib['cert_path'] or settings.get('panel_cert')
            key = ib['key_path'] or settings.get('panel_key')

            if cert and key:
                inbound_cfg["streamSettings"]["tlsSettings"] = {
                    "serverName": ib['sni'] or "",
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "rejectUnknownSni": False,
                    "certificates": [{
                        "certificateFile": cert,
                        "keyFile": key
                    }],
                    "alpn": ["h2", "http/1.1"],
                }
            else:
                inbound_cfg["streamSettings"]["security"] = "none"

            if transport == 'ws':
                inbound_cfg["streamSettings"]["wsSettings"] = {
                    "path": "/xray",
                    "headers": {
                        "Host": ib['sni'] or "teams.microsoft.com"
                    }
                }
            elif transport == 'tcp':
                inbound_cfg["streamSettings"]["tcpSettings"] = {
                    "acceptProxyProtocol": False,
                    "header": {"type": "none"}
                }
        else:
            continue

        if ib['profile'] == 'throughput':
            _tune_tcp(inbound_cfg, bbr)
        config["inbounds"].append(inbound_cfg)

    return config


_apply_lock = threading.Lock()
_synced_ports = set()


def apply_xray_config():
    with _apply_lock:
        return _apply_xray_config()


def _apply_xray_config():
    """Validate before modifying the firewall or replacing the running configuration."""
    import tempfile
    try:
        config = generate_xray_config()
        config_json = json.dumps(config, indent=2)

        # Validate config before writing (3x-ui pattern: reject before crash)
        if os.path.exists(XRAY_BIN):
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tf:
                tf.write(config_json)
                tmp_path = tf.name
            try:
                result = subprocess.run(
                    [XRAY_BIN, 'run', '-test', '-config', tmp_path],
                    capture_output=True, text=True, timeout=10
                )
                if result.returncode != 0:
                    err_msg = result.stderr.strip() or result.stdout.strip()
                    logger.error(f"Xray config validation failed: {err_msg}")
                    return False, f"Config validation failed: {err_msg}"
            finally:
                os.unlink(tmp_path)

        # Skip repeated ufw work on client-only changes. Recheck after a panel restart.
        if shutil.which('ufw'):
            ports = {ib['port'] for ib in config['inbounds']}
            _synced_ports.intersection_update(ports)
            for port in sorted(ports - _synced_ports):
                result = subprocess.run(['ufw', 'allow', f'{port}/tcp'],
                                        capture_output=True, timeout=10)
                if result.returncode == 0:
                    _synced_ports.add(port)
                else:
                    logger.warning("UFW could not allow port %s", port)

        directory = os.path.dirname(XRAY_CONFIG)
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', dir=directory, delete=False) as tf:
            tmp_path = tf.name
            try:
                tf.write(config_json)
                tf.flush()
                if os.path.exists(XRAY_CONFIG):
                    existing = os.stat(XRAY_CONFIG)
                    os.fchown(tf.fileno(), existing.st_uid, existing.st_gid)
                    os.fchmod(tf.fileno(), existing.st_mode & 0o777)
                os.replace(tmp_path, XRAY_CONFIG)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
        subprocess.run(['systemctl', 'restart', 'xray'], check=True, timeout=10)
        invalidate_stats()
        logger.info("Xray config validated, applied, and restarted")
        return True, "Xray restarted successfully"
    except Exception as e:
        logger.error(f"Failed to apply Xray config: {e}")
        return False, str(e)


def generate_share_link(inbound, client):
    """Generate VLESS or Trojan share link.

    NOTE: allowInsecure was permanently removed in Xray v26.6.1.
    Links no longer include it. Use a real TLS certificate instead.
    """
    inbound = dict(inbound)
    client = dict(client)
    server_ip = get_setting('panel_domain') or get_server_ip()
    port = inbound['port']
    sni = inbound['sni'] or server_ip
    tls_type = inbound.get('tls_type', 'none')
    transport = inbound.get('transport', 'tcp')

    # ── REALITY share link ────────────────────────────────────────
    if tls_type == 'reality':
        settings_extra = json.loads(inbound.get('settings_json') or '{}')
        public_key  = settings_extra.get('reality_public_key', '')
        short_id    = settings_extra.get('reality_short_ids', [''])[0]
        server_name = (settings_extra.get('reality_server_names') or [sni])[0]
        flow_part = f"&flow={_vless_flow(inbound, client)}"
        link = (
            f"vless://{client['client_id']}@{server_ip}:{port}"
            f"?type=tcp&security=reality"
            f"&sni={urllib.parse.quote(server_name, safe='')}"
            f"&pbk={urllib.parse.quote(public_key)}"
            f"&sid={short_id}"
            f"&fp=chrome"
            f"&spx=%2F"
            f"{flow_part}"
            f"#{urllib.parse.quote(client['email'])}"
        )
        return link

    # ── Transport type string ─────────────────────────────────────
    if transport == 'ws':
        type_str = f"&type=ws&path=%2Fxray&host={urllib.parse.quote(sni)}"
    elif transport == 'xhttp':
        type_str = f"&type=xhttp&path=%2Fxray&host={urllib.parse.quote(sni)}"
    else:
        type_str = "&type=tcp&headerType=none"

    # ── TLS security string (NO allowInsecure — removed in Xray v26.6.1) ──
    cert = inbound.get('cert_path') or get_setting('panel_cert')
    key  = inbound.get('key_path')  or get_setting('panel_key')
    has_tls = tls_type == 'tls' and cert and key

    if inbound.get('profile') == 'throughput' and not (has_tls and transport == 'tcp'):
        raise ValueError('The throughput profile requires TCP with TLS.')
    if has_tls:
        # With a real cert, no allowInsecure needed — client verifies it automatically
        security_str = f"&security=tls&sni={urllib.parse.quote(sni, safe='')}&alpn=h2%2Chttp%2F1.1&fp=chrome"
    else:
        security_str = "&security=none"

    if inbound['protocol'] == 'vless':
        flow = _vless_flow(inbound, client)
        flow_part = f"&flow={flow}" if flow else ''
        link = (
            f"vless://{client['client_id']}@{server_ip}:{port}"
            f"?"
            f"{type_str.lstrip('&')}"
            f"{security_str}"
            f"{flow_part}"
            f"#{urllib.parse.quote(client['email'])}"
        )
    elif inbound['protocol'] == 'trojan':
        password = urllib.parse.quote(client.get('password') or client['client_id'], safe='')
        link = (
            f"trojan://{password}@{server_ip}:{port}"
            f"?"
            f"{type_str.lstrip('&')}"
            f"{security_str}"
            f"#{urllib.parse.quote(client['email'])}"
        )
    else:
        link = ""
    return link


_CACHED_SERVER_IP = None

def get_server_ip():
    global _CACHED_SERVER_IP
    if _CACHED_SERVER_IP: return _CACHED_SERVER_IP
    try:
        result = subprocess.run(
            ['hostname', '-I'], capture_output=True, text=True, timeout=2
        )
        ips = result.stdout.strip().split()
        for ip in ips:
            if not ip.startswith('10.') and not ip.startswith('172.') and ':' not in ip:
                _CACHED_SERVER_IP = ip
                return ip
        _CACHED_SERVER_IP = ips[0] if ips else '0.0.0.0'
        return _CACHED_SERVER_IP
    except Exception:
        return '0.0.0.0'


_sampler = monitor.TrafficSampler()
_addresses = monitor.ExitAddresses()
_stats_lock = threading.Lock()
_stats_at = None
_stats = {}


def invalidate_stats():
    global _stats_at
    with _stats_lock:
        _stats_at = None


def get_system_stats():
    """Coalesce concurrent service checks. IP checks run outside the request."""
    global _stats_at, _stats
    with _stats_lock:
        if _stats_at is None or time.monotonic() - _stats_at >= 5:
            _stats = monitor.read_host_stats()
            _stats.update(monitor.service_stats())
            _stats['server_ip'] = get_server_ip()
            _stats_at = time.monotonic()
        stats = _stats.copy()
    stats.update(_sampler.snapshot())
    stats['public_ip'] = _addresses.read()
    if stats['wg_status'] == 'UP':
        stats['tunnel_ip'] = _addresses.read('wg0')
    return stats


def obtain_ssl_cert(domain):
    """Obtain SSL cert via acme.sh."""
    try:
        cert_dir = f"/root/cert/{domain}"
        os.makedirs(cert_dir, exist_ok=True)

        # Stop WireGuard to stop VPN interference with Let's Encrypt API
        subprocess.run(['wg-quick', 'down', 'wg0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        cmd = [
            os.path.expanduser('~/.acme.sh/acme.sh'),
            '--issue', '-d', domain,
            '--standalone', '--httpport', '80',
            '--server', 'letsencrypt',
            '--fullchain-file', f'{cert_dir}/fullchain.pem',
            '--key-file', f'{cert_dir}/privkey.pem',
            '--force'
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

        # Restart WireGuard
        subprocess.run(['wg-quick', 'up', 'wg0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        if result.returncode == 0:
            os.chmod(f'{cert_dir}/fullchain.pem', 0o644)
            os.chmod(f'{cert_dir}/privkey.pem', 0o644)
            return True, cert_dir
        else:
            return False, result.stderr
    except Exception as e:
        return False, str(e)


# ─── Routes ─────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        db.close()
        if user and verify_password(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session.permanent = True
            app.permanent_session_lifetime = timedelta(hours=24)
            logger.info(f"Login: {username}")
            return redirect(url_for('dashboard'))
        flash('Invalid username or password', 'error')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    with closing(get_db()) as db:
        settings = dict(db.execute("SELECT key, value FROM settings WHERE key IN ('panel_domain','panel_cert','panel_key')"))
    return render_template('dashboard.html', panel_domain=settings.get('panel_domain', ''),
                           tls_ready=bool(settings.get('panel_cert') and settings.get('panel_key')))


# ─── API Endpoints ──────────────────────────────────────────────────────────
@app.route('/api/stats')
@login_required
def api_stats():
    return jsonify(get_system_stats())


@app.route('/api/inbounds', methods=['GET'])
@login_required
def api_inbounds_list():
    with closing(get_db()) as db:
        db.execute('BEGIN')
        result = _load_inbounds(db, compact=request.args.get('view') == 'panel')
    return jsonify({'success': True, 'inbounds': result})


def _validate_numbers(data):
    for field, low, high in [('port', 1, 65535), ('total_gb', 0, 2**63 - 1),
                             ('expiry_days', 0, 365000)]:
        if field in data:
            try:
                value = int(str(data[field]))
            except (TypeError, ValueError):
                return f'{field} must be a whole number'
            if not low <= value <= high:
                return f'{field} must be between {low} and {high}'


def _apply_changes():
    success, message = apply_xray_config()
    if not success:
        return jsonify(success=False, saved=True,
                       msg=f'Saved to the panel. Xray reload failed. {message}'), 503


@app.route('/api/inbounds', methods=['POST'])
@login_required
def api_inbound_create():
    data = request.json
    error = _validate_numbers(data)
    if error:
        return jsonify(success=False, msg=error), 400
    profile = data.get('profile', 'standard')
    error = _profile_error(data, profile)
    if error:
        return jsonify(success=False, msg=error), 400
    remark = data.get('remark', 'New Inbound')
    port = int(data.get('port', 443))
    protocol = data.get('protocol', 'vless')
    sni = (data.get('sni') or get_setting('panel_domain')).split('/')[0]
    cert_path = data.get('cert_path', '')
    key_path = data.get('key_path', '')
    transport = data.get('transport', 'tcp')

    db = get_db()
    existing = db.execute("SELECT id FROM inbounds WHERE port=?", (port,)).fetchone()
    if existing:
        db.close()
        return jsonify({'success': False, 'msg': f'Port {port} already in use'})

    db.execute(
        """INSERT INTO inbounds (remark, port, protocol, sni, cert_path, key_path, transport, profile)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (remark, port, protocol, sni, cert_path, key_path, transport, profile)
    )
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True, 'msg': 'Inbound created'})


@app.route('/api/inbounds/<int:inbound_id>', methods=['PUT'])
@login_required
def api_inbound_update(inbound_id):
    data = request.json
    if not all(data.get(key) is not None for key in ('remark', 'port', 'protocol')):
        return jsonify(success=False, msg='Name, port and protocol are required'), 400
    error = _validate_numbers(data)
    if error:
        return jsonify(success=False, msg=error), 400
    db = get_db()
    previous = db.execute('SELECT profile, tls_type FROM inbounds WHERE id=?', (inbound_id,)).fetchone()
    if previous is None:
        db.close()
        return jsonify(success=False, msg='Inbound not found'), 404
    profile = data.get('profile', previous['profile'])
    error = _profile_error(data, profile, previous['tls_type'])
    if error:
        db.close()
        return jsonify(success=False, msg=error), 400
    if db.execute('SELECT 1 FROM inbounds WHERE port=? AND id!=?',
                  (data['port'], inbound_id)).fetchone():
        db.close()
        return jsonify(success=False, msg='Port already in use'), 409
    db.execute(
        """UPDATE inbounds SET remark=?, port=?, protocol=?, sni=?,
           cert_path=?, key_path=?, enable=?, transport=?, profile=?, updated_at=CURRENT_TIMESTAMP
           WHERE id=?""",
        (data.get('remark'), int(data.get('port')), data.get('protocol'),
         data.get('sni', '').split('/')[0], data.get('cert_path', ''), data.get('key_path', ''),
         int(data.get('enable', 1)), data.get('transport', 'tcp'), profile, inbound_id)
    )
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True, 'msg': 'Inbound updated'})


@app.route('/api/inbounds/<int:inbound_id>', methods=['DELETE'])
@login_required
def api_inbound_delete(inbound_id):
    db = get_db()
    db.execute("DELETE FROM clients WHERE inbound_id=?", (inbound_id,))
    db.execute("DELETE FROM inbounds WHERE id=?", (inbound_id,))
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True, 'msg': 'Inbound deleted'})


@app.route('/api/clients', methods=['POST'])
@login_required
def api_client_create():
    data = request.json
    error = _validate_numbers(data)
    if error:
        return jsonify(success=False, msg=error), 400
    try:
        inbound_id = int(str(data.get('inbound_id')))
    except ValueError:
        return jsonify(success=False, msg='Choose an inbound'), 400
    email = data.get('email') or f'user-{secrets.token_hex(4)}'
    client_id = data.get('client_id', str(uuid.uuid4()))
    password = data.get('password', secrets.token_urlsafe(16))
    # Profile defaults are applied at rendering time to all clients on this inbound.
    flow = ''
    total_gb = int(data.get('total_gb', 0))
    expiry_days = int(data.get('expiry_days', 0))
    expiry_time = int((datetime.now() + timedelta(days=expiry_days)).timestamp() * 1000) if expiry_days > 0 else 0

    db = get_db()
    if not db.execute('SELECT 1 FROM inbounds WHERE id=?', (inbound_id,)).fetchone():
        db.close()
        return jsonify(success=False, msg='Inbound no longer exists'), 404
    db.execute(
        """INSERT INTO clients (inbound_id, email, client_id, password, flow,
           total_gb, expiry_time) VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (inbound_id, email, client_id, password, flow, total_gb, expiry_time)
    )
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True, 'msg': 'Client added', 'client_id': client_id})


@app.route('/api/quick-create', methods=['POST'])
@login_required
def api_quick_create():
    """One-step: create inbound + client, return share link."""
    data = request.json
    error = _validate_numbers(data)
    if error:
        return jsonify(success=False, msg=error), 400
    profile = data.get('profile', 'standard')
    error = _profile_error(data, profile)
    if error:
        return jsonify(success=False, msg=error), 400
    remark = data.get('remark', f'VPN-{secrets.token_hex(3)}')
    port = int(data.get('port', 443))
    protocol = data.get('protocol', 'vless')
    # Strip path from SNI just in case user adds one
    sni_input = data.get('sni') or get_setting('panel_domain') or ''
    sni = sni_input.split('/')[0]
    email = data.get('email', f'user-{secrets.token_hex(4)}')
    total_gb = int(data.get('total_gb', 0))
    expiry_days = int(data.get('expiry_days', 0))
    expiry_time = int((datetime.now() + timedelta(days=expiry_days)).timestamp() * 1000) if expiry_days > 0 else 0
    transport = data.get('transport', 'tcp')

    # Auto-fill cert from global settings
    cert_path = data.get('cert_path', '') or get_setting('panel_cert')
    key_path = data.get('key_path', '') or get_setting('panel_key')

    db = get_db()

    # Check if port is already in use
    existing = db.execute("SELECT id FROM inbounds WHERE port=?", (port,)).fetchone()
    if existing:
        db.close()
        return jsonify({'success': False, 'msg': f'Port {port} already in use'})

    # Create inbound
    cursor = db.execute(
        """INSERT INTO inbounds (remark, port, protocol, sni, cert_path, key_path, transport, profile)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (remark, port, protocol, sni, cert_path, key_path, transport, profile)
    )
    inbound_id = cursor.lastrowid

    # Create client
    client_id = str(uuid.uuid4())
    password = secrets.token_urlsafe(16)
    db.execute(
        """INSERT INTO clients (inbound_id, email, client_id, password, flow,
           total_gb, expiry_time) VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (inbound_id, email, client_id, password, '', total_gb, expiry_time)
    )
    db.commit()

    # Get the newly created records for link generation
    inbound = db.execute("SELECT * FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
    client = db.execute("SELECT * FROM clients WHERE inbound_id=? AND client_id=?",
                        (inbound_id, client_id)).fetchone()
    db.close()

    # Apply config and generate link
    failure = _apply_changes()
    if failure is not None:
        return failure
    link = generate_share_link(dict(inbound), dict(client))

    return jsonify({
        'success': True,
        'msg': f'{protocol.upper()} created on port {port}',
        'profile': profile,
        'client_row_id': client['id'],
        'link': link,
        'inbound_id': inbound_id,
        'client_id': client_id
    })


@app.route('/api/clients/<int:client_id>', methods=['DELETE'])
@login_required
def api_client_delete(client_id):
    db = get_db()
    db.execute("DELETE FROM clients WHERE id=?", (client_id,))
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True, 'msg': 'Client deleted'})


@app.route('/api/clients/<int:client_id>/toggle', methods=['POST'])
@login_required
def api_client_toggle(client_id):
    db = get_db()
    db.execute("UPDATE clients SET enable = CASE WHEN enable=1 THEN 0 ELSE 1 END WHERE id=?", (client_id,))
    db.commit()
    db.close()
    failure = _apply_changes()
    if failure is not None:
        return failure
    return jsonify({'success': True})


@app.route('/api/clients/<int:client_id>/link')
@login_required
def api_client_link(client_id):
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    if not client:
        db.close()
        return jsonify({'success': False, 'msg': 'Client not found'})
    inbound = db.execute("SELECT * FROM inbounds WHERE id=?", (client['inbound_id'],)).fetchone()
    db.close()
    if not inbound:
        return jsonify(success=False, msg='Inbound not found'), 404
    try:
        link = generate_share_link(inbound, client)
    except ValueError as error:
        return jsonify(success=False, msg=str(error)), 409
    return jsonify(success=True, link=link, profile=inbound['profile'])


def _throughput_client(inbound, client):
    """Native Xray settings which share URLs cannot reliably express."""
    host = get_setting('panel_domain') or get_server_ip()
    protocol = inbound['protocol']
    settings = {'address': host, 'port': inbound['port']}
    if protocol == 'vless':
        settings.update(id=client['client_id'], encryption='none', flow=_vless_flow(inbound, client))
    else:
        settings['password'] = client['password'] or client['client_id']
    return {
        'inbounds': [{'listen': '127.0.0.1', 'port': 10808, 'protocol': 'socks',
                      'settings': {'udp': True}}],
        'outbounds': [{
            'protocol': protocol, 'settings': settings,
            'streamSettings': {
                'network': 'tcp', 'security': 'tls',
                'tlsSettings': {'serverName': inbound['sni'] or host,
                                'enableSessionResumption': True},
            },
        }],
    }


@app.route('/api/clients/<int:client_id>/xray.json')
@login_required
def api_client_json(client_id):
    with closing(get_db()) as db:
        db.execute('BEGIN')
        client = db.execute('SELECT * FROM clients WHERE id=?', (client_id,)).fetchone()
        if not client:
            return jsonify(success=False, msg='Client not found'), 404
        inbound = db.execute('SELECT * FROM inbounds WHERE id=?', (client['inbound_id'],)).fetchone()
    if not inbound or inbound['profile'] != 'throughput':
        return jsonify(success=False, msg='Select a Throughput inbound first.'), 400
    response = jsonify(_throughput_client(dict(inbound), dict(client)))
    response.headers['Content-Disposition'] = f'attachment; filename="ceylonproxy-{client_id}.json"'
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@app.route('/api/ssl/obtain', methods=['POST'])
@login_required
def api_ssl_obtain():
    data = request.json
    domain = data.get('domain', '')
    if not domain:
        return jsonify({'success': False, 'msg': 'Domain required'})

    success, result = obtain_ssl_cert(domain)
    if success:
        cert_dir = result
        set_setting('panel_domain', domain)
        set_setting('panel_cert', f'{cert_dir}/fullchain.pem')
        set_setting('panel_key', f'{cert_dir}/privkey.pem')
        return jsonify({
            'success': True,
            'msg': f'Certificate obtained for {domain}',
            'cert_path': f'{cert_dir}/fullchain.pem',
            'key_path': f'{cert_dir}/privkey.pem'
        })
    return jsonify({'success': False, 'msg': f'Failed: {result}'})


@app.route('/api/settings', methods=['GET'])
@login_required
def api_settings_get():
    db = get_db()
    rows = db.execute("SELECT key, value FROM settings WHERE key != 'secret_key'").fetchall()
    db.close()
    return jsonify({'success': True, 'settings': {r['key']: r['value'] for r in rows}})


@app.route('/api/settings', methods=['POST'])
@login_required
def api_settings_save():
    data = request.json
    error = _validate_numbers({'port': data.get('panel_port', 8443)})
    if error:
        return jsonify(success=False, msg=error), 400
    if 'secret_key' in data:
        return jsonify(success=False, msg='Reserved setting'), 400
    with closing(get_db()) as db, db:
        db.executemany("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                       [(k, str(v)) for k, v in data.items()])
    return jsonify({'success': True, 'msg': 'Settings saved'})


@app.route('/api/password', methods=['POST'])
@login_required
def api_password_change():
    data = request.json
    new_pw = data.get('password', '')
    if len(new_pw) < 8:
        return jsonify({'success': False, 'msg': 'Password must be at least 8 characters'})
    db = get_db()
    db.execute("UPDATE users SET password_hash=? WHERE id=?",
               (hash_password(new_pw), session['user_id']))
    db.commit()
    db.close()
    return jsonify({'success': True, 'msg': 'Password changed'})


@app.route('/api/xray/restart', methods=['POST'])
@login_required
def api_xray_restart():
    success, msg = apply_xray_config()
    return jsonify({'success': success, 'msg': msg})


@app.route('/api/xray/test', methods=['POST'])
@login_required
def api_xray_test():
    """Validate current Xray config without restarting (like xray run -test)."""
    import tempfile
    try:
        config = generate_xray_config()
        config_json = json.dumps(config, indent=2)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tf:
            tf.write(config_json)
            tmp_path = tf.name
        try:
            result = subprocess.run(
                [XRAY_BIN, 'run', '-test', '-config', tmp_path],
                capture_output=True, text=True, timeout=10
            )
            ok = result.returncode == 0
            msg = 'Config is valid ✓' if ok else (result.stderr.strip() or result.stdout.strip())
            return jsonify({'success': ok, 'msg': msg})
        finally:
            os.unlink(tmp_path)
    except Exception as e:
        return jsonify({'success': False, 'msg': str(e)})


@app.route('/api/xray/generate-reality', methods=['POST'])
@login_required
def api_generate_reality():
    """Generate REALITY x25519 keys and a ready-to-use inbound config snippet.

    Inspired by 3x-ui's key-generation flow. Returns privateKey, publicKey,
    shortId, and a complete inbound JSON you can paste into Xray config.
    """
    try:
        data = request.json or {}
        dest        = data.get('dest', 'zoom.us:443')
        server_name = data.get('serverName', dest.split(':')[0])
        port        = int(data.get('port', 443))
        email       = data.get('email', f'user-{secrets.token_hex(4)}')
        uid         = str(uuid.uuid4())

        # Generate x25519 keypair via xray binary
        keys_result = subprocess.run(
            [XRAY_BIN, 'x25519'], capture_output=True, text=True, timeout=5
        )
        if keys_result.returncode != 0:
            return jsonify({'success': False, 'msg': 'xray x25519 failed'})

        private_key = ''
        public_key  = ''
        for line in keys_result.stdout.splitlines():
            if line.startswith('PrivateKey:'):
                private_key = line.split(':', 1)[1].strip()
            elif line.startswith('PublicKey:') or line.startswith('Password (PublicKey):'):
                public_key = line.split(':', 1)[1].strip()

        if not private_key or not public_key:
            return jsonify({'success': False, 'msg': 'Key parsing failed'})

        short_id = secrets.token_hex(8)

        inbound_cfg = {
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": uid, "flow": "xtls-rprx-vision", "email": email}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "dest": dest,
                    "xver": 0,
                    "serverNames": [server_name],
                    "privateKey": private_key,
                    "minClientVer": "",
                    "maxClientVer": "",
                    "maxTimeDiff": 0,
                    "shortIds": [short_id]
                }
            },
            "sniffing": {
                "enabled": True,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": True
            }
        }

        server_ip = get_setting('panel_domain') or get_server_ip()
        share_link = (
            f"vless://{uid}@{server_ip}:{port}"
            f"?type=tcp&security=reality"
            f"&sni={urllib.parse.quote(server_name, safe='')}"
            f"&pbk={urllib.parse.quote(public_key)}"
            f"&sid={short_id}"
            f"&fp=chrome"
            f"&spx=%2F"
            f"&flow=xtls-rprx-vision"
            f"#{urllib.parse.quote(email)}"
        )

        return jsonify({
            'success': True,
            'uuid': uid,
            'privateKey': private_key,
            'publicKey': public_key,
            'shortId': short_id,
            'dest': dest,
            'serverName': server_name,
            'share_link': share_link,
            'inbound_config': inbound_cfg
        })
    except Exception as e:
        return jsonify({'success': False, 'msg': str(e)})


@app.route('/sub/<client_uuid>')
def subscription_link(client_uuid):
    """Subscription endpoint — returns a share link for the given client UUID.

    Compatible with Hiddify, v2rayNG, and other clients that support
    subscription URLs. Access: http(s)://<panel>:<port>/sub/<uuid>
    Inspired by 3x-ui's subscription server.
    """
    db = get_db()
    client = db.execute(
        "SELECT * FROM clients WHERE client_id=? AND enable=1", (client_uuid,)
    ).fetchone()
    if not client:
        db.close()
        return "# No active client found", 404, {'Content-Type': 'text/plain'}

    inbound = db.execute(
        "SELECT * FROM inbounds WHERE id=? AND enable=1", (client['inbound_id'],)
    ).fetchone()
    db.close()

    if not inbound:
        return "# Inbound disabled", 404, {'Content-Type': 'text/plain'}

    try:
        link = generate_share_link(inbound, client)
    except ValueError:
        return "# Connection configuration unavailable", 409, {'Content-Type': 'text/plain'}
    import base64
    # Return base64-encoded link (standard subscription format)
    encoded = base64.b64encode(f"{link}\n".encode()).decode()
    return encoded, 200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': f'inline; filename="ceylonproxy-{client_uuid[:8]}.txt"',
        'Cache-Control': 'no-cache'
    }


@app.route('/api/clients/<int:client_id>/reset-traffic', methods=['POST'])
@login_required
def api_client_reset_traffic(client_id):
    """Reset per-client traffic counters (inspired by 3x-ui's reset feature)."""
    db = get_db()
    db.execute(
        "UPDATE clients SET upload=0, download=0 WHERE id=?", (client_id,)
    )
    db.commit()
    db.close()
    return jsonify({'success': True, 'msg': 'Traffic counters reset'})


@app.route('/api/vpn/status')
@login_required
def api_vpn_status():
    """Keep the standalone endpoint for existing API consumers."""
    stats = monitor.wireguard()
    if stats['wg_status'] == 'UNKNOWN':
        return jsonify(success=False, msg='WireGuard status unavailable')
    connected = stats['wg_status'] == 'UP'
    server = _addresses.read(wait=True)
    tunnel = _addresses.read('wg0', wait=True) if connected else 'unknown'
    details = {k[3:]: v for k, v in stats.items() if k != 'wg_status'}
    return jsonify(success=True, connected=connected, server_ip=server, tunnel_ip=tunnel,
                   current_ip=tunnel if connected else server, **details)


@app.route('/api/vpn/toggle', methods=['POST'])
@login_required
def api_vpn_toggle():
    """Toggle WireGuard VPN on/off."""
    try:
        # Check current state
        wg = subprocess.run(['wg', 'show', 'wg0'], capture_output=True, text=True, timeout=5)
        is_up = wg.returncode == 0

        if is_up:
            # Turn OFF — brings down WireGuard, server uses direct internet
            result = subprocess.run(
                ['wg-quick', 'down', 'wg0'],
                capture_output=True, text=True, timeout=15
            )
            action = 'disconnected'
            new_state = False
        else:
            # Turn ON — brings up WireGuard, routes through WARP VPN
            result = subprocess.run(
                ['wg-quick', 'up', 'wg0'],
                capture_output=True, text=True, timeout=15
            )
            action = 'connected'
            new_state = True

        # Invalidate IP cache so dashboard refreshes
        _addresses.clear()
        invalidate_stats()

        if result.returncode == 0:
            # Re-apply Xray config so outbound routing updates (sendThrough)
            import time
            time.sleep(1)  # Wait for WG interface to stabilize
            success, message = apply_xray_config()
            if not success:
                return jsonify(success=False, connected=new_state,
                               msg=f'WireGuard {action}, but Xray could not reload. {message}')
            return jsonify({
                'success': True,
                'connected': new_state,
                'msg': f'WireGuard VPN {action} — Xray routing updated'
            })
        else:
            return jsonify({
                'success': False,
                'msg': f'Failed: {result.stderr}'
            })
    except Exception as e:
        return jsonify({'success': False, 'msg': str(e)})


def _tail(stream, count, limit=1024 * 1024):
    """Decode once so block boundaries cannot split lines or UTF-8 sequences."""
    pos = stream.seek(0, os.SEEK_END)
    chunks = []
    breaks = 0
    while pos and breaks <= count and limit:
        size = min(8192, pos, limit)
        pos -= size
        limit -= size
        stream.seek(pos)
        chunk = stream.read(size)
        chunks.append(chunk)
        breaks += chunk.count(b'\n')
    data = b''.join(reversed(chunks)).decode('utf-8', errors='replace')
    return '\n'.join(data.splitlines()[-count:])


@app.route('/api/xray/logs')
@login_required
def api_xray_logs():
    """Get last N lines of Xray logs — uses Python file seek instead of subprocess."""
    num_lines = min(500, max(1, request.args.get('lines', 100, type=int)))
    log_type = request.args.get('type', 'access')
    if log_type not in ('access', 'error'):
        return jsonify(success=False, msg='Unknown log type'), 400
    log_path = f'/var/log/xray/{log_type}.log'
    try:
        if os.path.exists(log_path):
            with open(log_path, 'rb') as f:
                log_text = _tail(f, num_lines)
            return jsonify({
                'success': True,
                'logs': log_text,
                'log_type': log_type,
                'path': log_path
            })
        else:
            return jsonify({'success': True, 'logs': f'Log file not found: {log_path}', 'log_type': log_type})
    except Exception as e:
        return jsonify({'success': False, 'msg': str(e)})


@app.route('/api/ping')
@login_required
def api_ping():
    """Simple ping endpoint for client-side latency measurement."""
    return jsonify({'pong': True, 'ts': time.time()})


@app.route('/api/server/restart', methods=['POST'])
@login_required
def api_server_restart():
    """Restart the server (graceful reboot)."""
    try:
        # Schedule reboot in 3 seconds so we can send the response first
        subprocess.Popen(['shutdown', '-r', '+0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return jsonify({'success': True, 'msg': 'Server is rebooting... Please wait 30-60 seconds and refresh.'})
    except Exception as e:
        return jsonify({'success': False, 'msg': str(e)})


@app.route('/api/server/services')
@login_required
def api_server_services():
    """Get status of all key services."""
    services = ['ceylonproxy-panel', 'xray', 'wg-quick@wg0']
    result = dict.fromkeys(services, 'unknown')
    try:
        r = subprocess.run(['systemctl', 'is-active', *services],
                           capture_output=True, text=True, timeout=3)
        states = r.stdout.splitlines()
        if len(states) == len(services):
            result.update(zip(services, states))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return jsonify({'success': True, 'services': result})


@app.route('/api/system/info')
@login_required
def api_system_info():
    """Get detailed system information."""
    info = {}
    try:
        # OS info
        result = subprocess.run(['lsb_release', '-ds'], capture_output=True, text=True, timeout=2)
        info['os'] = result.stdout.strip() if result.returncode == 0 else 'Linux'

        # Kernel
        result = subprocess.run(['uname', '-r'], capture_output=True, text=True, timeout=2)
        info['kernel'] = result.stdout.strip()

        # Hostname
        result = subprocess.run(['hostname'], capture_output=True, text=True, timeout=2)
        info['hostname'] = result.stdout.strip()

        # Disk usage
        result = subprocess.run(['df', '-h', '/'], capture_output=True, text=True, timeout=2)
        lines = result.stdout.strip().split('\n')
        if len(lines) > 1:
            parts = lines[1].split()
            info['disk_total'] = parts[1]
            info['disk_used'] = parts[2]
            info['disk_free'] = parts[3]
            info['disk_pct'] = parts[4]

        # Xray version
        result = subprocess.run([XRAY_BIN, 'version'], capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            info['xray_version'] = result.stdout.split('\n')[0]

    except Exception as e:
        info['error'] = str(e)
    return jsonify({'success': True, 'info': info})


# ─── Speedtest ──────────────────────────────────────────────────────────────
_speedtest_lock = threading.Lock()
_speedtest_result = None
_speedtest_running = False


def _ping_ms():
    try:
        ping = subprocess.run(['ping', '-c', '5', '-i', '0.3', '-W', '2', '1.1.1.1'],
                              capture_output=True, text=True, timeout=8)
        for line in ping.stdout.splitlines():
            if 'avg' in line and '=' in line:
                return float(line.split('=')[1].split('/')[1])
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        pass
    return -1


def _transfer(upload=False):
    """Reject HTTP errors and incomplete transfers instead of reporting a false zero."""
    kind = 'upload' if upload else 'download'
    size = 2_000_000 if upload else 25_000_000
    limit = 10 if upload else 15
    args = ['curl', '-fsS', '-o', '/dev/null', '--max-time', str(limit), '-w',
            f'%{{speed_{kind}}}|%{{time_total}}|%{{size_{kind}}}|%{{http_code}}']
    if upload:
        args.extend(['--data-binary', '@-', 'https://speed.cloudflare.com/__up'])
    else:
        args.append(f'https://speed.cloudflare.com/__down?bytes={size}')
    transfer = subprocess.run(args, input=bytes(size) if upload else None,
                              capture_output=True, timeout=limit + 5)
    if transfer.returncode:
        raise ValueError(f'{kind.title()} failed (curl {transfer.returncode}).')
    speed, elapsed, count, status = transfer.stdout.decode().strip().split('|')
    if not status.startswith('2') or int(float(count)) != size:
        raise ValueError(f'Incomplete {kind}. Try again.')
    return round(float(speed) * 8 / 1_000_000, 2), float(elapsed), size


def _run_speedtest():
    global _speedtest_result, _speedtest_running
    result = {'status': 'running', 'started_at': datetime.now().isoformat()}
    try:
        result['ping_ms'] = _ping_ms()
        result['download_mbps'], result['download_time'], result['download_bytes'] = _transfer()
        result['upload_mbps'] = _transfer(upload=True)[0]
        result['status'] = 'completed'
        result['completed_at'] = datetime.now().isoformat()
    except Exception as e:
        result.update(status='error', error=str(e))
    finally:
        with _speedtest_lock:
            _speedtest_result = result
            _speedtest_running = False


@app.route('/api/speedtest', methods=['POST'])
@login_required
def api_speedtest_run():
    global _speedtest_running
    with _speedtest_lock:
        if _speedtest_running:
            return jsonify(success=False, running=True, msg='Speed test already running')
        _speedtest_running = True
        try:
            threading.Thread(target=_run_speedtest, daemon=True).start()
        except RuntimeError:
            _speedtest_running = False
            return jsonify(success=False, msg='Could not start the test'), 503
    return jsonify(success=True, msg='Speed test started')


@app.route('/api/speedtest/status')
@login_required
def api_speedtest_status():
    with _speedtest_lock:
        return jsonify(success=True, running=_speedtest_running, result=_speedtest_result)


# ═══════════════════════════════════════════════════════════════
# iSponsorBlockTV Integration
# ═══════════════════════════════════════════════════════════════
ISBTV_DIR     = "/root/iSponsorBlockTV"
ISBTV_CONFIG  = "/root/.local/share/iSponsorBlockTV/config.json"
ISBTV_SERVICE = "isponsorblockTV"
_isbtv_stats  = {"skipped": 0, "ads_muted": 0, "segments_by_type": {}}


def _get_isbtv_status():
    """Get iSponsorBlockTV service status."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", ISBTV_SERVICE],
            capture_output=True, text=True, timeout=3
        )
        active = result.stdout.strip() == "active"
        proc = subprocess.run(
            ["pgrep", "-f", "python main.py"],
            capture_output=True, text=True, timeout=3
        )
        running = active or bool(proc.stdout.strip())
        return {"running": running, "service": result.stdout.strip()}
    except Exception:
        return {"running": False, "service": "unknown"}


def _get_isbtv_config():
    """Read iSponsorBlockTV config."""
    try:
        with open(ISBTV_CONFIG, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def _get_isbtv_logs(lines=100):
    """Get recent logs from journalctl."""
    try:
        result = subprocess.run(
            ["journalctl", "-u", ISBTV_SERVICE, "-n", str(lines),
             "--no-pager", "--output=short-iso"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip().split("\n")
        proc = subprocess.run(
            ["journalctl", "-u", ISBTV_SERVICE, "-n", str(lines), "--no-pager"],
            capture_output=True, text=True, timeout=5
        )
        return proc.stdout.strip().split("\n") if proc.stdout.strip() else []
    except Exception as e:
        return [f"Log error: {e}"]


def _parse_isbtv_stats(logs):
    """Parse skip stats from logs."""
    skipped = 0
    by_type = {}
    categories = [
        "sponsor", "selfpromo", "exclusive_access", "interaction",
        "intro", "outro", "preview", "filler", "music_offtopic", "hook"
    ]
    for line in logs:
        line_lower = line.lower()
        if "skipping" in line_lower or "skipped" in line_lower:
            skipped += 1
            for cat in categories:
                if cat in line_lower:
                    by_type[cat] = by_type.get(cat, 0) + 1
                    break
    return {"total_skipped": skipped, "by_type": by_type}


@app.route("/api/isbtv/status")
@login_required
def api_isbtv_status():
    """Full iSponsorBlockTV status — service state, config, and parsed log stats."""
    status = _get_isbtv_status()
    config = _get_isbtv_config()
    logs   = _get_isbtv_logs(200)
    stats  = _parse_isbtv_stats(logs)
    return jsonify({
        "success":         True,
        "running":         status["running"],
        "service":         status["service"],
        "devices":         config.get("devices", []),
        "skip_categories": config.get("skip_categories", []),
        "mute_ads":        config.get("mute_ads", False),
        "skip_ads":        config.get("skip_ads", False),
        "stats":           stats,
        "config":          config,
    })


@app.route("/api/isbtv/logs")
@login_required
def api_isbtv_logs():
    """Return recent iSponsorBlockTV journal logs."""
    lines = request.args.get("lines", 150, type=int)
    logs  = _get_isbtv_logs(min(500, max(1, lines)))
    return jsonify({"success": True, "logs": logs})


@app.route("/api/isbtv/control", methods=["POST"])
@login_required
def api_isbtv_control():
    """Start / stop / restart the isponsorblockTV systemd service."""
    action = request.json.get("action", "")
    if action not in ("start", "stop", "restart"):
        return jsonify({"success": False, "msg": "Invalid action"})
    try:
        subprocess.run(["systemctl", action, ISBTV_SERVICE],
                       capture_output=True, timeout=10)
        time.sleep(1.5)
        status = _get_isbtv_status()
        return jsonify({"success": True, "running": status["running"],
                        "msg": f"Service {action}ed"})
    except Exception as e:
        return jsonify({"success": False, "msg": str(e)})


def _pair_youtube_lounge(pairing_code):
    """Pair a TV code using pyytlounge (the same library iSponsorBlockTV uses).
    
    Calls a small inline async Python script via the iSponsorBlockTV venv so we
    use the exact same HTTP client and headers that the app itself uses.
    """
    normalized = str(pairing_code).replace("-", "").replace(" ", "")
    if not normalized or len(normalized) < 9:
        return False, "Invalid pairing code format. Expected 12 digits from your TV."

    # Use pyytlounge directly — same library iSponsorBlockTV uses internally
    script = f"""
import asyncio, json, sys
sys.path.insert(0, '/opt/isponsorblocktv/venv/lib/python3.12/site-packages')
try:
    import aiohttp

    async def main():
        pair_url = "https://www.youtube.com/api/lounge/pairing/get_screen"
        pair_data = {{"pairing_code": {repr(normalized)}}}
        async with aiohttp.ClientSession() as session:
            async with session.post(pair_url, data=pair_data) as resp:
                if resp.status != 200:
                    print(json.dumps({{"ok": False, "msg": "Code not found or expired (HTTP " + str(resp.status) + "). Generate a fresh code on your TV."}}))
                    return
                data = await resp.json()
                screen = data.get("screen")
                if screen and screen.get("screenId"):
                    print(json.dumps({{"ok": True,
                        "screen_id": screen["screenId"],
                        "name": screen.get("name") or "YouTube on TV",
                        "lounge_token": screen.get("loungeToken", "")}}))
                else:
                    print(json.dumps({{"ok": False, "msg": "No screen data returned. Generate a fresh code on your TV."}}))

    asyncio.run(main())
except Exception as e:
    print(json.dumps({{"ok": False, "msg": str(e)}}))
"""
    venv_python = "/opt/isponsorblocktv/venv/bin/python3"
    try:
        result = subprocess.run(
            [venv_python, "-c", script],
            capture_output=True, text=True, timeout=20
        )
        output = (result.stdout or "").strip()
        if not output:
            stderr = (result.stderr or "")[:300]
            return False, f"Pairing script produced no output. stderr: {stderr}"
        parsed = json.loads(output)
        if parsed.get("ok"):
            return True, {
                "screen_id": parsed["screen_id"],
                "name": parsed.get("name") or "YouTube on TV",
                "lounge_token": parsed.get("lounge_token", "")
            }
        return False, parsed.get("msg", "Pairing failed. Try generating a fresh code.")
    except subprocess.TimeoutExpired:
        return False, "Pairing timed out (20s). Check your internet connection on the VPS."
    except json.JSONDecodeError:
        return False, f"Unexpected response from pairing script: {output[:200]}"
    except Exception as e:
        return False, f"Pairing error: {str(e)}"


@app.route("/api/isbtv/devices/pair-code", methods=["POST"])
@login_required
def api_isbtv_pair_code():
    """Pair a new TV using a 12-digit code generated in YouTube on TV.
    
    NOTE: YouTube's /api/lounge/pairing/get_screen endpoint now blocks datacenter IPs.
    This endpoint is kept for backward compatibility but the pairing call should be
    made from the browser (client-side) using /api/isbtv/devices/register instead.
    """
    data = request.json or {}
    pairing_code = data.get("pairing_code", "").strip()
    custom_name = data.get("name", "").strip()

    if not pairing_code:
        return jsonify({"success": False, "msg": "Pairing code is required"})

    ok, result = _pair_youtube_lounge(pairing_code)
    if not ok:
        return jsonify({"success": False, "msg": result + " (Note: try using the browser-based pairing instead)"})

    screen_id = result["screen_id"]
    device_name = custom_name or result.get("name") or "YouTube on TV"

    cfg = _get_isbtv_config()
    devices = cfg.get("devices", [])

    existing = next((d for d in devices if d.get("screen_id") == screen_id), None)
    if existing:
        existing["name"] = device_name
    else:
        devices.append({"screen_id": screen_id, "name": device_name})
    cfg["devices"] = devices

    try:
        os.makedirs(os.path.dirname(ISBTV_CONFIG), exist_ok=True)
        with open(ISBTV_CONFIG, "w") as f:
            json.dump(cfg, f, indent=4)
        subprocess.run(["systemctl", "restart", ISBTV_SERVICE], capture_output=True, timeout=10)
        return jsonify({
            "success": True,
            "msg": f"Successfully paired \"{device_name}\"!",
            "device": {"screen_id": screen_id, "name": device_name},
            "devices": devices
        })
    except Exception as e:
        return jsonify({"success": False, "msg": f"Failed to save config: {e}"})


@app.route("/api/isbtv/devices/register", methods=["POST"])
@login_required
def api_isbtv_register_device():
    """Save a device whose screen_id was resolved by the browser via YouTube Lounge API.
    
    This is the preferred pairing flow: the browser calls YouTube directly (residential IP),
    gets the screen_id, then POSTs it here to save. Avoids the datacenter IP block.
    """
    data = request.json or {}
    screen_id = data.get("screen_id", "").strip()
    name = data.get("name", "").strip() or "YouTube on TV"
    lounge_token = data.get("lounge_token", "").strip()

    if not screen_id:
        return jsonify({"success": False, "msg": "screen_id is required"})

    cfg = _get_isbtv_config()
    devices = cfg.get("devices", [])

    existing = next((d for d in devices if d.get("screen_id") == screen_id), None)
    if existing:
        existing["name"] = name
        if lounge_token:
            existing["lounge_token"] = lounge_token
    else:
        entry = {"screen_id": screen_id, "name": name}
        if lounge_token:
            entry["lounge_token"] = lounge_token
        devices.append(entry)
    cfg["devices"] = devices

    try:
        os.makedirs(os.path.dirname(ISBTV_CONFIG), exist_ok=True)
        with open(ISBTV_CONFIG, "w") as f:
            json.dump(cfg, f, indent=4)
        subprocess.run(["systemctl", "restart", ISBTV_SERVICE], capture_output=True, timeout=10)
        return jsonify({
            "success": True,
            "msg": f"Device \"{name}\" saved and service restarted!",
            "device": {"screen_id": screen_id, "name": name},
            "devices": devices
        })
    except Exception as e:
        return jsonify({"success": False, "msg": f"Failed to save config: {e}"})

@app.route("/api/isbtv/devices", methods=["POST"])
@login_required
def api_isbtv_add_device_manual():
    """Manually add or update a device by screen_id."""
    data = request.json or {}
    screen_id = data.get("screen_id", "").strip()
    name = data.get("name", "").strip() or "YouTube on TV"

    if not screen_id:
        return jsonify({"success": False, "msg": "Screen ID is required"})

    cfg = _get_isbtv_config()
    devices = cfg.get("devices", [])

    existing = next((d for d in devices if d.get("screen_id") == screen_id), None)
    if existing:
        existing["name"] = name
    else:
        devices.append({"screen_id": screen_id, "name": name})
    cfg["devices"] = devices

    try:
        os.makedirs(os.path.dirname(ISBTV_CONFIG), exist_ok=True)
        with open(ISBTV_CONFIG, "w") as f:
            json.dump(cfg, f, indent=4)
        subprocess.run(["systemctl", "restart", ISBTV_SERVICE], capture_output=True, timeout=10)
        return jsonify({"success": True, "msg": f"Device \"{name}\" saved!", "devices": devices})
    except Exception as e:
        return jsonify({"success": False, "msg": f"Failed to save: {e}"})


@app.route("/api/isbtv/devices/<path:screen_id>", methods=["PUT", "DELETE"])
@login_required
def api_isbtv_device_item(screen_id):
    """Update or remove a device by screen_id."""
    cfg = _get_isbtv_config()
    devices = cfg.get("devices", [])

    if request.method == "DELETE":
        orig_len = len(devices)
        devices = [d for d in devices if d.get("screen_id") != screen_id]
        if len(devices) == orig_len:
            return jsonify({"success": False, "msg": "Device not found"})
        cfg["devices"] = devices
        try:
            with open(ISBTV_CONFIG, "w") as f:
                json.dump(cfg, f, indent=4)
            subprocess.run(["systemctl", "restart", ISBTV_SERVICE], capture_output=True, timeout=10)
            return jsonify({"success": True, "msg": "Device removed successfully", "devices": devices})
        except Exception as e:
            return jsonify({"success": False, "msg": str(e)})

    elif request.method == "PUT":
        data = request.json or {}
        new_name = data.get("name", "").strip()
        if not new_name:
            return jsonify({"success": False, "msg": "Device name cannot be empty"})
        target = next((d for d in devices if d.get("screen_id") == screen_id), None)
        if not target:
            return jsonify({"success": False, "msg": "Device not found"})
        target["name"] = new_name
        cfg["devices"] = devices
        try:
            with open(ISBTV_CONFIG, "w") as f:
                json.dump(cfg, f, indent=4)
            subprocess.run(["systemctl", "restart", ISBTV_SERVICE], capture_output=True, timeout=10)
            return jsonify({"success": True, "msg": "Device renamed", "devices": devices})
        except Exception as e:
            return jsonify({"success": False, "msg": str(e)})


@app.route("/api/isbtv/config", methods=["GET", "POST"])
@login_required
def api_isbtv_config():
    """Read or write the iSponsorBlockTV config.json."""
    if request.method == "GET":
        return jsonify({"success": True, "config": _get_isbtv_config()})
    try:
        new_cfg = request.json.get("config", {})
        if not isinstance(new_cfg, dict):
            return jsonify({"success": False, "msg": "Invalid config format"})
        os.makedirs(os.path.dirname(ISBTV_CONFIG), exist_ok=True)
        with open(ISBTV_CONFIG, "w") as f:
            json.dump(new_cfg, f, indent=4)
        return jsonify({"success": True, "msg": "Config saved"})
    except Exception as e:
        return jsonify({"success": False, "msg": str(e)})


# ─── Main ───────────────────────────────────────────────────────────────────
def main():
    init_db()
    
    # Initialize or load secret key for persistent sessions
    secret = get_setting('secret_key')
    if not secret:
        secret = secrets.token_hex(32)
        set_setting('secret_key', secret)
    app.secret_key = secret

    port = int(get_setting('panel_port', '8443'))
    cert = get_setting('panel_cert')
    key = get_setting('panel_key')

    ssl_ctx = None
    if cert and key and os.path.exists(cert) and os.path.exists(key):
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(cert, key)
        logger.info(f"Panel running with HTTPS on port {port}")
    else:
        logger.info(f"Panel running with HTTP on port {port} (no SSL configured)")

    threading.Thread(target=_sampler.run, name='host-metrics', daemon=True).start()
    app.run(host='0.0.0.0', port=port, ssl_context=ssl_ctx, debug=False)


if __name__ == '__main__':
    main()

