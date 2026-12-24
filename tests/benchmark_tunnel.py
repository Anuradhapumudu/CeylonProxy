"""Test generated VLESS and Trojan TLS tunnels on loopback. Requires Xray, curl and OpenSSL."""
import argparse
from contextlib import ExitStack, contextmanager
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from panel import app as panel

HOST = '127.0.0.1'
BLOCK = bytes(256 * 1024)


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        size = self.server.size
        self.send_response(200)
        self.send_header('Content-Length', str(size))
        self.end_headers()
        for _ in range(size // len(BLOCK)):
            self.wfile.write(BLOCK)

    def do_POST(self):
        remaining = int(self.headers['Content-Length'])
        if remaining != self.server.size:
            return self.send_error(400)
        while remaining:
            chunk = self.rfile.read(min(remaining, len(BLOCK)))
            if not chunk:
                return self.send_error(400)
            remaining -= len(chunk)
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


@contextmanager
def running(core, config, path):
    path.write_text(json.dumps(config))
    command = [core, 'run', '-config', str(path)]
    check = subprocess.run(command + ['-test'], capture_output=True, text=True)
    if check.returncode:
        raise RuntimeError(check.stdout + check.stderr)
    with path.with_suffix('.log').open('w') as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(path.with_suffix('.log').read_text())
                try:
                    with socket.create_connection((HOST, config['inbounds'][0]['port']), timeout=.1):
                        break
                except OSError:
                    time.sleep(.03)
            else:
                raise TimeoutError('Xray listener did not start')
            yield
        finally:
            process.terminate()
            process.wait(timeout=5)


def prepare(root, cert, key, origin_port):
    panel.DB_PATH = str(root / 'test.db')
    panel.init_db()
    panel.set_setting('panel_domain', HOST)
    panel.set_setting('panel_cert', str(cert))
    panel.set_setting('panel_key', str(key))
    api = panel.app.test_client()
    with api.session_transaction() as session:
        session.update(user_id=1, username='admin')
    configs = {}
    for protocol in ('vless', 'trojan'):
        for profile in ('standard', 'throughput'):
            result = api.post('/api/quick-create', json={
                'protocol': protocol, 'profile': profile, 'sni': 'localhost', 'port': free_port()
            }).get_json()
            assert result['success'], result.get('msg')
            link = urlsplit(result['link'])
            params = parse_qs(link.query)
            assert params['security'] == ['tls'] and params['type'] == ['tcp']
            if profile == 'throughput':
                config = api.get(f"/api/clients/{result['client_row_id']}/xray.json").get_json()
            else:
                # A plain TCP/TLS client built from the standard share link.
                settings = {'address': link.hostname, 'port': link.port}
                if protocol == 'vless':
                    settings.update(id=link.username, encryption='none')
                else:
                    settings['password'] = link.username
                config = {
                    'inbounds': [{'listen': HOST, 'protocol': 'socks', 'settings': {'udp': True}}],
                    'outbounds': [{'protocol': protocol, 'settings': settings,
                                   'streamSettings': {'network': 'tcp', 'security': 'tls',
                                                      'tlsSettings': {'serverName': 'localhost'}}}]
                }
            config['inbounds'][0]['port'] = free_port()
            # Trust the temporary certificate only in this test process.
            tls = config['outbounds'][0]['streamSettings']['tlsSettings']
            tls.update(disableSystemRoot=True,
                       certificates=[{'usage': 'verify', 'certificateFile': str(cert)}])
            configs[protocol, profile] = config
    server = panel.generate_xray_config()
    for inbound in server['inbounds']:
        inbound['listen'] = HOST
    server['log'] = {'loglevel': 'warning'}
    # Restrict this test fixture to the private HTTPS origin. Production rules are untouched.
    server['outbounds'][0]['settings']['firewall'] = [
        {'action': 'allow', 'network': 'tcp', 'port': str(origin_port), 'ip': [HOST + '/32']},
        {'action': 'block', 'network': 'tcp,udp'}]
    server['routing'] = {'rules': [
        {'type': 'field', 'ip': [HOST], 'port': str(origin_port), 'outboundTag': 'direct'},
        {'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'blocked'}]}
    return server, configs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xray', default='xray')
    parser.add_argument('--runs', type=int, default=5)
    parser.add_argument('--mib', type=int, default=32)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.mib <= 512:
        parser.error('Choose a positive run count and 1–512 MiB.')
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        cert, key = root / 'test.pem', root / 'test.key'
        subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'ec',
                        '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-days', '1',
                        '-keyout', str(key), '-out', str(cert), '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
                        '-addext', 'basicConstraints=critical,CA:TRUE'],
                       check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        origin = stack.enter_context(http.server.ThreadingHTTPServer((HOST, 0), Origin))
        origin.size = args.mib * 1024 * 1024
        origin.socket = context.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        with patch.object(panel, 'get_server_ip', return_value=HOST), \
                patch.object(panel, 'apply_xray_config', return_value=(True, 'ok')), \
                patch.object(panel.subprocess, 'run', side_effect=FileNotFoundError):
            server, configs = prepare(root, cert, key, origin.server_port)
        stack.enter_context(running(args.xray, server, root / 'server.json'))
        samples = {}
        for (protocol, profile), config in configs.items():
            stack.enter_context(running(args.xray, config, root / f'{protocol}-{profile}.json'))
            samples[protocol, profile] = []
        upload = root / 'upload'
        with upload.open('wb') as f:
            f.truncate(origin.size)
        for run in range(args.runs + 1):
            order = list(configs)
            if run % 2:
                order.reverse()
            for pair in order:
                port = configs[pair]['inbounds'][0]['port']
                speeds = []
                for action in ('download', 'upload'):
                    cmd = ['curl', '-q', '-fsS', '--noproxy', '', '--max-time', '30',
                           '--proxy', f'socks5h://{HOST}:{port}', '--cacert', str(cert),
                           '-o', os.devnull, '-w', f'%{{size_{action}}}|%{{time_total}}|%{{time_starttransfer}}']
                    if action == 'upload':
                        cmd.extend(['-H', 'Expect:', '--data-binary', '@' + str(upload)])
                    cmd.append(f'https://{HOST}:{origin.server_port}/')
                    result = subprocess.run(cmd, text=True, capture_output=True)
                    if result.returncode:
                        print('Failure', pair, action, result.stderr)
                        for log in root.glob('*.log'):
                            print(log.name, log.read_text()[-850:])
                        raise RuntimeError('Loopback transfer failed')
                    size, seconds, first_byte = result.stdout.split('|')
                    if action == 'download':
                        first_ms = float(first_byte) * 1000
                    assert int(float(size)) == origin.size
                    speeds.append(origin.size * 8 / float(seconds) / 1_000_000)
                if run:
                    samples[pair].append([*speeds, first_ms])
        print(f'Loopback TLS, {args.runs} runs after warmup, {args.mib} MiB per transfer')
        for pair, values in samples.items():
            down, up, first_ms = (statistics.median(series) for series in zip(*values))
            print(f'{pair[0]:6} {pair[1]:10} download {down:8.1f}  upload {up:8.1f} Mbps  first byte {first_ms:.2f} ms')


if __name__ == '__main__':
    main()
