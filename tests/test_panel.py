"""Panel regression tests. Never call system services or external endpoints."""
import base64
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from panel import app as panel, monitor

if __package__:
    from . import measure_client
else:
    import measure_client


class PanelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.override(panel, 'DB_PATH', str(self.path / 'test.db'))
        self.override(panel, 'get_server_ip', return_value='192.0.2.4')
        self.run_cmd = self.override(subprocess, 'run', side_effect=AssertionError('unexpected command'))
        panel.init_db()
        panel.app.config.update(TESTING=True)
        self.client = panel.app.test_client()
        with self.client.session_transaction() as s:
            s.update(user_id=1, username='admin')

    def override(self, obj, key, *args, **kwargs):
        stub = patch.object(obj, key, *args, **kwargs)
        self.addCleanup(stub.stop)
        return stub.start()

    def seed(self):
        db = panel.get_db()
        self.addCleanup(db.close)
        db.executemany('INSERT INTO inbounds(remark,port,protocol,enable) VALUES(?,?,?,?)', [
            ('One', 443, 'vless', 1), ('Two', 444, 'trojan', 1),
            ('Three', 445, 'vless', 0), ('Empty', 446, 'vless', 1)])
        db.executemany('''INSERT INTO clients(inbound_id,email,client_id,password,enable)
                          VALUES(?,?,?,?,?)''', [
            (1, 'one', 'abc', 'test', 1), (1, 'paused', 'xyz', 'test', 0),
            (2, 'two', 'two', 'test', 1), (3, 'off', 'off', 'test', 1)])
        db.commit()
        queries = []
        real_db = panel.get_db

        def trace():
            conn = real_db()
            conn.set_trace_callback(lambda sql: queries.append(sql) if sql.startswith('SELECT') else None)
            return conn

        self.override(panel, 'get_db', side_effect=trace)
        return queries

    def test_inbounds_are_grouped_in_two_reads(self):
        queries = self.seed()
        full = self.client.get('/api/inbounds').json['inbounds']
        self.assertEqual(len(queries), 2)
        self.assertEqual([i['client_count'] for i in full], [2, 1, 1, 0])
        self.assertEqual(full[0]['clients'][0]['client_id'], 'abc')
        queries.clear()
        compact = self.client.get('/api/inbounds?view=panel').json['inbounds']
        self.assertEqual(len(queries), 2)
        self.assertNotIn('settings_json', compact[0])
        self.assertNotIn('client_id', compact[0]['clients'][0])
        self.assertNotIn('password', compact[0]['clients'][0])

    def test_config_generation_filters_disabled_rows_and_uses_global_settings(self):
        panel.set_setting('panel_cert', '/server.crt')
        panel.set_setting('panel_key', '/server.key')
        panel.set_setting('panel_domain', 'example.test')
        queries = self.seed()
        self.run_cmd.side_effect = FileNotFoundError
        cfg = panel.generate_xray_config()
        self.assertEqual(len(queries), 3)
        self.assertEqual([ib['port'] for ib in cfg['inbounds']], [443, 444, 446])
        a, b, empty = cfg['inbounds']
        self.assertEqual(a['settings']['clients'], [{'id': 'abc', 'email': 'one'}])
        self.assertEqual(b['settings']['clients'], [{'password': 'test', 'email': 'two'}])
        self.assertEqual(empty['settings']['clients'], [])
        self.assertEqual(b['streamSettings']['tlsSettings']['certificates'][0]['keyFile'], '/server.key')
        self.assertIn('example.test', cfg['routing']['rules'][-1]['domain'])

    def test_api_session_and_settings(self):
        self.assertEqual(panel.app.test_client().get('/api/stats').status_code, 401)
        panel.set_setting('secret_key', 'private')
        self.assertNotIn('secret_key', self.client.get('/api/settings').json['settings'])
        self.assertEqual(self.client.post('/api/settings', json={'secret_key': 'changed'}).status_code, 400)
        self.assertEqual(panel.get_setting('secret_key'), 'private')

    def test_dashboard_and_login_are_self_contained(self):
        for path in ['/dashboard', '/login']:
            html = self.client.get(path).text
            self.assertNotIn('https://cdn', html)
            ids = re.findall(r'\bid="([^"]+)"', html)
            self.assertEqual(len(ids), len(set(ids)))
            for asset in re.findall('(?:href|src)="(/static/[^"]+)"', html):
                with self.client.get(asset) as response:
                    self.assertEqual(response.status_code, 200, asset)

    def test_invalid_input_and_failed_reload_are_reported(self):
        apply = self.override(panel, 'apply_xray_config', return_value=(False, 'reload failed'))
        for data in [{'port': ''}, {'port': 65536}, {'total_gb': -1}, {'expiry_days': 'x'}]:
            self.assertEqual(self.client.post('/api/quick-create', json=data).status_code, 400)
        apply.assert_not_called()
        result = self.client.post('/api/quick-create', json={'port': 1234})
        self.assertEqual(result.status_code, 503)
        self.assertTrue(result.json['saved'])
        self.assertFalse(result.json['success'])
        self.assertNotIn('link', result.json)
        self.assertEqual(len(self.client.get('/api/inbounds').json['inbounds']), 1)

    def test_validate_before_firewall_and_file_write(self):
        config = self.path / 'config.json'
        config.write_text('{}')
        binary = self.path / 'xray'
        binary.touch()
        self.override(panel, 'XRAY_CONFIG', str(config))
        self.override(panel, 'XRAY_BIN', str(binary))
        self.override(panel, '_synced_ports', set())
        self.override(panel.shutil, 'which', return_value='ufw')
        self.override(panel, 'generate_xray_config', return_value={'inbounds': [{'port': 443}]})
        self.run_cmd.side_effect = None
        self.run_cmd.return_value = subprocess.CompletedProcess([], 1, '', 'invalid')
        with self.assertLogs(panel.logger, level='ERROR'):
            self.assertFalse(panel.apply_xray_config()[0])
        self.assertEqual(self.run_cmd.call_count, 1)
        self.assertEqual(config.read_text(), '{}')
        self.run_cmd.return_value = subprocess.CompletedProcess([], 0, '', '')
        for _ in range(2):
            self.assertTrue(panel.apply_xray_config()[0])
        commands = [c.args[0][0] for c in self.run_cmd.call_args_list]
        self.assertEqual(commands.count('ufw'), 1)
        self.assertEqual(json.loads(config.read_text())['inbounds'][0]['port'], 443)

    def test_throughput_guards_before_writing_or_restarting(self):
        apply = self.override(panel, 'apply_xray_config')
        for overrides in [{}, {'transport': 'ws'}, {'profile': 'invalid'},
                          {'cert_path': 'missing', 'key_path': 'missing', 'sni': 'example.test'}]:
            result = self.client.post('/api/quick-create', json={'profile': 'throughput', **overrides})
            self.assertEqual(result.status_code, 400)
        self.assertFalse(self.client.get('/api/inbounds').json['inbounds'])
        apply.assert_not_called()

    def test_vision_across_server_client_export_and_subscription(self):
        self.override(panel, 'apply_xray_config', return_value=(True, 'ok'))
        self.override(panel.ssl, 'SSLContext')
        self.override(panel, '_bbr_allowed', return_value=True)
        self.run_cmd.side_effect = FileNotFoundError
        panel.set_setting('panel_domain', 'proxy.example.test')
        panel.set_setting('panel_cert', 'test-cert')
        panel.set_setting('panel_key', 'test-key')
        created = self.client.post('/api/quick-create', json={'profile': 'throughput'}).json
        self.assertTrue(created['success'])
        link = created['link']
        self.assertIn('flow=xtls-rprx-vision', link)
        self.assertIn('sni=proxy.example.test', link)
        self.assertIn('security=tls', link)
        self.assertEqual(self.client.get('/api/clients/1/link').json['link'], link)
        subscription = self.client.get('/sub/' + created['client_id'])
        self.assertEqual(base64.b64decode(subscription.data).decode().strip(), link)
        self.assertTrue(self.client.post('/api/clients', json={'inbound_id': 1}).json['success'])
        inbound = panel.generate_xray_config()['inbounds'][0]
        self.assertEqual([c['flow'] for c in inbound['settings']['clients']], [panel.VISION] * 2)
        self.assertEqual(inbound['streamSettings']['sockopt']['tcpcongestion'], 'bbr')
        client = self.client.get('/api/clients/2/xray.json')
        self.assertTrue(client.cache_control.no_store)
        self.assertEqual(client.json['inbounds'][0]['listen'], '127.0.0.1')
        outbound = client.json['outbounds'][0]
        self.assertEqual(outbound['settings']['flow'], panel.VISION)
        self.assertTrue(outbound['streamSettings']['tlsSettings']['enableSessionResumption'])
        self.assertEqual(panel.app.test_client().get('/api/clients/1/xray.json').status_code, 401)
        self.assertNotIn('test-key', client.text)

    def test_trojan_profile_and_rollback(self):
        self.override(panel, 'apply_xray_config', return_value=(True, 'ok'))
        self.override(panel.ssl, 'SSLContext')
        self.override(panel, '_bbr_allowed', return_value=False)
        self.run_cmd.side_effect = FileNotFoundError
        data = dict(port=5432, protocol='trojan', remark='test', sni='proxy.example.test',
                    cert_path='test-cert', key_path='test-key', profile='throughput')
        self.assertTrue(self.client.post('/api/inbounds', json=data).json['success'])
        self.assertTrue(self.client.post('/api/clients', json={'inbound_id': 1}).json['success'])
        server = panel.generate_xray_config()['inbounds'][0]
        self.assertTrue(server['sniffing']['routeOnly'])
        self.assertTrue(server['streamSettings']['tlsSettings']['enableSessionResumption'])
        self.assertNotIn('tcpcongestion', server['streamSettings']['sockopt'])
        link = self.client.get('/api/clients/1/link').json['link']
        self.assertTrue(link.startswith('trojan://'))
        self.assertNotIn('flow=', link)
        client = self.client.get('/api/clients/1/xray.json').json['outbounds'][0]
        self.assertEqual(client['settings']['password'], server['settings']['clients'][0]['password'])
        self.assertNotIn('flow', client['settings'])
        result = self.client.put('/api/inbounds/1', json={**data, 'transport': 'ws'})
        self.assertEqual(result.status_code, 400)
        data['profile'] = 'standard'
        self.assertTrue(self.client.put('/api/inbounds/1', json=data).json['success'])
        server = panel.generate_xray_config()['inbounds'][0]
        self.assertNotIn('routeOnly', server['sniffing'])
        self.assertEqual(self.client.get('/api/clients/1/xray.json').status_code, 400)

    def test_previous_installation_keeps_standard_profile(self):
        db = panel.get_db()
        db.execute('ALTER TABLE inbounds RENAME TO old_inbounds')
        db.execute('CREATE TABLE inbounds(id INTEGER PRIMARY KEY, remark TEXT)')
        db.execute("INSERT INTO inbounds VALUES(1,'existing')")
        db.commit()
        db.close()
        panel.init_db()
        panel.init_db()
        db = panel.get_db()
        self.addCleanup(db.close)
        old = db.execute('SELECT * FROM inbounds').fetchone()
        self.assertEqual(old['profile'], 'standard')
        self.assertEqual(old['transport'], 'tcp')
        self.assertEqual(old['remark'], 'existing')

    def test_empty_reality_flow_uses_the_same_default_in_link_and_server(self):
        self.seed()
        self.run_cmd.side_effect = FileNotFoundError
        db = panel.get_db()
        db.execute("UPDATE inbounds SET tls_type='reality' WHERE id=1")
        db.commit()
        db.close()
        link = self.client.get('/api/clients/1/link').json['link']
        server = panel.generate_xray_config()['inbounds'][0]
        flow = server['settings']['clients'][0]['flow']
        self.assertEqual(flow, panel.VISION)
        self.assertIn('flow=' + flow, link)

    def test_dashboard_coalesces_service_checks(self):
        self.override(panel, '_stats_at', None)
        self.override(panel, '_addresses')
        panel._addresses.read.return_value = '192.0.2.2'
        self.override(monitor, 'read_host_stats', return_value={'load': '0.5'})
        calls = self.override(monitor, 'service_stats', return_value={'wg_status': 'UP'})
        for _ in range(3):
            self.assertEqual(self.client.get('/api/stats').json['tunnel_ip'], '192.0.2.2')
        calls.assert_called_once()
        panel.invalidate_stats()
        self.client.get('/api/stats')
        self.assertEqual(calls.call_count, 2)

    def test_duplicate_speed_test_rejected_before_thread_starts(self):
        self.override(panel, '_speedtest_running', False)
        worker = self.override(threading, 'Thread')
        self.assertTrue(self.client.post('/api/speedtest').json['success'])
        self.assertFalse(self.client.post('/api/speedtest').json['success'])
        worker.return_value.start.assert_called_once()

    def test_speed_test_accepts_only_complete_transfers(self):
        self.run_cmd.side_effect = [
            subprocess.CompletedProcess([], 0, b'2500000|10|25000000|200'),
            subprocess.CompletedProcess([], 0, b'1000000|2|2000000|200'),
            subprocess.CompletedProcess([], 0, b'100|1|100|200'),
            subprocess.CompletedProcess([], 22, b'0|0|0|503')]
        self.assertEqual(panel._transfer()[0], 20)
        self.assertEqual(panel._transfer(upload=True)[0], 8)
        self.assertEqual(len(self.run_cmd.call_args.kwargs['input']), 2_000_000)
        for _ in range(2):
            with self.assertRaises(ValueError):
                panel._transfer()

    def test_client_measurement_uses_only_the_local_socks_proxy(self):
        self.run_cmd.side_effect = [
            subprocess.CompletedProcess([], 0, b'200|25000000|10|0.05'),
            subprocess.CompletedProcess([], 0, b'200|2000000|2|0.04'),
            subprocess.CompletedProcess([], 7, b'', b'Connection refused')]
        self.assertEqual(measure_client.measure(10808, False), (20, 50))
        self.assertEqual(measure_client.measure(10808, True), (8, 40))
        self.assertEqual(len(self.run_cmd.call_args.kwargs['input']), 2_000_000)
        with self.assertRaises(RuntimeError):
            measure_client.measure(10808, False)
        self.assertEqual(self.run_cmd.call_count, 3)
        for call in self.run_cmd.call_args_list:
            self.assertIn('socks5h://127.0.0.1:10808', call.args[0])
            self.assertEqual(call.args[0][call.args[0].index('--noproxy')+1], '')

    def test_log_tail_preserves_utf8_and_limits_types(self):
        last = 'ක' + 'x' * 8191
        self.assertEqual(panel._tail(io.BytesIO(('old\nnext\n' + last).encode()), 2), 'next\n' + last)
        self.assertEqual(panel._tail(io.BytesIO(b'a\nb\nc\n'), 2), 'b\nc')
        self.assertEqual(self.client.get('/api/xray/logs?type=other').status_code, 400)

    def test_cpu_and_traffic_derive_from_intervals(self):
        sampler = monitor.TrafficSampler()
        self.override(monitor, '_cpu_counts', side_effect=[(100, 10), (200, 90), (300, 90)])
        self.override(monitor, '_interface', return_value='ens3')
        self.override(Path, 'read_text', side_effect=[0, 1, 5_000_000, 2_500_001, 0, 0])
        self.override(monitor.time, 'monotonic', side_effect=[10, 15, 20])
        sampler.sample()
        self.assertIsNone(sampler.snapshot()['cpu_pct'])
        sampler.sample()
        stats = sampler.snapshot()
        self.assertEqual(stats['cpu_pct'], 20.0)
        self.assertEqual(stats['traffic'][0][1:], [8, 4])
        sampler.sample()
        self.assertEqual(sampler.snapshot()['traffic'], [])

    def test_exit_lookups_do_not_block_or_duplicate(self):
        addresses = monitor.ExitAddresses()
        self.addCleanup(addresses.pool.shutdown)
        ready = threading.Event()
        def delayed(_):
            ready.wait(2)
            return '192.0.2.1'
        probe = self.override(monitor, '_probe_ip', side_effect=delayed)
        self.assertIsNone(addresses.read())
        self.assertIsNone(addresses.read())
        ready.set()
        self.assertEqual(addresses.read(wait=True), '192.0.2.1')
        probe.assert_called_once()
        addresses.clear()
        addresses.read(wait=True)
        self.assertEqual(probe.call_count, 2)


if __name__ == '__main__':
    unittest.main()
