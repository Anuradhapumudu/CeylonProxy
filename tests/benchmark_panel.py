"""Local before/after panel benchmark using synthetic SQLite data.

Run with python tests/benchmark_panel.py [path/to/panel]. The supplied panel
must be a trusted checkout. No network or live system services are needed.
"""
import argparse
import logging
from pathlib import Path
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch


def measure(panel, operation):
    get_db = panel.get_db
    queries = []

    def traced_db():
        db = get_db()
        db.set_trace_callback(queries.append)
        return db

    with patch.object(panel, 'get_db', traced_db):
        size = operation()
    samples = []
    for _ in range(11):
        start = perf_counter()
        operation()
        samples.append((perf_counter() - start) * 1000)
    reads = sum(statement.startswith('SELECT') for statement in queries)
    print(f'{reads} SELECTs, {median(samples):.1f} ms median, {size:,} bytes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('panel', nargs='?', type=Path, default=Path(__file__).resolve().parents[1] / 'panel')
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR)
    sys.path.insert(0, str(args.panel.resolve()))
    import app as panel

    with TemporaryDirectory() as tmp, patch.object(panel, 'get_server_ip', return_value='192.0.2.1'), \
            patch.object(panel.subprocess, 'run', side_effect=FileNotFoundError):
        panel.DB_PATH = str(Path(tmp) / 'benchmark.db')
        panel.init_db()
        db = panel.get_db()
        db.executemany('INSERT INTO inbounds(remark,port) VALUES(?,?)',
                       [(f'VPN-{i}', 2000 + i) for i in range(100)])
        db.executemany('INSERT INTO clients(inbound_id,email,client_id,password) VALUES(?,?,?,?)',
                       [(i + 1, f'client{j}', f'00000000-0000-4000-9011-{i*50+j:012}', 'a'*20)
                        for i in range(100) for j in range(50)])
        db.commit()
        db.close()
        client = panel.app.test_client()
        with client.session_transaction() as session:
            session['user_id'] = 1

        def get(path):
            response = client.get(path)
            if response.status_code != 200:
                raise RuntimeError(response.status_code)
            return len(response.data)

        for path in ['/api/inbounds', '/api/inbounds?view=panel']:
            print(path)
            measure(panel, lambda: get(path))
        print('Config generation including JSON serialization')
        measure(panel, lambda: len(panel.json.dumps(panel.generate_xray_config(), indent=2).encode()))


if __name__ == '__main__':
    main()
