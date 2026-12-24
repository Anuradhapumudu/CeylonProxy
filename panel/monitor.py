"""Small, process-local Linux metrics sampler. No traffic payloads are stored."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import ipaddress
from pathlib import Path
import shutil
import subprocess
import threading
import time


def _interface():
    """Prefer the lowest metric physical default route, including on ens*/enp* VPSs."""
    routes = []
    with open('/proc/net/route') as f:
        next(f, None)
        for line in f:
            fields = line.split()
            if len(fields) >= 8 and fields[1] == '00000000' and int(fields[3], 16) & 1:
                routes.append((int(fields[6]), fields[0]))
    return min(routes)[1] if routes else 'eth0'


def _cpu_counts():
    with open('/proc/stat') as f:
        # The guest counters are already included in user and nice.
        ticks = [int(v) for v in f.readline().split()[1:9]]
    return sum(ticks), sum(ticks[3:5])


class TrafficSampler:
    """Keep the last five minutes even across browser refreshes."""
    def __init__(self):
        self.lock = threading.Lock()
        self.history = deque(maxlen=60)
        self.previous = None
        self.cpu = None
        self.cpu_pct = None

    def sample(self):
        try:
            total, idle = _cpu_counts()
            pct = None
            if self.cpu and total > self.cpu[0]:
                busy = 1 - (idle - self.cpu[1]) / (total - self.cpu[0])
                pct = round(100 * min(1, max(0, busy)), 1)
            self.cpu = total, idle
        except (OSError, ValueError):
            pct = self.cpu = None
        try:
            device = _interface()
            path = Path('/sys/class/net') / device / 'statistics'
            rx = int((path / 'rx_bytes').read_text())
            tx = int((path / 'tx_bytes').read_text())
        except (OSError, ValueError):
            device = rx = tx = None
        now = time.monotonic()
        with self.lock:
            self.cpu_pct = pct
            if self.previous:
                then, old_device, old_rx, old_tx = self.previous
                elapsed = now - then
                if (device and device == old_device and 0 < elapsed < 15
                        and rx >= old_rx and tx >= old_tx):
                    scale = 8 / elapsed / 1_000_000
                    self.history.append([int(time.time()), round((rx - old_rx) * scale, 3),
                                         round((tx - old_tx) * scale, 3)])
                else:
                    self.history.clear()
            self.previous = now, device, rx, tx

    def run(self):
        while True:
            self.sample()
            time.sleep(5)

    def snapshot(self):
        with self.lock:
            _, device, rx, tx = self.previous or (None,) * 4
            return dict(cpu_pct=self.cpu_pct, interface=device, net_rx=rx,
                        net_tx=tx, traffic=list(self.history))


def read_host_stats():
    stats = {}
    try:
        seconds = int(float(Path('/proc/uptime').read_text().split()[0]))
        stats['uptime'] = f'{seconds // 86400}d {seconds // 3600 % 24}h {seconds // 60 % 60}m'
        stats['load'] = Path('/proc/loadavg').read_text().split()[0]
        memory = {}
        with open('/proc/meminfo') as f:
            for line in f:
                key, value, *_ = line.split()
                if key in ('MemTotal:', 'MemAvailable:'):
                    memory[key] = int(value) * 1024
                if len(memory) == 2:
                    break
        total = memory['MemTotal:']
        used = total - memory['MemAvailable:']
        stats.update(mem_total=total, mem_used=used, mem_pct=round(used * 100 / total, 1))
    except (OSError, KeyError, ValueError, IndexError, ZeroDivisionError):
        stats['error'] = 'Some Linux system counters are unavailable.'
    try:
        disk = shutil.disk_usage('/')
        stats.update(disk_used=disk.used, disk_total=disk.total,
                     disk_pct=round(100 * disk.used / disk.total, 1))
    except OSError:
        pass
    return stats


def _run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return None


def wireguard():
    result = _run(['wg', 'show', 'wg0'])
    if result is None:
        return {'wg_status': 'UNKNOWN'}
    stats = {'wg_status': 'UP' if result.returncode == 0 else 'DOWN'}
    if result.returncode == 0:
        keys = {'transfer': 'wg_transfer', 'latest handshake': 'wg_handshake', 'endpoint': 'wg_endpoint'}
        for line in result.stdout.splitlines():
            name, _, value = line.strip().partition(': ')
            if name in keys:
                stats[keys[name]] = value
    return stats


def service_stats():
    stats = wireguard()
    xray = _run(['systemctl', 'is-active', 'xray'])
    stats['xray_status'] = xray.stdout.strip().upper() if xray else 'UNKNOWN'
    sockets = _run(['ss', '-Htnp', 'state', 'established'])
    if sockets and sockets.returncode == 0:
        stats['active_connections'] = sum('xray' in line for line in sockets.stdout.splitlines())
    return stats


def _probe_ip(interface):
    args = ['curl', '-fsS', '--max-time', '3']
    if interface:
        args.extend(['--interface', interface])
    try:
        result = subprocess.run(args + ['https://ifconfig.me/ip'], capture_output=True,
                                text=True, check=True, timeout=4)
        return str(ipaddress.ip_address(result.stdout.strip()))
    except (OSError, ValueError, subprocess.SubprocessError):
        return 'unknown'


class ExitAddresses:
    """Share in-flight lookups and keep remote HTTP off the dashboard's critical path."""
    def __init__(self):
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix='exit-ip')
        self.lock = threading.Lock()
        self.jobs = {}

    def clear(self):
        with self.lock:
            self.jobs.clear()

    def read(self, interface=None, wait=False):
        with self.lock:
            now = time.monotonic()
            started, job = self.jobs.get(interface, (0, None))
            if job is None or (job.done() and now - started >= 60):
                job = self.pool.submit(_probe_ip, interface)
                self.jobs[interface] = now, job
        return job.result() if wait or job.done() else None
