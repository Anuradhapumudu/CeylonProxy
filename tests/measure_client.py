"""Measure the active local SOCKS client against Cloudflare. Uses ~27 MB per run."""
import argparse
import os
import statistics
import subprocess
import sys


def measure(port, upload):
    kind = 'upload' if upload else 'download'
    size = 2_000_000 if upload else 25_000_000
    # Ignore curlrc and NO_PROXY. A stopped proxy must fail instead of silently going direct.
    command = [
        'curl', '-q', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
        '-fsS', '--connect-timeout', '10', '--max-time', '120', '-o', os.devnull,
        '-w', f'%{{http_code}}|%{{size_{kind}}}|%{{time_total}}|%{{time_starttransfer}}',
    ]
    if upload:
        command.extend(['--data-binary', '@-', 'https://speed.cloudflare.com/__up'])
    else:
        command.append(f'https://speed.cloudflare.com/__down?bytes={size}')
    response = subprocess.run(command, input=bytes(size) if upload else None,
                              capture_output=True, timeout=125)
    if response.returncode:
        raise RuntimeError(response.stderr.decode(errors='replace').strip() or 'curl failed')
    status, transferred, elapsed, ttfb = response.stdout.decode().split('|')
    if not status.startswith('2') or int(float(transferred)) != size or float(elapsed) <= 0:
        raise ValueError(f'Incomplete {kind} (HTTP {status}).')
    return size * 8 / float(elapsed) / 1e6, float(ttfb) * 1000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=10808, help='Local SOCKS5 port (default 10808)')
    parser.add_argument('--runs', type=int, default=3, help='Number of samples (default 3)')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.runs <= 20:
        parser.error('Use port 1–65535 and 1–20 runs')
    print(f'Testing via 127.0.0.1:{args.port}. About {27*args.runs} MB of traffic.', flush=True)
    results = []
    try:
        for i in range(args.runs):
            down, first = measure(args.port, False)
            up, _ = measure(args.port, True)
            results.append((down, up, first))
            print(f'{i+1}  ↓ {down:.2f} Mbps  ↑ {up:.2f} Mbps  first byte {first:.1f} ms', flush=True)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(f'Test stopped. Check the client and local SOCKS port. {exc}')
    down, up, first = (statistics.median(series) for series in zip(*results))
    print(f'Median  ↓ {down:.2f} Mbps  ↑ {up:.2f} Mbps  first byte {first:.1f} ms')


if __name__ == '__main__':
    main()
