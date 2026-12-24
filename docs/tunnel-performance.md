# VLESS and Trojan throughput

## Create a profile

1. Update an existing Linux panel with `sudo bash setup.sh --panel-only` from the complete updated checkout. This backs up the previous installation and restarts the panel. The database migration keeps existing inbounds on **Standard**.
2. Configure a valid TLS certificate in **SSL Certs** or provide your own certificate and key in **Advanced setup**. The server name must match your certificate. The panel checks whether it can load the key pair. The client verifies the certificate when it connects.
3. Choose **Quick Create → TCP → Throughput**. The panel preselects Throughput for new TCP connections when the panel certificate and key paths are configured. Choose a free port. WebSocket and legacy clients can use Standard. If no certificate is configured the legacy Standard mode can create an unencrypted transport.
4. Import the QR code or share link. With a recent Xray core you can instead download **Xray client JSON** and run `xray run -config ceylonproxy-1.json` using the actual downloaded filename. This starts a SOCKS5 listener on `127.0.0.1:10808`. The JSON uses flat outbound settings tested on Xray 26.12.22. Keep the file private.

[Quick Create preview](throughput-profile.png)

A profile applies to all users on one inbound. Create a separate inbound to compare speeds without changing other users’ links. The panel restarts Xray when applying an inbound change, which can interrupt existing connections. For rollback, edit the inbound, select **Standard**, save and re-import the links. API callers can request `"profile": "throughput"` on `/api/quick-create` or `/api/inbounds`. Omitting the profile on creation keeps the API's Standard behaviour.

## What changes

- **VLESS** uses the same Vision flow on the server, share links, QR, subscriptions and client JSON. This can reduce copying for eligible TLS 1.3 traffic. Vision clients may change UDP/443 behaviour, so check applications that require QUIC. Existing REALITY links with an empty flow now use the same Vision default as their server. [Xray VLESS flow](https://xtls.github.io/en/config/outbounds/vless.html)
- **Trojan** keeps TLS over TCP. Throughput preserves an IP supplied by the client when sniffing a domain for routing. This can avoid another lookup. Standard retains the earlier destination behaviour. [Xray inbound sniffing](https://xtls.github.io/en/config/inbound.html)
- **Both** use host TCP timeout defaults, TCP Fast Open and ordinary TCP on the listener. The panel requests BBR only when Linux lists it as allowed. No kernel or WireGuard routes are changed. The server and exported JSON enable TLS session resumption. An imported URL relies on client support. [Socket settings](https://xtls.github.io/en/config/transports/sockopt.html) · [TLS settings](https://xtls.github.io/en/config/transports/tls.html)

## Measure on your connection

Start the client with Standard selected, then run this on the client device. Select Throughput and repeat against the same server. Change the port if your app uses a different local SOCKS5 listener.

```bash
python3 tests/measure_client.py --port 10808 --runs 3
```

The script sends a 25 MB download and a 2 MB upload through the local SOCKS5 proxy to Cloudflare per run. Three samples consume about 81 MB plus overhead per profile. It stops on a failed proxy and checks the transfer sizes. Compare median upload, download and time to first byte, which includes handshake time. Repeat at different times and keep the faster stable profile for the local route. The panel's existing Speed Test runs on the VPS and measures a different path.

## Local test results

These are **same-machine loopback rates**. They measure the processing path across a real Xray client, Xray server and temporary HTTPS origin, all on one Mac. The test uses fresh credentials, a temporary certificate and loopback-only listeners. Its test routing limits forwarding to the local origin port. It does not use a production database, a public test service or a live VPN account.

The main run used Xray 26.12.22 for macOS ARM64 and native ARM64 curl 8.23.0 with OpenSSL 4.1.1. The table reports medians of 12 transfers per direction and profile after one warm-up. The order reverses each round. Each transfer was 128 MiB.

| Protocol | Profile | Download, Gbps | Upload, Gbps | First byte, ms |
|---|---|---:|---:|---:|
| VLESS | Standard | 16.99 | 15.84 | 2.28 |
| VLESS | Throughput | 24.95 | 19.68 | 2.29 |
| Trojan | Standard | 15.86 | 10.59 | 2.27 |
| Trojan | Throughput | 16.83 | 10.91 | 2.37 |

On this run VLESS moved about 47% more data per second downstream and 24% more upstream. A seven-run native check at 64 MiB also favoured Vision. Trojan was close in the shorter test, with upload fractionally slower. No clear first-byte improvement was observed.

A separate seven-run 64 MiB check with the system curl 8.14.1 (x86_64, LibreSSL) gave about 1.37 Gbps download and 1.20–1.22 Gbps upload across all four cases. This illustrates the sensitivity to the client implementation. Neither run exercises Linux BBR, Linux splice, ISP limits, remote DNS, radio loss or VPS capacity. No live internet speedup is established.

To repeat the local test, install the panel's Python dependencies and put Xray, OpenSSL and curl on PATH. The benchmark generates temporary files and terminates the local processes on exit.

```bash
python3 -B tests/benchmark_tunnel.py --xray /path/to/xray --runs 12 --mib 128
```
