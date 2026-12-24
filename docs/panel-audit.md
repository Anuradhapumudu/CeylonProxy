# CeylonProxy performance and usability audit

The main savings are in the management panel. The panel and Xray share VPS resources, but a shorter API response does not establish a higher tunnel throughput. The existing Xray routing, transport defaults, WireGuard MTU and kernel tuning were left in place.

[Desktop preview](dashboard-desktop.png) · [Mobile preview](dashboard-mobile.png) · Both previews use synthetic server data.

## Measured changes

Local benchmark on Apple silicon with Python 3.12, Flask 3.1 and a temporary SQLite database. Each measurement is the median of 11 runs after a warm-up. The fixture has 100 inbounds and 50 clients per inbound. It starts from the pre-audit panel at `a19479b` with the existing upload fix. OS and network commands are stubbed. Times include JSON serialization and exclude network latency, service restarts and browser rendering.

| Operation | Before | After | Change |
|---|---:|---:|---:|
| Inbound list as requested by the UI | 19.5 ms | 9.0 ms | 54% less time |
| Full inbound API with existing fields | 19.5 ms | 12.7 ms | 35% less time |
| Uncompressed UI list | 1,230,805 B | 744,805 B | 39% smaller |
| SQL reads per list | 101 | 2 | 99 fewer |
| Generate and serialize Xray config | 35.0 ms | 15.9 ms | 55% less time |
| SQL reads per configuration | 305 | 3 | 302 fewer |
| API calls on dashboard entry | 4 | 1 | Stats include disk and WireGuard |
| API calls per normal refresh | 2 | 1 | Browser pauses when hidden |

To reproduce from the repository root in an environment with Flask 3 and Flask-Compress installed, run the following commands. The baseline can be any trusted older checkout. Absolute times vary by machine.

```bash
python3 -B -m unittest discover -s tests -v
python3 -B tests/benchmark_panel.py
python3 -B tests/benchmark_panel.py /path/to/older/checkout/panel
```

With Python Playwright and its browsers installed, run `python3 -B tests/browser_smoke.py` and `python3 -B tests/browser_smoke.py --browser webkit`. These checks intercept requests locally and use a temporary database.

## What changed and why

- **Database and response size.** The old handler queried clients separately for every inbound. The new handler reads both tables in a consistent snapshot, groups clients once and adds lookup indexes to existing databases at startup. Configuration generation also reads global settings once. The panel requests a smaller projection without client passwords, UUIDs or private configuration blobs. The original authenticated API still returns the full records for compatibility.
- **Background work.** The old log view started a timer on every visit and cleared a different timer on exit. Each visible view now owns one polling loop. Requests have a deadline and the next poll waits for the current one to finish. The dashboard shares short-lived service checks and defers external IP checks to background workers with a one-minute cache. Host counters continue sampling every five seconds with no subprocess per sample. Up to 60 samples are held in memory.
- **Accurate feedback.** CPU percentages use successive readings. Memory uses binary units. Traffic follows the Linux default interface instead of assuming eth0. The first rate appears after two counter readings. The dashboard reports interface state, handshake and TCP socket counts separately. An interface being up does not establish that every connection uses it. The speed test rejects incomplete transfers and HTTP errors and prevents duplicate concurrent tests in a panel process.
- **Interaction.** The dashboard groups VPN controls, resource usage, traffic and service details. The chart offers two time ranges and numeric rates. A native dialog keeps keyboard focus inside it and Escape closes it. Form labels, focus indicators, mobile navigation, reduced motion, error feedback and destructive-action confirmations reduce ambiguity. Search, pagination and incremental client rows limit the number of elements created at once.
- **Loading.** The browser reads the stylesheet, icon subset and script from the panel. A small SVG chart replaces the remote chart dependency. The QR generator is loaded when a share link is opened. Third-party notices are in [the vendor license](../panel/static/vendor/LICENSE.txt).
- **Configuration changes.** The panel serializes Xray configuration application, validates when the Xray binary is present, replaces the file atomically and avoids repeating successful firewall commands for unchanged ports. A failed reload now reports that the database change was saved. Review the error and the saved entry before retrying. There is no automatic database rollback.

## Updating an existing Linux panel

Run `sudo bash setup.sh --panel-only` from the complete updated checkout on the server. This checks that the existing virtual environment and database are present, checks the source files, backs up the installed panel code and SQLite database, copies the new files, and restarts only `ceylonproxy-panel`. It does not install dependencies or reconfigure Xray, WireGuard or the firewall. Keep the printed backup directory private. The normal setup command still changes system packages, services, network settings and the firewall.

After the restart, verify the sign-in page and check that the dashboard populates within two sampling intervals. Open Inbounds, inspect an existing client and check Xray service status. If the panel fails, inspect `journalctl -u ceylonproxy-panel -n 50`. The previous code, templates and static files are in the printed backup directory. Restore the database only if needed, after stopping the panel and preserving any later changes.

## Remaining priorities

| Priority | Finding | Recommended follow-up |
|---|---|---|
| High | Client configuration files in version control contain literal client identifiers. | Review repository access. Replace any exposed active credentials, revoke the old entries and distribute new profiles privately. Keep examples free of working credentials. |
| High | Fresh installs still start with a predictable admin account, and the panel can serve HTTP without a certificate. | Change the initial password before allowing external access. Plan a unique first-run password, adaptive password hashing with migration, TLS-only administration, restricted service permissions and request protection for state changes. |
| High | Client quota and expiry values are stored, but the config builder selects clients by the enable flag. | Treat limits as metadata until accounting and enforcement have end-to-end tests. |
| Medium | A client edit can still cause a full Xray restart. A failed reload may leave a difference between stored and active configuration. | Test batched changes or supported runtime user updates and implement rollback before relying on uninterrupted client updates. |
| Medium | Search and pagination limit DOM work but still fetch the complete compact list. | At larger scale, measure compressed transfer size and memory, then evaluate server-side search and pagination. |
| Medium | The setup script attempts BBR and queue tuning without verifying effective kernel settings. The web service uses Flask's built-in server. | Measure live behaviour first. Test a production server with a shared status store or one process and a managed sampler lifecycle before adding workers. |

## Checking actual VPN speed

Use an authorized client and a server you control. Compare the same client, destination, time window and payload with and without the tunnel. Repeat at least five times in each condition, alternating the order. Keep protocol, MTU and other settings fixed for the first comparison. Record median upload/download, latency under load, packet loss, CPU usage and retransmissions. Repeat at peak and off-peak times. Change one setting at a time and keep a rollback point.

The panel's Speed Test uses about 27 MB and measures the VPS's connection to Cloudflare plus ICMP latency to 1.1.1.1. It cannot isolate the client-to-VPS leg. A slow direct connection suggests investigating the host or upstream path first. If only the tunnel slows down, compare CPU saturation, loss and path MTU before altering transport settings.

## Verification boundaries

Chromium and WebKit were exercised using temporary database records and simulated server services at widths from 320 to 1440 pixels. Checks covered login, input validation, QR generation, keyboard dismissal, filtering, tab changes, log polling and mobile navigation. An automated accessibility scan on the tested Chromium views reported no violations for the selected WCAG A/AA rules. Manual screen reader testing remains useful. The panel-only updater was exercised on a temporary installation with a simulated service manager. A live Linux VPS, Xray restart, real WireGuard session and end-to-end throughput were outside these tests.
