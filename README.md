# NEXUS — Network Monitoring and Diagnostic Dashboard

A local, cross-platform network diagnostic web application built with **Python, Flask, SQLite, HTML5, CSS3, Vanilla JavaScript, Chart.js, requests, psutil, dnspython, and pytest**.

A flat dark-maroon web interface built for inspecting real network telemetry without fabricated metrics or mock fallback values.

## Features

- **Network overview (`/`)**: Derived connectivity state (`Connected`, `Partially available`, `Unreachable`, `Testing`, or `Unknown`), open telemetry strip (latency, packet loss, DNS status, HTTP duration, local IP), sequential `Run full diagnostic` action, Chart.js trend graph with series filters (`All`, `ICMP`, `DNS`, `HTTP`), and recent activity table.
- **Ping & latency (`/ping-latency`)**: Bounded ICMP reachability, latency, and packet loss workbench computing real `min`, `avg`, `max`, `median`, and sample `std_dev` RTT via Python's `statistics` module, packet loss percentage `(lost / total) * 100`, probe RTT distribution chart, and collapsible raw command output.
- **DNS lookup (`/dns`)**: Real resolution via `dnspython` supporting `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CNAME` records with TTL, priority (for MX), resolver metadata, copy buttons on record values, and measured resolution time.
- **Traceroute (`/traceroute`)**: OS-aware `tracert` / `traceroute` runner rendering a sequential route view and hop table. Silent or filtered hops are shown explicitly as timeouts (`* * *`)—missing routers are never invented.
- **HTTP test (`/http-test`)**: Safe HTTP/HTTPS GET inspector with strict SSRF validation (initial URL and every redirect hop), native OS trust via `truststore` and `certifi` (plus an optional unchecked-by-default `allow_insecure_tls` checkbox for individual checks), capped redirects (`5`), capped response body reading (`512 KB`), duration, final URL copy button, and response headers summary.
- **Network info (`/network-info`)**: Local hostname, FQDN, OS details, primary local IP, and active interface inventory (IPv4/IPv6, MTU, link speed, TX/RX counters) via `psutil` with copy buttons on IPs, plus an explicit opt-in public IP lookup toggle (off by default).
- **History & reports (`/history-reports`)**: SQLite-backed table with search, filtering, allowlisted sorting with directional indicators (`▲`/`▼`), pagination, detail inspection, per-row delete, confirmed clear-all (`?confirm=true`), and sanitized CSV export with optional redaction of local IP/sensitive fields and CSV formula-injection escaping.

## Project Structure

```text
network-monitoring-dashboard/
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── database/
│   ├── __init__.py
│   ├── database.py
│   └── schema.sql
├── services/
│   ├── __init__.py
│   ├── connectivity_service.py
│   ├── latency_service.py
│   ├── packet_loss_service.py
│   ├── dns_service.py
│   ├── traceroute_service.py
│   ├── http_service.py
│   └── network_info_service.py
├── utils/
│   ├── __init__.py
│   ├── validators.py
│   └── report_generator.py
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── ping_latency.html
│   ├── dns.html
│   ├── traceroute.html
│   ├── http_test.html
│   ├── network_info.html
│   └── history_reports.html
├── static/
│   ├── css/
│   │   ├── main.css
│   │   ├── components.css
│   │   └── responsive.css
│   └── js/
│       ├── app.js
│       ├── dashboard.js
│       ├── diagnostics.js
│       ├── charts.js
│       └── vendor/
│           └── chart.umd.min.js
└── tests/
    ├── test_api.py
    ├── test_database.py
    └── test_validation.py
```

## Setup and Running

1. Move into the project directory:

   ```bash
   cd network-monitoring-dashboard
   ```

2. (Recommended) Create and activate a virtual environment:

   ```bash
   python -m venv .venv
   # Windows PowerShell
   .venv\Scripts\Activate.ps1
   # Linux / macOS
   source .venv/bin/activate
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Start the local server (`127.0.0.1:5000`, `debug=False`):

   ```bash
   python app.py
   ```

5. Open `http://127.0.0.1:5000` in your browser.

For production WSGI serving on Windows instead of Flask's development server, you can run `waitress` (e.g., `waitress-serve --listen=127.0.0.1:5000 app:app`).

Chart.js is bundled locally under `static/js/vendor/chart.umd.min.js`, so graphs work offline in laboratory environments.

## API Contract

Every JSON API endpoint responds with:

```json
{
  "ok": true,
  "data": {},
  "error": null
}
```

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/dashboard/summary` | Latest metrics, derived connectivity status, chart series, and recent records |
| `POST` | `/api/diagnostics/connectivity` | Bounded ICMP reachability check (`{ target, count? }`) |
| `POST` | `/api/diagnostics/latency` | ICMP RTT stats (`{ target, count? }`) |
| `POST` | `/api/diagnostics/packet-loss` | ICMP packet delivery & loss % (`{ target, count? }`) |
| `POST` | `/api/diagnostics/dns` | DNS lookup (`{ domain, record_type }`) |
| `POST` | `/api/diagnostics/traceroute` | Hop-by-hop trace (`{ target, max_hops? }`) |
| `POST` | `/api/diagnostics/http` | Safe HTTP/HTTPS probe (`{ url }`) |
| `GET` | `/api/network/info` | Local interface stats (`?include_public_ip=true|false`) |
| `GET` | `/api/history` | Paginated, filterable, sortable diagnostic history |
| `DELETE` | `/api/history` | Delete one row (`?id=<int>`) or clear all stored history (`?confirm=true`) |
| `GET` | `/api/reports/export` | Download sanitized CSV (`?exclude_sensitive=true|false`) |

## Security Controls

- Strict hostname, IP, DNS record type, probe count (`1–20`), and max hop (`1–30`) validation.
- Safe `subprocess.run([...], shell=False)` argument lists with explicit timeouts and OS detection.
- SSRF protection on `/api/diagnostics/http`: `http`/`https` schemes only, standard ports (`80, 443, 8080, 8443`), DNS resolution check blocking loopback (`127.0.0.0/8`, `::1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), multicast, reserved, and private ranges by default, re-validated on every redirect hop.
- TLS verification enabled by default using `truststore` + `certifi`, capped redirects (`5`), capped response read (`512 KB`), with an optional per-request `allow_insecure_tls` fallback clearly labeled as skipped.
- Lightweight `Origin` and `Sec-Fetch-Site` checks rejecting cross-origin state-changing (`POST`/`DELETE`) requests while allowing same-origin and non-browser CLI clients.
- Full history deletion requires explicit `?confirm=true`.
- Runtime-generated `SECRET_KEY` via `secrets.token_hex(32)` when `NEXUS_SECRET_KEY` is unset.
- Parameterized SQLite queries and strict allowlists for sorting columns and directions.
- CSV filename sanitization and formula-injection prefix escaping (`=`, `+`, `-`, `@`, tab, CR).
- Content Security Policy (CSP), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

## Running Automated Tests

All tests mock network calls so the suite runs fast and completely offline:

```bash
python -m pytest -v
```
