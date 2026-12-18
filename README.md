# Dynamic DNS

Cloudflare Dynamic DNS plus host/health monitoring and a read-only Infrastructure API. No website frontend in this repo.

## Features

- Cloudflare Dynamic DNS (independent of monitoring)
- HTTP health checks with **HEALTHY / DEGRADED / DOWN / UNKNOWN** state machine
- Immediate in-cycle retries (default 2 at 5s/15s); cycle success does not increment failures
- DNS diagnostics (system + 1.1.1.1/8.8.8.8); monitoring-side DNS ≠ website downtime
- Shared infrastructure failure correlation; confirmed incidents only after threshold
- SSL certs, read-only systemd observation (threshold default 2, startup grace 60s)
- Host metrics via psutil (CPU consecutive non-blocking samples, mem/swap, disk, net, temps)
- Raspberry Pi hardware via sysfs/`vcgencmd` (temp/throttle/undervoltage/freq/fan; unavailable ≠ 0)
- Optional SMART (`smartctl -H`) and Docker CLI monitoring
- Software versions + daily apt simulation (never auto-install; default timeout 60s)
- DB/backup informational monitoring + collector heartbeat
- Email only for confirmed outages/recoveries (after delivered outage), systemd, SSL, IP, resources
- SQLite history: collect ~5s, persist ~60s; samples 7d / aggregates 90d / incidents indefinite
- FastAPI Infrastructure API on `127.0.0.1:8095` (`infrastructure-api.service`) + SSE
- On-demand centralized logs (journal/nginx/files/optional Docker) — never duplicated into SQLite

## Architecture (ports)

| Process | Bind | Role |
|---------|------|------|
| `dynamic-dns.service` | n/a | DNS + collectors (writes SQLite) |
| `infrastructure-api.service` | `127.0.0.1:8095` | Read-only status API + SSE |
| `websites.service` (other repo) | `127.0.0.1:8003` | Website FastAPI — **separate** |

Status-host Nginx proxies `/api/` and SSE `/api/v1/events` to **8095** with buffering disabled and basic auth. **Public `koesterventures.com` must not expose this API.** Template only: `deploy/nginx-status-api.example.conf` (deploy does not apply live Nginx/DNS).

## Health states & thresholds

| State | Meaning |
|-------|---------|
| `HEALTHY` | Cycle successes meet recovery threshold |
| `DEGRADED` | Failed cycles below `failure_threshold` — **no incident / no email** |
| `DOWN` | Failed cycles ≥ threshold — one confirmed incident + one outage notify |
| `UNKNOWN` | Not yet checked — not counted as uptime or downtime |

Defaults (overridable in `endpoints.json` / `monitoring.json`): check interval 60s, timeout 10s, **retries 2** at 5s/15s, **3** failed cycles → DOWN, **2** successes → recover. DEGRADED→HEALTHY is **not** outage recovery. Recovery email only after the outage notification was delivered.

Availability in daily reports uses **confirmed outage intervals** + known coverage (gaps/degraded/unverified reported separately). Soft-retired endpoints (removed from config) stay out of current SSL/inventory lists while history is preserved (schema v4+).

### Incident repair (Pi)

```bash
# Dry-run (default): list transient/stale/duplicate/retired repairs
python -m services.incident_repair --db data/monitoring.db
# Apply explicitly
python -m services.incident_repair --db data/monitoring.db --apply
```

Production private configs: update `failure_threshold` / `recovery_threshold` / retries in `endpoints.json`, set `systemd_failure_threshold: 2` and `software.command_timeout_seconds: 60` in `monitoring.json`. Do not commit secrets.

## Setup

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# Dev/tests (FastAPI TestClient): also install requirements-dev.txt (includes httpx2)
.venv/bin/pip install -r requirements-dev.txt
cp .env.example .env
cp config/endpoints.example.json config/endpoints.json
cp config/monitoring.example.json config/monitoring.json
python main.py
python infrastructure_api.py
python -m unittest discover -s tests -v
python -m compileall -q main.py infrastructure_api.py services/ storage/ api/
```

## API (read-only)

Auth is Nginx basic on the status host. See endpoint list in README history / contract for frontend worker.

Key paths: `/api/v1/overview`, `/server/*`, `/endpoints*`, `/services*`, `/containers`, `/certificates`, `/incidents*`, `/reports*`, `/notifications`, `/dns*`, SSE `/events` (reconnect if silent >45s), logs `/logs/sources`, `/logs`, `/logs/summary`, SSE `/logs/stream`.

Logging is configured under optional `logging` in `config/monitoring.json` (see `monitoring.example.json`). Raw logs are read on demand only. Least-privilege notes: journal (`systemd-journal`/`adm`), nginx log file read, Docker CLI only when feature-flagged with an explicit container allowlist. Nginx SSE template: `deploy/nginx-status-api.example.conf` (`/api/v1/logs/stream`).

## Pi / host dependencies

- Python 3.11+, `psutil`, `fastapi`, `uvicorn`
- Optional: `vcgencmd`, `smartctl`, `docker` CLI (no unrestricted socket use from this app)
- Read-only `systemctl show` / `list-units`

## Deployment

```bash
./deploy.sh
```

Preserves `.env`, private JSON, SQLite. Installs `dynamic-dns` + `infrastructure-api`, verifies independently. No website build, no live Nginx/DNS changes beyond the existing DDNS updater.

## Author

Developed by [Koester Ventures Inc.](https://koesterventures.com).
