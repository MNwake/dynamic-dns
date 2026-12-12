# Dynamic DNS

Cloudflare Dynamic DNS plus host/health monitoring and a read-only Infrastructure API. No website frontend in this repo.

## Features

- Cloudflare Dynamic DNS (independent of monitoring)
- HTTP health checks, SSL certs, read-only systemd observation (configured vs discovered)
- Host metrics via psutil (CPU consecutive non-blocking samples, mem/swap, disk, net, temps)
- Raspberry Pi hardware via sysfs/`vcgencmd` (temp/throttle/undervoltage/freq/fan; unavailable ≠ 0)
- Optional SMART (`smartctl -H`) and Docker CLI monitoring
- Software versions + daily apt simulation (never auto-install)
- DB/backup informational monitoring + collector heartbeat
- Resource alerts with hysteresis through NotificationService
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
