# Dynamic DNS

Lightweight Python service for Cloudflare Dynamic DNS plus optional website/API health checks, SSL expiry monitoring, systemd unit observation, SMTP alerts, and daily reports. Designed for Raspberry Pi / Python 3.11 with stdlib-friendly dependencies.

## Features

- Automatic public IPv4 detection and Cloudflare DNS updates
- Config-driven HTTP health checks (default 60s interval) with hot reload
- SQLite persistence (checks, incidents, certificates, notification outbox, daily aggregates)
- SSL certificate monitoring (default 12h interval)
- Optional read-only systemd unit monitoring (no auto-restart)
- Optional Zoho-compatible SMTP alerts and 7:00 AM America/New_York daily reports
- Systemd service unit and git-based SSH deploy

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
cp config/endpoints.example.json config/endpoints.json
cp config/monitoring.example.json config/monitoring.json
```

Edit private `.env`, `config/endpoints.json`, and `config/monitoring.json` (all gitignored except examples).

```bash
python main.py
python main.py test-email
python main.py report-preview
python main.py report-preview --date 2026-03-08
python -m unittest discover -s tests -v
```

## Notes

- Relative paths resolve against the app directory (`DATABASE_PATH=data/monitoring.db` by default).
- Health/systemd check history defaults to 7 days; incidents are kept indefinitely.
- Missing SMTP or health config leaves DNS running.
- Daily reports cover the previous calendar day in the configured timezone (DST-aware) and persist aggregates so summaries survive check retention cleanup.

## Deployment

```bash
./deploy.sh
```

Deploy preserves remote `.env`, endpoint/monitoring configs, and SQLite history. It does not invent production credentials.

## Author

Developed by [Koester Ventures Inc.](https://koesterventures.com).
