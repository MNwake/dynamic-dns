# Dynamic DNS

A lightweight Python service that updates Cloudflare DNS when a public IP changes, and optionally monitors website/API health, SSL certificates, and local systemd units on a Raspberry Pi.

## Features

- Automatic public IPv4 detection and Cloudflare DNS updates
- Config-driven HTTP health checks with hot reload
- SQLite persistence for checks, incidents, certificates, and notification outbox
- SSL certificate expiry/renewal monitoring
- Optional SMTP alerts (Zoho-compatible) and daily reports (America/New_York by default)
- Optional read-only systemd unit monitoring (no auto-restart)
- Systemd integration and git-based SSH deploy

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Optional monitoring:
cp config/endpoints.example.json config/endpoints.json
cp config/monitoring.example.json config/monitoring.json
```

Run:

```bash
python main.py
```

CLI helpers (no production side effects beyond optional SMTP):

```bash
python main.py test-email
python main.py report-preview
python main.py report-preview --date 2026-03-08
```

Tests:

```bash
python -m unittest discover -s tests -v
```

## Monitoring notes

- `config/endpoints.json` and `config/monitoring.json` are gitignored private configs.
- Relative paths resolve against the app directory.
- Missing/invalid health config or SQLite issues log errors and leave DNS running.
- Notifications require SMTP env vars; without them the app still monitors and queues nothing deliverable.
- Daily reports use the previous calendar day in `REPORT_TIMEZONE` / monitoring settings (DST-aware).
- Endpoints inherit a default `check_interval` of 60 seconds unless overridden.
- Health-check history retention defaults to 7 days (`monitoring.json` → `retention.health_checks_days`); incidents are kept indefinitely by default.

## Deployment

```bash
./deploy.sh
```

Deploy preserves remote `.env`, `endpoints.json`, `monitoring.json`, and the SQLite database. It creates `config/` and `data/`, initializes schema safely, and never wipes history.

To enable email later on an existing host: add `SMTP_*` / `EMAIL_*` to remote `.env` (`chmod 600`), copy `monitoring.example.json` if needed, then `sudo systemctl restart dynamic-dns`.

## Roadmap

- Richer notification templates / more transports
- Automated CI

## Author

Developed by [Koester Ventures Inc.](https://koesterventures.com).
