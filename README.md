# Dynamic DNS

A lightweight Python service that automatically updates Cloudflare DNS records when a server's public IP address changes. Designed for self-hosted websites, APIs, and Raspberry Pi servers.

## Features

- Automatic public IPv4 detection and DNS updates
- Cloudflare API integration
- Website and API health monitoring (config-driven, hot-reload)
- Configurable check intervals
- Automatic error recovery
- Modular service architecture
- Systemd integration
- Git-based deployment over SSH

## Setup

Install dependencies:

```bash
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and configure your Cloudflare credentials.

For health monitoring, copy `config/endpoints.example.json` to `config/endpoints.json` and edit your targets. Production `endpoints.json` is gitignored. If the file is missing or invalid at startup, DNS keeps running.

Run the application:

```bash
python main.py
```

Run unit tests:

```bash
python -m unittest discover -s tests -v
```

## Health monitoring

Endpoints are defined in JSON (`HEALTH_CONFIG_PATH`). Defaults apply unless overridden per endpoint. The app reloads the file when its mtime changes (`HEALTH_CONFIG_RELOAD_INTERVAL`)—add, remove, enable, or disable sites without restarting. Checks run concurrently in a bounded thread pool and never block DNS updates.

## Deployment

Configure `deploy.sh` with your remote server details, then run:

```bash
./deploy.sh
```

The deployment script handles repository updates, dependency installation, and systemd service management. It creates `config/` on the remote and copies an initial `endpoints.json` only when the remote file does not already exist (never overwrites production config).

## Roadmap

- SSL certificate expiration monitoring
- Email outage and recovery notifications
- Automated testing and CI/CD

## Author

Developed by [Koester Ventures Inc.](https://koesterventures.com).