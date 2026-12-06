# Dynamic DNS

A lightweight Python service that automatically updates Cloudflare DNS records when a server's public IP address changes. Designed for self-hosted websites, APIs, and Raspberry Pi servers.

## Features

- Automatic public IPv4 detection and DNS updates
- Cloudflare API integration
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

Run the application:

```bash
python main.py
```

## Deployment

Configure `deploy.sh` with your remote server details, then run:

```bash
./deploy.sh
```

The deployment script handles repository updates, dependency installation, and systemd service management.

## Roadmap

- Website and API health monitoring
- SSL certificate expiration monitoring
- Email outage and recovery notifications
- Automated testing and CI/CD

## Author

Developed by [Koester Ventures Inc.](https://koesterventures.com).