#!/usr/bin/env bash

set -euo pipefail

# ==========================================
# Configuration
# ==========================================

REMOTE_HOST="${REMOTE_HOST:-raspi}"
REMOTE_DIR="${REMOTE_DIR:-/home/theokoester/dev/utils/dynamic-dns}"
SERVICE_NAME="dynamic-dns"
BRANCH="${BRANCH:-main}"

cd "$(dirname "$0")"

REPO_URL=$(git remote get-url origin)

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"
}

# ==========================================
# Validate local repository
# ==========================================

log "Preparing deployment"

if [[ -n "$(git status --porcelain)" ]]; then
    log "ERROR: Uncommitted changes detected"
    exit 1
fi

if [[ -n "$(git ls-files .env)" ]]; then
    log "ERROR: .env is tracked by Git"
    exit 1
fi

git fetch origin "$BRANCH"

if [[ "$(git rev-parse HEAD)" != \
      "$(git rev-parse "origin/$BRANCH")" ]]; then
    log "ERROR: Local changes must be pushed first"
    exit 1
fi

# ==========================================
# Prepare remote directory
# ==========================================

log "Preparing remote directory"

ssh "$REMOTE_HOST" bash -s -- "$REMOTE_DIR" <<'REMOTE'

set -euo pipefail

REMOTE_DIR="$1"

mkdir -p "$REMOTE_DIR"

REMOTE

# ==========================================
# Clone or update repository
# ==========================================

log "Updating remote repository"

ssh "$REMOTE_HOST" bash -s -- \
    "$REMOTE_DIR" "$REPO_URL" "$BRANCH" <<'REMOTE'

set -euo pipefail

REMOTE_DIR="$1"
REPO_URL="$2"
BRANCH="$3"

if [[ ! -d "$REMOTE_DIR/.git" ]]; then

    echo "Cloning repository"

    git clone \
        --branch "$BRANCH" \
        "$REPO_URL" \
        "$REMOTE_DIR"

else

    echo "Pulling latest changes"

    cd "$REMOTE_DIR"

    if [[ "$(git branch --show-current)" != "$BRANCH" ]]; then
        echo "ERROR: Unexpected remote Git branch"
        exit 1
    fi

    git pull --ff-only origin "$BRANCH"

fi

REMOTE

# ==========================================
# Configure environment
# ==========================================

if ssh "$REMOTE_HOST" "test -f '$REMOTE_DIR/.env'"; then

    log "Preserving existing remote .env"

else

    if [[ ! -f ".env" ]]; then
        log "ERROR: Local .env file not found"
        exit 1
    fi

    log "Transferring initial environment configuration"

    ssh "$REMOTE_HOST" \
        "umask 077; cat > '$REMOTE_DIR/.env'" < .env

fi

# ==========================================
# Health endpoint configuration (optional)
# ==========================================

log "Preparing remote health config directory"

ssh "$REMOTE_HOST" bash -s -- "$REMOTE_DIR" <<'REMOTE'

set -euo pipefail

REMOTE_DIR="$1"
mkdir -p "$REMOTE_DIR/config"

REMOTE

if [[ -f "config/endpoints.json" ]]; then

    if ssh "$REMOTE_HOST" "test -f '$REMOTE_DIR/config/endpoints.json'"; then

        log "Preserving existing remote health endpoints config"

    else

        log "Transferring initial health endpoints configuration"

        scp "config/endpoints.json" \
            "$REMOTE_HOST:$REMOTE_DIR/config/endpoints.json"

    fi

else

    log "No local config/endpoints.json; remote may run DNS-only"

fi

# ==========================================
# Install application and service
# ==========================================

log "Installing application"

ssh "$REMOTE_HOST" bash -s -- \
    "$REMOTE_DIR" "$SERVICE_NAME" <<'REMOTE'

set -euo pipefail

REMOTE_DIR="$1"
SERVICE_NAME="$2"

SERVICE_USER=$(id -un)
SERVICE_GROUP=$(id -gn)

cd "$REMOTE_DIR"

chmod 600 .env

# ==========================================
# Python environment
# ==========================================

if [[ ! -d ".venv" ]]; then

    echo "Creating Python virtual environment"

    python3 -m venv .venv

fi

echo "Installing Python dependencies"

.venv/bin/python -m pip install \
    -r requirements.txt

# ==========================================
# Validate Python source
# ==========================================

echo "Validating Python source"

.venv/bin/python -m compileall \
    -q main.py services/

# ==========================================
# Validate environment
# ==========================================

echo "Validating environment configuration"

.venv/bin/python - <<'PYTHON'

import os
from dotenv import load_dotenv

load_dotenv(".env")

required = [
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ZONE_ID",
    "CLOUDFLARE_RECORD_ID",
    "CLOUDFLARE_RECORD_NAME",
]

missing = [
    key for key in required
    if not os.getenv(key)
]

if missing:
    raise SystemExit(
        "Missing configuration: " + ", ".join(missing)
    )

print("Environment configuration valid")

PYTHON

# ==========================================
# Install systemd service
# ==========================================

echo "Installing systemd service"

sed \
    -e "s|__SERVICE_USER__|$SERVICE_USER|g" \
    -e "s|__SERVICE_GROUP__|$SERVICE_GROUP|g" \
    -e "s|__INSTALL_DIR__|$REMOTE_DIR|g" \
    "systemd/$SERVICE_NAME.service" \
    | sudo tee \
    "/etc/systemd/system/$SERVICE_NAME.service" \
    > /dev/null

sudo systemctl daemon-reload

sudo systemctl enable "$SERVICE_NAME.service"

# ==========================================
# Restart application
# ==========================================

echo "Restarting $SERVICE_NAME"

sudo systemctl restart "$SERVICE_NAME.service"

sleep 3

# ==========================================
# Verify service
# ==========================================

if ! sudo systemctl is-active \
    --quiet "$SERVICE_NAME.service"; then

    echo "ERROR: Service failed to start"

    sudo journalctl \
        -u "$SERVICE_NAME.service" \
        -n 30 \
        --no-pager

    exit 1

fi

# ==========================================
# Deployment results
# ==========================================

sudo systemctl status \
    "$SERVICE_NAME.service" \
    --no-pager

sudo journalctl \
    -u "$SERVICE_NAME.service" \
    -n 10 \
    --no-pager

REMOTE

log "Deployment successful"