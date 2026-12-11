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

mkdir -p "$REMOTE_DIR" "$REMOTE_DIR/config" "$REMOTE_DIR/data"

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
# Private configs (never overwrite production)
# ==========================================

log "Preparing remote private config files"

ssh "$REMOTE_HOST" bash -s -- "$REMOTE_DIR" <<'REMOTE'

set -euo pipefail

REMOTE_DIR="$1"
mkdir -p "$REMOTE_DIR/config" "$REMOTE_DIR/data"

REMOTE

copy_private_if_absent() {
    local relative="$1"
    local label="$2"

    if [[ -f "$relative" ]]; then
        if ssh "$REMOTE_HOST" "test -f '$REMOTE_DIR/$relative'"; then
            log "Preserving existing remote $label"
        else
            log "Transferring initial $label"
            scp "$relative" "$REMOTE_HOST:$REMOTE_DIR/$relative"
            ssh "$REMOTE_HOST" "chmod 600 '$REMOTE_DIR/$relative'"
        fi
    else
        log "No local $relative; remote may run without it"
    fi
}

copy_private_if_absent "config/endpoints.json" "health endpoints config"
copy_private_if_absent "config/monitoring.json" "monitoring settings"

# Preserve SQLite history explicitly (never wipe)
if ssh "$REMOTE_HOST" "test -f '$REMOTE_DIR/data/monitoring.db'"; then
    log "Preserving existing remote SQLite database"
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

mkdir -p config data
chmod 700 data || true
chmod 600 .env 2>/dev/null || true
chmod 600 config/endpoints.json 2>/dev/null || true
chmod 600 config/monitoring.json 2>/dev/null || true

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
    -q main.py services/ storage/

# Safe schema init / migration (creates DB if missing; keeps history)
echo "Ensuring SQLite schema"

.venv/bin/python - <<'PYTHON'
from pathlib import Path
import os
from dotenv import load_dotenv
from storage import SQLiteStorage

load_dotenv(".env")
db_path = Path(os.getenv("DATABASE_PATH", "data/monitoring.db"))
if not db_path.is_absolute():
    db_path = Path.cwd() / db_path
storage = SQLiteStorage(db_path)
storage.close()
print(f"SQLite ready at {db_path}")
PYTHON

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
print(
    "SMTP tip: to enable email on an existing host, add SMTP_HOST, "
    "SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, EMAIL_FROM, EMAIL_TO "
    "to .env (chmod 600), optionally copy config/monitoring.example.json "
    "to config/monitoring.json, then: sudo systemctl restart dynamic-dns"
)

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
log "SMTP on existing host: edit remote .env with SMTP_*/EMAIL_*, ensure config/monitoring.json exists, restart dynamic-dns"
