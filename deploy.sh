#!/usr/bin/env bash

set -euo pipefail

# ==========================================
# Configuration (override via env)
# ==========================================

REMOTE_HOST="${REMOTE_HOST:-raspi}"
REMOTE_DIR="${REMOTE_DIR:-/home/theokoester/dev/utils/dynamic-dns}"
SERVICE_NAME="dynamic-dns"
API_SERVICE_NAME="infrastructure-api"
BRANCH="${BRANCH:-main}"

cd "$(dirname "$0")"

REPO_URL=$(git remote get-url origin)

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"
}

step=0
step_log() {
    step=$((step + 1))
    log "Step ${step}: $1"
}

# 1) Validate local repository
step_log "Validate local repository"

if [[ -n "$(git status --porcelain)" ]]; then
    log "ERROR: Uncommitted changes detected"
    exit 1
fi

if [[ -n "$(git ls-files .env)" ]]; then
    log "ERROR: .env is tracked by Git"
    exit 1
fi

# 2) Ensure local branch matches remote before deploy
step_log "Fetch and verify branch ${BRANCH}"
git fetch origin "$BRANCH"

if [[ "$(git rev-parse HEAD)" != \
      "$(git rev-parse "origin/$BRANCH")" ]]; then
    log "ERROR: Local changes must be pushed first"
    exit 1
fi

# 3) Prepare remote runtime directories
step_log "Prepare remote directories on ${REMOTE_HOST}"
ssh "$REMOTE_HOST" bash -s -- "$REMOTE_DIR" <<'REMOTE'
set -euo pipefail
REMOTE_DIR="$1"
mkdir -p "$REMOTE_DIR" "$REMOTE_DIR/config" "$REMOTE_DIR/data"
chmod 700 "$REMOTE_DIR/data" || true
REMOTE

# 4-5) Clone or pull repository
step_log "Clone or update remote repository"
ssh "$REMOTE_HOST" bash -s -- \
    "$REMOTE_DIR" "$REPO_URL" "$BRANCH" <<'REMOTE'
set -euo pipefail
REMOTE_DIR="$1"
REPO_URL="$2"
BRANCH="$3"
if [[ ! -d "$REMOTE_DIR/.git" ]]; then
    echo "Cloning repository"
    git clone --branch "$BRANCH" "$REPO_URL" "$REMOTE_DIR"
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

# 6) Preserve or seed .env (never overwrite existing)
step_log "Configure remote .env (preserve if present)"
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

# 7-8) Preserve or seed private configs (never overwrite)
step_log "Configure remote private JSON configs (preserve if present)"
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

# 9) Preserve SQLite history
step_log "Confirm SQLite database will be preserved"
if ssh "$REMOTE_HOST" "test -f '$REMOTE_DIR/data/monitoring.db'"; then
    log "Preserving existing remote SQLite database"
else
    log "No remote DB yet; schema will be created on install"
fi

# 10-19) Install, validate, migrate, restart, verify (DNS + API independently)
step_log "Install application, migrate schema, restart services"
ssh "$REMOTE_HOST" bash -s -- \
    "$REMOTE_DIR" "$SERVICE_NAME" "$API_SERVICE_NAME" <<'REMOTE'
set -euo pipefail
REMOTE_DIR="$1"
SERVICE_NAME="$2"
API_SERVICE_NAME="$3"
SERVICE_USER=$(id -un)
SERVICE_GROUP=$(id -gn)
cd "$REMOTE_DIR"

mkdir -p config data
chmod 700 data || true
chmod 600 .env 2>/dev/null || true
chmod 600 config/endpoints.json 2>/dev/null || true
chmod 600 config/monitoring.json 2>/dev/null || true

echo "Step remote: Python venv + deps (psutil, fastapi, uvicorn, ...)"
if [[ ! -d ".venv" ]]; then
    python3 -m venv .venv
fi
.venv/bin/python -m pip install -r requirements.txt

echo "Step remote: compileall validation"
.venv/bin/python -m compileall -q main.py infrastructure_api.py services/ storage/ api/

echo "Step remote: SQLite schema migrate/init (preserves existing DB)"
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

echo "Step remote: validate required Cloudflare env"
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
missing = [key for key in required if not os.getenv(key)]
if missing:
    raise SystemExit("Missing configuration: " + ", ".join(missing))
print("Environment configuration valid")
print(
    "Optional: SERVER_MONITOR_ENABLED, DOCKER_MONITOR_ENABLED, "
    "INFRASTRUCTURE_API_HOST/PORT (default 127.0.0.1:8095). "
    "Website FastAPI stays on 127.0.0.1:8003 (websites.service) — separate. "
    "Do not proxy this API from public koesterventures.com; status host only."
)
PYTHON

install_unit() {
    local name="$1"
    sed \
        -e "s|__SERVICE_USER__|$SERVICE_USER|g" \
        -e "s|__SERVICE_GROUP__|$SERVICE_GROUP|g" \
        -e "s|__INSTALL_DIR__|$REMOTE_DIR|g" \
        "systemd/$name.service" \
        | sudo tee "/etc/systemd/system/$name.service" > /dev/null
}

echo "Step remote: install systemd units"
install_unit "$SERVICE_NAME"
install_unit "$API_SERVICE_NAME"
sudo systemctl daemon-reload
sudo systemctl enable "$SERVICE_NAME.service"
sudo systemctl enable "$API_SERVICE_NAME.service"

echo "Step remote: restart dynamic-dns (monitoring collector)"
sudo systemctl restart "$SERVICE_NAME.service"
sleep 3
if ! sudo systemctl is-active --quiet "$SERVICE_NAME.service"; then
    echo "ERROR: $SERVICE_NAME failed to start"
    sudo journalctl -u "$SERVICE_NAME.service" -n 30 --no-pager
    exit 1
fi

echo "Step remote: restart infrastructure-api (read-only API on 127.0.0.1:8095)"
sudo systemctl restart "$API_SERVICE_NAME.service"
sleep 2
if ! sudo systemctl is-active --quiet "$API_SERVICE_NAME.service"; then
    echo "ERROR: $API_SERVICE_NAME failed to start"
    sudo journalctl -u "$API_SERVICE_NAME.service" -n 30 --no-pager
    exit 1
fi

echo "Step remote: verify monitoring service independently"
sudo systemctl status "$SERVICE_NAME.service" --no-pager || true
sudo journalctl -u "$SERVICE_NAME.service" -n 15 --no-pager || true

echo "Step remote: verify Infrastructure API independently"
sudo systemctl status "$API_SERVICE_NAME.service" --no-pager || true
API_HOST="${INFRASTRUCTURE_API_HOST:-127.0.0.1}"
API_PORT="${INFRASTRUCTURE_API_PORT:-8095}"
if command -v curl >/dev/null 2>&1; then
    if curl -fsS --max-time 5 "http://${API_HOST}:${API_PORT}/api/v1/health" >/dev/null; then
        echo "Infrastructure API health OK on ${API_HOST}:${API_PORT}"
    else
        echo "WARNING: Infrastructure API health check failed (service may still be starting)"
    fi
fi

echo "NOTE: Nginx status vhost template is deploy/nginx-status-api.example.conf"
echo "      (proxy /api/ and SSE to 8095, buffering off). Do not apply from deploy."
echo "      Public koesterventures.com must not expose this API."
echo "      Website stack remains websites.service on 127.0.0.1:8003."
REMOTE

log "Deployment successful (did not overwrite private configs or DB; no live Nginx/DNS changes)"
log "Services: ${SERVICE_NAME} (collector) + ${API_SERVICE_NAME} (127.0.0.1:8095)"
log "Nginx template only: deploy/nginx-status-api.example.conf"
