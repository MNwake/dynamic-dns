"""Standalone Infrastructure API process (systemd: infrastructure-api.service).

Binds 127.0.0.1:8095 by default. Read-only SQLite access. No DNS/Cloudflare work.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

from api import create_app

APP_DIR = Path(__file__).resolve().parent
load_dotenv(APP_DIR / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_path(path_value: str) -> Path:
    path = Path(path_value)
    if not path.is_absolute():
        path = APP_DIR / path
    return path


def main() -> int:
    if not _env_bool("INFRASTRUCTURE_API_ENABLED", True):
        logger.error("INFRASTRUCTURE_API_ENABLED is false; refusing to start")
        return 1

    db_path = _resolve_path(os.getenv("DATABASE_PATH", "data/monitoring.db"))
    settings_path = _resolve_path(
        os.getenv("MONITORING_SETTINGS_PATH", "config/monitoring.json")
    )
    host = os.getenv("INFRASTRUCTURE_API_HOST", "127.0.0.1")
    port = int(os.getenv("INFRASTRUCTURE_API_PORT", "8095"))

    if host not in {"127.0.0.1", "localhost", "::1"}:
        logger.warning(
            "Infrastructure API host is %s; production should bind loopback only",
            host,
        )

    app = create_app(db_path=db_path, monitoring_settings_path=settings_path)
    logger.info(
        "Starting Infrastructure API on %s:%s (db=%s)", host, port, db_path
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
