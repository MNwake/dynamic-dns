"""Informational SQLite DB / backup path monitoring (read-only, no mutations)."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class BackupMonitorService:
    """Report DB file size/mtime and optional backup directory listings."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        database_path: Optional[Path | str] = None,
        backup_paths: Optional[list[str]] = None,
    ) -> None:
        self.enabled = enabled
        self.database_path = Path(database_path) if database_path else None
        self.backup_paths = [Path(p) for p in (backup_paths or [])]

    def collect(self) -> dict[str, Any]:
        if not self.enabled:
            return {"available": False, "reason": "disabled"}

        db_info = self._file_info(self.database_path) if self.database_path else None
        backups: list[dict[str, Any]] = []
        for path in self.backup_paths:
            backups.append(self._path_info(path))

        return {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "database": db_info,
            "backups": backups,
            "note": "Informational only; this service never creates or deletes backups.",
        }

    def _file_info(self, path: Path) -> dict[str, Any]:
        try:
            if not path.exists():
                return {
                    "path": str(path),
                    "exists": False,
                    "size_bytes": None,
                    "modified_at": None,
                }
            stat = path.stat()
            return {
                "path": str(path.name),  # basename only — avoid leaking full layout
                "exists": True,
                "size_bytes": stat.st_size,
                "size_mb": round(stat.st_size / (1024 * 1024), 3),
                "modified_at": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat(),
                "readable": os.access(path, os.R_OK),
            }
        except OSError as exc:
            return {
                "path": str(path.name),
                "exists": False,
                "error": exc.__class__.__name__,
            }

    def _path_info(self, path: Path) -> dict[str, Any]:
        try:
            if not path.exists():
                return {
                    "name": path.name,
                    "exists": False,
                    "file_count": None,
                    "newest_mtime": None,
                }
            if path.is_file():
                info = self._file_info(path)
                return {
                    "name": path.name,
                    "exists": True,
                    "kind": "file",
                    "size_bytes": info.get("size_bytes"),
                    "modified_at": info.get("modified_at"),
                }
            files = [p for p in path.iterdir() if p.is_file()]
            newest = None
            total = 0
            for file in files:
                try:
                    st = file.stat()
                    total += st.st_size
                    ts = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                    if newest is None or ts > newest:
                        newest = ts
                except OSError:
                    continue
            return {
                "name": path.name,
                "exists": True,
                "kind": "directory",
                "file_count": len(files),
                "total_size_bytes": total,
                "newest_mtime": newest.isoformat() if newest else None,
            }
        except OSError as exc:
            return {
                "name": path.name,
                "exists": False,
                "error": exc.__class__.__name__,
            }
