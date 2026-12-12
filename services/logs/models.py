"""Normalized log entry / source models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    EMERGENCY = "emergency"
    ALERT = "alert"
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    NOTICE = "notice"
    INFO = "info"
    DEBUG = "debug"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, value: Any) -> "Severity":
        if value is None:
            return cls.UNKNOWN
        if isinstance(value, cls):
            return value
        text = str(value).strip().lower()
        aliases = {
            "emerg": cls.EMERGENCY,
            "panic": cls.EMERGENCY,
            "crit": cls.CRITICAL,
            "err": cls.ERROR,
            "fatal": cls.CRITICAL,
            "warn": cls.WARNING,
            "warning": cls.WARNING,
            "trace": cls.DEBUG,
            "verbose": cls.DEBUG,
            "0": cls.EMERGENCY,
            "1": cls.ALERT,
            "2": cls.CRITICAL,
            "3": cls.ERROR,
            "4": cls.WARNING,
            "5": cls.NOTICE,
            "6": cls.INFO,
            "7": cls.DEBUG,
        }
        if text in aliases:
            return aliases[text]
        try:
            return cls(text)
        except ValueError:
            return cls.UNKNOWN


# Source categories — illustrative; not a hard limit on source ids.
KNOWN_CATEGORIES = (
    "journal",
    "docker",
    "nginx",
    "app",
    "system",
    "database",
    "letsencrypt",
    "other",
)


@dataclass(frozen=True)
class LogSource:
    id: str
    name: str
    category: str
    provider: str
    available: bool = True
    reason: Optional[str] = None
    supports_stream: bool = True
    labels: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LogEntry:
    id: str
    timestamp: str
    source_id: str
    source_name: str
    category: str
    severity: str
    message: str
    app: Optional[str] = None
    pid: Optional[int] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "source_id": self.source_id,
            "source_name": self.source_name,
            "category": self.category,
            "app": self.app,
            "severity": self.severity,
            "message": self.message,
            "pid": self.pid,
            "metadata": self.metadata or {},
        }


@dataclass
class LogQuery:
    source_ids: Optional[list[str]] = None
    categories: Optional[list[str]] = None
    severities: Optional[list[str]] = None
    apps: Optional[list[str]] = None
    search: Optional[str] = None
    since: Optional[str] = None
    until: Optional[str] = None
    cursor: Optional[str] = None
    limit: int = 100
    timeout_seconds: float = 5.0
