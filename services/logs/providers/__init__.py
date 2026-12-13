"""Concrete log providers."""

from services.logs.providers.docker_logs import DockerLogProvider
from services.logs.providers.file_logs import FileLogProvider
from services.logs.providers.journal import JournalLogProvider
from services.logs.providers.nginx_logs import NginxLogProvider

__all__ = [
    "DockerLogProvider",
    "FileLogProvider",
    "JournalLogProvider",
    "NginxLogProvider",
]
