"""Centralized logging: discovery, query, redaction, injection, SSE."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from services.logs.models import LogEntry, LogQuery, LogSource
from services.logs.paths import is_valid_source_id, resolve_allowed_path, sanitize_filter_token
from services.logs.providers.file_logs import FileLogProvider
from services.logs.providers.nginx_logs import NginxLogProvider
from services.logs.redaction import redact_text
from services.logs.service import LogService
from services.monitoring_config import parse_monitoring_settings


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "logs"


class PathSafetyTests(unittest.TestCase):
    def test_source_id_validation(self):
        self.assertTrue(is_valid_source_id("nginx-access"))
        self.assertFalse(is_valid_source_id("../etc/passwd"))
        self.assertFalse(is_valid_source_id("id;rm"))
        self.assertFalse(is_valid_source_id("UPPER"))
        self.assertFalse(is_valid_source_id(""))

    def test_sanitize_filter_token(self):
        self.assertEqual(sanitize_filter_token("nginx.service"), "nginx.service")
        self.assertIsNone(sanitize_filter_token("unit;$(reboot)"))
        self.assertIsNone(sanitize_filter_token("-evil"))
        self.assertIsNone(sanitize_filter_token("../x"))

    def test_resolve_allowed_path_rejects_relative_and_escape(self):
        self.assertIsNone(resolve_allowed_path("var/log/nginx/access.log"))
        self.assertIsNone(resolve_allowed_path("/var/log/../../etc/passwd", allow_roots=[Path("/var/log")]))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "a.log"
            target.write_text("x\n", encoding="utf-8")
            resolved = resolve_allowed_path(str(target), allow_roots=[root])
            self.assertEqual(resolved, target.resolve())


class RedactionTests(unittest.TestCase):
    def test_redacts_password_and_bearer(self):
        text = "ERROR password=hunter2 Authorization: Bearer abc.def.ghi"
        out = redact_text(text)
        self.assertNotIn("hunter2", out)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("abc.def.ghi", out)

    def test_disabled_passthrough(self):
        text = "password=hunter2"
        self.assertEqual(redact_text(text, enabled=False), text)


class FileAndNginxProviderTests(unittest.TestCase):
    def test_file_discovery_and_fetch(self):
        auth = FIXTURES / "auth.sample.log"
        provider = FileLogProvider(
            files=[
                {
                    "id": "auth",
                    "name": "Auth",
                    "category": "system",
                    "path": str(auth),
                }
            ],
            allow_roots=[FIXTURES],
        )
        sources = provider.discover_sources()
        self.assertEqual(len(sources), 1)
        self.assertTrue(sources[0].available)
        entries = provider.fetch(sources[0], LogQuery(limit=10))
        self.assertGreaterEqual(len(entries), 3)
        self.assertTrue(all(e.source_id == "auth" for e in entries))

    def test_nginx_parse_status_severity(self):
        access = FIXTURES / "nginx.access.sample.log"
        provider = NginxLogProvider(
            enabled=True,
            access_paths=[str(access)],
            error_paths=[],
            discover=False,
            allow_roots=[FIXTURES],
        )
        sources = provider.discover_sources()
        access_source = next(s for s in sources if s.id == "nginx-access")
        self.assertTrue(access_source.available)
        entries = provider.fetch(access_source, LogQuery(limit=10))
        severities = {e.metadata.get("status"): e.severity for e in entries if e.metadata.get("status")}
        self.assertEqual(severities.get(500), "error")
        self.assertEqual(severities.get(404), "warning")
        self.assertEqual(severities.get(200), "info")


class LogServiceTests(unittest.TestCase):
    def _service(self) -> LogService:
        auth = FIXTURES / "auth.sample.log"
        app = FIXTURES / "app.sample.log"
        access = FIXTURES / "nginx.access.sample.log"
        error = FIXTURES / "nginx.error.sample.log"
        return LogService(
            settings={
                "enabled": True,
                "default_limit": 50,
                "max_limit": 100,
                "query_timeout_seconds": 5,
                "redaction_enabled": True,
                "discovery_cache_seconds": 0,
                "allow_roots": [str(FIXTURES)],
                "journal": {"enabled": False, "units": []},
                "docker": {"enabled": False, "containers": []},
                "nginx": {
                    "enabled": True,
                    "access_paths": [str(access)],
                    "error_paths": [str(error)],
                    "discover": False,
                    "max_lines": 100,
                },
                "files": [
                    {
                        "id": "auth",
                        "name": "Auth",
                        "category": "system",
                        "path": str(auth),
                    },
                    {
                        "id": "app-log",
                        "name": "App",
                        "category": "app",
                        "path": str(app),
                        "app": "dynamic-dns",
                    },
                ],
            }
        )

    def test_discovery(self):
        service = self._service()
        sources = service.list_sources(force=True)
        ids = {s.id for s in sources}
        self.assertIn("auth", ids)
        self.assertIn("app-log", ids)
        self.assertIn("nginx-access", ids)
        self.assertIn("nginx-error", ids)

    def test_query_redaction_and_filters(self):
        service = self._service()
        result = service.query(
            LogQuery(source_ids=["auth", "app-log"], search="password", limit=20)
        )
        self.assertGreaterEqual(result["count"], 1)
        for item in result["items"]:
            self.assertNotIn("hunter2", item["message"])
            self.assertNotIn("do-not-leak", item["message"])

    def test_pagination_limit(self):
        service = self._service()
        result = service.query(LogQuery(source_ids=["nginx-access"], limit=2))
        self.assertLessEqual(result["count"], 2)
        self.assertEqual(result["limit"], 2)

    def test_unknown_source_validation(self):
        service = self._service()
        valid, invalid = service.validate_source_ids(
            ["auth", "../etc/passwd", "nope", "auth;rm"]
        )
        self.assertEqual(valid, ["auth"])
        self.assertIn("../etc/passwd", invalid)
        self.assertIn("nope", invalid)

    def test_summary(self):
        service = self._service()
        summary = service.summary(source_ids=["nginx-access"], limit=50)
        self.assertIn("by_severity", summary)
        self.assertGreaterEqual(summary["sampled_count"], 1)

    def test_provider_failure_isolated(self):
        service = self._service()
        bad = MagicMock()
        bad.provider_id = "file"
        bad.discover_sources.side_effect = RuntimeError("boom")
        service._providers.append(bad)
        # Discovery still returns other providers' sources
        sources = service.list_sources(force=True)
        self.assertTrue(any(s.id == "nginx-access" for s in sources))


class MonitoringLoggingConfigTests(unittest.TestCase):
    def test_missing_logging_section_defaults(self):
        settings = parse_monitoring_settings(
            {
                "notifications": {},
                "report": {},
                "retention": {},
                "resource_alerts": {},
            }
        )
        self.assertTrue(settings.logging.enabled)
        self.assertTrue(settings.logging.redaction_enabled)
        self.assertFalse(settings.logging.docker.enabled)

    def test_logging_section_parsed(self):
        settings = parse_monitoring_settings(
            {
                "notifications": {},
                "report": {},
                "retention": {},
                "resource_alerts": {},
                "logging": {
                    "enabled": True,
                    "docker": {"enabled": False, "containers": ["web"]},
                    "files": [
                        {
                            "id": "db",
                            "name": "DB",
                            "category": "database",
                            "path": "/var/log/postgresql/postgresql.log",
                        }
                    ],
                },
            }
        )
        self.assertEqual(settings.logging.docker.containers, ("web",))
        self.assertEqual(settings.logging.files[0]["id"], "db")


class LogApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        from storage import SQLiteStorage

        self.store = SQLiteStorage(Path(self.tmp.name) / "api.db")
        self.service = LogService(
            settings={
                "enabled": True,
                "default_limit": 50,
                "max_limit": 100,
                "query_timeout_seconds": 5,
                "redaction_enabled": True,
                "discovery_cache_seconds": 0,
                "allow_roots": [str(FIXTURES)],
                "journal": {"enabled": False},
                "docker": {"enabled": False},
                "nginx": {
                    "enabled": True,
                    "access_paths": [str(FIXTURES / "nginx.access.sample.log")],
                    "error_paths": [str(FIXTURES / "nginx.error.sample.log")],
                    "discover": False,
                },
                "files": [
                    {
                        "id": "auth",
                        "name": "Auth",
                        "category": "system",
                        "path": str(FIXTURES / "auth.sample.log"),
                    }
                ],
            }
        )
        from api import create_app
        from fastapi.testclient import TestClient

        self.app = create_app(storage=self.store, log_service=self.service)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_sources_endpoint(self):
        r = self.client.get("/api/v1/logs/sources")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertGreaterEqual(body["count"], 1)
        ids = {item["id"] for item in body["items"]}
        self.assertIn("auth", ids)

    def test_logs_query_and_injection_rejected(self):
        ok = self.client.get("/api/v1/logs", params={"sources": "auth", "limit": 5})
        self.assertEqual(ok.status_code, 200)
        self.assertIn("items", ok.json())

        bad = self.client.get(
            "/api/v1/logs",
            params={"sources": "../etc/passwd"},
        )
        self.assertEqual(bad.status_code, 400)

        shell = self.client.get(
            "/api/v1/logs",
            params={"sources": "auth;reboot"},
        )
        self.assertEqual(shell.status_code, 400)

    def test_summary_endpoint(self):
        r = self.client.get("/api/v1/logs/summary", params={"sources": "auth"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("by_severity", r.json())

    def test_sse_lifecycle(self):
        with self.client.stream(
            "GET", "/api/v1/logs/stream", params={"sources": "auth", "limit": 5}
        ) as response:
            self.assertEqual(response.status_code, 200)
            chunks = []
            for line in response.iter_lines():
                if line:
                    chunks.append(line)
                if len(chunks) >= 4:
                    break
        joined = "\n".join(chunks)
        self.assertIn("event: connected", joined)
        self.assertIn("stale_after_seconds", joined)

    def test_logging_failure_does_not_break_health(self):
        broken = MagicMock()
        broken.list_sources.side_effect = RuntimeError("boom")
        broken.validate_source_ids.side_effect = RuntimeError("boom")
        broken.query.side_effect = RuntimeError("boom")
        broken.clamp_limit.return_value = 50
        broken.query_timeout_seconds = 5
        from api import create_app
        from fastapi.testclient import TestClient

        app = create_app(storage=self.store, log_service=broken)
        client = TestClient(app)
        # sources endpoint catches and returns empty
        r = client.get("/api/v1/logs/sources")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["items"], [])
        # health still works
        health = client.get("/api/v1/health")
        self.assertEqual(health.status_code, 200)


class DnsIndependenceWithLoggingTests(unittest.TestCase):
    def test_monitor_failure_still_runs_dns(self):
        from main import Application

        with patch.object(Application, "__init__", lambda self: None):
            app = Application()
            app.storage = None
            app.server_monitor = MagicMock()
            app.server_monitor.collect_fast.side_effect = RuntimeError("boom")
            app.dynamic_dns = MagicMock()
            app.dynamic_dns.check_and_update = MagicMock()
            app.dynamic_dns.get_public_ip = MagicMock(return_value="9.9.9.9")
            app.dynamic_dns.check_interval = 60
            app.run_dynamic_dns()
            app.dynamic_dns.check_and_update.assert_called_once()


if __name__ == "__main__":
    unittest.main()
