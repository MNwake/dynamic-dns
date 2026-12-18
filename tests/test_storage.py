"""SQLite storage persistence, restart restore, incidents, retention."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from services.health_monitor import (
    Endpoint,
    EndpointHealth,
    HealthCheckResult,
    HealthMonitorService,
    HealthState,
)
from storage import SQLiteStorage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "monitoring.db"
        self.storage = SQLiteStorage(self.db_path)

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _ensure_endpoint(self, endpoint_id: str = "site") -> None:
        self.storage.upsert_endpoint(
            Endpoint(
                id=endpoint_id,
                name=endpoint_id.title(),
                url=f"https://{endpoint_id}.example",
                type="website",
            )
        )

    def test_init_wal_and_persist_checks(self):
        self._ensure_endpoint()
        mode = self.storage._conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")
        now = datetime.now(timezone.utc)
        check_id = self.storage.record_health_check(
            "site", True, 200, 12.5, None, None, now
        )
        self.assertGreater(check_id, 0)
        rows = self.storage.get_health_checks(
            "site", now - timedelta(minutes=1), now + timedelta(minutes=1)
        )
        self.assertEqual(len(rows), 1)

    def test_incidents_and_retention_keeps_active(self):
        self._ensure_endpoint("site")
        self._ensure_endpoint("old")
        self._ensure_endpoint("active")
        now = datetime.now(timezone.utc)
        incident_id = self.storage.open_incident("site", now, "timeout", "t")
        duplicate = self.storage.open_incident("site", now, "timeout", "t")
        self.assertEqual(incident_id, duplicate)
        self.storage.close_incident(incident_id, now, "recovered")
        old = now - timedelta(days=40)
        closed_old = self.storage.open_incident("old", old, "http_5xx", "x")
        self.storage.close_incident(closed_old, old + timedelta(hours=1), "recovered")
        active = self.storage.open_incident(
            "active", now - timedelta(days=40), "dns", "y"
        )
        deleted = self.storage.cleanup_old_incidents(30, now=now)
        self.assertGreaterEqual(deleted, 1)
        self.assertIsNotNone(self.storage.get_active_incident("active"))
        self.assertEqual(active, self.storage.get_active_incident("active")["id"])

    def test_restart_restores_health_and_active_incident(self):
        config = Path(self.tmp.name) / "endpoints.json"
        config.write_text(
            json.dumps(
                {
                    "endpoints": [
                        {
                            "id": "site",
                            "name": "Site",
                            "url": "https://example.com",
                            "type": "website",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        service = HealthMonitorService(str(config), storage=self.storage)
        service.load_config()
        endpoint = service.get_endpoint("site")
        fail = HealthCheckResult(
            endpoint_id="site",
            success=False,
            status_code=500,
            response_time_ms=1.0,
            error_type="http_5xx",
            error_message="boom",
        )
        # Confirmed outage requires failure_threshold cycles (default 3)
        for _ in range(3):
            service.apply_result(endpoint, fail)
        self.assertEqual(service.get_health("site").state, HealthState.DOWN)
        incident_id = service.get_health("site").active_incident_id
        self.assertIsNotNone(incident_id)
        self.storage.close()

        storage2 = SQLiteStorage(self.db_path)
        service2 = HealthMonitorService(str(config), storage=storage2)
        service2.load_config()
        health = service2.get_health("site")
        self.assertEqual(health.active_incident_id, incident_id)
        self.assertEqual(health.state, HealthState.DOWN)
        storage2.close()
        self.storage = SQLiteStorage(self.db_path)

    def test_health_check_retention(self):
        self._ensure_endpoint()
        now = datetime.now(timezone.utc)
        self.storage.record_health_check(
            "site", True, 200, 1.0, None, None, now - timedelta(days=8)
        )
        self.storage.record_health_check(
            "site", True, 200, 1.0, None, None, now - timedelta(days=3)
        )
        self.storage.record_health_check(
            "site", True, 200, 1.0, None, None, now
        )
        # Default retention is 7 days: older-than-7 deleted, newer kept
        deleted = self.storage.cleanup_old_health_checks(7, now=now)
        self.assertEqual(deleted, 1)
        remaining = self.storage.get_health_checks(
            "site", now - timedelta(days=10), now + timedelta(minutes=1)
        )
        self.assertEqual(len(remaining), 2)

    def test_default_monitoring_retention_is_seven_days(self):
        from services.monitoring_config import (
            MonitoringSettings,
            parse_monitoring_settings,
        )

        self.assertEqual(MonitoringSettings().retention.health_checks_days, 7)
        parsed = parse_monitoring_settings({"retention": {}})
        self.assertEqual(parsed.retention.health_checks_days, 7)
        self.assertIsNone(parsed.retention.incidents_days)


if __name__ == "__main__":
    unittest.main()
