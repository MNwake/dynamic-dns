"""Endpoint / systemd / certificate retirement reconciliation."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from services.health_monitor import (
    Endpoint,
    HealthCheckResult,
    HealthMonitorService,
)
from services.systemd_monitor import SystemdMonitorService
from storage import SQLiteStorage


_MTIME_SEQ = 0


def _write_config(path: Path, payload: dict) -> None:
    """Write JSON and force a strictly increasing mtime for hot-reload tests."""

    global _MTIME_SEQ
    _MTIME_SEQ += 1
    path.write_text(json.dumps(payload), encoding="utf-8")
    st = path.stat()
    # Artificial past bumps can leave _config_mtime in the future relative to now;
    # always advance past both the file mtime and a monotonic sequence.
    bumped = max(st.st_mtime, float(_MTIME_SEQ)) + _MTIME_SEQ
    os.utime(path, (st.st_atime, bumped))


class EndpointLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "db.sqlite"
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self.storage = SQLiteStorage(self.db_path)
        _write_config(
            self.config_path,
            {
                "defaults": {"failure_threshold": 2, "check_interval": 60},
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                    },
                    {
                        "id": "gone",
                        "name": "Gone",
                        "url": "https://gone.example",
                        "type": "website",
                    },
                ],
                "additional_certificates": [
                    {"host": "mail.example", "port": 443},
                    {"host": "legacy.example", "port": 443},
                ],
                "systemd_services": ["nginx.service", "redis.service"],
            },
        )
        self.service = HealthMonitorService(
            str(self.config_path), storage=self.storage
        )
        self.service.load_config()

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _record_check(self, endpoint_id: str) -> None:
        endpoint = self.service.get_endpoint(endpoint_id)
        self.assertIsNotNone(endpoint)
        now = datetime.now(timezone.utc)
        result = HealthCheckResult(
            endpoint_id=endpoint_id,
            success=True,
            status_code=200,
            response_time_ms=12.0,
            error_type=None,
            error_message=None,
            checked_at=now,
        )
        self.service.apply_result(endpoint, result)
        self.storage.record_health_check(
            endpoint_id,
            True,
            200,
            12.0,
            None,
            None,
            now - timedelta(minutes=1),
        )

    def test_removal_retires_preserves_history_and_excludes_from_active_lists(self):
        self._record_check("gone")
        incident_id = self.storage.open_incident(
            "gone", datetime.now(timezone.utc), "timeout", "boom"
        )
        self.storage.close_incident(
            incident_id, datetime.now(timezone.utc), "recovered"
        )
        checks_before = self.storage.get_health_checks(
            "gone",
            datetime.now(timezone.utc) - timedelta(hours=1),
            datetime.now(timezone.utc) + timedelta(hours=1),
        )
        self.assertGreaterEqual(len(checks_before), 1)

        _write_config(
            self.config_path,
            {
                "defaults": {"failure_threshold": 2},
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                    }
                ],
                "additional_certificates": [{"host": "mail.example", "port": 443}],
                "systemd_services": ["nginx.service"],
            },
        )
        self.assertTrue(self.service.reload_config_if_changed())
        self.assertIsNone(self.service.get_endpoint("gone"))
        self.assertIsNotNone(self.service.get_endpoint("keep"))

        active = self.storage.list_endpoints()
        self.assertEqual([row["id"] for row in active], ["keep"])
        retired = self.storage.get_endpoint("gone", include_retired=True)
        self.assertIsNotNone(retired)
        self.assertIsNotNone(retired["retired_at"])

        checks_after = self.storage.get_health_checks(
            "gone",
            datetime.now(timezone.utc) - timedelta(hours=1),
            datetime.now(timezone.utc) + timedelta(hours=1),
        )
        self.assertEqual(len(checks_after), len(checks_before))
        incidents = self.storage.get_incidents_overlapping(
            datetime.now(timezone.utc) - timedelta(days=1),
            datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.assertTrue(any(row["endpoint_id"] == "gone" for row in incidents))

        # Idempotent second reconcile
        again = self.storage.reconcile_endpoints({"keep"})
        self.assertEqual(again["retired"], 0)

    def test_reactivation_clears_retired_without_losing_history(self):
        self._record_check("gone")
        _write_config(
            self.config_path,
            {
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                    }
                ]
            },
        )
        self.assertTrue(self.service.reload_config_if_changed())
        retired = self.storage.get_endpoint("gone", include_retired=True)
        self.assertIsNotNone(retired["retired_at"])
        history_count = len(
            self.storage.get_health_checks(
                "gone",
                datetime.now(timezone.utc) - timedelta(hours=1),
                datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )

        _write_config(
            self.config_path,
            {
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                    },
                    {
                        "id": "gone",
                        "name": "Gone Again",
                        "url": "https://gone.example/v2",
                        "type": "website",
                    },
                ]
            },
        )
        self.assertTrue(self.service.reload_config_if_changed())
        restored = self.storage.get_endpoint("gone")
        self.assertIsNotNone(restored)
        self.assertIsNone(restored["retired_at"])
        self.assertEqual(restored["name"], "Gone Again")
        self.assertEqual(
            len(
                self.storage.get_health_checks(
                    "gone",
                    datetime.now(timezone.utc) - timedelta(hours=1),
                    datetime.now(timezone.utc) + timedelta(hours=1),
                )
            ),
            history_count,
        )

    def test_invalid_reload_does_not_retire(self):
        _write_config(self.config_path, {"endpoints": "not-a-list"})
        self.assertFalse(self.service.reload_config_if_changed())
        self.assertIsNotNone(self.service.get_endpoint("gone"))
        self.assertIsNotNone(self.service.get_endpoint("keep"))
        rows = self.storage.list_endpoints(include_retired=True)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["retired_at"] is None for row in rows))

    def test_disabled_is_not_retired(self):
        _write_config(
            self.config_path,
            {
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                        "enabled": False,
                    },
                    {
                        "id": "gone",
                        "name": "Gone",
                        "url": "https://gone.example",
                        "type": "website",
                        "enabled": True,
                    },
                ]
            },
        )
        self.assertTrue(self.service.reload_config_if_changed())
        disabled = self.storage.get_endpoint("keep")
        self.assertIsNotNone(disabled)
        self.assertEqual(disabled["enabled"], 0)
        self.assertIsNone(disabled["retired_at"])
        active_ids = {row["id"] for row in self.storage.list_endpoints()}
        self.assertEqual(active_ids, {"keep", "gone"})
        self.assertEqual(
            [ep.id for ep in self.service.get_endpoints(enabled_only=True)],
            ["gone"],
        )

    def test_startup_reconciles_orphan_db_rows(self):
        self.storage.upsert_endpoint(
            Endpoint(
                id="orphan",
                name="Orphan",
                url="https://orphan.example",
                type="website",
            )
        )
        self.storage.record_health_check(
            "orphan",
            True,
            200,
            1.0,
            None,
            None,
            datetime.now(timezone.utc),
        )
        storage2 = SQLiteStorage(self.db_path)
        service2 = HealthMonitorService(str(self.config_path), storage=storage2)
        service2.load_config()
        orphan = storage2.get_endpoint("orphan", include_retired=True)
        self.assertIsNotNone(orphan["retired_at"])
        self.assertNotIn(
            "orphan", [row["id"] for row in storage2.list_endpoints()]
        )
        history = storage2.get_health_checks(
            "orphan",
            datetime.now(timezone.utc) - timedelta(hours=1),
            datetime.now(timezone.utc) + timedelta(hours=1),
        )
        self.assertEqual(len(history), 1)
        storage2.close()


class SystemdCertificateLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def test_systemd_unit_retirement_and_reactivation(self):
        monitor = SystemdMonitorService(storage=self.storage)
        monitor.set_units(["nginx.service", "redis.service"])
        self.storage.save_systemd_state(
            "nginx.service", "active", "running", False, None
        )
        self.storage.save_systemd_state(
            "redis.service", "active", "running", False, None
        )
        monitor.set_units(["nginx.service"])
        active = self.storage.list_systemd_states()
        self.assertEqual([row["unit_name"] for row in active], ["nginx.service"])
        retired = self.storage.get_systemd_state("redis.service")
        self.assertIsNotNone(retired["retired_at"])

        monitor.set_units(["nginx.service", "redis.service"])
        restored = self.storage.get_systemd_state("redis.service")
        self.assertIsNone(restored["retired_at"])
        # Historical state fields remain
        self.assertEqual(restored["active_state"], "active")

    def test_certificate_retirement_and_reactivation(self):
        self.storage.upsert_certificate(
            {
                "host": "keep.example",
                "port": 443,
                "fingerprint_sha256": "aaa",
                "days_remaining": 30,
                "warned_thresholds": [],
            }
        )
        self.storage.upsert_certificate(
            {
                "host": "gone.example",
                "port": 443,
                "fingerprint_sha256": "bbb",
                "days_remaining": 20,
                "warned_thresholds": [30],
            }
        )
        stats = self.storage.reconcile_certificates({("keep.example", 443)})
        self.assertEqual(stats["retired"], 1)
        active = self.storage.list_certificates()
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["host"], "keep.example")
        gone = self.storage.get_certificate("gone.example", 443)
        self.assertIsNotNone(gone["retired_at"])
        self.assertEqual(gone["fingerprint_sha256"], "bbb")

        stats2 = self.storage.reconcile_certificates(
            {("keep.example", 443), ("gone.example", 443)}
        )
        self.assertEqual(stats2["reactivated"], 1)
        self.assertIsNone(
            self.storage.get_certificate("gone.example", 443)["retired_at"]
        )
        # Idempotent
        stats3 = self.storage.reconcile_certificates(
            {("keep.example", 443), ("gone.example", 443)}
        )
        self.assertEqual(stats3, {"retired": 0, "reactivated": 0})


if __name__ == "__main__":
    unittest.main()
