"""Notification dedupe, SMTP failure, retry, and outbox persistence."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from services.health_monitor import (
    HealthCheckResult,
    HealthState,
    HealthTransitionEvent,
    TransitionType,
)
from services.monitoring_config import MonitoringSettings, NotificationPrefs
from services.notifications import NotificationService, SmtpConfig
from storage import SQLiteStorage


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")
        self.smtp = SmtpConfig(
            host="smtp.example.com",
            port=587,
            username="user",
            password="secret",
            use_ssl=False,
            use_starttls=True,
            from_address="alerts@example.com",
            from_name="Monitor",
            recipients=["ops@example.com"],
        )
        self.sender = MagicMock()
        settings = MonitoringSettings(
            notifications=NotificationPrefs(
                enabled=True, degradation_alerts=True
            )
        )
        self.service = NotificationService(
            storage=self.storage,
            smtp_config=self.smtp,
            settings=settings,
            mail_sender=self.sender,
        )

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _event(self, event_type=TransitionType.DOWN, incident_id=1):
        return HealthTransitionEvent(
            endpoint_id="site",
            endpoint_name="Site",
            event_type=event_type,
            previous_state=HealthState.DEGRADED,
            new_state=HealthState.DOWN,
            timestamp=datetime.now(timezone.utc),
            message="down",
            result=HealthCheckResult(
                endpoint_id="site",
                success=False,
                status_code=500,
                response_time_ms=1.0,
                error_type="http_5xx",
                error_message="boom",
            ),
            incident_id=incident_id,
            notifications_enabled=True,
        )

    def test_dedupe_and_successful_send(self):
        self.service.handle_health_event(self._event())
        self.service.handle_health_event(self._event())
        pending = self.storage.claim_pending_notifications()
        self.assertEqual(len(pending), 1)
        sent = self.service.process_outbox()
        self.assertEqual(sent, 1)
        self.sender.assert_called_once()
        # already sent — no requeue
        self.service.handle_health_event(self._event())
        self.assertEqual(self.storage.claim_pending_notifications(), [])

    def test_smtp_failure_retries_and_survives_restart(self):
        self.sender.side_effect = RuntimeError("smtp down")
        self.service.handle_health_event(self._event(incident_id=9))
        self.assertEqual(self.service.process_outbox(), 0)
        row = self.storage._conn.execute(
            "SELECT status, attempts FROM notification_outbox LIMIT 1"
        ).fetchone()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["attempts"], 1)

        # Persist across reopen
        path = self.storage.db_path
        self.storage.close()
        storage2 = SQLiteStorage(path)
        # Force next_attempt_at to now
        storage2._conn.execute(
            "UPDATE notification_outbox SET next_attempt_at = ?",
            (datetime.now(timezone.utc).isoformat(),),
        )
        sender2 = MagicMock()
        service2 = NotificationService(
            storage=storage2,
            smtp_config=self.smtp,
            settings=MonitoringSettings(),
            mail_sender=sender2,
        )
        self.assertEqual(service2.process_outbox(), 1)
        sender2.assert_called_once()
        storage2.close()
        self.storage = SQLiteStorage(path)


if __name__ == "__main__":
    unittest.main()
