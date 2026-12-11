"""Certificate monitor threshold / renewal / validation tests."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from services.certificate_monitor import CertificateMonitorService
from services.health_monitor import CertificateTarget
from storage import SQLiteStorage


class CertificateMonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")
        self.events = []
        self.service = CertificateMonitorService(
            storage=self.storage,
            event_callback=self.events.append,
            thresholds=(30, 14, 7, 3, 1),
            notify_on_renewal=True,
        )
        self.target = CertificateTarget(host="example.com", port=443)

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _cert(self, days: int, fingerprint: str = "aaa"):
        not_after = datetime.now(timezone.utc) + timedelta(days=days)
        not_before = datetime.now(timezone.utc) - timedelta(days=10)
        cert_dict = {
            "notBefore": not_before.strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": not_after.strftime("%b %d %H:%M:%S %Y GMT"),
            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "example.com"),),),
        }
        der = fingerprint.encode()
        return cert_dict, der, True, True

    def test_threshold_notified_once_then_renewal_resets(self):
        with patch.object(self.service, "_fetch", return_value=self._cert(10)):
            events = self.service.check_target(self.target)
        warn_thresholds = {
            event.threshold for event in events if event.event_type == "warn"
        }
        self.assertIn(30, warn_thresholds)
        self.assertIn(14, warn_thresholds)
        # second check should not re-notify same thresholds
        with patch.object(self.service, "_fetch", return_value=self._cert(10)):
            events2 = self.service.check_target(self.target)
        self.assertEqual(
            [event for event in events2 if event.event_type == "warn"], []
        )

        with patch.object(
            self.service, "_fetch", return_value=self._cert(25, fingerprint="bbb")
        ):
            renewed = self.service.check_target(self.target)
        self.assertTrue(any(event.event_type == "renewed" for event in renewed))
        self.assertTrue(any(event.event_type == "warn" for event in renewed))

    def test_invalid_and_expired(self):
        cert_dict, der, _, _ = self._cert(-2)
        with patch.object(
            self.service, "_fetch", return_value=(cert_dict, der, False, True)
        ):
            events = self.service.check_target(self.target)
        self.assertTrue(any(event.event_type == "invalid" for event in events))

        with patch.object(
            self.service, "_fetch", return_value=(cert_dict, der, True, True)
        ):
            # reset warned by using new storage row — force expired path
            self.storage.upsert_certificate(
                {
                    "host": "example.com",
                    "port": 443,
                    "fingerprint_sha256": "deadbeef",
                    "issuer": "x",
                    "subject": "y",
                    "not_before": datetime.now(timezone.utc),
                    "not_after": datetime.now(timezone.utc) - timedelta(days=1),
                    "days_remaining": -1,
                    "hostname_valid": True,
                    "trust_valid": True,
                    "last_checked_at": datetime.now(timezone.utc),
                    "last_error": None,
                    "warned_thresholds": [],
                    "previous_fingerprint": None,
                }
            )
            events = self.service.check_target(self.target)
        self.assertTrue(any(event.event_type == "expired" for event in events))


if __name__ == "__main__":
    unittest.main()
