"""Read-only systemd monitor tests (mocked systemctl)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from services.systemd_monitor import SystemdMonitorService
from storage import SQLiteStorage


class SystemdMonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")
        self.events = []
        self.outputs = {
            "nginx.service": "ActiveState=active\nSubState=running\nResult=success\n"
        }

        def runner(command):
            unit = command[2]
            return self.outputs[unit]

        self.service = SystemdMonitorService(
            storage=self.storage,
            event_callback=self.events.append,
            systemctl_runner=runner,
        )
        self.service.set_units(["nginx.service"])

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def test_fail_and_recover(self):
        self.assertEqual(self.service.check_all(), [])
        self.outputs["nginx.service"] = (
            "ActiveState=failed\nSubState=failed\nResult=failed\n"
        )
        events = self.service.check_all()
        self.assertEqual(events[0].event_type, "fail")
        self.outputs["nginx.service"] = (
            "ActiveState=active\nSubState=running\nResult=success\n"
        )
        events = self.service.check_all()
        self.assertEqual(events[0].event_type, "recover")


if __name__ == "__main__":
    unittest.main()
