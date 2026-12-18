"""Read-only systemd monitor tests (mocked systemctl)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from services.systemd_monitor import (
    SystemdMonitorService,
    SystemdUnitConfig,
    classify_unit_state,
)
from storage import SQLiteStorage


class ClassifyTests(unittest.TestCase):
    def test_expected_inactive_vs_unexpected(self):
        healthy, kind = classify_unit_state(
            load_state="loaded",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="disabled",
            result="",
            expected_active_states=("active",),
            allow_inactive_if_disabled=True,
        )
        self.assertTrue(healthy)
        self.assertEqual(kind, "expected_inactive")

        healthy, kind = classify_unit_state(
            load_state="loaded",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="enabled",
            result="",
            expected_active_states=("active",),
            allow_inactive_if_disabled=True,
        )
        self.assertFalse(healthy)
        self.assertEqual(kind, "inactive")

    def test_missing_and_instance_unit_name(self):
        healthy, kind = classify_unit_state(
            load_state="not-found",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="bad",
            result="",
            expected_active_states=("active",),
            allow_inactive_if_disabled=False,
        )
        self.assertFalse(healthy)
        self.assertEqual(kind, "missing")


class SystemdMonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")
        self.events = []
        self.outputs = {
            "nginx.service": (
                "LoadState=loaded\nActiveState=active\nSubState=running\n"
                "Result=success\nUnitFileState=enabled\n"
            ),
            "postfix@-.service": (
                "LoadState=loaded\nActiveState=active\nSubState=running\n"
                "Result=success\nUnitFileState=enabled\n"
            ),
        }

        def runner(command):
            unit = command[2]
            if unit not in self.outputs:
                raise RuntimeError(f"Unit {unit} could not be found.")
            return self.outputs[unit]

        self.service = SystemdMonitorService(
            storage=self.storage,
            event_callback=self.events.append,
            systemctl_runner=runner,
            default_failure_threshold=2,
            startup_grace_seconds=0,
        )
        self.service.set_units(
            [
                SystemdUnitConfig(unit="nginx.service", failure_threshold=2),
                SystemdUnitConfig(unit="postfix@-.service", failure_threshold=2),
            ]
        )

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def test_fail_recover_incident_dedupe_and_missing(self):
        self.assertEqual(self.service.check_all(), [])
        self.outputs["nginx.service"] = (
            "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
            "Result=failed\nUnitFileState=enabled\n"
        )
        # Threshold 2: first unhealthy cycle is degraded (no fail event)
        first = self.service.check_all()
        self.assertEqual([e for e in first if e.event_type == "fail"], [])
        events = self.service.check_all()
        fail_events = [event for event in events if event.event_type == "fail"]
        self.assertEqual(len(fail_events), 1)
        incident_id = fail_events[0].incident_id
        self.assertIsNotNone(incident_id)
        # Still failed — no duplicate fail event
        self.assertEqual(
            [e for e in self.service.check_all() if e and e.event_type == "fail"],
            [],
        )
        self.outputs["nginx.service"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nUnitFileState=enabled\n"
        )
        recover = [e for e in self.service.check_all() if e.event_type == "recover"]
        self.assertEqual(len(recover), 1)
        self.assertEqual(recover[0].incident_id, incident_id)

        del self.outputs["nginx.service"]
        # Missing also needs threshold=2
        unit = SystemdUnitConfig(unit="nginx.service", failure_threshold=2)
        self.assertIsNone(self.service.check_unit(unit))
        missing = self.service.check_unit(unit)
        self.assertEqual(missing.event_type, "fail")
        self.assertEqual(missing.classification, "missing")


if __name__ == "__main__":
    unittest.main()
