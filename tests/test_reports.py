"""Daily report uptime, downtime, gaps, DST, and dedupe tests."""

from __future__ import annotations

import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from services.monitoring_config import MonitoringSettings, ReportPrefs
from services.report_service import (
    ReportService,
    calendar_day_window,
    merge_intervals,
    overlap_seconds,
    previous_calendar_day_window,
)
from storage import SQLiteStorage


class ReportServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.tmp.name) / "db.sqlite")
        self.settings = MonitoringSettings(
            report=ReportPrefs(
                enabled=True,
                hour=7,
                minute=0,
                timezone="America/New_York",
                catch_up_days=3,
            )
        )
        self.service = ReportService(
            storage=self.storage, settings=self.settings
        )

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def test_dst_spring_forward_window_length(self):
        # 2026-03-08 is US DST spring forward in America/New_York
        window = calendar_day_window(date(2026, 3, 8), "America/New_York")
        seconds = (window.end_utc - window.start_utc).total_seconds()
        self.assertEqual(seconds, 23 * 3600)

    def test_dst_fall_back_window_length(self):
        window = calendar_day_window(date(2026, 11, 1), "America/New_York")
        seconds = (window.end_utc - window.start_utc).total_seconds()
        self.assertEqual(seconds, 25 * 3600)

    def test_overlap_and_merged_infrastructure_downtime(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        end = start + timedelta(hours=10)
        # two overlapping endpoint outages
        a = (start + timedelta(hours=1), start + timedelta(hours=4))
        b = (start + timedelta(hours=3), start + timedelta(hours=6))
        merged = merge_intervals([a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual((merged[0][1] - merged[0][0]).total_seconds(), 5 * 3600)
        self.assertEqual(
            overlap_seconds(a[0], a[1], start, end), 3 * 3600
        )

    def test_report_stats_gaps_active_and_dedupe(self):
        from services.health_monitor import Endpoint

        for endpoint_id in ("a", "b"):
            self.storage.upsert_endpoint(
                Endpoint(
                    id=endpoint_id,
                    name=endpoint_id,
                    url=f"https://{endpoint_id}.example",
                    type="website",
                )
            )
        tz = "America/New_York"
        window = calendar_day_window(date(2026, 1, 15), tz)
        mid = window.start_utc + timedelta(hours=2)
        self.storage.record_health_check(
            "a", True, 200, 10.0, None, None, window.start_utc + timedelta(minutes=1)
        )
        self.storage.record_health_check(
            "a", False, 500, 20.0, "http_5xx", "x", mid
        )
        # gap > 2.5 * 60s
        self.storage.record_health_check(
            "a", True, 200, 11.0, None, None, mid + timedelta(minutes=10)
        )
        incident_id = self.storage.open_incident("a", mid, "http_5xx", "x")
        self.storage.close_incident(
            incident_id, mid + timedelta(hours=1), "recovered"
        )
        # still-active incident overlapping window
        self.storage.open_incident(
            "b", window.start_utc + timedelta(hours=20), "timeout", "t"
        )

        report = self.service.build_report(window)
        endpoint_a = next(
            item for item in report["endpoints"] if item["endpoint_id"] == "a"
        )
        self.assertGreater(endpoint_a["monitoring_gap_seconds"], 0)
        self.assertGreater(endpoint_a["downtime_seconds"], 0)
        self.assertIsNotNone(endpoint_a["check_success_pct"])
        # Active incident on b plus closed a may or may not overlap; merged
        # infra downtime is always <= sum of endpoint downtimes.
        self.assertLessEqual(
            report["infrastructure"]["infrastructure_downtime_seconds"],
            report["infrastructure"]["sum_endpoint_downtime_seconds"],
        )

        queued = {"count": 0}

        class FakeNotify:
            def enqueue_report(self, *args, **kwargs):
                queued["count"] += 1

        self.service.notification_service = FakeNotify()
        first = self.service.send_report_for_window(window)
        second = self.service.send_report_for_window(window)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual(queued["count"], 1)

    def test_previous_day_and_multi_day_catchup(self):
        now_local = datetime(
            2026, 1, 20, 8, 0, tzinfo=ZoneInfo("America/New_York")
        )
        now_utc = now_local.astimezone(timezone.utc)
        window = previous_calendar_day_window(now_utc, "America/New_York")
        self.assertEqual(window.local_day.isoformat(), "2026-01-19")
        due = self.service.due_windows(now_utc=now_utc)
        self.assertGreaterEqual(len(due), 1)
        self.assertEqual(due[-1].local_day.isoformat(), "2026-01-19")


if __name__ == "__main__":
    unittest.main()
