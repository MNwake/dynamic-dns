"""Regression suite for monitoring reliability (state machine, DNS, retries, notify)."""

from __future__ import annotations

import json
import ssl
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from services.dns_diagnostics import DnsDiagnosticService, ResolverResult
from services.failure_correlation import (
    CorrelationConfig,
    FailureCorrelationService,
    FailureObservation,
)
from services.health_monitor import (
    Endpoint,
    HealthCheckResult,
    HealthMonitorService,
    HealthState,
    TransitionType,
)
from services.incident_repair import apply_repairs, plan_repairs
from services.notifications import NotificationService
from services.monitoring_config import MonitoringSettings, NotificationPrefs
from services.report_service import DayWindow, ReportService
from services.software_monitor import SoftwareMonitorService
from services.systemd_monitor import SystemdMonitorService, SystemdUnitConfig
from storage import SQLiteStorage


def _endpoint(**overrides) -> Endpoint:
    data = {
        "id": "site",
        "name": "Site",
        "url": "https://example.com",
        "type": "website",
        "enabled": True,
        "check_interval": 60,
        "timeout": 10,
        "expected_status_codes": (200,),
        "expected_json": None,
        "expected_content": None,
        "follow_redirects": True,
        "failure_threshold": 3,
        "recovery_threshold": 2,
        "retry_count": 2,
        "retry_delays_seconds": (0.01, 0.01),
        "related_services": (),
        "max_response_time_ms": None,
        "monitor_ssl": True,
        "notifications_enabled": True,
    }
    data.update(overrides)
    return Endpoint(**data)


def _fail(endpoint_id="site", error_type="dns", message="Errno -5"):
    return HealthCheckResult(
        endpoint_id=endpoint_id,
        success=False,
        status_code=None,
        response_time_ms=5.0,
        error_type=error_type,
        error_message=message,
    )


def _ok(endpoint_id="site"):
    return HealthCheckResult(
        endpoint_id=endpoint_id,
        success=True,
        status_code=200,
        response_time_ms=10.0,
        error_type=None,
        error_message=None,
    )


class ReliabilityStateMachineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self.db_path = Path(self.tmp.name) / "test.db"
        self.config_path.write_text(
            json.dumps(
                {
                    "defaults": {
                        "failure_threshold": 3,
                        "recovery_threshold": 2,
                        "retry_count": 0,
                    },
                    "endpoints": [
                        {
                            "id": "site",
                            "name": "Site",
                            "url": "https://example.com",
                            "type": "website",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.storage = SQLiteStorage(self.db_path)
        self.events = []
        self.service = HealthMonitorService(
            str(self.config_path),
            storage=self.storage,
            transition_callback=self.events.append,
            sleep_fn=lambda _s: None,
        )
        self.service.load_config()
        self.endpoint = self.service.get_endpoint("site")

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def test_dns_transient_no_incident(self):
        self.service.apply_result(self.endpoint, _fail())
        health = self.service.get_health("site")
        self.assertEqual(health.state, HealthState.DEGRADED)
        self.assertIsNone(health.active_incident_id)
        self.assertEqual(len(self.storage.get_active_incidents()), 0)

    def test_three_failures_one_outage(self):
        for _ in range(3):
            self.service.apply_result(self.endpoint, _fail(error_type="http_5xx"))
        health = self.service.get_health("site")
        self.assertEqual(health.state, HealthState.DOWN)
        downs = [e for e in self.events if e.event_type == TransitionType.DOWN]
        self.assertEqual(len(downs), 1)
        self.assertEqual(len(self.storage.get_active_incidents()), 1)

    def test_two_successes_recovery_event(self):
        for _ in range(3):
            self.service.apply_result(self.endpoint, _fail(error_type="timeout"))
        self.service.mark_outage_notification_delivered("site")
        self.service.apply_result(self.endpoint, _ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.DOWN)
        self.service.apply_result(self.endpoint, _ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.HEALTHY)
        recovered = [e for e in self.events if e.event_type == TransitionType.RECOVERED]
        self.assertEqual(len(recovered), 1)
        self.assertTrue(recovered[0].should_notify)

    def test_recovery_only_after_delivered_outage(self):
        for _ in range(3):
            self.service.apply_result(self.endpoint, _fail(error_type="timeout"))
        self.service.apply_result(self.endpoint, _ok())
        self.service.apply_result(self.endpoint, _ok())
        recovered = [e for e in self.events if e.event_type == TransitionType.RECOVERED]
        self.assertEqual(len(recovered), 1)
        self.assertFalse(recovered[0].should_notify)

    def test_degraded_to_healthy_no_recovery_email(self):
        queued = []
        prefs = MonitoringSettings(
            notifications=NotificationPrefs(enabled=True, degradation_alerts=False)
        )
        notify = NotificationService(
            storage=self.storage,
            smtp_config=MagicMock(
                recipients=["ops@example.com"],
                host="smtp",
                port=587,
                username="u",
                password="p",
                use_ssl=False,
                use_starttls=True,
                from_address="from@example.com",
                from_name="Test",
            ),
            settings=prefs,
        )
        notify.enqueue = lambda **kwargs: queued.append(kwargs) or True  # type: ignore

        self.service.apply_result(self.endpoint, _fail())
        self.service.apply_result(self.endpoint, _ok())
        self.service.apply_result(self.endpoint, _ok())
        for event in self.events:
            notify.handle_health_event(event)
        self.assertEqual(queued, [])
        self.assertEqual(self.service.get_health("site").state, HealthState.HEALTHY)

    def test_unknown_not_uptime(self):
        health = self.service.get_health("site")
        self.assertEqual(health.state, HealthState.UNKNOWN)
        self.assertIsNone(health.outage_duration_seconds())


class RetryCycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "defaults": {
                        "failure_threshold": 3,
                        "recovery_threshold": 2,
                        "retry_count": 2,
                        "retry_delays_seconds": [0.01, 0.01],
                    },
                    "endpoints": [
                        {
                            "id": "site",
                            "name": "Site",
                            "url": "https://example.com",
                            "type": "website",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.service = HealthMonitorService(
            str(self.config_path), sleep_fn=lambda _s: None
        )
        self.service.load_config()

    def tearDown(self):
        self.tmp.cleanup()

    def test_successful_retry_is_cycle_success_not_failure(self):
        calls = {"n": 0}

        def flaky(endpoint):
            calls["n"] += 1
            if calls["n"] < 2:
                return _fail()
            return _ok()

        with patch.object(self.service, "check_endpoint", side_effect=flaky):
            cycle = self.service.run_check_cycle("site")
        self.assertIsNotNone(cycle)
        self.assertTrue(cycle.success)
        self.assertEqual(cycle.retry_count, 1)
        health = self.service.get_health("site")
        self.assertEqual(health.state, HealthState.HEALTHY)
        self.assertEqual(health.consecutive_failures, 0)
        self.assertEqual(health.total_cycle_failures, 0)


class DnsDiagnosticTests(unittest.TestCase):
    def test_system_fail_secondary_success_is_monitoring_side(self):
        from services.dns_diagnostics import CLASSIFICATION_LOCAL_RESOLVER_FAILURE

        # Covered in detail by tests/test_dns_diagnostics.py; smoke the service API.
        svc = DnsDiagnosticService(
            __import__("services.dns_diagnostics", fromlist=["DnsDiagnosticConfig"]).DnsDiagnosticConfig(
                enable_diagnostic_http=False
            )
        )
        with patch(
            "services.dns_diagnostics.resolve_system",
            return_value=ResolverResult(
                resolver="system", ok=False, error="Errno -5"
            ),
        ), patch(
            "services.dns_diagnostics.resolve_via_secondary",
            return_value=ResolverResult(
                resolver="udp:1.1.1.1", ok=True, addrs=["203.0.113.10"]
            ),
        ):
            result = svc.diagnose_check_failure("https://example.com", "dns")
        self.assertTrue(result["monitoring_side_failure"])
        self.assertEqual(result["classification"], CLASSIFICATION_LOCAL_RESOLVER_FAILURE)

    def test_https_validation_preserves_sni(self):
        from services.dns_diagnostics import diagnostic_https_get

        wrapped = {}

        class FakeSock:
            def sendall(self, data):
                wrapped["request"] = data

            def settimeout(self, _t):
                return None

            def recv(self, _n):
                if wrapped.get("sent"):
                    return b""
                wrapped["sent"] = True
                return b"HTTP/1.1 200 OK\r\n\r\n"

            def close(self):
                return None

        ctx = MagicMock()
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.wrap_socket = MagicMock(return_value=FakeSock())
        with patch(
            "services.dns_diagnostics.socket.create_connection",
            return_value=FakeSock(),
        ), patch(
            "services.dns_diagnostics.ssl.create_default_context",
            return_value=ctx,
        ):
            result = diagnostic_https_get(
                "https://example.com/path", "203.0.113.10"
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["check_hostname"], True)
        ctx.wrap_socket.assert_called()
        kwargs = ctx.wrap_socket.call_args.kwargs
        self.assertEqual(kwargs.get("server_hostname"), "example.com")
        self.assertIn(b"Host: example.com", wrapped["request"])


class CorrelationTests(unittest.TestCase):
    def test_concurrent_dns_correlation(self):
        storage = MagicMock()
        storage.open_shared_infra_event.return_value = 42
        corr = FailureCorrelationService(
            storage=storage,
            config=CorrelationConfig(window_seconds=120, min_endpoints=2),
        )
        now = datetime.now(timezone.utc)
        corr.observe(
            FailureObservation("a", "dns", "dns", timestamp=now, monitoring_side_failure=True)
        )
        event = corr.observe(
            FailureObservation("b", "dns", "dns", timestamp=now, monitoring_side_failure=True)
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["id"], 42)
        self.assertEqual(sorted(event["endpoint_ids"]), ["a", "b"])


class NotificationGateTests(unittest.TestCase):
    def test_recovery_gated_by_should_notify(self):
        from services.health_monitor import HealthTransitionEvent

        queued = []
        storage = MagicMock()
        storage.enqueue_notification.side_effect = lambda **kw: queued.append(kw) or 1
        notify = NotificationService(
            storage=storage,
            smtp_config=MagicMock(recipients=["a@b.c"]),
            settings=MonitoringSettings(
                notifications=NotificationPrefs(enabled=True)
            ),
        )
        event = HealthTransitionEvent(
            endpoint_id="site",
            endpoint_name="Site",
            event_type=TransitionType.RECOVERED,
            previous_state=HealthState.DOWN,
            new_state=HealthState.HEALTHY,
            timestamp=datetime.now(timezone.utc),
            message="recovered",
            incident_id=1,
            notifications_enabled=True,
            should_notify=False,
        )
        notify.handle_health_event(event)
        self.assertEqual(queued, [])


class SystemdReliabilityTests(unittest.TestCase):
    def test_threshold_two_and_transitional_grace(self):
        calls = {"n": 0}

        def runner(cmd):
            calls["n"] += 1
            if "show" in cmd:
                return (
                    "LoadState=loaded\nActiveState=activating\nSubState=start\n"
                    "Result=\nUnitFileState=enabled\nDescription=x\nMainPID=1\n"
                    "NRestarts=0\nActiveEnterTimestamp=n/a\nFragmentPath=/x\n"
                )
            return ""

        monitor = SystemdMonitorService(
            systemctl_runner=runner,
            default_failure_threshold=2,
            startup_grace_seconds=60,
            started_at_mono=__import__("time").monotonic(),
            discover_running=False,
        )
        monitor.set_units([SystemdUnitConfig(unit="websites.service", failure_threshold=2)])
        event = monitor.check_unit(monitor.units[0])
        self.assertIsNone(event)
        health = monitor._health["websites.service"]
        self.assertEqual(health.consecutive_unhealthy, 0)  # grace


class SoftwareTimeoutTests(unittest.TestCase):
    def test_timeout_keeps_last_snapshot(self):
        import subprocess

        svc = SoftwareMonitorService(command_timeout=60.0)
        svc._last_updates = {
            "available": True,
            "count": 3,
            "updates_available": True,
            "stale": False,
        }

        def boom(_cmd):
            raise subprocess.TimeoutExpired(cmd="apt-get", timeout=60)

        svc.runner = boom
        result = svc.check_updates_available()
        self.assertTrue(result["stale"])
        self.assertEqual(result["count"], 3)


class ReportConfirmedDowntimeTests(unittest.TestCase):
    def test_transient_not_counted_as_downtime(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        storage = SQLiteStorage(Path(tmp.name) / "db.sqlite")
        self.addCleanup(storage.close)
        # seed endpoint
        from services.health_monitor import Endpoint

        ep = _endpoint()
        storage.upsert_endpoint(ep)
        start = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        storage.record_health_check(
            "site", True, 200, 10.0, None, None, start
        )
        # Open without confirmed_down_at → not downtime in new logic when severity unset
        # Use severity transient explicitly
        iid = storage.open_incident(
            "site",
            start,
            "dns",
            "temp",
            severity="transient",
        )
        storage.close_incident(iid, start, close_reason="recovered")
        window = DayWindow(
            local_day=start.date(),
            start_utc=start.replace(hour=0),
            end_utc=start.replace(hour=0, day=2),
            timezone="UTC",
            report_id="daily:UTC:2026-01-01",
        )
        report = ReportService(storage).build_report(window)
        self.assertEqual(report["availability"]["confirmed_downtime_seconds"], 0.0)


class RepairCliTests(unittest.TestCase):
    def test_dry_run_stale_incident(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        storage = SQLiteStorage(Path(tmp.name) / "db.sqlite")
        self.addCleanup(storage.close)
        storage.upsert_endpoint(_endpoint())
        now = datetime.now(timezone.utc)
        iid = storage.open_incident(
            "site", now, "timeout", "x", severity="confirmed", confirmed_down_at=now
        )
        from services.health_monitor import EndpointHealth

        health = EndpointHealth(endpoint_id="site", state=HealthState.HEALTHY)
        storage.save_endpoint_health(health)
        plan = plan_repairs(storage)
        self.assertTrue(any(a["incident_id"] == iid for a in plan["actions"]))
        apply_repairs(storage, plan, dry_run=True)
        self.assertIsNotNone(storage.get_active_incident("site"))
        apply_repairs(storage, plan, dry_run=False)
        self.assertIsNone(storage.get_active_incident("site"))


class DynamicDnsIndependenceTests(unittest.TestCase):
    def test_health_module_import_does_not_touch_dns(self):
        # Smoke: reliability modules import without Cloudflare env
        from services import dns_diagnostics, failure_correlation, incident_repair

        self.assertTrue(dns_diagnostics.DnsDiagnosticService)
        self.assertTrue(failure_correlation.FailureCorrelationService)
        self.assertTrue(incident_repair.plan_repairs)


if __name__ == "__main__":
    unittest.main()
