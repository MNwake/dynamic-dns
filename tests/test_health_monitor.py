"""Unit tests for health monitoring (mocked HTTP; no live sites)."""

from __future__ import annotations

import io
import json
import os
import socket
import ssl
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from services.health_monitor import (
    ConfigValidationError,
    Endpoint,
    HealthMonitorService,
    HealthState,
    TransitionType,
    validate_and_parse_config,
)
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
        "retry_count": 0,
        "retry_delays_seconds": (),
        "related_services": (),
        "max_response_time_ms": None,
        "monitor_ssl": True,
        "notifications_enabled": True,
    }
    data.update(overrides)
    return Endpoint(**data)


class FakeResponse:
    def __init__(self, body: bytes = b"ok", status: int = 200):
        self._body = body
        self.status = status

    def read(self):
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class ConfigValidationTests(unittest.TestCase):
    def test_valid_config_inherits_defaults(self):
        parsed = validate_and_parse_config(
            {
                "defaults": {
                    "check_interval": 45,
                    "timeout": 8,
                    "failure_threshold": 2,
                    "recovery_threshold": 2,
                    "expected_status_codes": [200, 204],
                    "follow_redirects": False,
                    "max_response_time_ms": 1500,
                },
                "endpoints": [
                    {
                        "id": "web",
                        "name": "Web",
                        "url": "https://example.com",
                        "type": "website",
                    }
                ],
                "additional_certificates": [{"host": "mail.example.com", "port": 443}],
                "systemd_services": ["nginx.service"],
            }
        )
        endpoint = parsed.endpoints[0]
        self.assertEqual(endpoint.check_interval, 45)
        self.assertEqual(endpoint.recovery_threshold, 2)
        self.assertEqual(endpoint.max_response_time_ms, 1500.0)
        self.assertEqual(parsed.additional_certificates[0].host, "mail.example.com")
        self.assertEqual(parsed.systemd_services[0].unit, "nginx.service")

    def test_rejects_duplicate_ids(self):
        with self.assertRaises(ConfigValidationError):
            validate_and_parse_config(
                {
                    "endpoints": [
                        {
                            "id": "a",
                            "name": "A",
                            "url": "https://a.example",
                            "type": "website",
                        },
                        {
                            "id": "a",
                            "name": "B",
                            "url": "https://b.example",
                            "type": "website",
                        },
                    ]
                }
            )


class HealthCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self._write_config(
            {
                "defaults": {"failure_threshold": 3},
                "endpoints": [
                    {
                        "id": "site",
                        "name": "Site",
                        "url": "https://example.com",
                        "type": "website",
                        "enabled": True,
                    }
                ],
            }
        )
        self.service = HealthMonitorService(str(self.config_path))
        self.service.load_config()
        self.endpoint = self.service.get_endpoint("site")

    def tearDown(self):
        self.tmp.cleanup()

    def _write_config(self, payload: dict) -> None:
        self.config_path.write_text(json.dumps(payload), encoding="utf-8")

    @patch("services.health_monitor.urlopen")
    def test_successful_check(self, mock_urlopen):
        mock_urlopen.return_value = FakeResponse(b"ok", 200)
        result = self.service.check_endpoint(self.endpoint)
        self.assertTrue(result.success)
        self.assertEqual(mock_urlopen.call_args.args[0].get_method(), "GET")

    @patch("services.health_monitor.urlopen")
    def test_http_error_status(self, mock_urlopen):
        mock_urlopen.side_effect = HTTPError(
            "https://example.com",
            500,
            "Server Error",
            hdrs=None,
            fp=io.BytesIO(b"err"),
        )
        result = self.service.check_endpoint(self.endpoint)
        self.assertFalse(result.success)
        self.assertEqual(result.error_type, "http_5xx")

    @patch("services.health_monitor.urlopen")
    def test_json_and_content_and_slow(self, mock_urlopen):
        mock_urlopen.return_value = FakeResponse(
            json.dumps({"status": "ok"}).encode(), 200
        )
        with patch(
            "services.health_monitor.time.perf_counter", side_effect=[0.0, 0.02]
        ):
            slow = self.service.check_endpoint(
                _endpoint(id="api", max_response_time_ms=5)
            )
        self.assertFalse(slow.success)
        self.assertEqual(slow.error_type, "slow")

        mock_urlopen.return_value = FakeResponse(
            json.dumps({"status": "bad"}).encode(), 200
        )
        bad_json = self.service.check_endpoint(
            _endpoint(id="api", expected_json={"status": "ok"})
        )
        self.assertEqual(bad_json.error_type, "json")

        mock_urlopen.return_value = FakeResponse(b"nope", 200)
        content = self.service.check_endpoint(
            _endpoint(id="c", expected_content="missing-token")
        )
        self.assertEqual(content.error_type, "content")

    @patch("services.health_monitor.urlopen")
    def test_timeout_dns_ssl_refused(self, mock_urlopen):
        mock_urlopen.side_effect = URLError(socket.timeout("timed out"))
        self.assertEqual(
            self.service.check_endpoint(self.endpoint).error_type, "timeout"
        )
        mock_urlopen.side_effect = URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        )
        self.assertEqual(self.service.check_endpoint(self.endpoint).error_type, "dns")
        mock_urlopen.side_effect = ssl.SSLError("certificate verify failed")
        self.assertEqual(self.service.check_endpoint(self.endpoint).error_type, "ssl")
        mock_urlopen.side_effect = URLError(ConnectionRefusedError("refused"))
        self.assertEqual(
            self.service.check_endpoint(self.endpoint).error_type, "refused"
        )


class ThresholdIncidentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self.db_path = Path(self.tmp.name) / "test.db"
        self.config_path.write_text(
            json.dumps(
                {
                    "defaults": {"failure_threshold": 3, "recovery_threshold": 2},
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
        )
        self.service.load_config()
        self.endpoint = self.service.get_endpoint("site")

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _fail(self):
        from services.health_monitor import HealthCheckResult

        return HealthCheckResult(
            endpoint_id="site",
            success=False,
            status_code=500,
            response_time_ms=12.0,
            error_type="http_5xx",
            error_message="boom",
        )

    def _ok(self):
        from services.health_monitor import HealthCheckResult

        return HealthCheckResult(
            endpoint_id="site",
            success=True,
            status_code=200,
            response_time_ms=10.0,
            error_type=None,
            error_message=None,
        )

    def test_no_incident_until_threshold(self):
        self.service.apply_result(self.endpoint, self._fail())
        health = self.service.get_health("site")
        self.assertIsNone(health.active_incident_id)
        self.assertEqual(health.state, HealthState.DEGRADED)
        self.service.apply_result(self.endpoint, self._fail())
        self.assertIsNone(self.service.get_health("site").active_incident_id)
        active = self.storage.get_active_incidents()
        self.assertEqual(len(active), 0)

    def test_threshold_outage_recovery_and_disable_not_recovery(self):
        for _ in range(3):
            self.service.apply_result(self.endpoint, self._fail())
        self.assertEqual(self.service.get_health("site").state, HealthState.DOWN)
        self.assertIsNotNone(self.service.get_health("site").active_incident_id)
        down_events = [
            event for event in self.events if event.event_type == TransitionType.DOWN
        ]
        self.assertEqual(len(down_events), 1)
        self.assertTrue(down_events[0].should_notify)

        # recovery_threshold=2
        self.service.apply_result(self.endpoint, self._ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.DOWN)
        # Without delivered outage notify, recovery event should_notify=False
        self.service.apply_result(self.endpoint, self._ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.HEALTHY)
        recovered = [
            event
            for event in self.events
            if event.event_type == TransitionType.RECOVERED
        ]
        self.assertEqual(len(recovered), 1)
        self.assertFalse(recovered[0].should_notify)

        # reopen then disable — must not emit recovery
        before = len(recovered)
        for _ in range(3):
            self.service.apply_result(self.endpoint, self._fail())
        payload = {
            "defaults": {"failure_threshold": 3, "recovery_threshold": 2},
            "endpoints": [
                {
                    "id": "site",
                    "name": "Site",
                    "url": "https://example.com",
                    "type": "website",
                    "enabled": False,
                }
            ],
        }
        self.config_path.write_text(json.dumps(payload), encoding="utf-8")
        st = self.config_path.stat()
        os.utime(self.config_path, (st.st_atime, st.st_mtime + 1))
        self.service.reload_config_if_changed()
        recovered_after = [
            event
            for event in self.events
            if event.event_type == TransitionType.RECOVERED
        ]
        self.assertEqual(len(recovered_after), before)
        self.assertEqual(
            self.storage.get_active_incident("site"),
            None,
        )

    def test_degraded_to_healthy_is_not_recovery_event(self):
        self.service.apply_result(self.endpoint, self._fail())
        self.assertEqual(self.service.get_health("site").state, HealthState.DEGRADED)
        self.service.apply_result(self.endpoint, self._ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.DEGRADED)
        self.service.apply_result(self.endpoint, self._ok())
        self.assertEqual(self.service.get_health("site").state, HealthState.HEALTHY)
        recovered = [
            event
            for event in self.events
            if event.event_type == TransitionType.RECOVERED
        ]
        self.assertEqual(len(recovered), 0)
        self.assertEqual(len(self.storage.get_active_incidents()), 0)


class HotReloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self._write(
            {
                "defaults": {"failure_threshold": 2},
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
            }
        )
        self.service = HealthMonitorService(str(self.config_path))
        self.service.load_config()

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, payload: dict) -> None:
        self.config_path.write_text(json.dumps(payload), encoding="utf-8")
        st = self.config_path.stat()
        os.utime(self.config_path, (st.st_atime, st.st_mtime + 1))

    def test_add_remove_preserve_and_new_endpoint_integration(self):
        from services.health_monitor import HealthCheckResult

        endpoint = self.service.get_endpoint("keep")
        self.service.apply_result(
            endpoint,
            HealthCheckResult(
                endpoint_id="keep",
                success=True,
                status_code=200,
                response_time_ms=5.0,
                error_type=None,
                error_message=None,
            ),
        )
        self._write(
            {
                "defaults": {"failure_threshold": 2},
                "endpoints": [
                    {
                        "id": "keep",
                        "name": "Keep",
                        "url": "https://keep.example",
                        "type": "website",
                        "check_interval": 90,
                    },
                    {
                        "id": "new",
                        "name": "New",
                        "url": "https://new.example",
                        "type": "website",
                    },
                ],
            }
        )
        self.assertTrue(self.service.reload_config_if_changed())
        self.assertIsNone(self.service.get_endpoint("gone"))
        self.assertIsNotNone(self.service.get_endpoint("new"))
        self.assertEqual(self.service.get_health("keep").total_successes, 1)
        self.assertEqual(
            self.service.get_health("new").state, HealthState.UNKNOWN
        )


class ApplicationIndependenceTests(unittest.TestCase):
    @patch.dict(
        os.environ,
        {
            "CLOUDFLARE_API_TOKEN": "token",
            "CLOUDFLARE_ZONE_ID": "zone",
            "CLOUDFLARE_RECORD_ID": "record",
            "CLOUDFLARE_RECORD_NAME": "example.com",
            "HEALTH_MONITOR_ENABLED": "true",
            "HEALTH_MAX_WORKERS": "2",
            "SSL_MONITOR_ENABLED": "false",
            "SYSTEMD_MONITOR_ENABLED": "false",
            "NOTIFICATIONS_ENABLED": "false",
        },
        clear=False,
    )
    def test_slow_health_does_not_block_dns_scheduling(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "endpoints.json"
            db_path = Path(tmp) / "db.sqlite"
            config_path.write_text(
                json.dumps(
                    {
                        "defaults": {"check_interval": 60, "timeout": 1},
                        "endpoints": [
                            {
                                "id": "slow",
                                "name": "Slow",
                                "url": "https://slow.example",
                                "type": "website",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict(
                os.environ,
                {
                    "HEALTH_CONFIG_PATH": str(config_path),
                    "DATABASE_PATH": str(db_path),
                },
                clear=False,
            ):
                from importlib import reload
                import main as main_module

                reload(main_module)
                started = {"dns": 0}
                release = {"go": False}

                def slow_check(endpoint_id):
                    while not release["go"]:
                        time.sleep(0.01)

                app = main_module.Application()
                with patch.object(
                    app.health_monitor, "run_check", side_effect=slow_check
                ), patch.object(
                    app.dynamic_dns,
                    "check_and_update",
                    side_effect=lambda: started.__setitem__(
                        "dns", started["dns"] + 1
                    ),
                ):
                    now = time.monotonic()
                    app._health_next_check["slow"] = now
                    app._schedule_health_checks(now)
                    app.run_dynamic_dns()
                    self.assertEqual(started["dns"], 1)
                    release["go"] = True
                    app.stop()
                    app._shutdown_executors()


if __name__ == "__main__":
    unittest.main()
