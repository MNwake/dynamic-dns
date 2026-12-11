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
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from services.health_monitor import (
    ConfigValidationError,
    Endpoint,
    HealthMonitorService,
    HealthState,
    TransitionType,
    validate_and_parse_config,
)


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
        "follow_redirects": True,
        "failure_threshold": 3,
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
        endpoints = validate_and_parse_config(
            {
                "defaults": {
                    "check_interval": 45,
                    "timeout": 8,
                    "failure_threshold": 2,
                    "expected_status_codes": [200, 204],
                    "follow_redirects": False,
                },
                "endpoints": [
                    {
                        "id": "web",
                        "name": "Web",
                        "url": "https://example.com",
                        "type": "website",
                    }
                ],
            }
        )
        self.assertEqual(len(endpoints), 1)
        endpoint = endpoints[0]
        self.assertEqual(endpoint.check_interval, 45)
        self.assertEqual(endpoint.timeout, 8)
        self.assertEqual(endpoint.failure_threshold, 2)
        self.assertEqual(endpoint.expected_status_codes, (200, 204))
        self.assertFalse(endpoint.follow_redirects)

    def test_endpoint_override_and_expected_json(self):
        endpoints = validate_and_parse_config(
            {
                "defaults": {},
                "endpoints": [
                    {
                        "id": "api",
                        "name": "API",
                        "url": "https://api.example.com/health",
                        "type": "api",
                        "check_interval": 15,
                        "expected_json": {"status": "ok"},
                    }
                ],
            }
        )
        self.assertEqual(endpoints[0].check_interval, 15)
        self.assertEqual(endpoints[0].expected_json, {"status": "ok"})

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

    def test_rejects_bad_url_scheme(self):
        with self.assertRaises(ConfigValidationError):
            validate_and_parse_config(
                {
                    "endpoints": [
                        {
                            "id": "a",
                            "name": "A",
                            "url": "ftp://example.com",
                            "type": "website",
                        }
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
        self.assertEqual(result.status_code, 200)
        self.assertIsNotNone(result.response_time_ms)
        self.assertGreaterEqual(result.response_time_ms, 0.0)
        mock_urlopen.assert_called_once()
        request = mock_urlopen.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")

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
        self.assertEqual(result.status_code, 500)
        self.assertEqual(result.error_type, "http")

    @patch("services.health_monitor.urlopen")
    def test_json_validation_success_and_failure(self, mock_urlopen):
        api = _endpoint(
            id="api",
            name="API",
            url="https://api.example.com/health",
            type="api",
            expected_json={"status": "ok"},
        )
        mock_urlopen.return_value = FakeResponse(
            json.dumps({"status": "ok", "extra": 1}).encode(), 200
        )
        ok = self.service.check_endpoint(api)
        self.assertTrue(ok.success)

        mock_urlopen.return_value = FakeResponse(
            json.dumps({"status": "bad"}).encode(), 200
        )
        bad = self.service.check_endpoint(api)
        self.assertFalse(bad.success)
        self.assertEqual(bad.error_type, "json")

    @patch("services.health_monitor.urlopen")
    def test_timeout(self, mock_urlopen):
        mock_urlopen.side_effect = URLError(socket.timeout("timed out"))
        result = self.service.check_endpoint(self.endpoint)
        self.assertFalse(result.success)
        self.assertEqual(result.error_type, "timeout")

    @patch("services.health_monitor.urlopen")
    def test_dns_failure(self, mock_urlopen):
        mock_urlopen.side_effect = URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        )
        result = self.service.check_endpoint(self.endpoint)
        self.assertFalse(result.success)
        self.assertEqual(result.error_type, "dns")

    @patch("services.health_monitor.urlopen")
    def test_ssl_error(self, mock_urlopen):
        mock_urlopen.side_effect = ssl.SSLError("certificate verify failed")
        result = self.service.check_endpoint(self.endpoint)
        self.assertFalse(result.success)
        self.assertEqual(result.error_type, "ssl")

    @patch("services.health_monitor.urlopen")
    def test_response_timing_uses_perf_counter(self, mock_urlopen):
        clock = {"value": 100.0}

        def fake_perf_counter():
            current = clock["value"]
            clock["value"] += 0.05
            return current

        mock_urlopen.return_value = FakeResponse()
        with patch(
            "services.health_monitor.time.perf_counter",
            side_effect=fake_perf_counter,
        ):
            result = self.service.check_endpoint(self.endpoint)
        self.assertAlmostEqual(result.response_time_ms, 50.0, places=1)


class ThresholdAndTransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "endpoints.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "defaults": {"failure_threshold": 3},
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
        self.events = []
        self.service = HealthMonitorService(
            str(self.config_path),
            transition_callback=self.events.append,
        )
        self.service.load_config()
        self.endpoint = self.service.get_endpoint("site")

    def tearDown(self):
        self.tmp.cleanup()

    def _fail(self):
        from services.health_monitor import HealthCheckResult

        return HealthCheckResult(
            endpoint_id="site",
            success=False,
            status_code=500,
            response_time_ms=12.0,
            error_type="http",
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

    def test_failure_threshold_and_no_repeat_outage(self):
        self.service.apply_result(self.endpoint, self._fail())
        self.assertEqual(
            self.service.get_health("site").state, HealthState.DEGRADED
        )
        self.assertEqual(self.events[-1].event_type, TransitionType.DEGRADED)

        self.service.apply_result(self.endpoint, self._fail())
        self.assertEqual(
            self.service.get_health("site").state, HealthState.DEGRADED
        )

        self.service.apply_result(self.endpoint, self._fail())
        health = self.service.get_health("site")
        self.assertEqual(health.state, HealthState.DOWN)
        self.assertEqual(health.consecutive_failures, 3)
        self.assertIsNotNone(health.outage_started_at)
        down_events = [
            event
            for event in self.events
            if event.event_type == TransitionType.DOWN
        ]
        self.assertEqual(len(down_events), 1)

        # Still DOWN — no additional outage transition
        self.service.apply_result(self.endpoint, self._fail())
        down_events = [
            event
            for event in self.events
            if event.event_type == TransitionType.DOWN
        ]
        self.assertEqual(len(down_events), 1)

    def test_outage_recovery_and_duration(self):
        for _ in range(3):
            self.service.apply_result(self.endpoint, self._fail())
        health = self.service.get_health("site")
        health.outage_started_at = datetime.now(timezone.utc)

        event = self.service.apply_result(self.endpoint, self._ok())
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, TransitionType.RECOVERED)
        self.assertEqual(
            self.service.get_health("site").state, HealthState.HEALTHY
        )
        self.assertIsNotNone(event.outage_duration_seconds)
        self.assertGreaterEqual(event.outage_duration_seconds, 0.0)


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
        # Ensure mtime advances on fast filesystems
        st = self.config_path.stat()
        os.utime(self.config_path, (st.st_atime, st.st_mtime + 1))

    def test_add_remove_and_preserve_state(self):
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
        before = self.service.get_health("keep")
        self.assertEqual(before.total_successes, 1)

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
        changed = self.service.reload_config_if_changed()
        self.assertTrue(changed)
        self.assertIsNone(self.service.get_endpoint("gone"))
        self.assertIsNotNone(self.service.get_endpoint("new"))
        self.assertEqual(self.service.get_endpoint("keep").check_interval, 90)
        # Unchanged validation criteria → history preserved
        self.assertEqual(self.service.get_health("keep").total_successes, 1)

    def test_url_change_resets_state(self):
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
                        "url": "https://keep-changed.example",
                        "type": "website",
                    }
                ],
            }
        )
        self.service.reload_config_if_changed()
        health = self.service.get_health("keep")
        self.assertEqual(health.total_checks, 0)
        self.assertEqual(health.state, HealthState.UNKNOWN)

    def test_invalid_reload_keeps_last_valid(self):
        self._write({"endpoints": "not-a-list"})
        changed = self.service.reload_config_if_changed()
        self.assertFalse(changed)
        self.assertIsNotNone(self.service.get_endpoint("keep"))
        self.assertIsNotNone(self.service.get_endpoint("gone"))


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
        },
        clear=False,
    )
    def test_dns_runs_when_health_config_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with patch.dict(
                os.environ,
                {"HEALTH_CONFIG_PATH": str(missing)},
                clear=False,
            ):
                from importlib import reload
                import main as main_module

                reload(main_module)
                with patch.object(
                    main_module.DynamicDNSService,
                    "check_and_update",
                    autospec=True,
                ) as ddns:
                    app = main_module.Application()
                    self.assertIsNone(app.health_monitor)
                    app.run_dynamic_dns()
                    ddns.assert_called_once()

    @patch.dict(
        os.environ,
        {
            "CLOUDFLARE_API_TOKEN": "token",
            "CLOUDFLARE_ZONE_ID": "zone",
            "CLOUDFLARE_RECORD_ID": "record",
            "CLOUDFLARE_RECORD_NAME": "example.com",
            "HEALTH_MONITOR_ENABLED": "true",
            "HEALTH_MAX_WORKERS": "2",
            "DDNS_CHECK_INTERVAL": "60",
        },
        clear=False,
    )
    def test_slow_health_does_not_block_dns_scheduling(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "endpoints.json"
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
                {"HEALTH_CONFIG_PATH": str(config_path)},
                clear=False,
            ):
                from importlib import reload
                import main as main_module

                reload(main_module)

                started = {"dns": 0}
                release = {"go": False}

                def slow_check(endpoint_id):
                    while not release["go"] and main_module:
                        time.sleep(0.01)

                app = main_module.Application()
                self.assertIsNotNone(app.health_monitor)

                with patch.object(
                    app.health_monitor,
                    "run_check",
                    side_effect=slow_check,
                ), patch.object(
                    app.dynamic_dns,
                    "check_and_update",
                    side_effect=lambda: started.__setitem__(
                        "dns", started["dns"] + 1
                    ),
                ):
                    app.running = True
                    now = time.monotonic()
                    app._health_next_check["slow"] = now
                    app._schedule_health_checks(now)
                    app.run_dynamic_dns()
                    self.assertEqual(started["dns"], 1)
                    release["go"] = True
                    app.stop()
                    app._shutdown_health_executor()


if __name__ == "__main__":
    unittest.main()
