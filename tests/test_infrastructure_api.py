"""Infrastructure API, persistence, SSE, DNS independence."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from storage import SQLiteStorage


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SchemaMigrationTests(unittest.TestCase):
    def test_schema_v4_tables_retired_columns_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStorage(Path(tmp) / "t.db")
            cols = {
                row[1]
                for row in store._conn.execute("PRAGMA table_info(endpoints)").fetchall()
            }
            self.assertIn("retired_at", cols)
            cert_cols = {
                row[1]
                for row in store._conn.execute(
                    "PRAGMA table_info(ssl_certificates)"
                ).fetchall()
            }
            self.assertIn("retired_at", cert_cols)
            unit_cols = {
                row[1]
                for row in store._conn.execute(
                    "PRAGMA table_info(systemd_service_state)"
                ).fetchall()
            }
            self.assertIn("retired_at", unit_cols)
            store.save_server_snapshot("fast", {"available": True, "cpu": {"percent": 1}})
            store.record_server_metric_sample("cpu", {"value": {"percent": 1}})
            store.record_infrastructure_event("metrics", {"kind": "fast"})
            store.replace_docker_snapshots(
                [
                    {
                        "id": "abc",
                        "name": "web",
                        "state": "running",
                        "health": "healthy",
                        "cpu_percent": 1.0,
                        "memory_usage_mb": 10.0,
                        "memory_limit_mb": 100.0,
                        "uptime_seconds": 60.0,
                        "restart_count": 0,
                    }
                ]
            )
            m, e, a = store.cleanup_server_and_events(7, event_days=7, aggregate_days=90)
            self.assertGreaterEqual(m, 0)
            self.assertGreaterEqual(e, 0)
            self.assertGreaterEqual(a, 0)
            store.close()


class ServerPersistenceTests(unittest.TestCase):
    def test_history_and_aggregates(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStorage(Path(tmp) / "m.db")
            now = _utc_now()
            store.record_server_metric_sample(
                "cpu", {"value": {"percent": 10}}, collected_at=now - timedelta(minutes=2)
            )
            store.record_server_metric_sample(
                "cpu", {"value": {"percent": 20}}, collected_at=now - timedelta(minutes=1)
            )
            rows = store.get_server_metric_samples(
                "cpu", now - timedelta(hours=1), now, limit=10
            )
            self.assertEqual(len(rows), 2)
            store.save_server_metric_aggregate(
                "cpu",
                now - timedelta(minutes=1),
                now,
                {"percent_avg": 15.0, "sample_count": 2},
            )
            aggs = store.get_server_metric_aggregates(
                "cpu", now - timedelta(hours=1), now + timedelta(minutes=1)
            )
            self.assertEqual(len(aggs), 1)
            store.close()


class ApiEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "api.db"
        self.store = SQLiteStorage(self.db)
        self.store.set_meta("last_public_ip", "1.2.3.4")
        self.store.save_server_snapshot(
            "overview",
            {
                "available": True,
                "cpu": {"percent": 3.0},
                "memory": {"percent": 40.0},
                "pi": {"available": False, "temperature_c": None},
                "top_processes": [],
            },
        )
        self.store.save_server_snapshot("heartbeat", {"status": "running", "uptime_seconds": 10})
        self.store.save_server_snapshot(
            "software", {"available": True, "items": [{"name": "python", "version": "3.12"}]}
        )
        ep = SimpleEndpoint()
        self.store.upsert_endpoint(ep)
        from services.health_monitor import EndpointHealth, HealthState

        health = EndpointHealth(endpoint_id="site-a", state=HealthState.HEALTHY)
        self.store.save_endpoint_health(health)

        from api import create_app
        from fastapi.testclient import TestClient

        self.app = create_app(storage=self.store)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_health_and_overview(self):
        r = self.client.get("/api/v1/health")
        self.assertEqual(r.status_code, 200)
        overview = self.client.get("/api/v1/overview").json()
        self.assertEqual(overview["dns"]["last_public_ip"], "1.2.3.4")
        self.assertEqual(overview["counts"]["endpoints"], 1)
        # HealthState is stored as HEALTHY (uppercase); counts must not be case-sensitive.
        self.assertEqual(overview["counts"]["endpoints_healthy"], 1)
        self.assertEqual(overview["counts"]["endpoints_unhealthy"], 0)
        self.assertEqual(overview["heartbeat"]["status"], "running")

    def test_overview_counts_mixed_states_case_insensitive(self):
        from services.health_monitor import EndpointHealth, HealthState

        for endpoint_id, state in (
            ("site-b", HealthState.DOWN),
            ("site-c", HealthState.DEGRADED),
            ("site-d", HealthState.UNKNOWN),
        ):
            ep = SimpleEndpoint()
            ep.id = endpoint_id
            ep.name = endpoint_id
            self.store.upsert_endpoint(ep)
            self.store.save_endpoint_health(
                EndpointHealth(endpoint_id=endpoint_id, state=state)
            )
        overview = self.client.get("/api/v1/overview").json()
        counts = overview["counts"]
        self.assertEqual(counts["endpoints"], 4)
        self.assertEqual(counts["endpoints_healthy"], 1)
        self.assertEqual(counts["endpoints_unhealthy"], 1)
        self.assertEqual(counts["endpoints_degraded"], 1)
        self.assertEqual(counts["endpoints_unknown"], 1)

    def test_server_pi_and_software(self):
        pi = self.client.get("/api/v1/server/pi").json()
        self.assertIn("available", pi)
        soft = self.client.get("/api/v1/server/software").json()
        self.assertIn("versions", soft)

    def test_server_history(self):
        now = _utc_now()
        # Nested collector shape that previously left charts empty when UI
        # only read payload.percent (not payload.value.percent).
        self.store.record_server_metric_sample(
            "cpu", {"value": {"percent": 9.5}}, now
        )
        r = self.client.get("/api/v1/server/history", params={"metric_group": "cpu"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertGreaterEqual(body["count"], 1)
        self.assertGreaterEqual(body["chartable_count"], 1)
        item = body["items"][0]
        self.assertEqual(item["percent"], 9.5)
        self.assertEqual(item["cpu_percent"], 9.5)
        self.assertEqual(item["payload"]["percent"], 9.5)
        self.assertIsNotNone(item["timestamp"])

    def test_server_history_aggregates_chartable(self):
        now = _utc_now()
        self.store.save_server_metric_aggregate(
            "cpu",
            now - timedelta(minutes=1),
            now,
            {"percent_avg": 42.0, "sample_count": 3},
        )
        r = self.client.get(
            "/api/v1/server/history",
            params={"metric_group": "cpu", "aggregates": "true"},
        )
        self.assertEqual(r.status_code, 200)
        item = r.json()["items"][0]
        self.assertEqual(item["percent_avg"], 42.0)
        self.assertEqual(item["percent"], 42.0)

    def test_services_views(self):
        r = self.client.get("/api/v1/services", params={"view": "all"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn("configured", body)

    def test_no_sensitive_leak(self):
        from api.serializers import sanitize

        cleaned = sanitize({"password": "x", "token": "y", "ok": 1})
        self.assertNotIn("password", cleaned)
        self.assertNotIn("token", cleaned)

    def test_sse_lifecycle(self):
        with self.client.stream("GET", "/api/v1/events") as response:
            self.assertEqual(response.status_code, 200)
            chunks = []
            for line in response.iter_lines():
                if line:
                    chunks.append(line)
                if len(chunks) >= 4:
                    break
        joined = "\n".join(chunks)
        self.assertIn("event: connected", joined)
        self.assertIn("stale_after_seconds", joined)


class DnsIndependenceTests(unittest.TestCase):
    def test_monitor_failure_does_not_block_dns(self):
        from main import Application

        with patch.object(Application, "__init__", lambda self: None):
            app = Application()
            app.storage = None
            app.server_monitor = MagicMock()
            app.server_monitor.collect_fast.side_effect = RuntimeError("boom")
            app.dynamic_dns = MagicMock()
            app.dynamic_dns.check_and_update = MagicMock()
            app.dynamic_dns.get_public_ip = MagicMock(return_value="9.9.9.9")
            app.dynamic_dns.check_interval = 60
            app.run_dynamic_dns()
            app.dynamic_dns.check_and_update.assert_called_once()


class SimpleEndpoint:
    id = "site-a"
    name = "Site A"
    url = "https://example.com/health"
    type = "https"
    enabled = True
    check_interval = 60
    timeout = 5
    expected_status_codes = [200]
    expected_json = None
    expected_content = None
    follow_redirects = True
    failure_threshold = 3
    recovery_threshold = 1
    max_response_time_ms = None
    monitor_ssl = True
    notifications_enabled = True


if __name__ == "__main__":
    unittest.main()
