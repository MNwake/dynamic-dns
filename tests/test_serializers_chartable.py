"""Unit tests for overview counting + chartable history flattening."""

from __future__ import annotations

import unittest

from api.serializers import (
    count_endpoint_health,
    extract_chartable_metric,
    history_item_dict,
    normalize_health_state,
)


class HealthCountTests(unittest.TestCase):
    def test_normalize_aliases(self):
        self.assertEqual(normalize_health_state("HEALTHY"), "HEALTHY")
        self.assertEqual(normalize_health_state("healthy"), "HEALTHY")
        self.assertEqual(normalize_health_state("down"), "DOWN")
        self.assertEqual(normalize_health_state("unhealthy"), "DOWN")
        self.assertEqual(normalize_health_state(None), "UNKNOWN")

    def test_count_mixed(self):
        payloads = [
            {"health": {"state": "HEALTHY"}},
            {"health": {"state": "healthy"}},
            {"health": {"state": "DOWN"}},
            {"health": {"state": "DEGRADED"}},
            {"health": {"state": "UNKNOWN"}},
            {"health": None},
        ]
        counts = count_endpoint_health(payloads)
        self.assertEqual(counts["endpoints"], 6)
        self.assertEqual(counts["endpoints_healthy"], 2)
        self.assertEqual(counts["endpoints_unhealthy"], 1)
        self.assertEqual(counts["endpoints_degraded"], 1)
        self.assertEqual(counts["endpoints_unknown"], 2)


class ChartableHistoryTests(unittest.TestCase):
    def test_nested_value_percent(self):
        fields = extract_chartable_metric("cpu", {"value": {"percent": 12.5}})
        self.assertEqual(fields["percent"], 12.5)
        self.assertEqual(fields["cpu_percent"], 12.5)
        self.assertEqual(fields["value"], 12.5)

    def test_history_item_flattens_and_enriches_payload(self):
        item = history_item_dict(
            metric_group="cpu",
            payload={"value": {"percent": 7}},
            collected_at="2026-12-12T00:00:00+00:00",
            item_id=1,
        )
        self.assertEqual(item["percent"], 7)
        self.assertEqual(item["payload"]["percent"], 7)
        self.assertEqual(item["timestamp"], "2026-12-12T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
