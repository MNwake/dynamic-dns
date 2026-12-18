"""Safe serializers — never expose credentials, env, config files, or DB paths."""

from __future__ import annotations

import json
from typing import Any, Optional


SENSITIVE_KEYS = {
    "password",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "env",
    "environ",
    "cmdline",
    "command_line",
    "argv",
    "private_key",
    "smtp_password",
    "cloudflare_api_token",
}


def row_to_dict(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    if isinstance(row, dict):
        data = dict(row)
    else:
        data = {key: row[key] for key in row.keys()}
    return sanitize(data)


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            cleaned[key] = sanitize(item)
        return cleaned
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    return value


def parse_json_field(raw: Optional[str], default: Any = None) -> Any:
    if raw is None or raw == "":
        return default
    try:
        return sanitize(json.loads(raw))
    except (TypeError, json.JSONDecodeError):
        return default


def endpoint_summary(endpoint_row: Any, health_row: Any = None) -> dict[str, Any]:
    endpoint = row_to_dict(endpoint_row)
    config = parse_json_field(endpoint.pop("config_json", None), {})
    # Drop internal timing knobs that aren't needed by status UI if huge; keep thresholds.
    safe_config = {
        "check_interval": config.get("check_interval"),
        "timeout": config.get("timeout"),
        "expected_status_codes": config.get("expected_status_codes"),
        "failure_threshold": config.get("failure_threshold"),
        "recovery_threshold": config.get("recovery_threshold"),
        "retry_count": config.get("retry_count"),
        "retry_delays_seconds": config.get("retry_delays_seconds"),
        "related_services": config.get("related_services"),
        "max_response_time_ms": config.get("max_response_time_ms"),
        "monitor_ssl": config.get("monitor_ssl"),
        "notifications_enabled": config.get("notifications_enabled"),
    }
    retired_at = endpoint.get("retired_at")
    result = {
        "id": endpoint.get("id"),
        "name": endpoint.get("name"),
        "url": endpoint.get("url"),
        "type": endpoint.get("type"),
        "enabled": bool(endpoint.get("enabled")),
        "retired": retired_at is not None,
        "retired_at": retired_at,
        "config": safe_config,
        "updated_at": endpoint.get("updated_at"),
        "health": None,
    }
    if health_row is not None:
        health = row_to_dict(health_row)
        last_check = parse_json_field(health.pop("last_check_json", None))
        last_cycle = parse_json_field(health.get("last_cycle_json"))
        dns_diagnostic = parse_json_field(health.get("dns_diagnostic_json"))
        if last_cycle and dns_diagnostic is None:
            dns_diagnostic = last_cycle.get("dns_diagnostic")
        total_cycles = health.get("total_cycles") or 0
        cycle_ok = health.get("total_cycle_successes") or 0
        verified = None
        if total_cycles:
            verified = round((cycle_ok / total_cycles) * 100.0, 3)
        result["health"] = {
            "state": health.get("state"),
            "consecutive_failures": health.get("consecutive_failures"),
            "consecutive_successes": health.get("consecutive_successes"),
            "total_checks": health.get("total_checks"),
            "total_successes": health.get("total_successes"),
            "total_failures": health.get("total_failures"),
            "total_cycles": total_cycles,
            "total_cycle_successes": cycle_ok,
            "total_cycle_failures": health.get("total_cycle_failures") or 0,
            "total_transient_failures": health.get("total_transient_failures") or 0,
            "total_retries": health.get("total_retries") or 0,
            "verified_availability_pct": verified,
            "avg_response_time_ms": health.get("avg_response_time_ms"),
            "min_response_time_ms": health.get("min_response_time_ms"),
            "max_response_time_ms": health.get("max_response_time_ms"),
            "last_check": last_check,
            "last_cycle": last_cycle,
            "last_success_at": health.get("last_success_at"),
            "last_failure_at": health.get("last_failure_at"),
            "first_failure_at": health.get("first_failure_at"),
            "confirmed_down_at": health.get("confirmed_down_at"),
            "outage_started_at": health.get("outage_started_at"),
            "recovered_at": health.get("recovered_at"),
            "active_incident_id": health.get("active_incident_id"),
            "dns_diagnostic": dns_diagnostic,
            "shared_infra_event_ids": [],
            "outage_notification_delivered": bool(
                health.get("outage_notification_delivered")
            ),
            "updated_at": health.get("updated_at"),
        }
    return result


def incident_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    confirmed = data.get("confirmed_down_at")
    severity = data.get("severity") or ("confirmed" if confirmed else "transient")
    return {
        "id": data.get("id"),
        "endpoint_id": data.get("endpoint_id"),
        "status": data.get("status"),
        "severity": severity,
        "started_at": data.get("started_at"),
        "first_failure_at": data.get("first_failure_at") or data.get("started_at"),
        "ended_at": data.get("ended_at"),
        "confirmed_down_at": confirmed,
        "failure_type": data.get("failure_type"),
        "classification": data.get("classification"),
        "failure_count": data.get("failure_count"),
        "first_error": data.get("first_error"),
        "last_error": data.get("last_error"),
        "monitoring_gap_seconds": data.get("monitoring_gap_seconds"),
        "close_reason": data.get("close_reason"),
        "outage_notification_delivered": bool(
            data.get("outage_notification_delivered")
        ),
        "shared_infra_event_id": data.get("shared_infra_event_id"),
        "is_downtime": bool(confirmed) or severity == "confirmed",
        "kind": "endpoint",
    }


def shared_infra_event_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    return {
        "id": data.get("id"),
        "event_type": data.get("event_type"),
        "status": data.get("status"),
        "started_at": data.get("started_at"),
        "ended_at": data.get("ended_at"),
        "window_seconds": data.get("window_seconds"),
        "endpoint_ids": parse_json_field(data.get("endpoint_ids_json"), []),
        "related_services": parse_json_field(data.get("related_services_json"), []),
        "classification": data.get("classification"),
        "summary": data.get("summary"),
        "payload": parse_json_field(data.get("payload_json"), {}),
    }


def systemd_incident_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    return {
        "id": data.get("id"),
        "unit_name": data.get("unit_name"),
        "status": data.get("status"),
        "started_at": data.get("started_at"),
        "ended_at": data.get("ended_at"),
        "failure_type": data.get("failure_type"),
        "failure_count": data.get("failure_count"),
        "first_error": data.get("first_error"),
        "last_error": data.get("last_error"),
        "close_reason": data.get("close_reason"),
        "kind": "systemd",
    }


def certificate_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    retired_at = data.get("retired_at")
    return {
        "host": data.get("host"),
        "port": data.get("port"),
        "fingerprint_sha256": data.get("fingerprint_sha256"),
        "issuer": data.get("issuer"),
        "subject": data.get("subject"),
        "not_before": data.get("not_before"),
        "not_after": data.get("not_after"),
        "days_remaining": data.get("days_remaining"),
        "hostname_valid": bool(data.get("hostname_valid"))
        if data.get("hostname_valid") is not None
        else None,
        "trust_valid": bool(data.get("trust_valid"))
        if data.get("trust_valid") is not None
        else None,
        "last_checked_at": data.get("last_checked_at"),
        "last_error": data.get("last_error"),
        "retired": retired_at is not None,
        "retired_at": retired_at,
    }


def service_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    retired_at = data.get("retired_at")
    return {
        "unit_name": data.get("unit_name"),
        "active_state": data.get("active_state"),
        "sub_state": data.get("sub_state"),
        "load_state": data.get("load_state"),
        "unit_file_state": data.get("unit_file_state"),
        "classification": data.get("classification"),
        "is_failed": bool(data.get("is_failed")),
        "consecutive_unhealthy": data.get("consecutive_unhealthy"),
        "active_incident_id": data.get("active_incident_id"),
        "last_checked_at": data.get("last_checked_at"),
        "failure_started_at": data.get("failure_started_at"),
        "retired": retired_at is not None,
        "retired_at": retired_at,
    }


def notification_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    recipients = parse_json_field(data.get("recipients_json"), [])
    return {
        "id": data.get("id"),
        "dedupe_key": data.get("dedupe_key"),
        "notification_type": data.get("notification_type"),
        "subject": data.get("subject"),
        "recipients": recipients,
        "status": data.get("status"),
        "attempts": data.get("attempts"),
        "max_attempts": data.get("max_attempts"),
        "next_attempt_at": data.get("next_attempt_at"),
        "last_error": data.get("last_error"),
        "created_at": data.get("created_at"),
        "sent_at": data.get("sent_at"),
    }


def report_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    return {
        "report_id": data.get("report_id"),
        "period_start": data.get("period_start"),
        "period_end": data.get("period_end"),
        "timezone": data.get("timezone"),
        "sent_at": data.get("sent_at"),
        "summary": parse_json_field(data.get("summary_json"), {}),
    }


def health_check_dict(row: Any) -> dict[str, Any]:
    data = row_to_dict(row)
    return {
        "id": data.get("id"),
        "endpoint_id": data.get("endpoint_id"),
        "success": bool(data.get("success")),
        "status_code": data.get("status_code"),
        "response_time_ms": data.get("response_time_ms"),
        "error_type": data.get("error_type"),
        "error_message": data.get("error_message"),
        "checked_at": data.get("checked_at"),
        "cycle_id": data.get("cycle_id"),
        "attempt_number": data.get("attempt_number"),
        "is_cycle_result": bool(data.get("is_cycle_result"))
        if data.get("is_cycle_result") is not None
        else None,
        "classification": data.get("classification"),
        "monitoring_side_failure": bool(data.get("monitoring_side_failure"))
        if data.get("monitoring_side_failure") is not None
        else False,
    }


def normalize_health_state(state: Any) -> str:
    """Return uppercase HealthState-like token (HEALTHY|DEGRADED|DOWN|UNKNOWN)."""

    if state is None:
        return "UNKNOWN"
    text = str(state).strip().upper()
    aliases = {
        "OK": "HEALTHY",
        "UP": "HEALTHY",
        "RUNNING": "HEALTHY",
        "UNHEALTHY": "DOWN",
        "CRITICAL": "DOWN",
        "FAILED": "DOWN",
        "WARNING": "DEGRADED",
    }
    return aliases.get(text, text or "UNKNOWN")


def count_endpoint_health(endpoint_payloads: list[dict[str, Any]]) -> dict[str, int]:
    """Overview card counters. Case-insensitive; HEALTHY/DEGRADED/DOWN/UNKNOWN."""

    healthy = 0
    degraded = 0
    unhealthy = 0
    unknown = 0
    for item in endpoint_payloads:
        state = normalize_health_state((item.get("health") or {}).get("state"))
        if state == "HEALTHY":
            healthy += 1
        elif state == "DEGRADED":
            degraded += 1
        elif state == "DOWN":
            unhealthy += 1
        else:
            unknown += 1
    return {
        "endpoints": len(endpoint_payloads),
        "endpoints_healthy": healthy,
        "endpoints_degraded": degraded,
        "endpoints_unhealthy": unhealthy,
        "endpoints_unknown": unknown,
    }


def _as_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number:  # NaN
        return None
    return number


def extract_chartable_metric(
    metric_group: str, payload: Any
) -> dict[str, Optional[float]]:
    """Flatten nested sample payloads into chart-friendly numeric fields.

    Collectors historically stored ``{"value": {"percent": N}}``. Frontends
    may read top-level ``percent`` / ``percent_avg`` / ``cpu_percent``.
    """

    data = payload if isinstance(payload, dict) else {}
    nested = data.get("value") if isinstance(data.get("value"), dict) else {}

    def pick(*keys: str) -> Optional[float]:
        for key in keys:
            for source in (data, nested):
                if key in source:
                    number = _as_float(source.get(key))
                    if number is not None:
                        return number
        return None

    percent = pick("percent", "percent_avg", "used_percent", "capacity_percent")
    percent_avg = pick("percent_avg")
    percent_min = pick("percent_min")
    percent_max = pick("percent_max")
    result: dict[str, Optional[float]] = {
        "value": percent,
        "percent": percent,
        "percent_avg": percent_avg if percent_avg is not None else percent,
        "percent_min": percent_min,
        "percent_max": percent_max,
    }
    group = (metric_group or "").lower()
    if group == "cpu":
        result["cpu_percent"] = pick("cpu_percent") or percent
    elif group == "memory":
        result["memory_percent"] = pick("memory_percent") or percent
    elif group == "disk":
        result["disk_percent"] = pick("disk_percent", "used_percent") or percent
        # Disk samples may be a filesystem list under value.filesystems
        if result["percent"] is None and isinstance(nested.get("filesystems"), list):
            percents = [
                _as_float(fs.get("percent"))
                for fs in nested["filesystems"]
                if isinstance(fs, dict)
            ]
            percents = [p for p in percents if p is not None]
            if percents:
                result["percent"] = max(percents)
                result["value"] = result["percent"]
                result["disk_percent"] = result["percent"]
                result["percent_avg"] = sum(percents) / len(percents)
    elif group in {"network"}:
        result["rx_mbps"] = pick("rx_mbps", "throughput_mbps")
        result["bytes_recv_per_sec"] = pick("bytes_recv_per_sec")
        if result["value"] is None:
            result["value"] = result["rx_mbps"] or result["bytes_recv_per_sec"]
    elif group in {"temperature", "temperatures", "pi"}:
        temp = pick("temperature_c", "celsius", "current_c")
        result["temperature_c"] = temp
        if result["value"] is None:
            result["value"] = temp
    return result


def history_item_dict(
    *,
    metric_group: str,
    payload: Any,
    collected_at: Optional[str] = None,
    period_start: Optional[str] = None,
    period_end: Optional[str] = None,
    item_id: Any = None,
) -> dict[str, Any]:
    """Build a history row with both nested payload and top-level chart fields."""

    chartable = extract_chartable_metric(metric_group, payload)
    base_payload = payload if isinstance(payload, dict) else {"raw": payload}
    # Ensure payload itself also exposes flat percent keys for older clients.
    enriched_payload = {
        **base_payload,
        **{k: v for k, v in chartable.items() if v is not None},
    }
    timestamp = collected_at or period_start or period_end
    item: dict[str, Any] = {
        "metric_group": metric_group,
        "collected_at": collected_at,
        "period_start": period_start,
        "period_end": period_end,
        "timestamp": timestamp,
        "payload": enriched_payload,
        **chartable,
    }
    if item_id is not None:
        item["id"] = item_id
    return item
