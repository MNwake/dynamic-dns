"""Daily monitoring reports with timezone/DST-aware windows."""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional
from zoneinfo import ZoneInfo

from services.monitoring_config import MonitoringSettings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DayWindow:
    local_day: date
    start_utc: datetime
    end_utc: datetime
    timezone: str
    report_id: str


def previous_calendar_day_window(
    now_utc: datetime, tz_name: str
) -> DayWindow:
    """Return UTC bounds for the previous calendar day in tz_name (DST-safe)."""

    tz = ZoneInfo(tz_name)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    local_now = now_utc.astimezone(tz)
    local_day = local_now.date() - timedelta(days=1)
    start_local = datetime(
        local_day.year, local_day.month, local_day.day, 0, 0, 0, tzinfo=tz
    )
    end_local = start_local + timedelta(days=1)
    start_utc = start_local.astimezone(timezone.utc)
    end_utc = end_local.astimezone(timezone.utc)
    report_id = f"daily:{tz_name}:{local_day.isoformat()}"
    return DayWindow(
        local_day=local_day,
        start_utc=start_utc,
        end_utc=end_utc,
        timezone=tz_name,
        report_id=report_id,
    )


def calendar_day_window(local_day: date, tz_name: str) -> DayWindow:
    tz = ZoneInfo(tz_name)
    start_local = datetime(
        local_day.year, local_day.month, local_day.day, 0, 0, 0, tzinfo=tz
    )
    end_local = start_local + timedelta(days=1)
    return DayWindow(
        local_day=local_day,
        start_utc=start_local.astimezone(timezone.utc),
        end_utc=end_local.astimezone(timezone.utc),
        timezone=tz_name,
        report_id=f"daily:{tz_name}:{local_day.isoformat()}",
    )


def _percentile(values: list[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] * (1 - weight) + ordered[high] * weight


def overlap_seconds(
    start_a: datetime,
    end_a: Optional[datetime],
    window_start: datetime,
    window_end: datetime,
) -> float:
    effective_end = end_a or window_end
    left = max(start_a, window_start)
    right = min(effective_end, window_end)
    return max(0.0, (right - left).total_seconds())


def merge_intervals(
    intervals: list[tuple[datetime, datetime]]
) -> list[tuple[datetime, datetime]]:
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda item: item[0])
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


class ReportService:
    def __init__(
        self,
        storage: Any,
        notification_service: Optional[Any] = None,
        settings: Optional[MonitoringSettings] = None,
        endpoint_provider: Optional[Any] = None,
    ):
        self.storage = storage
        self.notification_service = notification_service
        self.settings = settings or MonitoringSettings()
        self.endpoint_provider = endpoint_provider

    def update_settings(self, settings: MonitoringSettings) -> None:
        self.settings = settings

    def build_report(self, window: DayWindow) -> dict[str, Any]:
        checks = self.storage.get_health_checks(
            None, window.start_utc, window.end_utc
        )
        incidents = self.storage.get_incidents_overlapping(
            window.start_utc, window.end_utc
        )
        certificates = (
            self.storage.list_certificates() if self.storage else []
        )

        endpoint_ids = sorted({row["endpoint_id"] for row in checks} |
                              {row["endpoint_id"] for row in incidents})
        if self.endpoint_provider is not None:
            for endpoint in self.endpoint_provider.get_endpoints(enabled_only=False):
                if endpoint.id not in endpoint_ids:
                    endpoint_ids.append(endpoint.id)
            endpoint_ids = sorted(set(endpoint_ids))

        window_seconds = (window.end_utc - window.start_utc).total_seconds()
        per_endpoint: list[dict[str, Any]] = []
        downtime_intervals: list[tuple[datetime, datetime]] = []

        for endpoint_id in endpoint_ids:
            endpoint_checks = [
                row for row in checks if row["endpoint_id"] == endpoint_id
            ]
            endpoint_incidents = [
                row for row in incidents if row["endpoint_id"] == endpoint_id
            ]
            successes = sum(1 for row in endpoint_checks if row["success"])
            failures = len(endpoint_checks) - successes
            times = [
                float(row["response_time_ms"])
                for row in endpoint_checks
                if row["response_time_ms"] is not None
            ]
            downtime = 0.0
            confirmed_incidents = []
            transient_count = 0
            for incident in endpoint_incidents:
                confirmed = incident["confirmed_down_at"]
                severity = None
                try:
                    severity = incident["severity"]
                except (KeyError, IndexError):
                    severity = None
                is_confirmed = bool(confirmed) or severity == "confirmed"
                if not is_confirmed:
                    # Legacy rows without severity: treat as confirmed only if
                    # confirmed_down_at set; otherwise transient (not downtime).
                    if confirmed is None and severity is None:
                        # Pre-reliability incidents: keep historical downtime
                        # only when they were closed as recovered/removed after
                        # lasting — still require confirmed_down_at going forward.
                        transient_count += 1
                        continue
                    transient_count += 1
                    continue
                confirmed_incidents.append(incident)
                started = datetime.fromisoformat(
                    incident["first_failure_at"]
                    if "first_failure_at" in incident.keys()
                    and incident["first_failure_at"]
                    else incident["started_at"]
                )
                ended = (
                    datetime.fromisoformat(incident["ended_at"])
                    if incident["ended_at"]
                    else None
                )
                seconds = overlap_seconds(
                    started, ended, window.start_utc, window.end_utc
                )
                downtime += seconds
                if seconds > 0:
                    left = max(started, window.start_utc)
                    right = min(ended or window.end_utc, window.end_utc)
                    downtime_intervals.append((left, right))

            # Monitoring gaps: large gaps between consecutive checks
            gap_seconds = 0.0
            ordered_checks = sorted(
                endpoint_checks, key=lambda row: row["checked_at"]
            )
            expected_interval = 60.0
            if self.endpoint_provider is not None:
                endpoint = self.endpoint_provider.get_endpoint(endpoint_id)
                if endpoint is not None:
                    expected_interval = float(endpoint.check_interval)
            for index in range(1, len(ordered_checks)):
                prev = datetime.fromisoformat(ordered_checks[index - 1]["checked_at"])
                curr = datetime.fromisoformat(ordered_checks[index]["checked_at"])
                delta = (curr - prev).total_seconds()
                if delta > expected_interval * 2.5:
                    gap_seconds += delta - expected_interval

            cycle_rows = [
                row
                for row in endpoint_checks
                if (
                    ("is_cycle_result" not in row.keys())
                    or row["is_cycle_result"]
                    or row["is_cycle_result"] is None
                )
            ]
            if not any(
                "is_cycle_result" in row.keys() and row["is_cycle_result"]
                for row in endpoint_checks
            ):
                cycle_rows = endpoint_checks
            cycle_successes = sum(1 for row in cycle_rows if row["success"])
            cycle_count = len(cycle_rows)
            retries = sum(
                1
                for row in endpoint_checks
                if "attempt_number" in row.keys()
                and row["attempt_number"]
                and int(row["attempt_number"]) > 1
                and not (
                    "is_cycle_result" in row.keys() and row["is_cycle_result"]
                )
            )
            dns_failures = sum(
                1
                for row in endpoint_checks
                if (row["error_type"] or "") == "dns"
            )
            http_failures = sum(
                1
                for row in endpoint_checks
                if (row["error_type"] or "").startswith("http")
            )
            monitoring_dns = sum(
                1
                for row in endpoint_checks
                if (row["error_type"] or "") == "monitoring_dns"
                or (
                    "monitoring_side_failure" in row.keys()
                    and row["monitoring_side_failure"]
                )
            )

            check_success_pct = (
                (successes / len(endpoint_checks) * 100.0)
                if endpoint_checks
                else None
            )
            cycle_success_pct = (
                (cycle_successes / cycle_count * 100.0) if cycle_count else None
            )
            coverage = max(0.0, window_seconds - gap_seconds)
            confirmed_uptime = max(0.0, coverage - downtime)
            verified_availability_pct = (
                max(0.0, min(100.0, (confirmed_uptime / coverage) * 100.0))
                if coverage > 0
                else None
            )
            estimated_availability_pct = verified_availability_pct

            per_endpoint.append(
                {
                    "endpoint_id": endpoint_id,
                    "checks": len(endpoint_checks),
                    "successes": successes,
                    "failures": failures,
                    "check_success_pct": check_success_pct,
                    "cycles": cycle_count,
                    "cycle_successes": cycle_successes,
                    "cycle_success_pct": cycle_success_pct,
                    "retries": retries,
                    "dns_failures": dns_failures,
                    "http_failures": http_failures,
                    "monitoring_dns_failures": monitoring_dns,
                    "estimated_availability_pct": estimated_availability_pct,
                    "verified_availability_pct": verified_availability_pct,
                    "confirmed_downtime_seconds": downtime,
                    "confirmed_uptime_seconds": confirmed_uptime,
                    "degraded_seconds": 0.0,
                    "unverified_seconds": 0.0,
                    "downtime_seconds": downtime,
                    "monitoring_gap_seconds": gap_seconds,
                    "coverage_seconds": coverage,
                    "avg_response_time_ms": (
                        sum(times) / len(times) if times else None
                    ),
                    "p95_response_time_ms": _percentile(times, 95),
                    "max_response_time_ms": max(times) if times else None,
                    "incidents": len(confirmed_incidents),
                    "transient_failures": transient_count,
                }
            )

        merged = merge_intervals(downtime_intervals)
        infra_downtime = sum(
            (end - start).total_seconds() for start, end in merged
        )
        sum_endpoint_downtime = sum(
            item["downtime_seconds"] for item in per_endpoint
        )

        ssl_summary = []
        for cert in certificates:
            ssl_summary.append(
                {
                    "host": cert["host"],
                    "port": cert["port"],
                    "days_remaining": cert["days_remaining"],
                    "issuer": cert["issuer"],
                    "hostname_valid": bool(cert["hostname_valid"])
                    if cert["hostname_valid"] is not None
                    else None,
                    "trust_valid": bool(cert["trust_valid"])
                    if cert["trust_valid"] is not None
                    else None,
                    "last_error": cert["last_error"],
                }
            )

        systemd_checks = self.storage.get_systemd_checks(
            window.start_utc, window.end_utc
        )
        systemd_incidents = self.storage.get_systemd_incidents_overlapping(
            window.start_utc, window.end_utc
        )
        unit_names = sorted(
            {row["unit_name"] for row in systemd_checks}
            | {row["unit_name"] for row in systemd_incidents}
        )
        systemd_rows: list[dict[str, Any]] = []
        for unit_name in unit_names:
            unit_checks = [
                row for row in systemd_checks if row["unit_name"] == unit_name
            ]
            unit_incidents = [
                row for row in systemd_incidents if row["unit_name"] == unit_name
            ]
            unhealthy = sum(1 for row in unit_checks if not row["healthy"])
            downtime = 0.0
            for incident in unit_incidents:
                started = datetime.fromisoformat(incident["started_at"])
                ended = (
                    datetime.fromisoformat(incident["ended_at"])
                    if incident["ended_at"]
                    else None
                )
                downtime += overlap_seconds(
                    started, ended, window.start_utc, window.end_utc
                )
            systemd_rows.append(
                {
                    "unit_name": unit_name,
                    "checks": len(unit_checks),
                    "unhealthy_checks": unhealthy,
                    "downtime_seconds": downtime,
                    "incidents": len(unit_incidents),
                }
            )

        last_public_ip = None
        last_ip_change = None
        try:
            last_public_ip = self.storage.get_meta("last_public_ip")
            last_ip_change = self.storage.get_meta("last_ip_change_at")
        except Exception:  # noqa: BLE001
            pass

        all_times = [
            float(row["response_time_ms"])
            for row in checks
            if row["response_time_ms"] is not None
        ]
        report = {
            "report_id": window.report_id,
            "local_day": window.local_day.isoformat(),
            "timezone": window.timezone,
            "period_start_utc": window.start_utc.isoformat(),
            "period_end_utc": window.end_utc.isoformat(),
            "availability": {
                "confirmed_uptime_seconds": max(
                    0.0, window_seconds - infra_downtime
                ),
                "confirmed_downtime_seconds": infra_downtime,
                "degraded_seconds": 0.0,
                "unverified_seconds": 0.0,
                "gap_seconds": sum(
                    item.get("monitoring_gap_seconds") or 0 for item in per_endpoint
                ),
                "coverage_seconds": window_seconds,
                "verified_availability_pct": max(
                    0.0,
                    min(100.0, (1.0 - (infra_downtime / window_seconds)) * 100.0),
                ),
            },
            "incident_counts": {
                "confirmed_count": sum(
                    1
                    for row in incidents
                    if row["confirmed_down_at"]
                    or (
                        "severity" in row.keys()
                        and row["severity"] == "confirmed"
                    )
                ),
                "transient_count": sum(
                    item.get("transient_failures") or 0 for item in per_endpoint
                ),
            },
            "checks": {
                "raw_attempts": len(checks),
                "raw_success_rate_pct": (
                    (
                        sum(1 for row in checks if row["success"])
                        / len(checks)
                        * 100.0
                    )
                    if checks
                    else None
                ),
                "cycles": sum(item.get("cycles") or 0 for item in per_endpoint),
                "cycle_success_rate_pct": None,
                "retries": sum(item.get("retries") or 0 for item in per_endpoint),
                "dns_failures": sum(
                    item.get("dns_failures") or 0 for item in per_endpoint
                ),
                "http_failures": sum(
                    item.get("http_failures") or 0 for item in per_endpoint
                ),
                "monitoring_dns_failures": sum(
                    item.get("monitoring_dns_failures") or 0 for item in per_endpoint
                ),
            },
            "latency": {
                "avg_ms": (sum(all_times) / len(all_times) if all_times else None),
                "p95_ms": _percentile(all_times, 95),
                "max_ms": max(all_times) if all_times else None,
            },
            "infrastructure": {
                "endpoint_count": len(per_endpoint),
                "total_checks": len(checks),
                "infrastructure_downtime_seconds": infra_downtime,
                "sum_endpoint_downtime_seconds": sum_endpoint_downtime,
                "estimated_infrastructure_availability_pct": max(
                    0.0,
                    min(100.0, (1.0 - (infra_downtime / window_seconds)) * 100.0),
                ),
                "note": (
                    "Availability uses confirmed outage intervals only. "
                    "DEGRADED/transient DNS failures and monitoring gaps are "
                    "reported separately and are not counted as downtime. "
                    "Overlapping outages are merged for infrastructure-wide figures."
                ),
            },
            "dynamic_dns": {
                "last_public_ip": last_public_ip,
                "last_ip_change_at": last_ip_change,
            },
            "endpoints": per_endpoint,
            "systemd_units": systemd_rows,
            "incidents": [
                {
                    "id": row["id"],
                    "kind": "endpoint",
                    "endpoint_id": row["endpoint_id"],
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "ended_at": row["ended_at"],
                    "failure_type": row["failure_type"],
                    "close_reason": row["close_reason"],
                    "overlap_seconds": overlap_seconds(
                        datetime.fromisoformat(row["started_at"]),
                        (
                            datetime.fromisoformat(row["ended_at"])
                            if row["ended_at"]
                            else None
                        ),
                        window.start_utc,
                        window.end_utc,
                    ),
                }
                for row in incidents
            ]
            + [
                {
                    "id": row["id"],
                    "kind": "systemd",
                    "endpoint_id": row["unit_name"],
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "ended_at": row["ended_at"],
                    "failure_type": row["failure_type"],
                    "close_reason": row["close_reason"],
                    "overlap_seconds": overlap_seconds(
                        datetime.fromisoformat(row["started_at"]),
                        (
                            datetime.fromisoformat(row["ended_at"])
                            if row["ended_at"]
                            else None
                        ),
                        window.start_utc,
                        window.end_utc,
                    ),
                }
                for row in systemd_incidents
            ],
            "ssl_certificates": ssl_summary,
        }
        return report

    def render_report(self, report: dict[str, Any]) -> tuple[str, str, str]:
        subject = (
            f"[DAILY REPORT] Monitoring summary for {report['local_day']} "
            f"({report['timezone']})"
        )
        infra = report["infrastructure"]
        dns = report.get("dynamic_dns") or {}
        lines = [
            subject,
            "",
            "Summary",
            f"- Endpoints: {infra['endpoint_count']}",
            f"- HTTP checks: {infra['total_checks']}",
            f"- Infrastructure downtime (merged): "
            f"{infra['infrastructure_downtime_seconds']:.0f}s",
            f"- Estimated infrastructure availability: "
            f"{infra['estimated_infrastructure_availability_pct']:.2f}%",
            f"- Note: {infra['note']}",
            "",
            "Dynamic DNS / Public IP",
            f"- Last public IP: {dns.get('last_public_ip') or 'unknown'}",
            f"- Last IP change at: {dns.get('last_ip_change_at') or 'n/a'}",
            "",
            "Websites / APIs",
        ]
        for item in report["endpoints"]:
            lines.append(
                f"- {item['endpoint_id']}: checks={item['checks']} "
                f"success%={item['check_success_pct']} "
                f"est.availability%={item['estimated_availability_pct']:.2f} "
                f"downtime={item['downtime_seconds']:.0f}s "
                f"gaps={item['monitoring_gap_seconds']:.0f}s "
                f"p95={item['p95_response_time_ms']}ms "
                f"incidents={item['incidents']}"
            )
        lines.extend(["", "systemd units"])
        if not report.get("systemd_units"):
            lines.append("- None")
        for item in report.get("systemd_units") or []:
            lines.append(
                f"- {item['unit_name']}: checks={item['checks']} "
                f"unhealthy={item['unhealthy_checks']} "
                f"downtime={item['downtime_seconds']:.0f}s "
                f"incidents={item['incidents']}"
            )
        lines.extend(["", "Incidents"])
        if not report["incidents"]:
            lines.append("- None")
        for incident in report["incidents"]:
            lines.append(
                f"- #{incident['id']} [{incident.get('kind', 'endpoint')}] "
                f"{incident['endpoint_id']} {incident['status']} "
                f"type={incident['failure_type']} "
                f"overlap={incident['overlap_seconds']:.0f}s"
            )
        lines.extend(["", "SSL"])
        if not report["ssl_certificates"]:
            lines.append("- None tracked")
        for cert in report["ssl_certificates"]:
            lines.append(
                f"- {cert['host']}:{cert['port']} days={cert['days_remaining']} "
                f"issuer={cert['issuer']}"
            )

        body_text = "\n".join(lines)

        def _table(headers: list[str], rows: list[list[str]]) -> str:
            head = "".join(f"<th>{header}</th>" for header in headers)
            body = "".join(
                "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
                for row in rows
            )
            return (
                "<table border='1' cellpadding='4' cellspacing='0'>"
                f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
            )

        endpoint_rows = [
            [
                item["endpoint_id"],
                str(item["checks"]),
                str(item["check_success_pct"]),
                f"{item['estimated_availability_pct']:.2f}",
                f"{item['downtime_seconds']:.0f}",
                f"{item['monitoring_gap_seconds']:.0f}",
                str(item["p95_response_time_ms"]),
            ]
            for item in report["endpoints"]
        ]
        systemd_table_rows = [
            [
                item["unit_name"],
                str(item["checks"]),
                str(item["unhealthy_checks"]),
                f"{item['downtime_seconds']:.0f}",
                str(item["incidents"]),
            ]
            for item in report.get("systemd_units") or []
        ]
        body_html = (
            "<html><body>"
            f"<h2>{subject}</h2>"
            "<h3>Summary</h3>"
            f"<pre>{chr(10).join(lines[2:12])}</pre>"
            "<h3>Websites / APIs</h3>"
            + _table(
                [
                    "Endpoint",
                    "Checks",
                    "Success %",
                    "Est. avail %",
                    "Downtime s",
                    "Gaps s",
                    "p95 ms",
                ],
                endpoint_rows or [["—", "", "", "", "", "", ""]],
            )
            + "<h3>systemd</h3>"
            + _table(
                ["Unit", "Checks", "Unhealthy", "Downtime s", "Incidents"],
                systemd_table_rows or [["—", "", "", "", ""]],
            )
            + "<h3>Incidents / SSL</h3>"
            f"<pre>{chr(10).join(lines[lines.index('Incidents'):])}</pre>"
            "</body></html>"
        )
        return subject, body_text, body_html

    def send_report_for_window(
        self, window: DayWindow, *, force: bool = False
    ) -> Optional[dict[str, Any]]:
        if not force and self.storage.report_already_sent(window.report_id):
            logger.debug("Report already sent: %s", window.report_id)
            return None
        report = self.build_report(window)
        subject, body_text, body_html = self.render_report(report)
        if self.notification_service is not None:
            self.notification_service.enqueue_report(
                window.report_id, subject, body_text, body_html, payload=report
            )
        try:
            self.storage.save_daily_report(
                window.report_id,
                window.start_utc,
                window.end_utc,
                window.timezone,
                report,
            )
            self.storage.save_daily_endpoint_aggregates(
                window.local_day.isoformat(),
                window.timezone,
                report.get("endpoints") or [],
            )
            self.storage.save_daily_systemd_aggregates(
                window.local_day.isoformat(),
                window.timezone,
                report.get("systemd_units") or [],
            )
        except Exception as error:  # noqa: BLE001
            logger.error("Failed saving daily report marker/aggregates: %s", error)
        return report

    def due_windows(
        self, now_utc: Optional[datetime] = None
    ) -> list[DayWindow]:
        """Return report windows that should be sent (previous day + catch-up)."""

        settings = self.settings.report
        if not settings.enabled:
            return []
        now_utc = now_utc or datetime.now(timezone.utc)
        tz = ZoneInfo(settings.timezone)
        local_now = now_utc.astimezone(tz)
        send_today = local_now.replace(
            hour=settings.hour,
            minute=settings.minute,
            second=0,
            microsecond=0,
        )
        windows: list[DayWindow] = []
        if local_now < send_today:
            return windows

        catch_up = max(0, settings.catch_up_days)
        for offset in range(1, catch_up + 2):
            day = local_now.date() - timedelta(days=offset)
            window = calendar_day_window(day, settings.timezone)
            if not self.storage.report_already_sent(window.report_id):
                windows.append(window)
        # Prefer chronological order
        windows.sort(key=lambda item: item.local_day)
        return windows

    def process_due_reports(
        self, now_utc: Optional[datetime] = None
    ) -> list[dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        for window in self.due_windows(now_utc=now_utc):
            report = self.send_report_for_window(window)
            if report is not None:
                sent.append(report)
                logger.info("Queued daily report %s", window.report_id)
        return sent
