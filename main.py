import argparse
import logging
import os
import signal
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from dotenv import load_dotenv

from services import DynamicDNSService
from services.backup_monitor import BackupMonitorService
from services.certificate_monitor import CertificateMonitorService
from services.docker_monitor import DockerMonitorService
from services.health_monitor import HealthMonitorService, HealthTransitionEvent
from services.monitoring_config import MonitoringConfigLoader, MonitoringSettings
from services.notifications import NotificationService, load_smtp_config_from_env
from services.report_service import ReportService, calendar_day_window
from services.resource_alerts import ResourceAlertService, ResourceThresholds
from services.server_monitor import ServerMonitorService
from services.software_monitor import SoftwareMonitorService
from services.systemd_monitor import SystemdMonitorService
from storage import SQLiteStorage


APP_DIR = Path(__file__).resolve().parent

load_dotenv(APP_DIR / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_path(path_value: str) -> Path:
    path = Path(path_value)
    if not path.is_absolute():
        path = APP_DIR / path
    return path


class Application:

    def __init__(self):
        self.running = True
        self.storage = None
        self.health_monitor = None
        self.certificate_monitor = None
        self.notification_service = None
        self.report_service = None
        self.systemd_monitor = None
        self.server_monitor = None
        self.docker_monitor = None
        self.software_monitor = None
        self.backup_monitor = None
        self.resource_alerts = None
        self.monitoring_loader = None
        self.settings = MonitoringSettings()
        self._started_at_mono = time.monotonic()

        self._health_executor = None
        self._aux_executor = None
        self._health_next_check: dict[str, float] = {}
        self._health_in_flight: dict[str, Future] = {}
        self._health_reload_interval = int(
            os.getenv("HEALTH_CONFIG_RELOAD_INTERVAL", "30")
        )
        self._next_health_reload = 0.0
        self._next_ssl_check = 0.0
        self._next_systemd_check = 0.0
        self._next_notification_flush = 0.0
        self._next_report_check = 0.0
        self._next_cleanup = 0.0
        self._next_server_collect = 0.0
        self._next_server_persist = 0.0
        self._next_server_disk = 0.0
        self._next_server_aggregate = 0.0
        self._next_docker = 0.0
        self._next_software = 0.0
        self._next_backup = 0.0
        self._next_heartbeat = 0.0
        self._ssl_in_flight = False
        self._systemd_in_flight = False
        self._server_collect_in_flight = False
        self._server_disk_in_flight = False
        self._docker_in_flight = False

        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

        self._init_storage()
        self._init_monitoring_settings()
        self._init_notifications()
        self.dynamic_dns = DynamicDNSService(on_ip_change=self._on_ip_change)
        self._init_health_monitor()
        self._init_certificate_monitor()
        self._init_systemd_monitor()
        self._init_server_monitor()
        self._init_docker_monitor()
        self._init_software_monitor()
        self._init_backup_monitor()
        self._init_resource_alerts()
        self._init_report_service()

    def _safe_storage(self, action: str, fn):
        try:
            return fn()
        except Exception as error:  # noqa: BLE001
            logger.error("%s failed (DNS continues): %s", action, error)
            return None

    def _init_storage(self) -> None:
        db_path = _resolve_path(os.getenv("DATABASE_PATH", "data/monitoring.db"))
        try:
            self.storage = SQLiteStorage(db_path)
        except Exception as error:  # noqa: BLE001
            logger.error(
                "SQLite init failed (%s); continuing without persistence: %s",
                db_path,
                error,
            )
            self.storage = None

    def _init_monitoring_settings(self) -> None:
        path = _resolve_path(
            os.getenv("MONITORING_SETTINGS_PATH", "config/monitoring.json")
        )
        self.monitoring_loader = MonitoringConfigLoader(str(path))
        if path.is_file():
            try:
                self.settings = self.monitoring_loader.load()
            except Exception as error:  # noqa: BLE001
                logger.error(
                    "Monitoring settings invalid (%s); using defaults: %s",
                    path,
                    error,
                )
                self.settings = MonitoringSettings()
        else:
            logger.info(
                "Monitoring settings missing (%s); using safe defaults",
                path,
            )
            # Allow REPORT_TIMEZONE env override even without file
            tz = os.getenv("REPORT_TIMEZONE")
            if tz:
                self.settings.report.timezone = tz
            if not _env_bool("DAILY_REPORT_ENABLED", True):
                self.settings.report.enabled = False

    def _init_notifications(self) -> None:
        smtp = load_smtp_config_from_env()
        self.notification_service = NotificationService(
            storage=self.storage,
            smtp_config=smtp,
            settings=self.settings,
        )

    def _init_report_service(self) -> None:
        if self.storage is None:
            return
        self.report_service = ReportService(
            storage=self.storage,
            notification_service=self.notification_service,
            settings=self.settings,
            endpoint_provider=self.health_monitor,
        )

    def _on_ip_change(self, old_ip: str, new_ip: str) -> None:
        if self.storage is not None:
            try:
                from datetime import datetime, timezone

                self.storage.set_meta("last_public_ip", new_ip)
                self.storage.set_meta(
                    "last_ip_change_at",
                    datetime.now(timezone.utc).isoformat(),
                )
                self.storage.set_meta("previous_public_ip", old_ip)
                self.storage.record_infrastructure_event(
                    "dns",
                    {
                        "old_ip": old_ip,
                        "new_ip": new_ip,
                        "changed_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed persisting IP change meta: %s", error)
        if self.notification_service is not None:
            self.notification_service.notify_ip_change(old_ip, new_ip)

    def _on_health_transition(self, event: HealthTransitionEvent) -> None:
        logger.debug("Health transition event: %s", event.to_dict())
        if self.notification_service is not None:
            self.notification_service.handle_health_event(event)
        self._record_infra_event("health", event.to_dict())

    def _init_health_monitor(self) -> None:
        if not _env_bool("HEALTH_MONITOR_ENABLED", True):
            logger.info("Health monitoring disabled")
            return

        config_path = _resolve_path(
            os.getenv("HEALTH_CONFIG_PATH", "config/endpoints.json")
        )
        max_workers = max(1, int(os.getenv("HEALTH_MAX_WORKERS", "5")))

        service = HealthMonitorService(
            config_path=str(config_path),
            storage=self.storage,
            transition_callback=self._on_health_transition,
        )

        if not config_path.is_file():
            logger.warning(
                "Health config missing (%s); DNS will continue without "
                "health monitoring",
                config_path,
            )
            return

        try:
            service.load_config()
        except Exception as error:
            logger.error(
                "Health config invalid at startup (%s); "
                "DNS will continue without health monitoring: %s",
                config_path,
                error,
            )
            return

        self.health_monitor = service
        if self.notification_service is not None:
            self.notification_service.health_monitor_ref = service
        self._health_executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="health-check",
        )
        self._aux_executor = ThreadPoolExecutor(
            max_workers=2,
            thread_name_prefix="monitor-aux",
        )

        now = time.monotonic()
        for endpoint in service.get_endpoints(enabled_only=True):
            self._health_next_check[endpoint.id] = now

        logger.info(
            "Health monitoring enabled (%s endpoints, max_workers=%s)",
            len(service.get_endpoints(enabled_only=True)),
            max_workers,
        )

    def _init_certificate_monitor(self) -> None:
        if not _env_bool("SSL_MONITOR_ENABLED", True):
            logger.info("SSL monitoring disabled")
            return
        self.certificate_monitor = CertificateMonitorService(
            storage=self.storage,
            event_callback=self._on_certificate_event,
            thresholds=self.settings.certificate_thresholds_days,
            notify_on_renewal=self.settings.notify_on_cert_renewal,
        )

    def _on_certificate_event(self, event) -> None:
        if self.notification_service is not None:
            self.notification_service.handle_certificate_event(event)
        if hasattr(event, "to_dict"):
            payload = event.to_dict()
        else:
            from dataclasses import asdict, is_dataclass

            payload = asdict(event) if is_dataclass(event) else {"event": str(event)}
        self._record_infra_event("certificate", payload)

    def _init_systemd_monitor(self) -> None:
        if not _env_bool("SYSTEMD_MONITOR_ENABLED", True):
            logger.info("systemd monitoring disabled")
            return
        self.systemd_monitor = SystemdMonitorService(
            storage=self.storage,
            event_callback=self._on_systemd_event,
            default_failure_threshold=self.settings.systemd_failure_threshold,
            discover_running=True,
            startup_grace_seconds=float(
                getattr(self.settings, "systemd_startup_grace_seconds", 60)
            ),
            started_at_mono=self._started_at_mono,
        )
        if self.health_monitor is not None:
            self.systemd_monitor.set_units(self.health_monitor.systemd_services)

    def _on_systemd_event(self, event) -> None:
        if self.notification_service is not None:
            self.notification_service.handle_systemd_event(event)
        if hasattr(event, "to_dict"):
            payload = event.to_dict()
        else:
            from dataclasses import asdict, is_dataclass

            payload = asdict(event) if is_dataclass(event) else {"event": str(event)}
        self._record_infra_event("service", payload)

    def _init_server_monitor(self) -> None:
        if not _env_bool("SERVER_MONITOR_ENABLED", True):
            logger.info("Server monitoring disabled")
            return

        def public_ip():
            if self.storage is None:
                return None
            return self.storage.get_meta("last_public_ip")

        self.server_monitor = ServerMonitorService(
            enabled=True,
            include_smart=_env_bool("SERVER_SMART_ENABLED", False),
            public_ip_provider=public_ip,
        )
        logger.info(
            "Server monitoring enabled (collect=%ss persist=%ss disk=%ss)",
            self.settings.server_collect_interval,
            self.settings.server_persist_interval,
            self.settings.server_disk_interval,
        )

    def _init_docker_monitor(self) -> None:
        if not _env_bool("DOCKER_MONITOR_ENABLED", False):
            logger.info("Docker monitoring disabled")
            return
        self.docker_monitor = DockerMonitorService(enabled=True)
        if self.docker_monitor.available:
            logger.info("Docker monitoring enabled (read-only CLI)")
        else:
            logger.info(
                "Docker monitoring unavailable: %s",
                self.docker_monitor.disabled_reason,
            )

    def _init_software_monitor(self) -> None:
        if not _env_bool("SOFTWARE_MONITOR_ENABLED", True):
            logger.info("Software monitoring disabled")
            return
        sw = getattr(self.settings, "software", None)
        self.software_monitor = SoftwareMonitorService(
            enabled=True,
            command_timeout=float(
                getattr(sw, "command_timeout_seconds", 60.0) if sw else 60.0
            ),
            stale_after_seconds=float(
                getattr(sw, "stale_after_seconds", 172800.0) if sw else 172800.0
            ),
        )

    def _init_backup_monitor(self) -> None:
        if not _env_bool("BACKUP_MONITOR_ENABLED", True):
            logger.info("Backup/DB monitoring disabled")
            return
        db_path = _resolve_path(os.getenv("DATABASE_PATH", "data/monitoring.db"))
        raw_paths = os.getenv("BACKUP_MONITOR_PATHS", "").strip()
        backup_paths = [p.strip() for p in raw_paths.split(",") if p.strip()]
        self.backup_monitor = BackupMonitorService(
            enabled=True,
            database_path=db_path,
            backup_paths=backup_paths,
        )

    def _init_resource_alerts(self) -> None:
        prefs = self.settings.resource_alerts
        self.resource_alerts = ResourceAlertService(
            notification_service=self.notification_service,
            storage=self.storage,
            thresholds=ResourceThresholds(
                enabled=prefs.enabled and self.settings.notifications.resource_alerts,
                cpu_percent=prefs.cpu_percent,
                memory_percent=prefs.memory_percent,
                disk_percent=prefs.disk_percent,
                temperature_c=prefs.temperature_c,
                clear_delta=prefs.clear_delta,
                breach_samples=prefs.breach_samples,
            ),
        )

    def _record_infra_event(self, event_type: str, payload: dict) -> None:
        if self.storage is None:
            return
        try:
            self.storage.record_infrastructure_event(event_type, payload)
        except Exception as error:  # noqa: BLE001
            logger.debug("Failed recording infrastructure event: %s", error)

    def run_dynamic_dns(self):
        try:
            self.dynamic_dns.check_and_update()
            if self.storage is not None:
                try:
                    # Persist current IP even when unchanged for daily reports.
                    public_ip = self.dynamic_dns.get_public_ip()
                    self.storage.set_meta("last_public_ip", public_ip)
                except Exception as error:  # noqa: BLE001
                    logger.debug("Could not refresh stored public IP: %s", error)
        except Exception as error:
            logger.error("DDNS check failed: %s", error)

    def _health_check_worker(self, endpoint_id: str) -> None:
        if self.health_monitor is None:
            return
        try:
            self.health_monitor.run_check(endpoint_id)
        except Exception as error:
            logger.error("Health check failed for %s: %s", endpoint_id, error)

    def _schedule_health_checks(self, now: float) -> None:
        if self.health_monitor is None or self._health_executor is None:
            return

        completed = [
            endpoint_id
            for endpoint_id, future in self._health_in_flight.items()
            if future.done()
        ]
        for endpoint_id in completed:
            future = self._health_in_flight.pop(endpoint_id)
            try:
                future.result()
            except Exception as error:  # noqa: BLE001
                logger.error("Health worker error for %s: %s", endpoint_id, error)

        active_ids = {
            endpoint.id
            for endpoint in self.health_monitor.get_endpoints(enabled_only=True)
        }
        for endpoint_id in list(self._health_next_check):
            if endpoint_id not in active_ids:
                self._health_next_check.pop(endpoint_id, None)

        for endpoint in self.health_monitor.get_endpoints(enabled_only=True):
            next_at = self._health_next_check.get(endpoint.id)
            if next_at is None:
                self._health_next_check[endpoint.id] = now
                next_at = now
            if now < next_at or endpoint.id in self._health_in_flight:
                continue
            future = self._health_executor.submit(
                self._health_check_worker, endpoint.id
            )
            self._health_in_flight[endpoint.id] = future
            self._health_next_check[endpoint.id] = (
                time.monotonic() + endpoint.check_interval
            )

    def _maybe_reload_configs(self, now: float) -> None:
        if now < self._next_health_reload:
            return
        self._next_health_reload = now + self._health_reload_interval

        if self.monitoring_loader is not None and Path(
            self.monitoring_loader.path
        ).is_file():
            try:
                if self.monitoring_loader.reload_if_changed():
                    self.settings = self.monitoring_loader.settings
                    if self.notification_service is not None:
                        self.notification_service.update_settings(self.settings)
                    if self.report_service is not None:
                        self.report_service.update_settings(self.settings)
                    if self.certificate_monitor is not None:
                        self.certificate_monitor.set_thresholds(
                            self.settings.certificate_thresholds_days
                        )
                        self.certificate_monitor.notify_on_renewal = (
                            self.settings.notify_on_cert_renewal
                        )
                    if self.systemd_monitor is not None:
                        self.systemd_monitor.default_failure_threshold = (
                            self.settings.systemd_failure_threshold
                        )
                    if self.resource_alerts is not None:
                        prefs = self.settings.resource_alerts
                        self.resource_alerts.update_thresholds(
                            ResourceThresholds(
                                enabled=(
                                    prefs.enabled
                                    and self.settings.notifications.resource_alerts
                                ),
                                cpu_percent=prefs.cpu_percent,
                                memory_percent=prefs.memory_percent,
                                disk_percent=prefs.disk_percent,
                                temperature_c=prefs.temperature_c,
                                clear_delta=prefs.clear_delta,
                                breach_samples=prefs.breach_samples,
                            )
                        )
            except Exception as error:
                logger.error("Monitoring settings reload failed: %s", error)

        if self.health_monitor is None:
            return
        try:
            changed = self.health_monitor.reload_config_if_changed()
        except Exception as error:
            logger.error("Health config reload failed: %s", error)
            return
        if not changed:
            return
        for endpoint in self.health_monitor.get_endpoints(enabled_only=True):
            if endpoint.id not in self._health_next_check:
                self._health_next_check[endpoint.id] = time.monotonic()
        if self.systemd_monitor is not None:
            self.systemd_monitor.set_units(self.health_monitor.systemd_services)

    def _schedule_ssl(self, now: float) -> None:
        if self.certificate_monitor is None or self.health_monitor is None:
            return
        if self._aux_executor is None or self._ssl_in_flight:
            return
        if now < self._next_ssl_check:
            return
        self._next_ssl_check = now + self.settings.ssl_check_interval
        targets = self.health_monitor.ssl_targets()

        def worker():
            try:
                self.certificate_monitor.check_all(targets)
            except Exception as error:  # noqa: BLE001
                logger.error("SSL monitor run failed: %s", error)
            finally:
                self._ssl_in_flight = False

        self._ssl_in_flight = True
        self._aux_executor.submit(worker)

    def _schedule_systemd(self, now: float) -> None:
        if self.systemd_monitor is None or self._aux_executor is None:
            return
        if self._systemd_in_flight or now < self._next_systemd_check:
            return
        self._next_systemd_check = now + self.settings.systemd_check_interval

        def worker():
            try:
                self.systemd_monitor.check_all()
            except Exception as error:  # noqa: BLE001
                logger.error("systemd monitor run failed: %s", error)
            finally:
                self._systemd_in_flight = False

        self._systemd_in_flight = True
        self._aux_executor.submit(worker)

    def _schedule_notifications(self, now: float) -> None:
        if self.notification_service is None or self._aux_executor is None:
            return
        if now < self._next_notification_flush:
            return
        self._next_notification_flush = (
            now + self.settings.notification_worker_interval
        )

        def worker():
            try:
                self.notification_service.process_outbox()
            except Exception as error:  # noqa: BLE001
                logger.error("Notification outbox flush failed: %s", error)

        self._aux_executor.submit(worker)

    def _schedule_reports(self, now: float) -> None:
        if self.report_service is None:
            return
        if now < self._next_report_check:
            return
        self._next_report_check = now + 60

        def worker():
            try:
                self.report_service.process_due_reports()
            except Exception as error:  # noqa: BLE001
                logger.error("Daily report processing failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_server_collect(self, now: float) -> None:
        """Collect every ~5s into memory + latest snapshots; do not flood SQLite history."""

        if self.server_monitor is None or self.storage is None:
            return
        if self._server_collect_in_flight or now < self._next_server_collect:
            return
        self._next_server_collect = now + self.settings.server_collect_interval

        def worker():
            try:
                fast = self.server_monitor.collect_fast()
                system = self.server_monitor.collect_system()
                tops = self.server_monitor.collect_top_processes()
                net = self.server_monitor.collect_network_detail()
                self.storage.save_server_snapshot("fast", fast)
                self.storage.save_server_snapshot("system", system)
                self.storage.save_server_snapshot("top_processes", tops)
                self.storage.save_server_snapshot("network", net)
                overview = {
                    "available": fast.get("available"),
                    "collected_at": fast.get("collected_at"),
                    "system": system,
                    "cpu": fast.get("cpu"),
                    "memory": fast.get("memory"),
                    "swap": fast.get("swap"),
                    "load": fast.get("load"),
                    "network": net,
                    "temperatures": fast.get("temperatures"),
                    "pi": fast.get("pi"),
                    "pi_throttling": fast.get("pi_throttling"),
                    "disk": self.storage.get_server_snapshot("disk"),
                    "top_processes": tops.get("processes", []),
                }
                self.storage.save_server_snapshot("overview", overview)
                if self.resource_alerts is not None:
                    self.resource_alerts.evaluate(overview)
            except Exception as error:  # noqa: BLE001
                logger.error("Server collect failed: %s", error)
            finally:
                self._server_collect_in_flight = False

        self._server_collect_in_flight = True
        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_server_persist(self, now: float) -> None:
        """Flush ~60s of in-memory samples into SQLite history + emit metrics event."""

        if self.server_monitor is None or self.storage is None:
            return
        if now < self._next_server_persist:
            return
        self._next_server_persist = now + self.settings.server_persist_interval

        def worker():
            try:
                samples = self.server_monitor.drain_pending_samples()
                if not samples:
                    return
                # Persist last sample per group for the window (bounded write).
                # Flatten percent onto payload root so /server/history is chartable
                # even when clients only read payload.percent (not payload.value).
                last = samples[-1]
                for group in ("cpu", "memory", "swap", "network", "load", "temperatures", "pi"):
                    raw = last.get(group)
                    if raw is None:
                        continue
                    payload: dict = {
                        "value": raw,
                        "collected_at": last.get("collected_at"),
                        "window_samples": len(samples),
                    }
                    if isinstance(raw, dict) and raw.get("percent") is not None:
                        payload["percent"] = raw["percent"]
                        if group == "cpu":
                            payload["cpu_percent"] = raw["percent"]
                        elif group == "memory":
                            payload["memory_percent"] = raw["percent"]
                    self.storage.record_server_metric_sample(group, payload)
                self._record_infra_event(
                    "metrics",
                    {
                        "kind": "persist",
                        "window_samples": len(samples),
                        "cpu_percent": (last.get("cpu") or {}).get("percent"),
                        "memory_percent": (last.get("memory") or {}).get("percent"),
                        "collected_at": last.get("collected_at"),
                    },
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Server persist failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_server_disk(self, now: float) -> None:
        if self.server_monitor is None or self.storage is None:
            return
        if self._server_disk_in_flight or now < self._next_server_disk:
            return
        self._next_server_disk = now + self.settings.server_disk_interval

        def worker():
            try:
                disk = self.server_monitor.collect_disk()
                self.storage.save_server_snapshot("disk", disk)
                self.storage.record_server_metric_sample(
                    "disk",
                    {"value": disk, "collected_at": disk.get("collected_at")},
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Server disk metrics failed: %s", error)
            finally:
                self._server_disk_in_flight = False

        self._server_disk_in_flight = True
        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_server_aggregates(self, now: float) -> None:
        if self.server_monitor is None or self.storage is None:
            return
        if now < self._next_server_aggregate:
            return
        interval = self.settings.server_persist_interval
        self._next_server_aggregate = now + interval

        def worker():
            try:
                from datetime import datetime, timedelta, timezone
                import json as _json

                end = datetime.now(timezone.utc)
                start = end - timedelta(seconds=interval)
                for group in ("cpu", "memory", "network", "temperatures", "disk", "pi"):
                    rows = self.storage.get_server_metric_samples(
                        group, start, end, limit=500
                    )
                    if not rows:
                        continue
                    payloads = []
                    for row in rows:
                        try:
                            payloads.append(_json.loads(row["payload_json"]))
                        except Exception:  # noqa: BLE001
                            continue
                    agg = {
                        "sample_count": len(payloads),
                        "period_seconds": interval,
                    }
                    percents = []
                    for item in payloads:
                        value = item.get("value") if isinstance(item, dict) else None
                        if isinstance(value, dict) and value.get("percent") is not None:
                            try:
                                percents.append(float(value["percent"]))
                            except (TypeError, ValueError):
                                pass
                    if percents:
                        agg["percent_avg"] = sum(percents) / len(percents)
                        agg["percent_min"] = min(percents)
                        agg["percent_max"] = max(percents)
                    self.storage.save_server_metric_aggregate(group, start, end, agg)
            except Exception as error:  # noqa: BLE001
                logger.error("Server aggregate metrics failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_docker(self, now: float) -> None:
        if self.docker_monitor is None or self.storage is None:
            return
        if self._docker_in_flight or now < self._next_docker:
            return
        self._next_docker = now + self.settings.docker_interval

        def worker():
            try:
                snapshot = self.docker_monitor.collect()
                self.storage.save_server_snapshot("docker", snapshot)
                if snapshot.get("available"):
                    self.storage.replace_docker_snapshots(
                        snapshot.get("containers") or []
                    )
                    self._record_infra_event(
                        "container",
                        {
                            "count": len(snapshot.get("containers") or []),
                            "collected_at": snapshot.get("collected_at"),
                        },
                    )
            except Exception as error:  # noqa: BLE001
                logger.error("Docker monitor failed: %s", error)
            finally:
                self._docker_in_flight = False

        self._docker_in_flight = True
        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_software(self, now: float) -> None:
        if self.software_monitor is None or self.storage is None:
            return
        if now < self._next_software:
            return
        self._next_software = now + self.settings.software_interval

        def worker():
            try:
                versions = self.software_monitor.collect_versions()
                updates = self.software_monitor.check_updates_available()
                self.storage.save_server_snapshot("software", versions)
                self.storage.save_server_snapshot("software_updates", updates)
            except Exception as error:  # noqa: BLE001
                logger.error("Software monitor failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_backup(self, now: float) -> None:
        if self.backup_monitor is None or self.storage is None:
            return
        if now < self._next_backup:
            return
        self._next_backup = now + self.settings.backup_interval

        def worker():
            try:
                snapshot = self.backup_monitor.collect()
                self.storage.save_server_snapshot("backup", snapshot)
            except Exception as error:  # noqa: BLE001
                logger.error("Backup monitor failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def _schedule_heartbeat(self, now: float) -> None:
        if self.storage is None:
            return
        if now < self._next_heartbeat:
            return
        self._next_heartbeat = now + self.settings.heartbeat_interval
        try:
            from datetime import datetime, timezone

            payload = {
                "service": "dynamic-dns",
                "status": "running",
                "uptime_seconds": max(0.0, time.monotonic() - self._started_at_mono),
                "pid": os.getpid(),
                "health_monitor": self.health_monitor is not None,
                "server_monitor": self.server_monitor is not None,
                "docker_monitor": self.docker_monitor is not None,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            self.storage.save_server_snapshot("heartbeat", payload)
            self.storage.set_meta("collector_heartbeat_at", payload["at"])
        except Exception as error:  # noqa: BLE001
            logger.debug("Heartbeat failed: %s", error)

    def _schedule_cleanup(self, now: float) -> None:
        if self.storage is None:
            return
        if now < self._next_cleanup:
            return
        self._next_cleanup = now + self.settings.cleanup_interval

        def worker():
            try:
                days = self.settings.retention.health_checks_days
                deleted_checks = self.storage.cleanup_old_health_checks(days)
                deleted_systemd = self.storage.cleanup_old_systemd_checks(days)
                deleted_incidents = self.storage.cleanup_old_incidents(
                    self.settings.retention.incidents_days
                )
                deleted_metrics, deleted_events, deleted_aggs = (
                    self.storage.cleanup_server_and_events(
                        self.settings.retention.metric_samples_days,
                        event_days=self.settings.retention.events_days,
                        aggregate_days=self.settings.retention.metric_aggregates_days,
                    )
                )
                if (
                    deleted_checks
                    or deleted_systemd
                    or deleted_incidents
                    or deleted_metrics
                    or deleted_events
                    or deleted_aggs
                ):
                    logger.info(
                        "Retention cleanup removed health_checks=%s "
                        "systemd_checks=%s incidents=%s metrics=%s events=%s aggs=%s",
                        deleted_checks,
                        deleted_systemd,
                        deleted_incidents,
                        deleted_metrics,
                        deleted_events,
                        deleted_aggs,
                    )
            except Exception as error:  # noqa: BLE001
                logger.error("Retention cleanup failed: %s", error)

        if self._aux_executor is not None:
            self._aux_executor.submit(worker)
        else:
            worker()

    def run(self):
        logger.info("Application controller started")
        logger.info("Monitoring DNS record: %s", self.dynamic_dns.record_name)
        logger.info(
            "DDNS check interval: %s seconds", self.dynamic_dns.check_interval
        )

        next_ddns_check = 0.0
        self._next_health_reload = 0.0
        self._next_ssl_check = 0.0
        self._next_systemd_check = 0.0
        self._next_notification_flush = 0.0
        self._next_report_check = 0.0
        self._next_cleanup = 0.0
        self._next_server_collect = 0.0
        self._next_server_persist = 0.0
        self._next_server_disk = 0.0
        self._next_server_aggregate = 0.0
        self._next_docker = 0.0
        self._next_software = 0.0
        self._next_backup = 0.0
        self._next_heartbeat = 0.0

        # Ensure aux executor exists for server metrics even without health monitor
        if self._aux_executor is None and (
            self.server_monitor is not None
            or self.docker_monitor is not None
            or self.software_monitor is not None
            or self.backup_monitor is not None
        ):
            self._aux_executor = ThreadPoolExecutor(
                max_workers=3,
                thread_name_prefix="monitor-aux",
            )

        try:
            while self.running:
                now = time.monotonic()

                if now >= next_ddns_check:
                    self.run_dynamic_dns()
                    next_ddns_check = (
                        time.monotonic() + self.dynamic_dns.check_interval
                    )

                self._maybe_reload_configs(now)
                self._schedule_health_checks(now)
                self._schedule_ssl(now)
                self._schedule_systemd(now)
                self._schedule_server_collect(now)
                self._schedule_server_persist(now)
                self._schedule_server_disk(now)
                self._schedule_server_aggregates(now)
                self._schedule_docker(now)
                self._schedule_software(now)
                self._schedule_backup(now)
                self._schedule_heartbeat(now)
                self._schedule_notifications(now)
                self._schedule_reports(now)
                self._schedule_cleanup(now)

                time.sleep(1)
        finally:
            self._shutdown_executors()
            if self.storage is not None:
                try:
                    self.storage.close()
                except Exception as error:  # noqa: BLE001
                    logger.error("Storage close failed: %s", error)
            logger.info("Application controller stopped")

    def _shutdown_executors(self) -> None:
        for executor_name in ("_health_executor", "_aux_executor"):
            executor = getattr(self, executor_name)
            if executor is None:
                continue
            executor.shutdown(wait=True, cancel_futures=False)
            setattr(self, executor_name, None)
        self._health_in_flight.clear()

    def stop(self, signum=None, frame=None):
        self.running = False
        logger.info("Shutdown requested")


def _cmd_test_email() -> int:
    smtp = load_smtp_config_from_env()
    if smtp is None:
        logger.error("SMTP is not configured; set SMTP_* and EMAIL_* in .env")
        return 1
    service = NotificationService(storage=None, smtp_config=smtp)
    service.send_test_email()
    logger.info("Test email sent to %s", ", ".join(smtp.recipients))
    return 0


def _cmd_report_preview(day: str | None) -> int:
    db_path = _resolve_path(os.getenv("DATABASE_PATH", "data/monitoring.db"))
    storage = SQLiteStorage(db_path)
    settings_path = _resolve_path(
        os.getenv("MONITORING_SETTINGS_PATH", "config/monitoring.json")
    )
    settings = MonitoringSettings()
    if settings_path.is_file():
        settings = MonitoringConfigLoader(str(settings_path)).load()
    tz = os.getenv("REPORT_TIMEZONE", settings.report.timezone)
    if day:
        from datetime import date

        local_day = date.fromisoformat(day)
        window = calendar_day_window(local_day, tz)
    else:
        from services.report_service import previous_calendar_day_window
        from datetime import datetime, timezone

        window = previous_calendar_day_window(datetime.now(timezone.utc), tz)

    report_service = ReportService(storage=storage, settings=settings)
    report = report_service.build_report(window)
    subject, body_text, _ = report_service.render_report(report)
    print(subject)
    print(body_text)
    storage.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dynamic DNS + monitoring")
    parser.add_argument(
        "command",
        nargs="?",
        default="run",
        choices=["run", "test-email", "report-preview"],
        help="run service (default), send test email, or print report preview",
    )
    parser.add_argument(
        "--date",
        dest="report_date",
        help="Local calendar day YYYY-MM-DD for report-preview",
    )
    args = parser.parse_args(argv)

    if args.command == "test-email":
        return _cmd_test_email()
    if args.command == "report-preview":
        return _cmd_report_preview(args.report_date)

    app = Application()
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
