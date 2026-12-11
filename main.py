import argparse
import logging
import os
import signal
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from dotenv import load_dotenv

from services import DynamicDNSService
from services.certificate_monitor import CertificateMonitorService
from services.health_monitor import HealthMonitorService, HealthTransitionEvent
from services.monitoring_config import MonitoringConfigLoader, MonitoringSettings
from services.notifications import NotificationService, load_smtp_config_from_env
from services.report_service import ReportService, calendar_day_window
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
        self.monitoring_loader = None
        self.settings = MonitoringSettings()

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
        self._ssl_in_flight = False
        self._systemd_in_flight = False

        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

        self._init_storage()
        self._init_monitoring_settings()
        self._init_notifications()
        self.dynamic_dns = DynamicDNSService(on_ip_change=self._on_ip_change)
        self._init_health_monitor()
        self._init_certificate_monitor()
        self._init_systemd_monitor()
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
            except Exception as error:  # noqa: BLE001
                logger.error("Failed persisting IP change meta: %s", error)
        if self.notification_service is not None:
            self.notification_service.notify_ip_change(old_ip, new_ip)

    def _on_health_transition(self, event: HealthTransitionEvent) -> None:
        logger.debug("Health transition event: %s", event.to_dict())
        if self.notification_service is not None:
            self.notification_service.handle_health_event(event)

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

    def _init_systemd_monitor(self) -> None:
        if not _env_bool("SYSTEMD_MONITOR_ENABLED", True):
            logger.info("systemd monitoring disabled")
            return
        self.systemd_monitor = SystemdMonitorService(
            storage=self.storage,
            event_callback=self._on_systemd_event,
            default_failure_threshold=self.settings.systemd_failure_threshold,
        )
        if self.health_monitor is not None:
            self.systemd_monitor.set_units(self.health_monitor.systemd_services)

    def _on_systemd_event(self, event) -> None:
        if self.notification_service is not None:
            self.notification_service.handle_systemd_event(event)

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
                if deleted_checks or deleted_systemd or deleted_incidents:
                    logger.info(
                        "Retention cleanup removed health_checks=%s "
                        "systemd_checks=%s incidents=%s",
                        deleted_checks,
                        deleted_systemd,
                        deleted_incidents,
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
