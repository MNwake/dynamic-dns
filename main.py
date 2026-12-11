import logging
import os
import signal
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from dotenv import load_dotenv

from services import DynamicDNSService
from services.health_monitor import HealthMonitorService, HealthTransitionEvent


APP_DIR = Path(__file__).resolve().parent

load_dotenv(APP_DIR / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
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
        self.dynamic_dns = DynamicDNSService()

        self.health_monitor = None
        self._health_executor = None
        self._health_next_check: dict[str, float] = {}
        self._health_in_flight: dict[str, Future] = {}
        self._health_reload_interval = int(
            os.getenv("HEALTH_CONFIG_RELOAD_INTERVAL", "30")
        )
        self._next_health_reload = 0.0

        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

        self._init_health_monitor()

    def _on_health_transition(self, event: HealthTransitionEvent) -> None:
        """Hook for a future NotificationService (delivery not implemented)."""

        logger.debug(
            "Health transition event: %s",
            event.to_dict(),
        )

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

        now = time.monotonic()
        for endpoint in service.get_endpoints(enabled_only=True):
            self._health_next_check[endpoint.id] = now

        logger.info(
            "Health monitoring enabled (%s endpoints, max_workers=%s)",
            len(service.get_endpoints(enabled_only=True)),
            max_workers,
        )

    def run_dynamic_dns(self):
        """Execute a single Dynamic DNS check."""

        try:
            self.dynamic_dns.check_and_update()

        except Exception as error:
            logger.error("DDNS check failed: %s", error)

    def _health_check_worker(self, endpoint_id: str) -> None:
        if self.health_monitor is None:
            return
        try:
            self.health_monitor.run_check(endpoint_id)
        except Exception as error:
            logger.error(
                "Health check failed for %s: %s",
                endpoint_id,
                error,
            )

    def _schedule_health_checks(self, now: float) -> None:
        if self.health_monitor is None or self._health_executor is None:
            return

        # Drop completed futures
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
                logger.error(
                    "Health worker error for %s: %s",
                    endpoint_id,
                    error,
                )

        active_ids = {
            endpoint.id
            for endpoint in self.health_monitor.get_endpoints(enabled_only=True)
        }

        # Remove schedules for endpoints that are gone or disabled
        for endpoint_id in list(self._health_next_check):
            if endpoint_id not in active_ids:
                self._health_next_check.pop(endpoint_id, None)

        for endpoint in self.health_monitor.get_endpoints(enabled_only=True):
            next_at = self._health_next_check.get(endpoint.id)
            if next_at is None:
                self._health_next_check[endpoint.id] = now
                next_at = now

            if now < next_at:
                continue
            if endpoint.id in self._health_in_flight:
                # No overlapping checks for the same endpoint
                continue

            future = self._health_executor.submit(
                self._health_check_worker,
                endpoint.id,
            )
            self._health_in_flight[endpoint.id] = future
            self._health_next_check[endpoint.id] = (
                time.monotonic() + endpoint.check_interval
            )

    def _maybe_reload_health_config(self, now: float) -> None:
        if self.health_monitor is None:
            return
        if now < self._next_health_reload:
            return

        self._next_health_reload = now + self._health_reload_interval
        try:
            changed = self.health_monitor.reload_config_if_changed()
        except Exception as error:
            logger.error("Health config reload failed: %s", error)
            return

        if not changed:
            return

        # Ensure new endpoints are scheduled promptly; preserve existing timers
        for endpoint in self.health_monitor.get_endpoints(enabled_only=True):
            if endpoint.id not in self._health_next_check:
                self._health_next_check[endpoint.id] = time.monotonic()

    def run(self):
        """Manage application execution and service scheduling."""

        logger.info("Application controller started")

        logger.info(
            "Monitoring DNS record: %s",
            self.dynamic_dns.record_name
        )

        logger.info(
            "DDNS check interval: %s seconds",
            self.dynamic_dns.check_interval
        )

        next_ddns_check = 0.0
        self._next_health_reload = 0.0

        try:
            while self.running:

                now = time.monotonic()

                # Dynamic DNS (independent of health checks)
                if now >= next_ddns_check:

                    self.run_dynamic_dns()

                    next_ddns_check = (
                        time.monotonic()
                        + self.dynamic_dns.check_interval
                    )

                # Website / API health monitoring
                self._maybe_reload_health_config(now)
                self._schedule_health_checks(now)

                # Future certificate monitoring

                # Future scheduled notifications

                time.sleep(1)

        finally:
            self._shutdown_health_executor()
            logger.info("Application controller stopped")

    def _shutdown_health_executor(self) -> None:
        if self._health_executor is None:
            return
        self._health_executor.shutdown(wait=True, cancel_futures=False)
        self._health_executor = None
        self._health_in_flight.clear()

    def stop(self, signum=None, frame=None):
        """Request graceful application shutdown."""

        self.running = False

        logger.info("Shutdown requested")


if __name__ == "__main__":
    app = Application()
    app.run()
