import logging
import time
import signal

from dotenv import load_dotenv

from services import DynamicDNSService


load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

logger = logging.getLogger(__name__)


class Application:

    def __init__(self):
        self.running = True
        self.dynamic_dns = DynamicDNSService()

        # Future services:
        # self.health_monitor = HealthMonitorService()
        # self.notifications = NotificationService()

        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

    def run_dynamic_dns(self):
        """Execute a single Dynamic DNS check."""

        try:
            self.dynamic_dns.check_and_update()

        except Exception as error:
            logger.error("DDNS check failed: %s", error)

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

        try:
            while self.running:

                now = time.monotonic()

                # Dynamic DNS
                if now >= next_ddns_check:

                    self.run_dynamic_dns()

                    next_ddns_check = (
                        time.monotonic()
                        + self.dynamic_dns.check_interval
                    )

                # Future website health monitoring

                # Future certificate monitoring

                # Future scheduled notifications

                time.sleep(1)

        finally:
            logger.info("Application controller stopped")

    def stop(self, signum=None, frame=None):
        """Request graceful application shutdown."""

        self.running = False

        logger.info("Shutdown requested")


if __name__ == "__main__":
    app = Application()
    app.run()