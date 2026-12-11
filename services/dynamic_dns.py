import ipaddress
import json
import logging
import os
import ssl
import certifi

from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)


class DynamicDNSService:

    def __init__(self, on_ip_change=None):
        self.api_token = os.environ["CLOUDFLARE_API_TOKEN"]
        self.zone_id = os.environ["CLOUDFLARE_ZONE_ID"]
        self.record_id = os.environ["CLOUDFLARE_RECORD_ID"]
        self.record_name = os.environ["CLOUDFLARE_RECORD_NAME"]
        self.on_ip_change = on_ip_change

        self.check_interval = int(
            os.getenv("DDNS_CHECK_INTERVAL", "60")
        )

        self.timeout = int(
            os.getenv("DDNS_REQUEST_TIMEOUT", "10")
        )

        self.api_url = (
            "https://api.cloudflare.com/client/v4"
            f"/zones/{self.zone_id}"
            f"/dns_records/{self.record_id}"
        )

        self.ssl_context = ssl.create_default_context(cafile=certifi.where())

    def get_public_ip(self) -> str:
        """Retrieve and validate the current public IPv4 address."""

        with urlopen(
            "https://api.ipify.org",
            timeout=self.timeout,
            context=self.ssl_context
        ) as response:
            public_ip = response.read().decode().strip()

        address = ipaddress.IPv4Address(public_ip)

        if not address.is_global:
            raise ValueError(f"Invalid public IP: {public_ip}")

        return str(address)

    def cloudflare_request(
        self,
        method: str = "GET",
        data: dict = None
    ) -> dict:
        """Execute an authenticated Cloudflare API request."""

        request = Request(
            url=self.api_url,
            data=json.dumps(data).encode() if data else None,
            headers={
                "Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json"
            },
            method=method
        )

        with urlopen(
            request,
            timeout=self.timeout,
            context=self.ssl_context
        ) as response:
            result = json.loads(response.read().decode())

        if not result.get("success"):
            raise RuntimeError(
                f"Cloudflare API error: {result.get('errors')}"
            )

        return result["result"]

    def get_dns_record(self) -> dict:
        """Retrieve and validate the configured DNS record."""

        record = self.cloudflare_request()

        if (
            record["name"] != self.record_name
            or record["type"] != "A"
        ):
            raise RuntimeError("Unexpected DNS record")

        return record

    def update_dns_record(self, public_ip: str):
        """Update only the DNS record's IP address."""

        result = self.cloudflare_request(
            method="PATCH",
            data={"content": public_ip}
        )

        if result["content"] != public_ip:
            raise RuntimeError("DNS update verification failed")

        logger.info(
            "DNS record successfully updated to %s",
            public_ip
        )

    def check_and_update(self):
        """Compare the current public IP with Cloudflare."""

        public_ip = self.get_public_ip()
        record = self.get_dns_record()
        dns_ip = record["content"]

        if public_ip == dns_ip:
            logger.info(
                "IP unchanged: %s",
                public_ip
            )
            return

        logger.warning(
            "IP change detected: %s -> %s",
            dns_ip,
            public_ip
        )

        self.update_dns_record(public_ip)

        if self.on_ip_change is not None:
            try:
                self.on_ip_change(dns_ip, public_ip)
            except Exception as error:  # noqa: BLE001
                logger.error("IP change callback failed: %s", error)
