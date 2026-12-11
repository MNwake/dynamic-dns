"""SSL certificate monitoring independent of HTTP health checks."""

from __future__ import annotations

import hashlib
import logging
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import certifi

from services.health_monitor import CertificateTarget

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CertificateEvent:
    event_type: str  # warn | expired | invalid | renewed | connection_failed
    host: str
    port: int
    message: str
    days_remaining: Optional[int] = None
    threshold: Optional[int] = None
    fingerprint: Optional[str] = None
    issuer: Optional[str] = None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_cert_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    # OpenSSL / ssl module: 'Jun 15 12:00:00 2025 GMT'
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None


class CertificateMonitorService:
    """Discover and inspect HTTPS certificates; emit threshold/renewal events."""

    def __init__(
        self,
        storage: Optional[Any] = None,
        event_callback: Optional[Callable[[CertificateEvent], None]] = None,
        thresholds: tuple[int, ...] = (30, 14, 7, 3, 1),
        notify_on_renewal: bool = True,
        timeout: int = 10,
    ):
        self.storage = storage
        self.event_callback = event_callback
        self.thresholds = tuple(sorted(set(thresholds), reverse=True))
        self.notify_on_renewal = notify_on_renewal
        self.timeout = timeout
        self.ssl_context = ssl.create_default_context(cafile=certifi.where())

    def set_thresholds(self, thresholds: tuple[int, ...]) -> None:
        self.thresholds = tuple(sorted(set(thresholds), reverse=True))

    def check_target(self, target: CertificateTarget) -> list[CertificateEvent]:
        events: list[CertificateEvent] = []
        previous = None
        if self.storage is not None:
            try:
                previous = self.storage.get_certificate(target.host, target.port)
            except Exception as error:  # noqa: BLE001
                logger.error("Failed reading certificate row: %s", error)

        try:
            cert_dict, der_bytes, hostname_valid, trust_valid = self._fetch(
                target.host, target.port
            )
        except Exception as error:  # noqa: BLE001
            message = str(error)
            logger.warning(
                "Certificate check failed for %s:%s: %s",
                target.host,
                target.port,
                message,
            )
            record = {
                "host": target.host,
                "port": target.port,
                "fingerprint_sha256": (
                    previous["fingerprint_sha256"] if previous else None
                ),
                "issuer": previous["issuer"] if previous else None,
                "subject": previous["subject"] if previous else None,
                "not_before": (
                    datetime.fromisoformat(previous["not_before"])
                    if previous and previous["not_before"]
                    else None
                ),
                "not_after": (
                    datetime.fromisoformat(previous["not_after"])
                    if previous and previous["not_after"]
                    else None
                ),
                "days_remaining": previous["days_remaining"] if previous else None,
                "hostname_valid": False,
                "trust_valid": False,
                "last_checked_at": _utc_now(),
                "last_error": message,
                "warned_thresholds": (
                    json_loads_list(previous["warned_thresholds_json"])
                    if previous
                    else []
                ),
                "previous_fingerprint": (
                    previous["fingerprint_sha256"] if previous else None
                ),
            }
            self._persist(record)
            event = CertificateEvent(
                event_type="connection_failed",
                host=target.host,
                port=target.port,
                message=message,
            )
            self._emit(event)
            return [event]

        fingerprint = hashlib.sha256(der_bytes).hexdigest()
        not_before = _parse_cert_datetime(cert_dict.get("notBefore"))
        not_after = _parse_cert_datetime(cert_dict.get("notAfter"))
        now = _utc_now()
        days_remaining = None
        if not_after is not None:
            days_remaining = int((not_after - now).total_seconds() // 86400)

        issuer = _name_to_str(cert_dict.get("issuer"))
        subject = _name_to_str(cert_dict.get("subject"))

        warned = (
            json_loads_list(previous["warned_thresholds_json"]) if previous else []
        )
        previous_fp = previous["fingerprint_sha256"] if previous else None

        if previous_fp and previous_fp != fingerprint:
            warned = []
            if self.notify_on_renewal:
                event = CertificateEvent(
                    event_type="renewed",
                    host=target.host,
                    port=target.port,
                    message=f"Certificate renewed for {target.host}:{target.port}",
                    days_remaining=days_remaining,
                    fingerprint=fingerprint,
                    issuer=issuer,
                )
                events.append(event)
                self._emit(event)

        if not hostname_valid or not trust_valid:
            event = CertificateEvent(
                event_type="invalid",
                host=target.host,
                port=target.port,
                message=(
                    f"Certificate invalid for {target.host}:{target.port} "
                    f"(hostname_valid={hostname_valid}, trust_valid={trust_valid})"
                ),
                days_remaining=days_remaining,
                fingerprint=fingerprint,
                issuer=issuer,
            )
            # Deduplicate invalid alerts via warned list using sentinel -1
            if -1 not in warned:
                warned.append(-1)
                events.append(event)
                self._emit(event)
        elif days_remaining is not None and days_remaining < 0:
            if "expired" not in [str(item) for item in warned]:
                warned.append("expired")
                event = CertificateEvent(
                    event_type="expired",
                    host=target.host,
                    port=target.port,
                    message=f"Certificate expired for {target.host}:{target.port}",
                    days_remaining=days_remaining,
                    fingerprint=fingerprint,
                    issuer=issuer,
                )
                events.append(event)
                self._emit(event)
        elif days_remaining is not None:
            for threshold in self.thresholds:
                if days_remaining <= threshold and threshold not in warned:
                    warned.append(threshold)
                    event = CertificateEvent(
                        event_type="warn",
                        host=target.host,
                        port=target.port,
                        message=(
                            f"Certificate for {target.host}:{target.port} "
                            f"expires in {days_remaining} days "
                            f"(threshold {threshold})"
                        ),
                        days_remaining=days_remaining,
                        threshold=threshold,
                        fingerprint=fingerprint,
                        issuer=issuer,
                    )
                    events.append(event)
                    self._emit(event)

        record = {
            "host": target.host,
            "port": target.port,
            "fingerprint_sha256": fingerprint,
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before,
            "not_after": not_after,
            "days_remaining": days_remaining,
            "hostname_valid": hostname_valid,
            "trust_valid": trust_valid,
            "last_checked_at": now,
            "last_error": None,
            "warned_thresholds": warned,
            "previous_fingerprint": previous_fp,
        }
        self._persist(record)
        return events

    def check_all(self, targets: list[CertificateTarget]) -> list[CertificateEvent]:
        events: list[CertificateEvent] = []
        for target in targets:
            events.extend(self.check_target(target))
        return events

    def _fetch(
        self, host: str, port: int
    ) -> tuple[dict[str, Any], bytes, bool, bool]:
        context = ssl.create_default_context(cafile=certifi.where())
        hostname_valid = True
        trust_valid = True
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert_dict = ssock.getpeercert()
                    der_bytes = ssock.getpeercert(binary_form=True)
                    return cert_dict or {}, der_bytes or b"", True, True
        except ssl.CertificateError:
            hostname_valid = False
            # Retry without hostname check to still collect cert metadata
            insecure = ssl.create_default_context(cafile=certifi.where())
            insecure.check_hostname = False
            insecure.verify_mode = ssl.CERT_REQUIRED
            try:
                with socket.create_connection(
                    (host, port), timeout=self.timeout
                ) as sock:
                    with insecure.wrap_socket(sock, server_hostname=host) as ssock:
                        cert_dict = ssock.getpeercert()
                        der_bytes = ssock.getpeercert(binary_form=True)
                        return cert_dict or {}, der_bytes or b"", False, True
            except ssl.SSLError:
                return self._fetch_insecure(host, port, hostname_valid=False)
        except ssl.SSLError:
            return self._fetch_insecure(host, port, hostname_valid=True)

    def _fetch_insecure(
        self, host: str, port: int, hostname_valid: bool
    ) -> tuple[dict[str, Any], bytes, bool, bool]:
        insecure = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=self.timeout) as sock:
            with insecure.wrap_socket(sock, server_hostname=host) as ssock:
                cert_dict = ssock.getpeercert()
                der_bytes = ssock.getpeercert(binary_form=True)
                return cert_dict or {}, der_bytes or b"", hostname_valid, False

    def _persist(self, record: dict[str, Any]) -> None:
        if self.storage is None:
            return
        try:
            self.storage.upsert_certificate(record)
        except Exception as error:  # noqa: BLE001
            logger.error("Failed to persist certificate: %s", error)

    def _emit(self, event: CertificateEvent) -> None:
        if self.event_callback is None:
            return
        try:
            self.event_callback(event)
        except Exception as error:  # noqa: BLE001
            logger.error("Certificate event callback failed: %s", error)


def _name_to_str(name: Any) -> Optional[str]:
    if not name:
        return None
    parts: list[str] = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def json_loads_list(raw: Optional[str]) -> list:
    import json

    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []
