"""SMTP notification service with durable outbox (Zoho-compatible)."""

from __future__ import annotations

import logging
import os
import smtplib
import ssl
from dataclasses import dataclass
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Optional

import certifi

from services.certificate_monitor import CertificateEvent
from services.health_monitor import HealthTransitionEvent, TransitionType
from services.monitoring_config import MonitoringSettings
from services.systemd_monitor import SystemdEvent

logger = logging.getLogger(__name__)


@dataclass
class SmtpConfig:
    host: str
    port: int
    username: str
    password: str
    use_ssl: bool
    use_starttls: bool
    from_address: str
    from_name: str
    recipients: list[str]


def load_smtp_config_from_env() -> Optional[SmtpConfig]:
    host = os.getenv("SMTP_HOST", "").strip()
    if not host:
        return None
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    from_address = os.getenv("EMAIL_FROM", username).strip()
    recipients_raw = os.getenv("EMAIL_TO", "").strip()
    recipients = [item.strip() for item in recipients_raw.split(",") if item.strip()]
    if not username or not password or not from_address or not recipients:
        logger.warning(
            "SMTP_HOST set but SMTP credentials/recipients incomplete; "
            "notifications disabled"
        )
        return None

    port = int(os.getenv("SMTP_PORT", "587"))
    # Implicit TLS commonly on 465; STARTTLS on 587
    use_ssl = os.getenv("SMTP_USE_SSL", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    use_starttls = os.getenv("SMTP_USE_STARTTLS", "true").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if port == 465 and os.getenv("SMTP_USE_SSL") is None:
        use_ssl = True
        use_starttls = False

    return SmtpConfig(
        host=host,
        port=port,
        username=username,
        password=password,
        use_ssl=use_ssl,
        use_starttls=use_starttls,
        from_address=from_address,
        from_name=os.getenv(
            "EMAIL_FROM_NAME", "Koester Ventures Infrastructure"
        ).strip(),
        recipients=recipients,
    )


class NotificationService:
    """Queue structured alerts; delivery is asynchronous via process_outbox()."""

    def __init__(
        self,
        storage: Optional[Any],
        smtp_config: Optional[SmtpConfig] = None,
        settings: Optional[MonitoringSettings] = None,
        mail_sender: Optional[Any] = None,
    ):
        self.storage = storage
        self.smtp_config = smtp_config
        self.settings = settings or MonitoringSettings()
        self.mail_sender = mail_sender or self._send_smtp
        self.enabled = bool(
            self.smtp_config
            and self.settings.notifications.enabled
            and os.getenv("NOTIFICATIONS_ENABLED", "true").strip().lower()
            in {"1", "true", "yes", "on"}
        )
        if not self.enabled:
            logger.info(
                "Notification delivery idle (SMTP missing or notifications disabled)"
            )

    def update_settings(self, settings: MonitoringSettings) -> None:
        self.settings = settings

    def handle_health_event(self, event: HealthTransitionEvent) -> None:
        if not event.notifications_enabled:
            return
        # New gate: DEGRADED and unsuccessful-retry paths set should_notify=False
        if hasattr(event, "should_notify") and not event.should_notify:
            return
        prefs = self.settings.notifications
        if event.event_type == TransitionType.DEGRADED and not prefs.degradation_alerts:
            return
        if event.event_type == TransitionType.DOWN:
            ntype = "outage"
            subject = f"[OUTAGE] {event.endpoint_name} is DOWN"
        elif event.event_type == TransitionType.RECOVERED:
            ntype = "recovery"
            subject = f"[RECOVERY] {event.endpoint_name} is healthy"
            # Recovery only after delivered outage notify (enforced via should_notify)
            if hasattr(event, "should_notify") and not event.should_notify:
                return
        else:
            ntype = "degradation"
            subject = f"[DEGRADED] {event.endpoint_name}"

        result = event.result
        text_lines = [
            subject,
            "",
            f"Endpoint: {event.endpoint_name} ({event.endpoint_id})",
            f"Previous state: {event.previous_state.value}",
            f"New state: {event.new_state.value}",
            f"Time (UTC): {event.timestamp.isoformat()}",
            f"Message: {event.message}",
        ]
        if event.outage_duration_seconds is not None:
            text_lines.append(
                f"Outage duration: {event.outage_duration_seconds:.0f} seconds"
            )
        if result is not None:
            text_lines.extend(
                [
                    f"Failure type: {result.error_type or 'n/a'}",
                    f"Status code: {result.status_code}",
                    f"Response time ms: {result.response_time_ms}",
                    f"Detail: {result.error_message or 'n/a'}",
                ]
            )
        if event.incident_id is not None:
            text_lines.append(f"Incident id: {event.incident_id}")

        body_text = "\n".join(text_lines)
        body_html = "<br>\n".join(text_lines)
        dedupe = (
            f"health:{event.event_type.value}:{event.endpoint_id}:"
            f"{event.incident_id or event.timestamp.isoformat()}"
        )
        queued = self.enqueue(
            dedupe_key=dedupe,
            notification_type=ntype,
            subject=subject,
            body_text=body_text,
            body_html=f"<html><body>{body_html}</body></html>",
            payload=event.to_dict(),
        )
        if queued and ntype == "outage" and event.incident_id is not None:
            # Persist intent; delivery confirmation happens in process_outbox
            try:
                if self.storage is not None:
                    self.storage.set_notification_state(
                        f"outage_queued:{event.incident_id}",
                        {
                            "endpoint_id": event.endpoint_id,
                            "incident_id": event.incident_id,
                            "queued_at": event.timestamp.isoformat(),
                        },
                    )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed persisting outage notify state: %s", error)

    def handle_certificate_event(self, event: CertificateEvent) -> None:
        if not self.settings.notifications.cert_alerts:
            return
        mapping = {
            "warn": "cert_warn",
            "expired": "cert_expired",
            "invalid": "cert_invalid",
            "renewed": "cert_renewed",
            "connection_failed": "cert_invalid",
        }
        ntype = mapping.get(event.event_type, "cert_warn")
        subject = f"[SSL] {event.host}:{event.port} {event.event_type}"
        text = (
            f"{event.message}\n"
            f"Days remaining: {event.days_remaining}\n"
            f"Threshold: {event.threshold}\n"
            f"Issuer: {event.issuer}\n"
            f"Fingerprint: {event.fingerprint}\n"
        )
        dedupe = (
            f"ssl:{event.event_type}:{event.host}:{event.port}:"
            f"{event.threshold if event.threshold is not None else event.fingerprint or 'x'}"
        )
        self.enqueue(
            dedupe_key=dedupe,
            notification_type=ntype,
            subject=subject,
            body_text=text,
            body_html=f"<html><body><pre>{text}</pre></body></html>",
        )

    def handle_systemd_event(self, event: SystemdEvent) -> None:
        if not self.settings.notifications.systemd_alerts:
            return
        if not event.notifications_enabled:
            return
        ntype = "systemd_fail" if event.event_type == "fail" else "systemd_recover"
        subject = f"[SYSTEMD] {event.unit_name} {event.event_type}"
        text = (
            f"{event.message}\n"
            f"Classification={getattr(event, 'classification', 'n/a')}\n"
            f"ActiveState={event.active_state}\n"
            f"SubState={event.sub_state}\n"
            f"LoadState={getattr(event, 'load_state', 'n/a')}\n"
            f"UnitFileState={getattr(event, 'unit_file_state', 'n/a')}\n"
            f"Incident={getattr(event, 'incident_id', None)}\n"
        )
        incident_key = event.incident_id or "none"
        dedupe = f"systemd:{event.event_type}:{event.unit_name}:{incident_key}"
        self.enqueue(
            dedupe_key=dedupe,
            notification_type=ntype,
            subject=subject,
            body_text=text,
            body_html=f"<html><body><pre>{text}</pre></body></html>",
        )

    def notify_ip_change(self, old_ip: str, new_ip: str) -> None:
        if not self.settings.notifications.ip_change_alerts:
            return
        subject = f"[DNS] Public IP changed {old_ip} -> {new_ip}"
        text = f"Cloudflare DNS update detected.\nOld IP: {old_ip}\nNew IP: {new_ip}\n"
        self.enqueue(
            dedupe_key=f"ipchange:{old_ip}:{new_ip}",
            notification_type="ip_change",
            subject=subject,
            body_text=text,
            body_html=f"<html><body><pre>{text}</pre></body></html>",
        )

    def enqueue_report(
        self,
        report_id: str,
        subject: str,
        body_text: str,
        body_html: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> None:
        self.enqueue(
            dedupe_key=f"report:{report_id}",
            notification_type="daily_report",
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            payload=payload,
        )

    def enqueue(
        self,
        *,
        dedupe_key: str,
        notification_type: str,
        subject: str,
        body_text: str,
        body_html: str,
        payload: Optional[dict[str, Any]] = None,
        recipients: Optional[list[str]] = None,
    ) -> bool:
        if self.storage is None:
            logger.debug("No storage; skipping enqueue %s", dedupe_key)
            return False
        if not self.settings.notifications.enabled and notification_type != "daily_report":
            # still allow explicit report enqueue when called from ReportService
            if notification_type != "daily_report":
                return False
        try:
            target_recipients = recipients or (
                self.smtp_config.recipients if self.smtp_config else []
            )
            if not target_recipients:
                logger.warning("No recipients configured; cannot enqueue %s", dedupe_key)
                return False
            outbox_id = self.storage.enqueue_notification(
                dedupe_key=dedupe_key,
                notification_type=notification_type,
                subject=subject,
                body_text=body_text,
                body_html=body_html,
                recipients=target_recipients,
                payload=payload,
            )
            if outbox_id is None:
                logger.debug("Notification deduped: %s", dedupe_key)
                return False
            logger.info("Queued notification %s (%s)", notification_type, dedupe_key)
            return True
        except Exception as error:  # noqa: BLE001
            logger.error("Failed to enqueue notification: %s", error)
            return False

    def process_outbox(self, limit: int = 10) -> int:
        """Send pending notifications. Safe if SMTP is down."""

        if self.storage is None or self.smtp_config is None:
            return 0
        try:
            rows = self.storage.claim_pending_notifications(limit=limit)
        except Exception as error:  # noqa: BLE001
            logger.error("Failed reading notification outbox: %s", error)
            return 0

        sent = 0
        for row in rows:
            try:
                import json

                recipients = json.loads(row["recipients_json"])
                self.mail_sender(
                    subject=row["subject"],
                    body_text=row["body_text"],
                    body_html=row["body_html"],
                    recipients=recipients,
                )
                self.storage.mark_notification_sent(row["id"])
                sent += 1
                # Mark outage notification delivered → unlocks recovery emails
                try:
                    import json as _json

                    payload = {}
                    if row["payload_json"]:
                        payload = _json.loads(row["payload_json"])
                    if row["notification_type"] == "outage":
                        incident_id = payload.get("incident_id")
                        endpoint_id = payload.get("endpoint_id")
                        if incident_id is not None:
                            self.storage.mark_incident_outage_notified(
                                int(incident_id)
                            )
                        if endpoint_id and hasattr(self, "health_monitor_ref"):
                            ref = getattr(self, "health_monitor_ref", None)
                            if ref is not None:
                                ref.mark_outage_notification_delivered(endpoint_id)
                        elif endpoint_id:
                            self.storage.set_notification_state(
                                f"outage_delivered:{endpoint_id}",
                                {
                                    "incident_id": incident_id,
                                    "delivered_at": __import__(
                                        "datetime"
                                    ).datetime.now(
                                        __import__("datetime").timezone.utc
                                    ).isoformat(),
                                },
                            )
                except Exception as error:  # noqa: BLE001
                    logger.error(
                        "Failed marking outage notification delivered: %s",
                        error,
                    )
            except Exception as error:  # noqa: BLE001
                # Never log SMTP password
                logger.error(
                    "SMTP send failed for outbox id=%s: %s",
                    row["id"],
                    error,
                )
                delay = min(3600, 30 * (2 ** int(row["attempts"])))
                try:
                    self.storage.mark_notification_failed(
                        row["id"], str(error), retry_delay_seconds=delay
                    )
                except Exception as persist_error:  # noqa: BLE001
                    logger.error(
                        "Failed updating outbox after SMTP error: %s",
                        persist_error,
                    )
        return sent

    def send_test_email(self) -> None:
        if self.smtp_config is None:
            raise RuntimeError("SMTP is not configured")
        subject = "[TEST] Dynamic DNS monitor email"
        text = "This is a test email from the Dynamic DNS monitoring service."
        html = f"<html><body><p>{text}</p></body></html>"
        self.mail_sender(
            subject=subject,
            body_text=text,
            body_html=html,
            recipients=self.smtp_config.recipients,
        )

    def _send_smtp(
        self,
        *,
        subject: str,
        body_text: str,
        body_html: str,
        recipients: list[str],
    ) -> None:
        if self.smtp_config is None:
            raise RuntimeError("SMTP is not configured")
        cfg = self.smtp_config
        message = MIMEMultipart("alternative")
        message["Subject"] = subject
        message["From"] = f"{cfg.from_name} <{cfg.from_address}>"
        message["To"] = ", ".join(recipients)
        message.attach(MIMEText(body_text, "plain", "utf-8"))
        message.attach(MIMEText(body_html, "html", "utf-8"))

        context = ssl.create_default_context(cafile=certifi.where())
        if cfg.use_ssl:
            with smtplib.SMTP_SSL(
                cfg.host, cfg.port, context=context, timeout=30
            ) as server:
                server.login(cfg.username, cfg.password)
                server.sendmail(cfg.from_address, recipients, message.as_string())
        else:
            with smtplib.SMTP(cfg.host, cfg.port, timeout=30) as server:
                server.ehlo()
                if cfg.use_starttls:
                    server.starttls(context=context)
                    server.ehlo()
                server.login(cfg.username, cfg.password)
                server.sendmail(cfg.from_address, recipients, message.as_string())
