from __future__ import annotations

import json
import smtplib
import ssl
import sys
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, Optional

try:
    from plyer import notification
except Exception:  # pragma: no cover - optional dependency
    notification = None

try:
    import winsound
except Exception:  # pragma: no cover - optional dependency
    winsound = None


class AlertManager:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config

    def notify(self, title: str, message: str, severity: str = "info") -> None:
        alerts = self.config.get("alerts", {})
        if alerts.get("desktop_notifications", True) and notification is not None:
            try:
                notification.notify(title=title, message=message[:240], app_name="USB Canary", timeout=6)
            except Exception:
                pass

        if alerts.get("sound_alerts", True) and winsound is not None:
            try:
                frequency = 1200 if severity in {"high", "critical"} else 800
                duration = 350 if severity in {"high", "critical"} else 180
                winsound.Beep(frequency, duration)
            except Exception:
                pass

    def send_webhook(self, payload: Dict[str, Any]) -> None:
        url = self.config.get("alerts", {}).get("webhook_url", "")
        if not url:
            return
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(request, timeout=5)
        except Exception:
            pass

    def send_email(self, subject: str, body: str) -> None:
        email_cfg = self.config.get("alerts", {}).get("email", {})
        if not email_cfg.get("enabled"):
            return
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = email_cfg.get("from", "")
        msg["To"] = email_cfg.get("to", "")
        msg.set_content(body)

        host = email_cfg.get("smtp_host", "")
        port = int(email_cfg.get("smtp_port", 587))
        use_tls = bool(email_cfg.get("use_tls", True))
        username = email_cfg.get("username", "")
        password = email_cfg.get("password", "")

        try:
            with smtplib.SMTP(host, port, timeout=10) as server:
                if use_tls:
                    server.starttls(context=ssl.create_default_context())
                if username:
                    server.login(username, password)
                server.send_message(msg)
        except Exception:
            pass

