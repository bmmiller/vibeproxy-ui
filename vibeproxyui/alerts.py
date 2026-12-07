"""Alert delivery: Slack, Telegram, generic webhook, email."""
import logging
import smtplib
import time
from email.message import EmailMessage

import httpx

from . import db

log = logging.getLogger("vibeproxyui.alerts")

ICONS = {"info": "ℹ️", "warning": "⚠️", "critical": "🔴", "recovered": "✅"}


def send(level, title, message, server_name=None):
    """Send an alert to every configured channel. Returns list of (channel, ok, detail)."""
    s = db.get_settings()
    text = f"{ICONS.get(level, '')} [VibeProxyUI] {title}\n{message}"
    results = []

    if s.get("alert_slack_webhook"):
        results.append(_post("slack", s["alert_slack_webhook"], {"text": text}))

    if s.get("alert_telegram_token") and s.get("alert_telegram_chat_id"):
        url = f"https://api.telegram.org/bot{s['alert_telegram_token']}/sendMessage"
        results.append(_post("telegram", url, {"chat_id": s["alert_telegram_chat_id"], "text": text}))

    if s.get("alert_webhook_url"):
        results.append(_post("webhook", s["alert_webhook_url"], {
            "source": "vibeproxyui", "level": level, "title": title, "message": message,
            "server": server_name, "ts": time.time(),
        }))

    if s.get("alert_smtp_host") and s.get("alert_smtp_to"):
        results.append(_email(s, f"[VibeProxyUI] {title}", f"{message}\n"))

    for ch, ok, detail in results:
        if not ok:
            log.warning("alert via %s failed: %s", ch, detail)
    return results


def _post(channel, url, payload):
    try:
        r = httpx.post(url, json=payload, timeout=10)
        return (channel, r.status_code < 300, f"HTTP {r.status_code}")
    except httpx.HTTPError as e:
        return (channel, False, str(e))


def _email(s, subject, body):
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = s.get("alert_smtp_from") or s.get("alert_smtp_user") or "vibeproxyui@localhost"
        msg["To"] = s["alert_smtp_to"]
        msg.set_content(body)
        port = int(s.get("alert_smtp_port") or 587)
        if port == 465:
            smtp = smtplib.SMTP_SSL(s["alert_smtp_host"], port, timeout=15)
        else:
            smtp = smtplib.SMTP(s["alert_smtp_host"], port, timeout=15)
            smtp.starttls()
        with smtp:
            if s.get("alert_smtp_user"):
                smtp.login(s["alert_smtp_user"], s.get("alert_smtp_password") or "")
            smtp.send_message(msg)
        return ("email", True, "sent")
    except Exception as e:
        return ("email", False, str(e))
