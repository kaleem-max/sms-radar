"""Executive PKT ntfy.sh formatter, pacing, 429 retry, and secret scrubbing."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from adapters.base import NumberRecord
from core.config import (
    ALERT_PACE_SECONDS,
    ALLOWED_COUNTRIES,
    NTFY_PUBLISH_URL,
    PKT_TZ,
    PROVIDER_DISPLAY_NAMES,
    PROVIDER_FAILURE_ALERT_THRESHOLD,
    classify_health,
    extract_local_digits,
    format_phone_display,
)


def scrub_secret(text: str, secret: str | None) -> str:
    """Replace any occurrence of the private topic/secret with [REDACTED]."""
    out = str(text)
    if secret and len(secret) >= 4:
        out = out.replace(secret, "[REDACTED]")
    return out


def format_relative_age(created_at: datetime, now_utc: datetime) -> str:
    """Concise relative age string ('just now', '1m ago', '2h 15m ago')."""
    delta_sec = max(0, int((now_utc - created_at.astimezone(timezone.utc)).total_seconds()))
    if delta_sec < 60:
        return "just now"
    mins = delta_sec // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    rem_mins = mins % 60
    if hours < 24:
        return f"{hours}h {rem_mins}m ago" if rem_mins else f"{hours}h ago"
    days = hours // 24
    rem_hours = hours % 24
    return f"{days}d {rem_hours}h ago" if rem_hours else f"{days}d ago"


def format_pkt_time(dt: datetime) -> str:
    """Format UTC datetime into 12-hour PKT clock string (e.g. '08:01 AM PKT')."""
    return dt.astimezone(PKT_TZ).strftime("%I:%M %p PKT")


def build_number_payload(
    topic: str,
    record: NumberRecord,
    now_utc: datetime,
    is_test: bool = False,
) -> dict[str, Any]:
    """Build ntfy.sh JSON payload for a fresh number drop (Unicode flag in Title, ZERO Tags)."""
    cfg = ALLOWED_COUNTRIES.get(record.country_iso)
    flag = cfg.flag if cfg else "\U0001f4f1"
    country_name = cfg.name if cfg else record.country_iso
    priority = cfg.ntfy_priority if cfg else 3

    provider_label = PROVIDER_DISPLAY_NAMES.get(record.provider, record.provider)
    formatted_phone = format_phone_display(record.e164, record.country_iso)
    local_digits = extract_local_digits(record.e164, record.country_iso)
    health_label = classify_health(record.sms_count, capped_at_50=record.capped_at_50)

    prefix = "[TEST] " if is_test else ""
    title = f"{prefix}{flag} {formatted_phone}"

    if record.created_at is not None:
        rel_age = format_relative_age(record.created_at, now_utc)
        pkt_str = format_pkt_time(record.created_at)
        message = f"{provider_label} \u2022 {country_name} \u2022 {health_label} \u2022 Added {rel_age} ({pkt_str})"
    else:
        pkt_str = format_pkt_time(now_utc)
        message = f"{provider_label} \u2022 {country_name} \u2022 {health_label} \u2022 {pkt_str}"

    # Intentionally omit "tags" so Android ntfy never renders raw "Tags: xx" text
    return {
        "topic": topic,
        "title": title,
        "message": message,
        "priority": priority,
        "click": record.inbox_url,
        "actions": [
            {
                "action": "copy",
                "label": "Copy Local",
                "value": local_digits,
            },
            {
                "action": "copy",
                "label": "Copy Full",
                "value": record.e164,
            },
            {
                "action": "view",
                "label": "Open Inbox",
                "url": record.inbox_url,
                "clear": False,
            },
        ],
    }


def build_degraded_payload(topic: str, provider: str) -> dict[str, Any]:
    label = PROVIDER_DISPLAY_NAMES.get(provider, provider)
    return {
        "topic": topic,
        "title": f"\u26a0\ufe0f [HEALTH] {label} degraded",
        "message": (
            f"{PROVIDER_FAILURE_ALERT_THRESHOLD} consecutive fetch failures. "
            "Other radar providers remain active."
        ),
        "priority": 3,
    }


def build_recovered_payload(topic: str, provider: str) -> dict[str, Any]:
    label = PROVIDER_DISPLAY_NAMES.get(provider, provider)
    return {
        "topic": topic,
        "title": f"\u2705 [RECOVERED] {label} online",
        "message": "Provider recovered and resumed normal monitoring.",
        "priority": 2,
    }


class NtfyNotifier:
    """Publishes structured JSON alerts to ntfy.sh with pacing, 429 retry, and secret scrubbing."""

    def __init__(
        self,
        topic: str | None,
        pace_seconds: float = ALERT_PACE_SECONDS,
        publish_url: str = NTFY_PUBLISH_URL,
        dry_run: bool = False,
    ) -> None:
        self.topic = (topic or "").lstrip("\ufeff").strip()
        self.pace_seconds = pace_seconds
        self.publish_url = publish_url
        self.dry_run = dry_run
        self._last_sent_monotonic: float | None = None
        self.sent_count: int = 0

    def _pace(self) -> None:
        if self._last_sent_monotonic is not None and self.pace_seconds > 0:
            elapsed = time.monotonic() - self._last_sent_monotonic
            wait = self.pace_seconds - elapsed
            if wait > 0:
                time.sleep(wait)

    def send_payload(self, payload: dict[str, Any]) -> tuple[bool, int, str]:
        """Send one JSON payload to ntfy.sh. Returns (ok, status_code, safe_detail)."""
        if self.dry_run:
            self.sent_count += 1
            return True, 200, "dry_run"
        if not self.topic:
            return False, 0, "NTFY_TOPIC not configured"

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "sms-radar/1.0",
        }

        for attempt in range(2):
            self._pace()
            req = urllib.request.Request(
                self.publish_url, data=body, headers=headers, method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    status = resp.status
                self._last_sent_monotonic = time.monotonic()
                if 200 <= status < 300:
                    self.sent_count += 1
                    return True, status, "ok"
                return False, status, f"HTTP {status}"
            except urllib.error.HTTPError as exc:
                self._last_sent_monotonic = time.monotonic()
                if exc.code == 429 and attempt == 0:
                    retry_after = 3.0
                    if exc.headers and exc.headers.get("Retry-After"):
                        try:
                            retry_after = min(5.0, max(0.5, float(exc.headers["Retry-After"])))
                        except ValueError:
                            retry_after = 3.0
                    time.sleep(retry_after)
                    continue
                raw_err = ""
                try:
                    raw_err = exc.read().decode("utf-8", errors="replace").strip()[:160]
                except Exception:
                    pass
                detail = f"HTTPError {exc.code} ({raw_err})" if raw_err else f"HTTPError {exc.code}"
                return False, exc.code, scrub_secret(detail, self.topic)
            except Exception as exc:
                self._last_sent_monotonic = time.monotonic()
                return False, 0, scrub_secret(f"{type(exc).__name__}: {exc}", self.topic)

        return False, 429, "HTTP 429 after retry"

    def send_number_alert(
        self,
        record: NumberRecord,
        now_utc: datetime,
        is_test: bool = False,
    ) -> tuple[bool, int, str, dict[str, Any]]:
        payload = build_number_payload(self.topic, record, now_utc, is_test=is_test)
        ok, status, detail = self.send_payload(payload)
        return ok, status, detail, payload

    def send_degraded_alert(self, provider: str) -> tuple[bool, int, str]:
        return self.send_payload(build_degraded_payload(self.topic, provider))

    def send_recovered_alert(self, provider: str) -> tuple[bool, int, str]:
        return self.send_payload(build_recovered_payload(self.topic, provider))
