"""Temp-Number.com SSR HTML batch feed adapter (/temporary-numbers/1/50)."""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import ALLOWED_COUNTRIES, normalize_e164
from core.http_client import HttpClient

# Door T1a: 50-card listing in 1 GET surfaces untouched 0-SMS ("No messages yet") virgin SIMs
# that default 20-card /temporary-numbers hides on Page 2 until someone burns SMS #1.
TEMP_NUMBER_URL = "https://temp-number.com/temporary-numbers/1/50"

TEMP_NUMBER_SLUG_TO_ISO: dict[str, str] = {
    "united-states": "US",
    "united-kingdom": "GB",
    "canada": "CA",
    "australia": "AU",
    "ireland": "IE",
    "netherlands": "NL",
    "germany": "DE",
    "france": "FR",
    "sweden": "SE",
    "finland": "FI",
    "spain": "ES",
    "italy": "IT",
    "belgium": "BE",
    "estonia": "EE",
    "denmark": "DK",
    "poland": "PL",
    "czech-republic": "CZ",
    "switzerland": "CH",
    "austria": "AT",
    "portugal": "PT",
    "lithuania": "LT",
    "slovenia": "SI",
    "ukraine": "UA",
    "romania": "RO",
    "latvia": "LV",
    "malta": "MT",
    "brazil": "BR",
    "hong-kong": "HK",
}

HREF_NUMBER_RE = re.compile(r"/temporary-numbers/([a-z0-9\-]+)/(\d{7,15})/?$", re.I)
# Supports '0 messages', '1 messages', '48 messages', '1,234 messages', '1.2k messages', '2K messages'
MSG_COUNT_RE = re.compile(r"\b(\d+(?:,\d{3})*(?:\.\d+)?)\s*(k)?\s+messages?\b", re.I)
# Supports verbose ('39 minutes ago', '2 hours ago') and shorthand ('39m ago', '2h ago', '1d ago')
REL_AGE_RE = re.compile(
    r"\b(\d+)\s*(seconds?|secs?|s|months?|mos?|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|wks?|w)\s+ago\b",
    re.I,
)


def parse_message_count(text: str) -> int | None:
    """Parse card SMS count including 'No messages yet', '0 messages', commas, and 'k' suffixes."""
    normalized = (text or "").replace("\xa0", " ")
    low = normalized.lower()
    if (
        "no messages yet" in low
        or "no messages" in low
        or re.search(r"\b0\s+(?:sms|messages?)\b", low)
    ):
        return 0
    mc = MSG_COUNT_RE.search(normalized)
    if not mc:
        return None
    raw_num = mc.group(1).replace(",", "")
    has_k = bool(mc.group(2))
    try:
        val = float(raw_num)
    except ValueError:
        return None
    if has_k:
        val *= 1000.0
    return max(0, int(round(val)))


def parse_relative_age(text: str, now_utc: datetime) -> datetime | None:
    """Parse relative card age ('just now', '39 minutes ago', '39m ago', '2h ago') into UTC datetime."""
    low = (text or "").replace("\xa0", " ").lower()
    if not low.strip():
        return None
    if "just now" in low:
        return now_utc
    match = REL_AGE_RE.search(low)
    if not match:
        return None
    try:
        val = int(match.group(1))
    except ValueError:
        return None
    if val < 0:
        return None
    unit = match.group(2)
    if unit.startswith("mo"):
        delta = timedelta(days=val * 30)
    elif unit.startswith("sec") or unit == "s":
        delta = timedelta(seconds=val)
    elif unit.startswith("min") or unit == "m":
        delta = timedelta(minutes=val)
    elif unit.startswith("h"):
        delta = timedelta(hours=val)
    elif unit.startswith("d"):
        delta = timedelta(days=val)
    elif unit.startswith("w"):
        delta = timedelta(weeks=val)
    else:
        return None
    return now_utc - delta


def _parse_iso_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_card_entries(soup: BeautifulSoup) -> list[tuple[str, Any]]:
    """Collect (href, card_container) pairs from both article.number-card[data-href] and <a> links."""
    entries: list[tuple[str, Any]] = []
    seen_nodes: set[int] = set()

    # Prefer structured <article class="number-card" data-href="..."> cards first (live /1/50 DOM)
    for article in soup.select("article.number-card[data-href]"):
        href = (article.get("data-href") or "").strip()
        if HREF_NUMBER_RE.search(href):
            entries.append((href, article))
            seen_nodes.add(id(article))

    # Also scan standard anchor links for fixture & layout resilience (no page-size cap!)
    for anchor in soup.select("a[href*='/temporary-numbers/']"):
        href = (anchor.get("href") or "").strip()
        if not HREF_NUMBER_RE.search(href):
            continue
        # Walk up to single-card scope
        container = anchor
        for _ in range(5):
            parent = container.parent
            if parent is None:
                break
            if id(parent) in seen_nodes:
                container = parent
                break
            parent_links = parent.select("a[href*='/temporary-numbers/']")
            distinct_nums = {
                m.group(2)
                for a in parent_links
                if (m := HREF_NUMBER_RE.search(a.get("href") or ""))
            }
            if len(distinct_nums) > 1:
                break
            container = parent
        if id(container) in seen_nodes:
            continue
        entries.append((href, container))
    return entries


def parse_temp_number_html_with_stats(html: str, now_utc: datetime) -> tuple[list[NumberRecord], int]:
    """Parse temp-number.com/temporary-numbers/1/50 HTML into (NumberRecords, country_skipped_count)."""
    if not html or not html.strip():
        return [], 0

    soup = BeautifulSoup(html, "lxml")
    records: list[NumberRecord] = []
    seen_e164: set[str] = set()
    skipped_e164: set[str] = set()

    for href, container in _extract_card_entries(soup):
        match = HREF_NUMBER_RE.search(href)
        if not match:
            continue

        # ALWAYS preserve exact site country_slug in inbox_url (e.g., US-labeled 1226 numbers)
        country_slug = match.group(1).lower()
        digits = match.group(2)
        e164 = normalize_e164(digits)
        if not e164:
            continue

        iso = TEMP_NUMBER_SLUG_TO_ISO.get(country_slug)
        if not iso or iso not in ALLOWED_COUNTRIES:
            skipped_e164.add(e164)
            continue

        if e164 in seen_e164:
            continue

        card_text = " ".join(container.stripped_strings)

        # Parse created_at: prefer ISO <time datetime="...">, fallback to <time> text, then full card text
        created_at: datetime | None = None
        time_tag = container.find("time")
        if time_tag:
            if time_tag.get("datetime"):
                created_at = _parse_iso_time(time_tag.get("datetime"))
            if created_at is None:
                created_at = parse_relative_age(time_tag.get_text(" ", strip=True), now_utc)
        if created_at is None:
            created_at = parse_relative_age(card_text, now_utc)

        # Parse listed SMS count (strictly int 0 for "No messages yet", commas & 'k' supported)
        sms_count = parse_message_count(card_text)

        inbox_url = urljoin("https://temp-number.com", f"/temporary-numbers/{country_slug}/{digits}")
        seen_e164.add(e164)
        records.append(
            NumberRecord(
                provider="temp_number",
                e164=e164,
                country_iso=iso,
                inbox_url=inbox_url,
                created_at=created_at,
                sms_count=sms_count,
            )
        )

    return records, len(skipped_e164)


def parse_temp_number_html(html: str, now_utc: datetime) -> list[NumberRecord]:
    """Parse temp-number.com/temporary-numbers/1/50 HTML into NumberRecords."""
    records, _skipped = parse_temp_number_html_with_stats(html, now_utc)
    return records


class TempNumberAdapter(BaseAdapter):
    name = "temp_number"

    def __init__(self, retry_delay_seconds: float = 1.5) -> None:
        self.retry_delay_seconds = retry_delay_seconds

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        now = now_utc or datetime.now(timezone.utc)
        last_error = "parsed 0 numbers from temp-number.com HTML"

        for attempt in range(2):
            resp = client.get(TEMP_NUMBER_URL)
            if resp.cf_challenged:
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=[],
                    complete_fetch=False,
                    cf_challenged=True,
                    error=f"Cloudflare challenge HTTP {resp.status}",
                    degraded=True,
                )
            if not resp.ok:
                last_error = f"HTTP {resp.status} {resp.error or ''}".strip()
                if attempt == 0 and resp.status in (0, 429, 502, 503, 504):
                    if self.retry_delay_seconds > 0:
                        time.sleep(self.retry_delay_seconds)
                    continue
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=[],
                    complete_fetch=False,
                    cf_challenged=False,
                    error=last_error,
                    degraded=True,
                )

            if not (resp.text or "").strip():
                last_error = "empty HTML response from temp-number.com"
                if attempt == 0 and self.retry_delay_seconds > 0:
                    time.sleep(self.retry_delay_seconds)
                continue

            records, country_skipped = parse_temp_number_html_with_stats(resp.text, now)
            if records:
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=records,
                    complete_fetch=True,
                    cf_challenged=False,
                    error=None,
                    country_skipped=country_skipped,
                )

            last_error = "parsed 0 numbers from temp-number.com HTML"
            if attempt == 0 and self.retry_delay_seconds > 0:
                time.sleep(self.retry_delay_seconds)

        return AdapterFetchResult(
            provider=self.name,
            numbers=[],
            complete_fetch=False,
            cf_challenged=False,
            error=last_error,
            degraded=True,
        )
