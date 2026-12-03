"""Anosim.net 13-24 KB by-isoAlpha2 fragment adapter + selective inbox freshness verifier."""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from bs4 import BeautifulSoup

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import ALLOWED_COUNTRIES, normalize_e164
from core.http_client import HttpClient, HttpResponse

ANOSIM_FRAGMENT_URL = "https://anosim.net/online-sms/by-isoAlpha2"
ANOSIM_INBOX_TZ = ZoneInfo("Europe/Berlin")
MAX_INBOX_VERIFICATIONS_PER_SWEEP = 10
ANOSIM_MAX_AGE_WITH_SKEW_HOURS = 8.0
ANOSIM_DEFAULT_MAX_WORKERS = 2
ANOSIM_DEFAULT_STAGGER_SECONDS = 0.30
ANOSIM_DEFAULT_RETRY_BACKOFF_SECONDS = 1.2

# Non-hyphenated canonical slugs required by anosim.net
# Ordered Tier-1/2 highest-value markets first; strictly includes only countries
# empirically verified to host active non-archived SIMs (MT omitted: 0 active)
ANOSIM_SLUGS: dict[str, str] = {
    "US": "unitedstates",
    "GB": "unitedkingdom",
    "CA": "canada",
    "AU": "australia",
    "IE": "ireland",
    "DE": "germany",
    "CH": "switzerland",
    "IT": "italy",
    "SE": "sweden",
    "FI": "finland",
    "ES": "spain",
    "AT": "austria",
    "BE": "belgium",
    "PT": "portugal",
    "CZ": "czechrepublic",
    "PL": "poland",
    "LT": "lithuania",
    "SI": "slovenia",
    "UA": "ukraine",
    "RO": "romania",
    "LV": "latvia",
    "BR": "brazil",
    "NL": "netherlands",
    "HK": "hongkong",
}

ANOSIM_TS_RE = re.compile(r"\b(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s*(?:AM|PM))\b", re.I)


def build_anosim_inbox_url(country_iso: str, e164: str) -> str:
    """Always reconstruct canonical URL (fragment href has empty '//' country segment)."""
    slug = ANOSIM_SLUGS[country_iso.upper()]
    digits = re.sub(r"\D+", "", e164)
    return f"https://anosim.net/online-sms/{slug}/{digits}"


def parse_anosim_fragment(html: str, country_iso: str) -> list[NumberRecord]:
    """Parse active (non-archived) numbers from /online-sms/by-isoAlpha2 fragment."""
    iso = country_iso.upper()
    if iso not in ANOSIM_SLUGS or iso not in ALLOWED_COUNTRIES:
        return []

    soup = BeautifulSoup(html, "lxml")
    records: list[NumberRecord] = []
    seen_e164: set[str] = set()

    for anchor in soup.select("a.js-free-number, a[data-number]"):
        classes = " ".join(anchor.get("class") or []).lower()
        text_low = anchor.get_text(" ", strip=True).lower()
        # Skip archived lines (marked with Material 'archive' icon or archive class)
        if "archive" in classes or re.search(r"\barchive\b", text_low):
            continue

        raw_num = anchor.get("data-number") or anchor.get_text(" ", strip=True)
        e164 = normalize_e164(raw_num)
        if not e164 or e164 in seen_e164:
            continue

        seen_e164.add(e164)
        records.append(
            NumberRecord(
                provider="anosim",
                e164=e164,
                country_iso=iso,
                inbox_url=build_anosim_inbox_url(iso, e164),
            )
        )

    return records


def parse_anosim_inbox_freshness(html: str) -> tuple[int, datetime | None, bool]:
    """Extract (visible_sms_count, oldest_sms_utc, capped_at_50) from an Anosim inbox page."""
    soup = BeautifulSoup(html, "lxml")
    # Strip page chrome so static header/footer/script timestamps never pollute 0-SMS virgin inboxes
    for chrome in soup.select("header, nav, footer, script, style"):
        chrome.decompose()

    # Live Anosim SMS rows render timestamps in <small class="text-body-tertiary">;
    # fall back to full stripped_strings for minimal HTML fixtures or layout shifts.
    ts_nodes = soup.select("small.text-body-tertiary")
    raw_timestamps = [
        m.group(1)
        for node in ts_nodes
        if (m := ANOSIM_TS_RE.search(node.get_text(" ", strip=True)))
    ]
    if not raw_timestamps:
        raw_timestamps = [
            m.group(1)
            for text in soup.stripped_strings
            if (m := ANOSIM_TS_RE.search(text))
        ]
    count = len(raw_timestamps)
    if count == 0:
        return 0, None, False

    parsed_utc: list[datetime] = []
    for ts in raw_timestamps:
        cleaned = re.sub(r"\s+", " ", ts.strip().upper())
        try:
            naive = datetime.strptime(cleaned, "%m/%d/%Y %I:%M %p")
            aware = naive.replace(tzinfo=ANOSIM_INBOX_TZ).astimezone(timezone.utc)
            parsed_utc.append(aware)
        except ValueError:
            continue

    oldest_utc = min(parsed_utc) if parsed_utc else None
    capped_at_50 = count == 50
    return count, oldest_utc, capped_at_50


class AnosimAdapter(BaseAdapter):
    name = "anosim"

    def __init__(
        self,
        max_workers: int = ANOSIM_DEFAULT_MAX_WORKERS,
        stagger_seconds: float = ANOSIM_DEFAULT_STAGGER_SECONDS,
        retry_backoff_seconds: float = ANOSIM_DEFAULT_RETRY_BACKOFF_SECONDS,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self.stagger_seconds = max(0.0, float(stagger_seconds))
        self.retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))

    def _get_with_retry(
        self,
        client: HttpClient,
        url: str,
        params: dict | None = None,
    ) -> HttpResponse:
        resp = client.get(url, params=params)
        if not resp.ok and not resp.cf_challenged and resp.status in (0, 429, 503):
            if self.retry_backoff_seconds > 0:
                time.sleep(self.retry_backoff_seconds)
            resp = client.get(url, params=params)
        return resp

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
        target_isos: list[str] | tuple[str, ...] | None = None,
    ) -> AdapterFetchResult:
        seen = known_seen or set()
        if target_isos is not None:
            isos: list[str] = []
            for raw_iso in target_isos:
                iso_u = str(raw_iso).strip().upper()
                if iso_u in ANOSIM_SLUGS and iso_u not in isos:
                    isos.append(iso_u)
            is_subset = set(isos) != set(ANOSIM_SLUGS.keys())
        else:
            isos = list(ANOSIM_SLUGS.keys())
            is_subset = False

        records_by_e164: dict[str, NumberRecord] = {}
        # Subset Express fetches MUST always mark complete_fetch=False so 60d pruning
        # and health.json activeCount (24-country total) are never distorted.
        complete = not is_subset
        cf_challenged = False
        errors: list[str] = []
        ok_count = 0

        # Light shared pacing gate to prevent IIS/Plesk ASP.NET HTTP 503 burst throttling
        pace_lock = threading.Lock()
        next_slot = [0.0]

        def _wait_stagger() -> None:
            if self.stagger_seconds <= 0:
                return
            with pace_lock:
                now_m = time.monotonic()
                wait = next_slot[0] - now_m
                scheduled = max(now_m, next_slot[0])
                next_slot[0] = scheduled + self.stagger_seconds
            if wait > 0:
                time.sleep(wait)

        def _fetch_one(iso: str) -> tuple[str, HttpResponse]:
            _wait_stagger()
            return iso, self._get_with_retry(client, ANOSIM_FRAGMENT_URL, params={"isoAlpha2": iso})

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(_fetch_one, iso): iso for iso in isos}
            for fut in as_completed(futures):
                iso, resp = fut.result()
                if resp.cf_challenged:
                    cf_challenged = True
                if not resp.ok:
                    complete = False
                    errors.append(f"{iso}:HTTP {resp.status}")
                    continue
                ok_count += 1
                for rec in parse_anosim_fragment(resp.text, iso):
                    if rec.e164 not in records_by_e164:
                        records_by_e164[rec.e164] = rec

        if ok_count == 0:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=cf_challenged,
                error="; ".join(errors) or "all anosim fragments failed",
            )

        records = list(records_by_e164.values())

        # Selective inbox verification ONLY for unseen active numbers when mode != "seed"
        if mode != "seed":
            unseen = [r for r in records if r.e164 not in seen]
            failed_unseen: set[str] = set()
            for idx, rec in enumerate(unseen):
                if idx >= MAX_INBOX_VERIFICATIONS_PER_SWEEP:
                    rec.unverified = True
                    continue
                _wait_stagger()
                ib_resp = self._get_with_retry(client, rec.inbox_url)
                if ib_resp.ok:
                    count, oldest_utc, capped_50 = parse_anosim_inbox_freshness(ib_resp.text)
                    rec.sms_count = count
                    rec.capped_at_50 = capped_50
                    if oldest_utc is not None:
                        rec.created_at = oldest_utc
                        rec.max_age_override_hours = ANOSIM_MAX_AGE_WITH_SKEW_HOURS
                else:
                    # Omit failed-inbox unseen number this pass so next sweep re-verifies it
                    failed_unseen.add(rec.e164)
                    complete = False
            if failed_unseen:
                records = [r for r in records if r.e164 not in failed_unseen]

        return AdapterFetchResult(
            provider=self.name,
            numbers=records,
            complete_fetch=complete,
            cf_challenged=cf_challenged,
            error=None,
        )
