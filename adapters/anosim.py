"""Anosim.net 13-24 KB by-isoAlpha2 fragment adapter + selective inbox freshness verifier.

Phase 2 hardening:
- Drops 0-SIM country PT (24 -> 23 countries) to stay cleanly under IIS's ~25 req/IP cap.
- Global thread-safe pacing lock shared across ThreadPoolExecutor(max_workers=2) enforcing
  0.45s +- 0.05s spacing between ANY two outbound request starts globally.
- No immediate in-loop 503 retries (which amplify IIS load); instead collects failed 503/429
  countries and runs 1 bounded sequential cool-off retry pass (3.0s cool-off, max 5 retries,
  0.6s spacing) if deadline permits.
- Loud partial-failure observability: sets degraded=True, complete_fetch=False, and reports
  exact failed_countries + retry_recoveries.
"""

from __future__ import annotations

import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable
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
ANOSIM_DEFAULT_STAGGER_SECONDS = 0.45
ANOSIM_DEFAULT_STAGGER_JITTER = 0.05
ANOSIM_DEFAULT_COOLOFF_SECONDS = 3.0
ANOSIM_DEFAULT_RETRY_SPACING_SECONDS = 0.60
ANOSIM_MAX_503_RETRIES = 5

# Non-hyphenated canonical slugs required by anosim.net.
# Ordered Tier-1/2 highest-value markets first; strictly includes ONLY the 23 countries
# empirically verified to host active non-archived SIMs (MT & PT omitted: 0 active SIMs).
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
        stagger_jitter: float = ANOSIM_DEFAULT_STAGGER_JITTER,
        cooloff_seconds: float = ANOSIM_DEFAULT_COOLOFF_SECONDS,
        retry_spacing_seconds: float = ANOSIM_DEFAULT_RETRY_SPACING_SECONDS,
        max_503_retries: int = ANOSIM_MAX_503_RETRIES,
        retry_backoff_seconds: float | None = None,  # backward-compatible alias for cooloff_seconds
        sleep_fn: Callable[[float], None] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self.stagger_seconds = max(0.0, float(stagger_seconds))
        self.stagger_jitter = max(0.0, float(stagger_jitter)) if self.stagger_seconds > 0 else 0.0
        self.cooloff_seconds = (
            max(0.0, float(retry_backoff_seconds))
            if retry_backoff_seconds is not None
            else max(0.0, float(cooloff_seconds))
        )
        self.retry_spacing_seconds = max(0.0, float(retry_spacing_seconds))
        self.max_503_retries = max(0, int(max_503_retries))
        self._sleep = sleep_fn or time.sleep
        self._mono = monotonic_fn or time.monotonic

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
        target_isos: list[str] | tuple[str, ...] | None = None,
        deadline_mono: float | None = None,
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
        cf_challenged = False
        failed_countries: dict[str, str] = {}
        retry_candidates: list[str] = []
        retry_recoveries = 0
        ok_count = 0

        # Global thread-safe pacing lock: strictly serializes outbound request start slots
        # at stagger_seconds +- stagger_jitter across all concurrent workers while allowing RTT overlap.
        pace_lock = threading.Lock()
        next_slot: list[float | None] = [None]

        def _wait_global_pace() -> None:
            if self.stagger_seconds <= 0.0:
                return
            jitter = random.uniform(-self.stagger_jitter, self.stagger_jitter) if self.stagger_jitter > 0.0 else 0.0
            gap = max(0.0, self.stagger_seconds + jitter)
            with pace_lock:
                now_m = self._mono()
                slot = next_slot[0]
                if slot is None:
                    next_slot[0] = now_m + gap
                    return
                wait = slot - now_m
                if wait > 0.0:
                    next_slot[0] = slot + gap
                else:
                    next_slot[0] = now_m + gap
                    return
            if wait > 0.0:
                self._sleep(wait)

        def _fetch_one(iso: str) -> tuple[str, HttpResponse]:
            _wait_global_pace()
            return iso, client.get(ANOSIM_FRAGMENT_URL, params={"isoAlpha2": iso})

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(_fetch_one, iso): iso for iso in isos}
            for fut in as_completed(futures):
                iso, resp = fut.result()
                if resp.cf_challenged:
                    cf_challenged = True
                if resp.ok:
                    ok_count += 1
                    for rec in parse_anosim_fragment(resp.text, iso):
                        if rec.e164 not in records_by_e164:
                            records_by_e164[rec.e164] = rec
                else:
                    err_label = f"HTTP {resp.status}" if resp.status > 0 else (resp.error or "network_error")
                    failed_countries[iso] = err_label
                    if not resp.cf_challenged and resp.status in (0, 429, 503):
                        retry_candidates.append(iso)

        # Bounded sequential cool-off retry pass for transient 503/429 (max 5 retries, 0.6s spacing)
        if retry_candidates and self.max_503_retries > 0:
            # Preserve tier priority order from ANOSIM_SLUGS
            iso_rank = {code: idx for idx, code in enumerate(isos)}
            retry_candidates.sort(key=lambda c: iso_rank.get(c, 999))
            bounded = retry_candidates[: self.max_503_retries]

            has_budget = (
                deadline_mono is None
                or (self._mono() + self.cooloff_seconds + 5.0) < deadline_mono
            )
            if has_budget:
                if self.cooloff_seconds > 0.0:
                    self._sleep(self.cooloff_seconds)
                for idx, iso in enumerate(bounded):
                    if deadline_mono is not None and (self._mono() + 3.0) >= deadline_mono:
                        break
                    if idx > 0 and self.retry_spacing_seconds > 0.0:
                        self._sleep(self.retry_spacing_seconds)
                    resp = client.get(ANOSIM_FRAGMENT_URL, params={"isoAlpha2": iso})
                    if resp.cf_challenged:
                        cf_challenged = True
                    if resp.ok:
                        ok_count += 1
                        retry_recoveries += 1
                        failed_countries.pop(iso, None)
                        for rec in parse_anosim_fragment(resp.text, iso):
                            if rec.e164 not in records_by_e164:
                                records_by_e164[rec.e164] = rec
                    else:
                        failed_countries[iso] = (
                            f"HTTP {resp.status}" if resp.status > 0 else (resp.error or "network_error")
                        )

        if ok_count == 0:
            err_str = "; ".join(f"{k}:{v}" for k, v in failed_countries.items()) or "all anosim fragments failed"
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=cf_challenged,
                error=err_str,
                degraded=True,
                failed_countries=failed_countries,
                retry_recoveries=retry_recoveries,
            )

        # Subset Express fetches MUST always mark complete_fetch=False so 60d pruning
        # and health.json activeCount (23-country total) are never distorted.
        complete = (not is_subset) and (len(failed_countries) == 0)
        records = list(records_by_e164.values())

        # Selective inbox verification ONLY for unseen active numbers when mode != "seed"
        if mode != "seed":
            unseen = [r for r in records if r.e164 not in seen]
            failed_unseen: set[str] = set()
            for idx, rec in enumerate(unseen):
                if idx >= MAX_INBOX_VERIFICATIONS_PER_SWEEP:
                    rec.unverified = True
                    continue
                _wait_global_pace()
                ib_resp = client.get(rec.inbox_url)
                if not ib_resp.ok and not ib_resp.cf_challenged and ib_resp.status in (0, 429, 503):
                    if self.retry_spacing_seconds > 0.0:
                        self._sleep(self.retry_spacing_seconds)
                    ib_resp = client.get(rec.inbox_url)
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

        degraded = bool(failed_countries) or (not is_subset and not complete)
        return AdapterFetchResult(
            provider=self.name,
            numbers=records,
            complete_fetch=complete,
            cf_challenged=cf_challenged,
            error=None,
            degraded=degraded,
            failed_countries=failed_countries,
            retry_recoveries=retry_recoveries,
        )
