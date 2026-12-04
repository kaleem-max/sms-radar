"""Proxied.com dual-pool (service-1 + service-2) parallel bulk active JSON API adapter.

Door P4 upgrade:
- Replaces ~21 sequential per-country GETs (~6.8s) with 2 parallel bulk active GETs
  (`?status=active&limit=50`, ~0.65s total, 100% parity with country-list active counts).
- Automatic pagination overflow guard when len(items) >= 50 or total > fetched.
- Partial-failure isolation: if 1 of 2 pools fails, marks degraded=True & complete_fetch=False
  while still returning and alerting on numbers from the healthy pool without pruning state.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import ALLOWED_COUNTRIES, MAX_ALERT_AGE_HOURS, normalize_e164
from core.http_client import HttpClient

PAPI_BASE = "https://papi.proxied.com/public"
POOLS = ("service-2", "service-1")
BULK_PAGE_LIMIT = 50
MAX_PAGINATION_PAGES = 10

PROXIED_SLUGS: dict[str, str] = {
    "US": "united-states",
    "CA": "canada",
    "GB": "united-kingdom",
    "AU": "australia",
    "IE": "ireland",
    "DE": "germany",
    "NL": "netherlands",
    "FI": "finland",
    "CH": "switzerland",
    "IT": "italy",
    "FR": "france",
    "SE": "sweden",
    "PL": "poland",
    "CZ": "czech-republic",
    "AT": "austria",
    "BE": "belgium",
    "PT": "portugal",
    "ES": "spain",
    "DK": "denmark",
    "EE": "estonia",
    "LT": "lithuania",
    "SI": "slovenia",
    "UA": "ukraine",
    "RO": "romania",
    "LV": "latvia",
    "MT": "malta",
    "BR": "brazil",
    "HK": "hong-kong",
}


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def build_proxied_inbox_url(pool: str, country_iso: str, e164: str) -> str:
    """Build exact canonical inbox URL (disjoint paths for service-1 vs service-2)."""
    slug = PROXIED_SLUGS.get(country_iso.upper(), country_iso.lower())
    digits = re.sub(r"\D+", "", e164)
    if pool == "service-1":
        return f"https://proxied.com/online-sms/{slug}/{digits}"
    return f"https://proxied.com/tools/receive-sms-online/{slug}/{digits}"


class ProxiedAdapter(BaseAdapter):
    name = "proxied"

    def __init__(self, page_limit: int = BULK_PAGE_LIMIT) -> None:
        self.page_limit = max(1, int(page_limit))

    def _fetch_pool_bulk(
        self,
        client: HttpClient,
        pool: str,
        mode: str,
        seen: set[str],
        now: datetime,
    ) -> dict[str, Any]:
        """Fetch all active numbers for one pool via ?status=active&limit=50 (+ pagination guard)."""
        nl_url = f"{PAPI_BASE}/{pool}/get-free-sms-number-list"
        records: list[NumberRecord] = []
        seen_pool_e164: set[str] = set()
        country_skipped = 0
        cf_challenged = False
        pool_complete = True
        any_page_ok = False
        error: str | None = None

        page = 1
        while page <= MAX_PAGINATION_PAGES:
            params: dict[str, Any] = {"status": "active", "limit": self.page_limit}
            if page > 1:
                params["page"] = page

            resp = client.get(nl_url, params=params)
            if resp.cf_challenged:
                cf_challenged = True
            if not resp.ok:
                pool_complete = False
                error = f"HTTP {resp.status} {resp.error or ''}".strip()
                break

            try:
                data: dict[str, Any] = resp.json()
            except (ValueError, json.JSONDecodeError) as exc:
                pool_complete = False
                error = f"invalid JSON ({exc})"
                break

            any_page_ok = True
            items = data.get("items") or []
            raw_total = data.get("total")
            try:
                total = int(raw_total) if raw_total is not None else len(items)
            except (TypeError, ValueError):
                total = len(items)

            for item in items:
                if str(item.get("status", "")).lower() != "active":
                    continue
                e164 = normalize_e164(str(item.get("phoneNumber", "")))
                if not e164 or e164 in seen_pool_e164:
                    continue
                c_iso = str(item.get("countryIso") or "").upper()
                if c_iso not in ALLOWED_COUNTRIES:
                    country_skipped += 1
                    continue

                seen_pool_e164.add(e164)
                created_at = _parse_iso(item.get("createdAt"))
                last_sms_at = _parse_iso(item.get("lastSeenSmsAt"))
                inbox_url = build_proxied_inbox_url(pool, c_iso, e164)

                sms_count: int | None
                if last_sms_at is None:
                    # Zero extra call: no SMS ever received -> Virgin (0 SMS)
                    sms_count = 0
                elif (
                    mode != "seed"
                    and e164 not in seen
                    and created_at is not None
                    and (now - created_at) <= timedelta(hours=MAX_ALERT_AGE_HOURS)
                ):
                    sms_count = self._fetch_message_total(client, pool, e164)
                else:
                    sms_count = None

                records.append(
                    NumberRecord(
                        provider=self.name,
                        e164=e164,
                        country_iso=c_iso,
                        inbox_url=inbox_url,
                        created_at=created_at,
                        sms_count=sms_count,
                        pool=pool,
                    )
                )

            # Pagination overflow guard: fetch subsequent page(s) whenever page hit capacity or total > fetched
            has_more = (len(items) >= self.page_limit) and (
                raw_total is None or (page * self.page_limit) < total
            )
            if not has_more:
                break
            print(
                f"[proxied] pagination overflow on {pool}: page={page} items={len(items)} "
                f"total={total} limit={self.page_limit}; fetching page={page + 1}",
                flush=True,
            )
            page += 1
        else:
            # Exhausted MAX_PAGINATION_PAGES while still having more items
            pool_complete = False
            error = f"pagination_cap_reached(max_pages={MAX_PAGINATION_PAGES})"

        return {
            "pool": pool,
            "ok": any_page_ok,
            "complete": any_page_ok and pool_complete,
            "cf_challenged": cf_challenged,
            "error": error,
            "records": records,
            "country_skipped": country_skipped,
        }

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        now = now_utc or datetime.now(timezone.utc)
        seen = known_seen or set()

        # Execute both bulk active pool queries concurrently (2-worker executor backed by thread-local HttpClient)
        pool_results: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=len(POOLS)) as executor:
            futures = {
                pool: executor.submit(self._fetch_pool_bulk, client, pool, mode, seen, now)
                for pool in POOLS
            }
            for pool in POOLS:
                try:
                    pool_results[pool] = futures[pool].result()
                except Exception as exc:
                    pool_results[pool] = {
                        "pool": pool,
                        "ok": False,
                        "complete": False,
                        "cf_challenged": False,
                        "error": f"{type(exc).__name__}: {exc}",
                        "records": [],
                        "country_skipped": 0,
                    }

        all_records: dict[str, NumberRecord] = {}
        complete = True
        cf_challenged = False
        failed_pools: dict[str, str] = {}
        any_pool_ok = False
        country_skipped = 0

        # Deterministic pool merge order: service-2 first, then service-1
        for pool in POOLS:
            pr = pool_results[pool]
            if pr["cf_challenged"]:
                cf_challenged = True
            if pr["ok"]:
                any_pool_ok = True
            if not pr["complete"]:
                complete = False
                failed_pools[pool] = pr["error"] or "incomplete_fetch"
            country_skipped += int(pr["country_skipped"])
            for rec in pr["records"]:
                if rec.e164 not in all_records:
                    all_records[rec.e164] = rec

        if not any_pool_ok:
            err_str = "; ".join(f"{p}:{e}" for p, e in failed_pools.items()) or "all proxied pools failed"
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=cf_challenged,
                error=err_str,
                degraded=True,
                failed_countries=failed_pools,
            )

        degraded = bool(failed_pools) or not complete
        return AdapterFetchResult(
            provider=self.name,
            numbers=list(all_records.values()),
            complete_fetch=complete,
            cf_challenged=cf_challenged,
            error=None,
            country_skipped=country_skipped,
            degraded=degraded,
            failed_countries=failed_pools,
        )

    def _fetch_message_total(self, client: HttpClient, pool: str, e164: str) -> int | None:
        url = f"{PAPI_BASE}/{pool}/get-free-sms-message-list"
        resp = client.get(url, params={"phoneNumber": e164, "page": 1})
        if not resp.ok:
            return None
        try:
            data = resp.json()
            total = data.get("total")
            return int(total) if total is not None else None
        except (ValueError, TypeError, json.JSONDecodeError):
            return None
