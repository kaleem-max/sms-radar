"""Proxied.com dual-pool (service-1 + service-2) uncached JSON API adapter."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import ALLOWED_COUNTRIES, MAX_ALERT_AGE_HOURS, normalize_e164
from core.http_client import HttpClient

PAPI_BASE = "https://papi.proxied.com/public"
POOLS = ("service-2", "service-1")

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

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        now = now_utc or datetime.now(timezone.utc)
        seen = known_seen or set()

        all_records: dict[str, NumberRecord] = {}
        complete = True
        cf_challenged = False
        errors: list[str] = []
        any_pool_ok = False
        country_skipped = 0

        for pool in POOLS:
            cl_url = f"{PAPI_BASE}/{pool}/get-free-sms-country-list"
            cl_resp = client.get(cl_url)
            if cl_resp.cf_challenged:
                cf_challenged = True
            if not cl_resp.ok:
                complete = False
                errors.append(f"{pool}:country_list HTTP {cl_resp.status} {cl_resp.error or ''}".strip())
                continue

            try:
                cl_data: dict[str, Any] = cl_resp.json()
            except (ValueError, json.JSONDecodeError) as exc:
                complete = False
                errors.append(f"{pool}:country_list invalid JSON ({exc})")
                continue

            any_pool_ok = True
            items = cl_data.get("items") or []
            active_counts = cl_data.get("activeNumberCounts") or {}

            target_isos: list[str] = []
            for raw_iso in items:
                iso_u = str(raw_iso).upper()
                cnt = int(active_counts.get(iso_u, 0))
                if cnt <= 0:
                    continue
                if iso_u in ALLOWED_COUNTRIES:
                    target_isos.append(iso_u)
                else:
                    country_skipped += cnt

            for iso in target_isos:
                nl_url = f"{PAPI_BASE}/{pool}/get-free-sms-number-list"
                nl_resp = client.get(nl_url, params={"countryIso": iso, "limit": 50})
                if nl_resp.cf_challenged:
                    cf_challenged = True
                if not nl_resp.ok:
                    complete = False
                    errors.append(f"{pool}:{iso} HTTP {nl_resp.status}")
                    continue

                try:
                    nl_data: dict[str, Any] = nl_resp.json()
                except (ValueError, json.JSONDecodeError) as exc:
                    complete = False
                    errors.append(f"{pool}:{iso} invalid JSON ({exc})")
                    continue

                for item in nl_data.get("items") or []:
                    if str(item.get("status", "")).lower() != "active":
                        continue
                    e164 = normalize_e164(str(item.get("phoneNumber", "")))
                    if not e164:
                        continue
                    c_iso = str(item.get("countryIso") or iso).upper()
                    if c_iso not in ALLOWED_COUNTRIES:
                        continue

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

                    rec = NumberRecord(
                        provider=self.name,
                        e164=e164,
                        country_iso=c_iso,
                        inbox_url=inbox_url,
                        created_at=created_at,
                        sms_count=sms_count,
                        pool=pool,
                    )
                    # Keep earliest discovered / preserve service-2 if duplicate across pools
                    if e164 not in all_records:
                        all_records[e164] = rec

        if not any_pool_ok:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=cf_challenged,
                error="; ".join(errors) or "all proxied pools failed",
            )

        return AdapterFetchResult(
            provider=self.name,
            numbers=list(all_records.values()),
            complete_fetch=complete,
            cf_challenged=cf_challenged,
            error=None,
            country_skipped=country_skipped,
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
