"""FreeUSSMS.com 2-step catalog-session JSON adapter (zero Turnstile)."""

from __future__ import annotations

import json
import re
from datetime import datetime

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import normalize_e164
from core.http_client import HttpClient

SESSION_URL = "https://freeussms.com/sms-api/v1/catalog-session"
NUMBERS_URL = "https://freeussms.com/sms-api/v1/numbers"

CATALOG_HEADERS = {
    "Origin": "https://freeussms.com",
    "Referer": "https://freeussms.com/",
}


def parse_freeussms_json(data: dict) -> list[NumberRecord]:
    """Parse /sms-api/v1/numbers JSON payload into US NumberRecords."""
    records: list[NumberRecord] = []
    seen_e164: set[str] = set()
    for item in data.get("numbers") or []:
        e164 = normalize_e164(str(item.get("number", "")))
        if not e164 or e164 in seen_e164:
            continue
        digits = re.sub(r"\D+", "", e164)
        raw_count = item.get("message_count")
        sms_count = int(raw_count) if raw_count is not None else None
        seen_e164.add(e164)
        records.append(
            NumberRecord(
                provider="freeussms",
                e164=e164,
                country_iso="US",
                inbox_url=f"https://freeussms.com/numbers/{digits}/",
                # Intentionally leave created_at=None (last_received_at is NOT SIM creation time)
                created_at=None,
                sms_count=sms_count,
            )
        )
    return records


class FreeUSSMSAdapter(BaseAdapter):
    name = "freeussms"
    requires_cookies = True

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        # Step 1: Mint catalog session cookie (Origin + Referer mandatory)
        sess_resp = client.post(SESSION_URL, headers=CATALOG_HEADERS)
        if sess_resp.cf_challenged:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=True,
                error=f"catalog-session Cloudflare challenge HTTP {sess_resp.status}",
            )
        if not sess_resp.ok:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"catalog-session HTTP {sess_resp.status} {sess_resp.error or ''}".strip(),
            )

        # Step 2: Fetch 12.4 KB JSON list of all live physical US SIMs
        num_resp = client.get(NUMBERS_URL, headers={"Referer": "https://freeussms.com/"})
        # Belt-and-suspenders: if a reused session cookie ever expires (HTTP 401), re-mint once
        if num_resp.status == 401 and not num_resp.cf_challenged:
            remint = client.post(SESSION_URL, headers=CATALOG_HEADERS)
            if remint.cf_challenged:
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=[],
                    complete_fetch=False,
                    cf_challenged=True,
                    error=f"catalog-session re-mint Cloudflare challenge HTTP {remint.status}",
                )
            if remint.ok:
                num_resp = client.get(NUMBERS_URL, headers={"Referer": "https://freeussms.com/"})
        if num_resp.cf_challenged:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=True,
                error=f"numbers Cloudflare challenge HTTP {num_resp.status}",
            )
        if not num_resp.ok:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"numbers HTTP {num_resp.status} {num_resp.error or ''}".strip(),
            )

        try:
            data = num_resp.json()
        except (ValueError, json.JSONDecodeError) as exc:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"numbers invalid JSON ({exc})",
            )

        # Health guard: never wipe state if backend reports unhealthy or empty catalog
        if data.get("healthy") is not True or not data.get("numbers"):
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"unhealthy or empty catalog (healthy={data.get('healthy')}, count={len(data.get('numbers') or [])})",
            )

        records = parse_freeussms_json(data)
        if not records:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error="parsed 0 valid US numbers",
            )

        return AdapterFetchResult(
            provider=self.name,
            numbers=records,
            complete_fetch=True,
            cf_challenged=False,
            error=None,
        )
