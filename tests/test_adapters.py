"""Offline unit tests for all 4 sms-radar provider adapters."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adapters.anosim import (
    ANOSIM_SLUGS,
    AnosimAdapter,
    build_anosim_inbox_url,
    parse_anosim_fragment,
    parse_anosim_inbox_freshness,
)
from adapters.freeussms import FreeUSSMSAdapter
from adapters.proxied import ProxiedAdapter, build_proxied_inbox_url
from adapters.temp_number import TempNumberAdapter, parse_temp_number_html
from core.config import classify_health
from core.http_client import HttpResponse

FIXTURES_DIR = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)


class FakeHttpClient:
    """Deterministic offline HttpClient stub keyed by (method, url, params)."""

    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str, dict[str, Any] | None, dict[str, str] | None]] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> HttpResponse:
        self.calls.append(("GET", url, params, headers))
        return self.handler("GET", url, params, headers)

    def post(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        self.calls.append(("POST", url, None, headers))
        return self.handler("POST", url, None, headers)

    def close(self) -> None:
        pass


class TestProxiedAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = json.loads((FIXTURES_DIR / "api_fixtures.json").read_text(encoding="utf-8"))

    def test_dual_pool_urls_and_sms_counts(self) -> None:
        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if url.endswith("/service-2/get-free-sms-country-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_service2_countries"]))
            if url.endswith("/service-1/get-free-sms-country-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_service1_countries"]))
            if url.endswith("/service-2/get-free-sms-number-list"):
                iso = (params or {}).get("countryIso")
                key = "proxied_service2_ch" if iso == "CH" else "proxied_service2_us"
                return HttpResponse(200, json.dumps(self.fixtures[key]))
            if url.endswith("/service-1/get-free-sms-number-list"):
                iso = (params or {}).get("countryIso")
                key = "proxied_service1_us" if iso == "US" else "proxied_service1_cz"
                return HttpResponse(200, json.dumps(self.fixtures[key]))
            if url.endswith("/service-2/get-free-sms-message-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_messages_ch"]))
            return HttpResponse(404, "{}")

        client = FakeHttpClient(handler)
        res = ProxiedAdapter().fetch(client, mode="sweep", known_seen=set(), now_utc=NOW)

        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        by_e164 = {r.e164: r for r in res.numbers}
        # 4 active Tier-1 numbers (archived CH and excluded IL/UA omitted)
        self.assertEqual(set(by_e164.keys()), {"+41784637373", "+19157106745", "+15753316476", "+420606310995"})

        # Verify disjoint inbox URL paths for service-1 vs service-2
        self.assertEqual(
            by_e164["+19157106745"].inbox_url,
            "https://proxied.com/tools/receive-sms-online/united-states/19157106745",
        )
        self.assertEqual(
            by_e164["+15753316476"].inbox_url,
            "https://proxied.com/online-sms/united-states/15753316476",
        )
        self.assertEqual(
            by_e164["+420606310995"].inbox_url,
            "https://proxied.com/online-sms/czech-republic/420606310995",
        )

        # No lastSeenSmsAt -> 0 SMS without extra API call; CH with lastSeenSmsAt -> fetched total=6
        self.assertEqual(by_e164["+19157106745"].sms_count, 0)
        self.assertEqual(by_e164["+41784637373"].sms_count, 6)

    def test_partial_pool_failure_sets_complete_fetch_false(self) -> None:
        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if url.endswith("/service-2/get-free-sms-country-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_service2_countries"]))
            if url.endswith("/service-2/get-free-sms-number-list"):
                iso = (params or {}).get("countryIso")
                key = "proxied_service2_ch" if iso == "CH" else "proxied_service2_us"
                return HttpResponse(200, json.dumps(self.fixtures[key]))
            if url.endswith("/service-1/get-free-sms-country-list"):
                return HttpResponse(503, "Service Unavailable")
            return HttpResponse(200, json.dumps(self.fixtures["proxied_messages_ch"]))

        res = ProxiedAdapter().fetch(FakeHttpClient(handler), mode="seed", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertFalse(res.complete_fetch)
        self.assertEqual(len(res.numbers), 2)

    def test_build_proxied_inbox_url(self) -> None:
        self.assertEqual(
            build_proxied_inbox_url("service-1", "DE", "+4917616171065"),
            "https://proxied.com/online-sms/germany/4917616171065",
        )
        self.assertEqual(
            build_proxied_inbox_url("service-2", "CH", "+41784637373"),
            "https://proxied.com/tools/receive-sms-online/switzerland/41784637373",
        )


class TestTempNumberAdapter(unittest.TestCase):
    def test_slug_preservation_iso_and_relative_age_and_zero_sms(self) -> None:
        html = (FIXTURES_DIR / "temp_number_list.html").read_text(encoding="utf-8")
        records = parse_temp_number_html(html, now_utc=NOW)

        by_e164 = {r.e164: r for r in records}
        # India excluded; NL, US (1226), GB included
        self.assertEqual(set(by_e164.keys()), {"+3197058028397", "+12266416477", "+447460649731"})

        # US-labeled 1226 number MUST preserve /united-states/ slug and parse ISO <time>
        us = by_e164["+12266416477"]
        self.assertEqual(us.country_iso, "US")
        self.assertEqual(us.inbox_url, "https://temp-number.com/temporary-numbers/united-states/12266416477")
        self.assertEqual(us.sms_count, 48)
        self.assertEqual(us.created_at, datetime(2026, 12, 2, 14, 40, 0, tzinfo=timezone.utc))

        # NL card: "No messages yet" -> 0 SMS, "39 minutes ago" -> 14:21 UTC
        nl = by_e164["+3197058028397"]
        self.assertEqual(nl.sms_count, 0)
        self.assertEqual(nl.created_at, datetime(2026, 12, 2, 14, 21, 0, tzinfo=timezone.utc))

        # UK card: "just now" -> NOW, 18 messages
        gb = by_e164["+447460649731"]
        self.assertEqual(gb.sms_count, 18)
        self.assertEqual(gb.created_at, NOW)

    def test_adapter_cf_challenge_flagged(self) -> None:
        client = FakeHttpClient(
            lambda m, u, p, h: HttpResponse(403, "<title>Just a moment...</title>", cf_challenged=True)
        )
        res = TempNumberAdapter().fetch(client, now_utc=NOW)
        self.assertFalse(res.ok)
        self.assertTrue(res.cf_challenged)
        self.assertFalse(res.complete_fetch)


class TestAnosimAdapter(unittest.TestCase):
    def test_fragment_filtering_and_non_hyphenated_slugs(self) -> None:
        frag = (FIXTURES_DIR / "anosim_fragment_us.html").read_text(encoding="utf-8")
        recs = parse_anosim_fragment(frag, "US")
        # Archived +12832376180 must be skipped; active +12085710985 kept with fixed URL
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].e164, "+12085710985")
        self.assertEqual(recs[0].inbox_url, "https://anosim.net/online-sms/unitedstates/12085710985")

        self.assertEqual(
            build_anosim_inbox_url("GB", "+447366602754"),
            "https://anosim.net/online-sms/unitedkingdom/447366602754",
        )
        self.assertEqual(
            build_anosim_inbox_url("CZ", "+420728591576"),
            "https://anosim.net/online-sms/czechrepublic/420728591576",
        )

    def test_europe_berlin_timestamp_and_50_row_cap(self) -> None:
        fresh_html = (FIXTURES_DIR / "anosim_inbox_fresh.html").read_text(encoding="utf-8")
        count, oldest_utc, capped = parse_anosim_inbox_freshness(fresh_html)
        self.assertEqual(count, 3)
        self.assertFalse(capped)
        # 12/2/2026 1:15 PM Europe/Berlin (CET = UTC+1) -> 12:15 UTC
        self.assertEqual(oldest_utc, datetime(2026, 12, 2, 12, 15, 0, tzinfo=timezone.utc))

        # Build a 50-row UK inbox fixture to verify capped_at_50 -> "🟠 Busy (50+ SMS)"
        rows = "".join(f"<div><span>12/2/2026 2:{i:02d} PM</span></div>" for i in range(50))
        c50, _oldest50, capped50 = parse_anosim_inbox_freshness(f"<html><body>{rows}</body></html>")
        self.assertEqual(c50, 50)
        self.assertTrue(capped50)
        self.assertEqual(classify_health(c50, capped_at_50=capped50), "\U0001f7e0 Busy (50+ SMS)")

    def test_partial_country_failure_sets_complete_fetch_false(self) -> None:
        frag_us = (FIXTURES_DIR / "anosim_fragment_us.html").read_text(encoding="utf-8")
        fresh_html = (FIXTURES_DIR / "anosim_inbox_fresh.html").read_text(encoding="utf-8")

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if "by-isoAlpha2" in url:
                iso = (params or {}).get("isoAlpha2")
                if iso == "US":
                    return HttpResponse(200, frag_us)
                if iso == "DE":
                    return HttpResponse(502, "Bad Gateway")
                return HttpResponse(200, "<div></div>")
            if url.endswith("/12085710985"):
                return HttpResponse(200, fresh_html)
            return HttpResponse(404, "")

        res = AnosimAdapter().fetch(FakeHttpClient(handler), mode="sweep", known_seen=set(), now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertFalse(res.complete_fetch)
        self.assertEqual(len(res.numbers), 1)
        self.assertEqual(res.numbers[0].sms_count, 3)
        self.assertEqual(res.numbers[0].max_age_override_hours, 8.0)


class TestFreeUSSMSAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = json.loads((FIXTURES_DIR / "api_fixtures.json").read_text(encoding="utf-8"))

    def test_two_step_session_flow_and_headers(self) -> None:
        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if method == "POST" and url.endswith("/catalog-session"):
                self.assertEqual((headers or {}).get("Origin"), "https://freeussms.com")
                self.assertEqual((headers or {}).get("Referer"), "https://freeussms.com/")
                return HttpResponse(200, '{"expires_in": 1800}')
            if method == "GET" and url.endswith("/numbers"):
                return HttpResponse(200, json.dumps(self.fixtures["freeussms_healthy"]))
            return HttpResponse(404, "")

        client = FakeHttpClient(handler)
        res = FreeUSSMSAdapter().fetch(client, mode="sweep", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(len(res.numbers), 2)
        first = res.numbers[0]
        self.assertEqual(first.e164, "+15163478904")
        self.assertEqual(first.country_iso, "US")
        self.assertEqual(first.sms_count, 3)
        self.assertIsNone(first.created_at)
        self.assertEqual(first.inbox_url, "https://freeussms.com/numbers/15163478904/")

    def test_unhealthy_or_empty_returns_error(self) -> None:
        for bad_payload in ({"healthy": False, "numbers": [{"number": "+15163478904"}]}, {"healthy": True, "numbers": []}):
            def handler(method: str, url: str, params: dict | None, headers: dict | None, bp=bad_payload) -> HttpResponse:
                if method == "POST":
                    return HttpResponse(200, '{"expires_in": 1800}')
                return HttpResponse(200, json.dumps(bp))

            res = FreeUSSMSAdapter().fetch(FakeHttpClient(handler), now_utc=NOW)
            self.assertFalse(res.ok)
            self.assertFalse(res.complete_fetch)


if __name__ == "__main__":
    unittest.main()
