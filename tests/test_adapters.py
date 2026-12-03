"""Offline unit tests for all 4 sms-radar provider adapters."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adapters.anosim import (
    ANOSIM_SLUGS,
    MAX_INBOX_VERIFICATIONS_PER_SWEEP,
    AnosimAdapter,
    build_anosim_inbox_url,
    parse_anosim_fragment,
    parse_anosim_inbox_freshness,
)
from adapters.freeussms import FreeUSSMSAdapter
from adapters.proxied import ProxiedAdapter, build_proxied_inbox_url
from adapters.temp_number import (
    TempNumberAdapter,
    parse_message_count,
    parse_relative_age,
    parse_temp_number_html,
    parse_temp_number_html_with_stats,
)
from core.config import classify_health
from core.http_client import HttpClient, HttpResponse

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
                key_map = {"US": "proxied_service1_us", "CZ": "proxied_service1_cz", "UA": "proxied_service1_ua"}
                return HttpResponse(200, json.dumps(self.fixtures[key_map[iso]]))
            if url.endswith("/service-2/get-free-sms-message-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_messages_ch"]))
            return HttpResponse(404, "{}")

        client = FakeHttpClient(handler)
        res = ProxiedAdapter().fetch(client, mode="sweep", known_seen=set(), now_utc=NOW)

        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(res.country_skipped, 2)  # IL + MX excluded
        by_e164 = {r.e164: r for r in res.numbers}
        # 5 active approved numbers (archived CH and excluded IL/MX omitted; UA now included)
        self.assertEqual(
            set(by_e164.keys()),
            {"+41784637373", "+19157106745", "+15753316476", "+420606310995", "+380947100189"},
        )
        self.assertEqual(
            by_e164["+380947100189"].inbox_url,
            "https://proxied.com/online-sms/ukraine/380947100189",
        )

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
        res = TempNumberAdapter(retry_delay_seconds=0.0).fetch(client, now_utc=NOW)
        self.assertFalse(res.ok)
        self.assertTrue(res.cf_challenged)
        self.assertFalse(res.complete_fetch)

    def test_comma_k_counts_shorthand_ages_and_transient_retry(self) -> None:
        # Comma counts, k suffixes, singular '1 messages', NBSP
        self.assertEqual(parse_message_count("1,234 messages"), 1234)
        self.assertEqual(parse_message_count("1.2k messages"), 1200)
        self.assertEqual(parse_message_count("2K\xa0messages"), 2000)
        self.assertEqual(parse_message_count("1 messages"), 1)
        self.assertEqual(parse_message_count("No messages yet"), 0)

        # Shorthand & verbose relative ages
        self.assertEqual(parse_relative_age("39m ago", NOW), datetime(2026, 12, 2, 14, 21, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_relative_age("2h\xa0ago", NOW), datetime(2026, 12, 2, 13, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_relative_age("1d ago", NOW), datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_relative_age("45s ago", NOW), datetime(2026, 12, 2, 14, 59, 15, tzinfo=timezone.utc))

        # Transient empty 200 HTML recovers cleanly on retry + tracks non-Tier-1 country skips
        html = (FIXTURES_DIR / "temp_number_list.html").read_text(encoding="utf-8")
        recs, skipped = parse_temp_number_html_with_stats(html, NOW)
        self.assertEqual(len(recs), 3)
        self.assertEqual(skipped, 1)  # India card

        attempts = {"n": 0}

        def handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return HttpResponse(200, "<html><body>Loading...</body></html>")
            return HttpResponse(200, html)

        res = TempNumberAdapter(retry_delay_seconds=0.0).fetch(FakeHttpClient(handler), now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertEqual(attempts["n"], 2)
        self.assertEqual(len(res.numbers), 3)
        self.assertEqual(res.country_skipped, 1)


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

        res = AnosimAdapter(max_workers=2, stagger_seconds=0.0, retry_backoff_seconds=0.0).fetch(
            FakeHttpClient(handler), mode="sweep", known_seen=set(), now_utc=NOW
        )
        self.assertTrue(res.ok)
        self.assertFalse(res.complete_fetch)
        self.assertEqual(len(res.numbers), 1)
        self.assertEqual(res.numbers[0].sms_count, 3)
        self.assertEqual(res.numbers[0].max_age_override_hours, 8.0)

    def test_anosim_503_retry_virgin_footer_isolation_and_overflow_guard(self) -> None:
        # Footer/header timestamps MUST NOT pollute a 0-SMS virgin inbox
        virgin_html = (
            "<html><body><header>12/2/2026 9:00 AM</header>"
            "<main><div>No SMS received yet</div></main>"
            "<footer>Updated 12/2/2026 10:00 AM</footer></body></html>"
        )
        v_count, v_oldest, v_cap = parse_anosim_inbox_freshness(virgin_html)
        self.assertEqual((v_count, v_oldest, v_cap), (0, None, False))

        # Transient 503 on US fragment recovers on single retry; overflow > cap marked unverified
        many_anchors = "".join(
            f'<a class="js-free-number" data-number="+12085710{i:03d}" href="/online-sms//12085710{i:03d}">+1</a>'
            for i in range(MAX_INBOX_VERIFICATIONS_PER_SWEEP + 2)
        )
        us_calls = {"n": 0}

        def handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            if "by-isoAlpha2" in u:
                iso = (p or {}).get("isoAlpha2")
                if iso == "US":
                    us_calls["n"] += 1
                    if us_calls["n"] == 1:
                        return HttpResponse(503, "Service Unavailable")
                    return HttpResponse(200, f"<div>{many_anchors}</div>")
                return HttpResponse(200, "<div></div>")
            return HttpResponse(200, virgin_html)

        res = AnosimAdapter(max_workers=2, stagger_seconds=0.0, retry_backoff_seconds=0.0).fetch(
            FakeHttpClient(handler), mode="sweep", known_seen=set(), now_utc=NOW
        )
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(us_calls["n"], 2)
        verified = [r for r in res.numbers if not r.unverified]
        unverified = [r for r in res.numbers if r.unverified]
        self.assertEqual(len(verified), MAX_INBOX_VERIFICATIONS_PER_SWEEP)
        self.assertEqual(len(unverified), 2)
        self.assertTrue(all(r.sms_count == 0 for r in verified))

    def test_anosim_tier1_slug_order_and_subset_forces_complete_fetch_false(self) -> None:
        keys = list(ANOSIM_SLUGS.keys())
        self.assertEqual(len(keys), 24)
        self.assertEqual(keys[:7], ["US", "GB", "CA", "AU", "IE", "DE", "CH"])

        queried_isos: list[str] = []
        frag_us = (FIXTURES_DIR / "anosim_fragment_us.html").read_text(encoding="utf-8")

        def handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            if "by-isoAlpha2" in u:
                iso = (p or {}).get("isoAlpha2", "")
                queried_isos.append(iso)
                return HttpResponse(200, frag_us if iso == "US" else "<div></div>")
            return HttpResponse(200, "<html><body><main>No SMS yet</main></body></html>")

        res = AnosimAdapter(max_workers=2, stagger_seconds=0.0, retry_backoff_seconds=0.0).fetch(
            FakeHttpClient(handler),
            mode="sweep",
            known_seen={"+12085710985"},
            now_utc=NOW,
            target_isos=["US", "GB", "CA", "AU"],
        )
        self.assertTrue(res.ok)
        self.assertEqual(set(queried_isos), {"US", "GB", "CA", "AU"})
        self.assertEqual(len(queried_isos), 4)
        # Subset Express fetch MUST ALWAYS set complete_fetch=False even when 4/4 HTTP 200
        self.assertFalse(res.complete_fetch)


class TestHttpClientStickyCookie(unittest.TestCase):
    def test_persist_cookies_pins_successful_fallback_tier(self) -> None:
        client = HttpClient(timeout=5, persist_cookies=True)
        client._cffi_available = True
        calls: list[tuple[str, str]] = []

        def fake_cffi(impersonate, method, url, headers=None, params=None, data=None, json_body=None):
            calls.append((impersonate, url))
            if url.endswith("/catalog-session"):
                if impersonate == "chrome":
                    return HttpResponse(0, "", error="TLS reset")
                return HttpResponse(200, '{"expires_in":1800}', tier_used="curl_cffi_safari")
            # Step 2 (/numbers): safari has the cookie (200), chrome does not (401)
            if impersonate == "safari":
                return HttpResponse(200, '{"healthy":true,"numbers":[]}', tier_used="curl_cffi_safari")
            return HttpResponse(401, '{"error":"no cookie"}', tier_used="curl_cffi_chrome")

        client._request_cffi = fake_cffi  # type: ignore[method-assign]
        r1 = client.post("https://freeussms.com/sms-api/v1/catalog-session")
        r2 = client.get("https://freeussms.com/sms-api/v1/numbers")
        self.assertTrue(r1.ok)
        self.assertTrue(r2.ok)
        # Step 2 MUST call safari directly without hitting cookieless chrome first
        self.assertEqual(
            calls,
            [
                ("chrome", "https://freeussms.com/sms-api/v1/catalog-session"),
                ("safari", "https://freeussms.com/sms-api/v1/catalog-session"),
                ("safari", "https://freeussms.com/sms-api/v1/numbers"),
            ],
        )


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

    def test_freeussms_401_remints_session_cookie_and_recovers(self) -> None:
        counts = {"post": 0, "get": 0}

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if method == "POST" and url.endswith("/catalog-session"):
                counts["post"] += 1
                return HttpResponse(200, '{"expires_in": 1800}')
            if method == "GET" and url.endswith("/numbers"):
                counts["get"] += 1
                if counts["get"] == 1:
                    return HttpResponse(401, '{"error":"session expired"}')
                return HttpResponse(200, json.dumps(self.fixtures["freeussms_healthy"]))
            return HttpResponse(404, "")

        res = FreeUSSMSAdapter().fetch(FakeHttpClient(handler), mode="sweep", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(counts, {"post": 2, "get": 2})
        self.assertEqual(len(res.numbers), 2)


if __name__ == "__main__":
    unittest.main()
