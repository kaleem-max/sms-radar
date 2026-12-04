"""Offline unit tests for all 4 sms-radar provider adapters."""

from __future__ import annotations

import json
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adapters.anosim import (
    ANOSIM_MAX_503_RETRIES,
    ANOSIM_SLUGS,
    MAX_INBOX_VERIFICATIONS_PER_SWEEP,
    AnosimAdapter,
    build_anosim_inbox_url,
    parse_anosim_fragment,
    parse_anosim_inbox_freshness,
)
from adapters.freeussms import FreeUSSMSAdapter, FreeUSSMSSSEWatcher, parse_sse_revision_line
from adapters.proxied import ProxiedAdapter, build_proxied_inbox_url
from adapters.temp_number import (
    TEMP_NUMBER_URL,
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

    def test_dual_pool_parallel_bulk_active_urls_and_sms_counts(self) -> None:
        s2_items = (
            self.fixtures["proxied_service2_ch"]["items"]
            + self.fixtures["proxied_service2_us"]["items"]
            + [{"_id": "ex1", "status": "active", "countryIso": "IL", "phoneNumber": "+972501112222"}]
        )
        s1_items = (
            self.fixtures["proxied_service1_us"]["items"]
            + self.fixtures["proxied_service1_cz"]["items"]
            + self.fixtures["proxied_service1_ua"]["items"]
            + [{"_id": "ex2", "status": "active", "countryIso": "MX", "phoneNumber": "+525511112222"}]
        )
        seen_threads: set[int] = set()
        barrier = threading.Barrier(2, timeout=2.0)

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if url.endswith("/service-2/get-free-sms-number-list"):
                self.assertEqual((params or {}).get("status"), "active")
                self.assertEqual((params or {}).get("limit"), 50)
                seen_threads.add(threading.get_ident())
                barrier.wait()
                return HttpResponse(200, json.dumps({"page": 1, "total": len(s2_items), "limit": 50, "items": s2_items}))
            if url.endswith("/service-1/get-free-sms-number-list"):
                self.assertEqual((params or {}).get("status"), "active")
                self.assertEqual((params or {}).get("limit"), 50)
                seen_threads.add(threading.get_ident())
                barrier.wait()
                return HttpResponse(200, json.dumps({"page": 1, "total": len(s1_items), "limit": 50, "items": s1_items}))
            if url.endswith("/service-2/get-free-sms-message-list"):
                return HttpResponse(200, json.dumps(self.fixtures["proxied_messages_ch"]))
            return HttpResponse(404, "{}")

        client = FakeHttpClient(handler)
        res = ProxiedAdapter().fetch(client, mode="sweep", known_seen=set(), now_utc=NOW)

        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(res.health_status, "healthy")
        self.assertEqual(len(seen_threads), 2, "Both bulk pools MUST execute in parallel")
        # Exactly 2 bulk list calls (never per-country country-list calls!) + 1 message-list call for CH
        list_calls = [c for c in client.calls if "get-free-sms-number-list" in c[1]]
        country_calls = [c for c in client.calls if "get-free-sms-country-list" in c[1]]
        self.assertEqual(len(list_calls), 2)
        self.assertEqual(len(country_calls), 0)
        self.assertEqual(res.country_skipped, 2)  # IL + MX excluded
        by_e164 = {r.e164: r for r in res.numbers}
        # 5 active approved numbers (archived CH and excluded IL/MX omitted; UA included)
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

    def test_proxied_pagination_overflow_fetches_page_2(self) -> None:
        page1_items = [
            {
                "_id": f"id{i}",
                "status": "active",
                "countryIso": "US",
                "createdAt": "2026-12-02T14:55:00.000Z",
                "phoneNumber": f"+151655500{i:02d}",
            }
            for i in range(50)
        ]
        page2_items = [
            {
                "_id": "id50",
                "status": "active",
                "countryIso": "GB",
                "createdAt": "2026-12-02T14:56:00.000Z",
                "phoneNumber": "+447460555050",
            },
            {
                "_id": "id51",
                "status": "active",
                "countryIso": "DE",
                "createdAt": "2026-12-02T14:57:00.000Z",
                "phoneNumber": "+491765550051",
            },
        ]
        pages_requested: list[tuple[str, int]] = []

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            page = int((params or {}).get("page", 1))
            if "/service-2/" in url:
                pages_requested.append(("service-2", page))
                if page == 1:
                    return HttpResponse(200, json.dumps({"page": 1, "total": 52, "limit": 50, "items": page1_items}))
                return HttpResponse(200, json.dumps({"page": 2, "total": 52, "limit": 50, "items": page2_items}))
            pages_requested.append(("service-1", page))
            return HttpResponse(200, json.dumps({"page": 1, "total": 0, "limit": 50, "items": []}))

        res = ProxiedAdapter(page_limit=50).fetch(FakeHttpClient(handler), mode="seed", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(len(res.numbers), 52)
        self.assertIn(("service-2", 1), pages_requested)
        self.assertIn(("service-2", 2), pages_requested)
        self.assertIn("+447460555050", {r.e164 for r in res.numbers})

    def test_partial_pool_failure_sets_degraded_and_preserves_healthy_pool(self) -> None:
        s2_items = self.fixtures["proxied_service2_ch"]["items"] + self.fixtures["proxied_service2_us"]["items"]

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if url.endswith("/service-2/get-free-sms-number-list"):
                return HttpResponse(200, json.dumps({"page": 1, "total": len(s2_items), "limit": 50, "items": s2_items}))
            if url.endswith("/service-1/get-free-sms-number-list"):
                return HttpResponse(503, "Service Unavailable")
            return HttpResponse(200, json.dumps(self.fixtures["proxied_messages_ch"]))

        res = ProxiedAdapter().fetch(FakeHttpClient(handler), mode="seed", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertFalse(res.complete_fetch)
        self.assertTrue(res.degraded)
        self.assertEqual(res.health_status, "degraded")
        self.assertIn("service-1", res.failed_countries)
        self.assertEqual(len(res.numbers), 2)

    def test_proxied_key_parity_against_live_state_format(self) -> None:
        state_path = Path(__file__).resolve().parents[1] / "state" / "proxied.json"
        if not state_path.exists():
            self.skipTest("state/proxied.json not present")
        state_data = json.loads(state_path.read_text(encoding="utf-8"))
        existing_keys = list((state_data.get("seen") or {}).keys())[:5]
        self.assertGreater(len(existing_keys), 0)
        synthetic_items = [
            {
                "_id": f"k{i}",
                "status": "active",
                "countryIso": "US",
                "createdAt": "2026-12-02T14:55:00.000Z",
                "phoneNumber": k,
            }
            for i, k in enumerate(existing_keys)
        ]

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if "/service-2/" in url:
                return HttpResponse(200, json.dumps({"page": 1, "total": len(synthetic_items), "limit": 50, "items": synthetic_items}))
            return HttpResponse(200, json.dumps({"page": 1, "total": 0, "limit": 50, "items": []}))

        res = ProxiedAdapter().fetch(FakeHttpClient(handler), mode="seed", now_utc=NOW)
        self.assertEqual({r.e164 for r in res.numbers}, set(existing_keys))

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

    def test_temp_number_1_50_mixed_50_cards_no_truncation_and_empty_html_resilience(self) -> None:
        self.assertEqual(TEMP_NUMBER_URL, "https://temp-number.com/temporary-numbers/1/50")
        cards: list[str] = []
        for i in range(50):
            if i % 3 == 0:
                msg_text = "No messages yet"
                age_text = "2 minutes ago"
            else:
                msg_text = f"{i + 1} messages"
                age_text = "15 minutes ago"
            cards.append(
                f'<article class="number-card" data-href="/temporary-numbers/united-kingdom/44746099{i:04d}">'
                f'<a href="/temporary-numbers/united-kingdom/44746099{i:04d}">+44 7460 99{i:04d}</a>'
                f'<span>{msg_text}</span><span>{age_text}</span></article>'
            )
        html_50 = f"<html><body>{''.join(cards)}</body></html>"
        called_urls: list[str] = []

        def ok_handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            called_urls.append(u)
            return HttpResponse(200, html_50)

        res = TempNumberAdapter(retry_delay_seconds=0.0).fetch(FakeHttpClient(ok_handler), now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(called_urls, ["https://temp-number.com/temporary-numbers/1/50"])
        self.assertEqual(len(res.numbers), 50, "Must parse all 50 cards with zero [:20] truncation")
        zero_sms = [r for r in res.numbers if r.sms_count == 0]
        self.assertEqual(len(zero_sms), 17)
        self.assertTrue(all(r.created_at == datetime(2026, 12, 2, 14, 58, 0, tzinfo=timezone.utc) for r in zero_sms))

        # Non-200 or empty HTML preserves state (ok=False, degraded=True, complete_fetch=False)
        for bad_resp in (HttpResponse(503, "Service Unavailable"), HttpResponse(200, "<html><body></body></html>")):
            r_bad = TempNumberAdapter(retry_delay_seconds=0.0).fetch(
                FakeHttpClient(lambda m, u, p, h, br=bad_resp: br), now_utc=NOW
            )
            self.assertFalse(r_bad.ok)
            self.assertFalse(r_bad.complete_fetch)
            self.assertTrue(r_bad.degraded)
            self.assertEqual(r_bad.health_status, "failed")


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

        res = AnosimAdapter(
            max_workers=2,
            stagger_seconds=0.0,
            stagger_jitter=0.0,
            cooloff_seconds=0.0,
            retry_spacing_seconds=0.0,
        ).fetch(
            FakeHttpClient(handler), mode="sweep", known_seen=set(), now_utc=NOW
        )
        self.assertTrue(res.ok)
        self.assertFalse(res.complete_fetch)
        self.assertTrue(res.degraded)
        self.assertEqual(res.health_status, "degraded")
        self.assertIn("DE", res.failed_countries)
        self.assertEqual(len(res.numbers), 1)
        self.assertEqual(res.numbers[0].sms_count, 3)
        self.assertEqual(res.numbers[0].max_age_override_hours, 8.0)

    def test_anosim_503_cooloff_retry_cap_virgin_footer_isolation_and_overflow_guard(self) -> None:
        # Footer/header timestamps MUST NOT pollute a 0-SMS virgin inbox
        virgin_html = (
            "<html><body><header>12/2/2026 9:00 AM</header>"
            "<main><div>No SMS received yet</div></main>"
            "<footer>Updated 12/2/2026 10:00 AM</footer></body></html>"
        )
        v_count, v_oldest, v_cap = parse_anosim_inbox_freshness(virgin_html)
        self.assertEqual((v_count, v_oldest, v_cap), (0, None, False))

        # Transient 503 on US fragment recovers on bounded sequential cool-off retry pass
        many_anchors = "".join(
            f'<a class="js-free-number" data-number="+12085710{i:03d}" href="/online-sms//12085710{i:03d}">+1</a>'
            for i in range(MAX_INBOX_VERIFICATIONS_PER_SWEEP + 2)
        )
        us_calls = {"n": 0}
        sleeps: list[float] = []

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

        res = AnosimAdapter(
            max_workers=2,
            stagger_seconds=0.0,
            stagger_jitter=0.0,
            cooloff_seconds=3.0,
            retry_spacing_seconds=0.6,
            sleep_fn=lambda s: sleeps.append(round(s, 2)),
        ).fetch(
            FakeHttpClient(handler), mode="sweep", known_seen=set(), now_utc=NOW
        )
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(res.health_status, "healthy")
        self.assertEqual(res.retry_recoveries, 1)
        self.assertEqual(us_calls["n"], 2)
        self.assertIn(3.0, sleeps)  # Cool-off sleep executed before sequential retry pass
        verified = [r for r in res.numbers if not r.unverified]
        unverified = [r for r in res.numbers if r.unverified]
        self.assertEqual(len(verified), MAX_INBOX_VERIFICATIONS_PER_SWEEP)
        self.assertEqual(len(unverified), 2)
        self.assertTrue(all(r.sms_count == 0 for r in verified))

        # Bounded retry cap: if 8 countries return 503, at most ANOSIM_MAX_503_RETRIES (5) are retried
        failing_isos = list(ANOSIM_SLUGS.keys())[:8]
        retry_counts: dict[str, int] = {}

        def many_503_handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            iso = (p or {}).get("isoAlpha2", "")
            retry_counts[iso] = retry_counts.get(iso, 0) + 1
            if iso in failing_isos:
                return HttpResponse(503, "Service Unavailable")
            return HttpResponse(200, "<div></div>")

        res_cap = AnosimAdapter(
            max_workers=2,
            stagger_seconds=0.0,
            stagger_jitter=0.0,
            cooloff_seconds=0.0,
            retry_spacing_seconds=0.0,
        ).fetch(FakeHttpClient(many_503_handler), mode="sweep", known_seen=set(), now_utc=NOW)
        self.assertTrue(res_cap.ok)
        self.assertTrue(res_cap.degraded)
        self.assertEqual(res_cap.health_status, "degraded")
        self.assertEqual(len(res_cap.failed_countries), 8)
        retried_isos = [iso for iso, cnt in retry_counts.items() if cnt > 1]
        self.assertEqual(len(retried_isos), ANOSIM_MAX_503_RETRIES)

    def test_anosim_global_pacing_lock_enforces_400ms_min_spacing_across_workers(self) -> None:
        start_times: list[float] = []
        ts_lock = threading.Lock()

        def handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            with ts_lock:
                start_times.append(time.monotonic())
            return HttpResponse(200, "<div></div>")

        res = AnosimAdapter(
            max_workers=2,
            stagger_seconds=0.45,
            stagger_jitter=0.03,
            cooloff_seconds=0.0,
            retry_spacing_seconds=0.0,
        ).fetch(
            FakeHttpClient(handler),
            mode="sweep",
            known_seen=set(),
            now_utc=NOW,
            target_isos=["US", "GB", "CA", "AU"],
        )
        self.assertTrue(res.ok)
        self.assertEqual(len(start_times), 4)
        start_times.sort()
        deltas = [start_times[i + 1] - start_times[i] for i in range(len(start_times) - 1)]
        for delta in deltas:
            self.assertGreaterEqual(delta, 0.40, f"Concurrent requests started too close: {delta:.3f}s")

    def test_anosim_tier1_slug_order_and_23_active_countries(self) -> None:
        keys = list(ANOSIM_SLUGS.keys())
        self.assertEqual(len(keys), 23)
        self.assertNotIn("PT", ANOSIM_SLUGS)
        self.assertNotIn("MT", ANOSIM_SLUGS)
        self.assertEqual(keys[:7], ["US", "GB", "CA", "AU", "IE", "DE", "CH"])

        queried_isos: list[str] = []
        frag_us = (FIXTURES_DIR / "anosim_fragment_us.html").read_text(encoding="utf-8")

        def handler(m: str, u: str, p: dict | None, h: dict | None) -> HttpResponse:
            if "by-isoAlpha2" in u:
                iso = (p or {}).get("isoAlpha2", "")
                queried_isos.append(iso)
                return HttpResponse(200, frag_us if iso == "US" else "<div></div>")
            return HttpResponse(200, "<html><body><main>No SMS yet</main></body></html>")

        res = AnosimAdapter(
            max_workers=2,
            stagger_seconds=0.0,
            stagger_jitter=0.0,
            cooloff_seconds=0.0,
            retry_spacing_seconds=0.0,
        ).fetch(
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

    def test_thread_local_session_isolation_and_full_cleanup(self) -> None:
        client = HttpClient(timeout=(5.0, 15.0), persist_cookies=False)
        if not client._cffi_available:
            self.skipTest("curl_cffi unavailable in environment")
        session_ids: list[int] = []
        lock = threading.Lock()
        barrier = threading.Barrier(2, timeout=2.0)

        def worker() -> None:
            sess = client._get_cffi_session("chrome")
            # Calling again on same thread returns identical pooled session
            self.assertIs(sess, client._get_cffi_session("chrome"))
            with lock:
                session_ids.append(id(sess))
            barrier.wait()

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        self.assertEqual(len(session_ids), 2)
        self.assertNotEqual(session_ids[0], session_ids[1], "Each thread MUST get its own curl_cffi.Session")
        self.assertEqual(len(client._all_sessions), 2)
        client.close()
        self.assertEqual(len(client._all_sessions), 0, "close() MUST close and clear every thread session")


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
                payload = dict(self.fixtures["freeussms_healthy"], revision="rev-101")
                return HttpResponse(200, json.dumps(payload))
            return HttpResponse(404, "")

        client = FakeHttpClient(handler)
        adapter = FreeUSSMSAdapter()
        res = adapter.fetch(client, mode="sweep", now_utc=NOW)
        self.assertTrue(res.ok)
        self.assertTrue(res.complete_fetch)
        self.assertEqual(res.revision, "rev-101")
        self.assertEqual(len(res.numbers), 2)
        first = res.numbers[0]
        self.assertEqual(first.e164, "+15163478904")
        self.assertEqual(first.country_iso, "US")
        self.assertEqual(first.sms_count, 3)
        self.assertIsNone(first.created_at)
        self.assertEqual(first.inbox_url, "https://freeussms.com/numbers/15163478904/")

    def test_cookie_reused_across_3_passes_only_1_mint(self) -> None:
        counts = {"post": 0, "get": 0}
        now_m = {"t": 100.0}

        def handler(method: str, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
            if method == "POST" and url.endswith("/catalog-session"):
                counts["post"] += 1
                return HttpResponse(200, '{"expires_in": 1800}')
            if method == "GET" and url.endswith("/numbers"):
                counts["get"] += 1
                return HttpResponse(200, json.dumps(self.fixtures["freeussms_healthy"]))
            return HttpResponse(404, "")

        client = FakeHttpClient(handler)
        adapter = FreeUSSMSAdapter(monotonic_fn=lambda: now_m["t"])
        for step in range(3):
            now_m["t"] = 100.0 + step * 70.0
            res = adapter.fetch(client, mode="sweep", now_utc=NOW)
            self.assertTrue(res.ok)
        self.assertEqual(counts, {"post": 1, "get": 3})
        self.assertEqual(adapter.session_mints, 1)

    def test_unhealthy_or_empty_returns_error(self) -> None:
        for bad_payload in ({"healthy": False, "numbers": [{"number": "+15163478904"}]}, {"healthy": True, "numbers": []}):
            def handler(method: str, url: str, params: dict | None, headers: dict | None, bp=bad_payload) -> HttpResponse:
                if method == "POST":
                    return HttpResponse(200, '{"expires_in": 1800}')
                return HttpResponse(200, json.dumps(bp))

            res = FreeUSSMSAdapter().fetch(FakeHttpClient(handler), now_utc=NOW)
            self.assertFalse(res.ok)
            self.assertFalse(res.complete_fetch)

    def test_freeussms_401_and_403_remints_session_cookie_and_recovers(self) -> None:
        for err_status in (401, 403):
            counts = {"post": 0, "get": 0}

            def handler(method: str, url: str, params: dict | None, headers: dict | None, st=err_status) -> HttpResponse:
                if method == "POST" and url.endswith("/catalog-session"):
                    counts["post"] += 1
                    return HttpResponse(200, '{"expires_in": 1800}')
                if method == "GET" and url.endswith("/numbers"):
                    counts["get"] += 1
                    if counts["get"] == 1:
                        return HttpResponse(st, '{"error":"session expired"}')
                    return HttpResponse(200, json.dumps(self.fixtures["freeussms_healthy"]))
                return HttpResponse(404, "")

            res = FreeUSSMSAdapter().fetch(FakeHttpClient(handler), mode="sweep", now_utc=NOW)
            self.assertTrue(res.ok)
            self.assertTrue(res.complete_fetch)
            self.assertEqual(counts, {"post": 2, "get": 2})
            self.assertEqual(len(res.numbers), 2)

    def test_sse_watcher_signal_only_and_sub_3s_shutdown_on_hanging_stream(self) -> None:
        self.assertEqual(parse_sse_revision_line('data: {"revision":"rev-202"}'), "rev-202")
        self.assertIsNone(parse_sse_revision_line(": heartbeat"))

        # Simulate a stream that emits 1 revision update then hangs indefinitely until closed!
        unblock = threading.Event()
        closed_flag = {"closed": False}

        class HangingStream:
            def __init__(self) -> None:
                self._emitted = False

            def __iter__(self):
                if not self._emitted:
                    self._emitted = True
                    yield 'data: {"revision":"rev-202"}'
                # Hang indefinitely simulating a silent socket until close() is invoked
                unblock.wait(timeout=30.0)

            def close(self) -> None:
                closed_flag["closed"] = True
                unblock.set()

        watcher = FreeUSSMSSSEWatcher(
            initial_revision="rev-201",
            stream_opener=lambda _stop_ev: HangingStream(),
        )
        watcher.start()
        # Wait briefly for first revision signal
        deadline = time.monotonic() + 2.0
        sig = None
        while time.monotonic() < deadline and sig is None:
            sig = watcher.drain_latest_revision()
            if sig is None:
                time.sleep(0.02)
        self.assertIsNotNone(sig)
        self.assertEqual(sig[1], "rev-202")

        # Teardown MUST actively close handle and join in well under 3.0s
        teardown = watcher.stop(timeout=3.0)
        self.assertTrue(closed_flag["closed"])
        self.assertLess(teardown, 1.0)
        self.assertFalse(watcher.is_alive())


if __name__ == "__main__":
    unittest.main()
