"""Unit tests for all 5 anti-spam shields, health badges, formatting, outage/recovery, and IP handoff."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import radar
from adapters.anosim import ANOSIM_SLUGS
from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from adapters.proxied import PROXIED_SLUGS
from adapters.temp_number import TEMP_NUMBER_SLUG_TO_ISO
from core.config import ALLOWED_COUNTRIES, MAX_ALERTS_PER_PROVIDER_SWEEP, classify_health, extract_local_digits
from core.notifier import NtfyNotifier, build_number_payload, scrub_secret
from core.state import (
    StateStore,
    is_eligible_for_alert,
    prune_provider_seen,
    select_burst_alerts,
    to_iso_utc,
)

NOW = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)


class RecordingNotifier(NtfyNotifier):
    """In-memory notifier that records every outgoing payload without network I/O."""

    def __init__(self, topic: str = "secret-test-topic-xyz") -> None:
        super().__init__(topic=topic, pace_seconds=0.0, dry_run=False)
        self.payloads: list[dict] = []

    def send_payload(self, payload: dict) -> tuple[bool, int, str]:
        self.payloads.append(payload)
        self.sent_count += 1
        return True, 200, "recorded"


class StubAdapter(BaseAdapter):
    def __init__(self, name: str, result: AdapterFetchResult) -> None:
        self.name = name
        self._result = result

    def fetch(self, client, mode="sweep", known_seen=None, now_utc=None) -> AdapterFetchResult:
        return self._result


class TestHealthAndFormatting(unittest.TestCase):
    def test_all_health_tiers(self) -> None:
        self.assertEqual(classify_health(0), "\U0001f7e2 Virgin (0 SMS)")
        self.assertEqual(classify_health(10), "\U0001f7e2 Fresh (10 SMS)")
        self.assertEqual(classify_health(35), "\U0001f7e1 Active (35 SMS)")
        self.assertEqual(classify_health(60), "\U0001f7e0 Busy (60 SMS)")
        self.assertEqual(classify_health(50, capped_at_50=True), "\U0001f7e0 Busy (50+ SMS)")
        self.assertEqual(classify_health(None), "\U0001f7e2 Fresh")

    def test_copy_local_dial_codes_and_no_tags(self) -> None:
        # 1-digit (+1), 2-digit (+44), 3-digit (+358, +420) dial code stripping
        self.assertEqual(extract_local_digits("+15163478904", "US"), "5163478904")
        self.assertEqual(extract_local_digits("+447460649731", "GB"), "7460649731")
        self.assertEqual(extract_local_digits("+358457398123", "FI"), "457398123")
        self.assertEqual(extract_local_digits("+420728591576", "CZ"), "728591576")

        rec = NumberRecord(
            provider="proxied",
            e164="+41784637373",
            country_iso="CH",
            inbox_url="https://proxied.com/tools/receive-sms-online/switzerland/41784637373",
            created_at=NOW - timedelta(minutes=1),
            sms_count=0,
        )
        payload = build_number_payload("demo-topic", rec, now_utc=NOW)
        self.assertNotIn("tags", payload)
        self.assertTrue(payload["title"].startswith("\U0001f1e8\U0001f1ed +41"))
        self.assertIn("Proxied \u2022 Switzerland \u2022 \U0001f7e2 Virgin (0 SMS)", payload["message"])
        self.assertIn("PKT)", payload["message"])
        self.assertEqual(payload["priority"], 4)
        self.assertEqual(payload["actions"][0]["label"], "Copy Local")
        self.assertEqual(payload["actions"][0]["value"], "784637373")
        self.assertEqual(payload["actions"][1]["value"], "+41784637373")
        self.assertEqual(payload["actions"][2]["url"], rec.inbox_url)

        # US priority must be 5
        us_rec = NumberRecord("freeussms", "+15163478904", "US", "https://freeussms.com/numbers/15163478904/", None, 3)
        us_payload = build_number_payload("demo-topic", us_rec, now_utc=NOW)
        self.assertEqual(us_payload["priority"], 5)
        self.assertEqual(us_payload["title"], "\U0001f1fa\U0001f1f8 +1 516-347-8904")
        self.assertIn("FreeUSSMS \u2022 USA \u2022 \U0001f7e2 Fresh (3 SMS)", us_payload["message"])
        self.assertNotIn("Added", us_payload["message"])

    def test_secret_scrubbing(self) -> None:
        self.assertEqual(
            scrub_secret("POST https://ntfy.sh/my-private-topic failed", "my-private-topic"),
            "POST https://ntfy.sh/[REDACTED] failed",
        )


class TestAntiSpamShields(unittest.TestCase):
    def test_freshness_and_sms_boundaries(self) -> None:
        # 60 SMS alerts; 61 SMS silently dropped
        r60 = NumberRecord("temp_number", "+15160000001", "US", "https://example.com/1", NOW - timedelta(minutes=5), 60)
        r61 = NumberRecord("temp_number", "+15160000002", "US", "https://example.com/2", NOW - timedelta(minutes=5), 61)
        self.assertTrue(is_eligible_for_alert(r60, NOW)[0])
        self.assertFalse(is_eligible_for_alert(r61, NOW)[0])

        # 5h59m alerts; 6h01m silently dropped
        r_ok = NumberRecord("proxied", "+41780000001", "CH", "https://example.com/3", NOW - timedelta(hours=5, minutes=59), 0)
        r_old = NumberRecord("proxied", "+41780000002", "CH", "https://example.com/4", NOW - timedelta(hours=6, minutes=1), 0)
        self.assertTrue(is_eligible_for_alert(r_ok, NOW)[0])
        self.assertFalse(is_eligible_for_alert(r_old, NOW)[0])

        # Anosim 8h clock-skew margin
        a_ok = NumberRecord("anosim", "+12085710985", "US", "https://example.com/5", NOW - timedelta(hours=7, minutes=30), 10, max_age_override_hours=8.0)
        a_old = NumberRecord("anosim", "+12085710986", "US", "https://example.com/6", NOW - timedelta(hours=8, minutes=5), 10, max_age_override_hours=8.0)
        self.assertTrue(is_eligible_for_alert(a_ok, NOW)[0])
        self.assertFalse(is_eligible_for_alert(a_old, NOW)[0])

    def test_global_cross_provider_e164_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            rec_a = NumberRecord("proxied", "+15163478904", "US", "https://proxied.com/1", NOW - timedelta(minutes=2), 0)
            rec_b = NumberRecord("anosim", "+15163478904", "US", "https://anosim.net/1", NOW - timedelta(minutes=1), 0)

            s1 = radar.process_provider_result(
                AdapterFetchResult("proxied", [rec_a], complete_fetch=True), store, notifier, "sweep", NOW
            )
            s2 = radar.process_provider_result(
                AdapterFetchResult("anosim", [rec_b], complete_fetch=True), store, notifier, "sweep", NOW
            )
            self.assertEqual(s1["alerts_sent"], 1)
            self.assertEqual(s2["alerts_sent"], 0)
            self.assertEqual(len(notifier.payloads), 1)
            # Recorded in BOTH provider state files
            self.assertIn("+15163478904", store.get_provider("proxied")["seen"])
            self.assertIn("+15163478904", store.get_provider("anosim")["seen"])

    def test_burst_cap_cleanest_top_8_reverse_dispatch_all_20_saved(self) -> None:
        self.assertEqual(MAX_ALERTS_PER_PROVIDER_SWEEP, 8)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            records = [
                NumberRecord(
                    "temp_number",
                    f"+44746064{i:04d}",
                    "GB",
                    f"https://temp-number.com/temporary-numbers/united-kingdom/44746064{i:04d}",
                    NOW - timedelta(minutes=20 - i),
                    sms_count=i * 2,  # 0, 2, 4, ..., 38
                )
                for i in range(20)
            ]
            summary = radar.process_provider_result(
                AdapterFetchResult("temp_number", records, complete_fetch=True), store, notifier, "sweep", NOW
            )
            self.assertEqual(summary["alerts_sent"], 8)
            self.assertEqual(len(store.get_provider("temp_number")["seen"]), 20)
            # Cleanest 8 are i=0..7 (sms_count 0..14), dispatched in reverse priority (i=7 first -> Virgin i=0 LAST on top!)
            sent_e164s = [p["actions"][1]["value"] for p in notifier.payloads]
            self.assertEqual(sent_e164s, [f"+44746064{i:04d}" for i in range(7, -1, -1)])

    def test_live_safe_pruning_and_partial_fetch_guard(self) -> None:
        old_iso = to_iso_utc(NOW - timedelta(days=75))
        seen = {
            "+15160000001": {"firstSeenAt": old_iso, "createdAt": old_iso},  # live -> NEVER prune
            "+15160000002": {"firstSeenAt": old_iso, "createdAt": old_iso},  # offline & >60d -> prune
            "+15160000003": {"firstSeenAt": to_iso_utc(NOW - timedelta(days=10)), "createdAt": None},  # recent -> keep
        }
        # Partial fetch MUST NOT prune anything
        self.assertEqual(prune_provider_seen(seen, {"+15160000001"}, NOW, complete_fetch=False), 0)
        self.assertEqual(len(seen), 3)

        # Complete fetch prunes ONLY offline >60d
        self.assertEqual(prune_provider_seen(seen, {"+15160000001"}, NOW, complete_fetch=True), 1)
        self.assertEqual(set(seen.keys()), {"+15160000001", "+15160000003"})

    def test_zero_commit_spam_on_quiet_sweep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            rec = NumberRecord("proxied", "+41784637373", "CH", "https://proxied.com/1", NOW - timedelta(minutes=10), 0)
            adapters = {
                "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [rec], complete_fetch=True)),
                "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], complete_fetch=True)),
                "anosim": StubAdapter("anosim", AdapterFetchResult("anosim", [], complete_fetch=True)),
                "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], complete_fetch=True)),
            }

            # Initial seed writes state with 0 alerts
            store1 = StateStore(state_dir)
            n1 = RecordingNotifier()
            out1 = radar.run_single_pass(
                list(adapters.keys()), store1, n1, mode="seed", now_utc=NOW, adapters=adapters
            )
            self.assertEqual(out1["total_alerts"], 0)
            self.assertTrue(out1["state_changed"])
            before_bytes = {p.name: p.read_bytes() for p in state_dir.glob("*.json")}

            # Quiet sweep 15 minutes later with identical live numbers -> ZERO file changes!
            store2 = StateStore(state_dir)
            n2 = RecordingNotifier()
            out2 = radar.run_single_pass(
                list(adapters.keys()),
                store2,
                n2,
                mode="sweep",
                now_utc=NOW + timedelta(minutes=15),
                adapters=adapters,
            )
            self.assertEqual(out2["total_alerts"], 0)
            self.assertFalse(out2["state_changed"])
            after_bytes = {p.name: p.read_bytes() for p in state_dir.glob("*.json")}
            self.assertEqual(before_bytes, after_bytes)

    def test_single_provider_failure_degraded_and_recovery_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            fail_res = AdapterFetchResult("anosim", [], complete_fetch=False, cf_challenged=False, error="HTTP 503")

            # Failures 1..4: silent
            for i in range(4):
                radar.process_provider_result(fail_res, store, notifier, "sweep", NOW + timedelta(minutes=i))
            self.assertEqual(len(notifier.payloads), 0)
            self.assertEqual(store.get_provider("anosim")["consecutiveFailures"], 4)

            # Failure 5: fires exactly 1 degraded alert
            radar.process_provider_result(fail_res, store, notifier, "sweep", NOW + timedelta(minutes=5))
            self.assertEqual(len(notifier.payloads), 1)
            self.assertIn("[HEALTH] Anosim degraded", notifier.payloads[0]["title"])

            # Failure 6: does NOT spam another degraded alert
            radar.process_provider_result(fail_res, store, notifier, "sweep", NOW + timedelta(minutes=6))
            self.assertEqual(len(notifier.payloads), 1)

            # Recovery: fires exactly 1 recovery alert and resets counter
            ok_res = AdapterFetchResult("anosim", [], complete_fetch=True)
            radar.process_provider_result(ok_res, store, notifier, "sweep", NOW + timedelta(minutes=7))
            self.assertEqual(len(notifier.payloads), 2)
            self.assertIn("[RECOVERED] Anosim online", notifier.payloads[1]["title"])
            self.assertEqual(store.get_provider("anosim")["consecutiveFailures"], 0)
            self.assertFalse(store.get_provider("anosim")["degradedAlertSent"])

    def test_multi_provider_cf403_triggers_ip_handoff_without_failure_penalty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            fresh_us = NumberRecord("proxied", "+15163478904", "US", "https://proxied.com/1", NOW - timedelta(minutes=2), 0)

            # Single provider CF 403 -> NO handoff, isolated failure
            single_cf = {
                "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [fresh_us], complete_fetch=True)),
                "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], False, cf_challenged=True, error="CF 403")),
                "anosim": StubAdapter("anosim", AdapterFetchResult("anosim", [], complete_fetch=True)),
                "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], complete_fetch=True)),
            }
            out_single = radar.run_single_pass(
                list(single_cf.keys()), store, notifier, mode="sweep", allow_ip_handoff=True, now_utc=NOW, adapters=single_cf
            )
            self.assertFalse(out_single["handoff"])
            self.assertEqual(out_single["total_alerts"], 1)
            self.assertEqual(store.get_provider("temp_number")["consecutiveFailures"], 1)

            # Two providers CF 403 simultaneously -> triggers IP handoff, does NOT increment failures on challenged providers
            fresh_ch = NumberRecord("proxied", "+41784637373", "CH", "https://proxied.com/2", NOW - timedelta(minutes=1), 0)
            multi_cf = {
                "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [fresh_us, fresh_ch], complete_fetch=True)),
                "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], False, cf_challenged=True, error="CF 403")),
                "anosim": StubAdapter("anosim", AdapterFetchResult("anosim", [], False, cf_challenged=True, error="CF 403")),
                "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], complete_fetch=True)),
            }
            out_multi = radar.run_single_pass(
                list(multi_cf.keys()),
                store,
                notifier,
                mode="sweep",
                allow_ip_handoff=True,
                remaining_seconds=600.0,
                now_utc=NOW + timedelta(minutes=2),
                adapters=multi_cf,
            )
            self.assertTrue(out_multi["handoff"])
            # Healthy provider's new number STILL alerted & persisted before handoff
            self.assertEqual(out_multi["total_alerts"], 1)
            self.assertIn("+41784637373", store.get_provider("proxied")["seen"])
            # Challenged providers were NOT penalized with failure increments
            self.assertEqual(store.get_provider("temp_number")["consecutiveFailures"], 1)
            self.assertEqual(store.get_provider("anosim")["consecutiveFailures"], 0)

    def test_partial_fetch_preserves_active_count_and_structured_skip_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()

            # Initial complete fetch sets activeCount = 71
            full_recs = [
                NumberRecord("anosim", f"+491761527{i:04d}", "DE", f"https://anosim.net/{i}", sms_count=5)
                for i in range(71)
            ]
            radar.process_provider_result(
                AdapterFetchResult("anosim", full_recs, complete_fetch=True), store, notifier, "seed", NOW
            )
            self.assertEqual(store.get_provider("anosim")["activeCount"], 71)

            # Partial fetch returning only 66/71 MUST preserve activeCount = 71 (no git churn)
            s_partial = radar.process_provider_result(
                AdapterFetchResult("anosim", full_recs[:66], complete_fetch=False, country_skipped=2),
                store,
                notifier,
                "sweep",
                NOW + timedelta(minutes=5),
            )
            self.assertEqual(store.get_provider("anosim")["activeCount"], 71)
            self.assertEqual(s_partial["skipped"]["country"], 2)

            # Skip counters accurately classify sms_over_60, age_over_6h, global_dedup, burst_cap
            noisy = [
                NumberRecord("temp_number", "+15160000101", "US", "https://t/1", NOW - timedelta(minutes=2), sms_count=75),
                NumberRecord("temp_number", "+15160000102", "US", "https://t/2", NOW - timedelta(hours=9), sms_count=5),
                NumberRecord("temp_number", "+4917615270000", "DE", "https://t/3", NOW - timedelta(minutes=2), sms_count=1),  # global dup
            ] + [
                NumberRecord("temp_number", f"+44746000{i:04d}", "GB", f"https://t/g{i}", NOW - timedelta(minutes=2), sms_count=i)
                for i in range(10)  # 10 eligible -> 8 alerted, 2 burst_cap
            ]
            s_temp = radar.process_provider_result(
                AdapterFetchResult("temp_number", noisy, complete_fetch=True, country_skipped=3),
                store,
                notifier,
                "sweep",
                NOW + timedelta(minutes=6),
            )
            self.assertEqual(s_temp["alerts_sent"], 8)
            self.assertEqual(
                s_temp["skipped"],
                {"country": 3, "sms_over_60": 1, "age_over_6h": 1, "global_dedup": 1, "burst_cap": 2},
            )

    def test_morning_crowding_regression_us_uk_beat_nl_and_reverse_dispatch(self) -> None:
        """2 US (5 SMS) + 6 UK (2 SMS) + 6 NL (0 SMS) -> US & UK win all 8 slots; Tier-1 US sent LAST (top of feed)."""
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            batch = (
                [
                    NumberRecord("temp_number", f"+1226641000{i}", "US", f"https://t/us/{i}", NOW - timedelta(minutes=2 - i), sms_count=5)
                    for i in range(2)
                ]
                + [
                    NumberRecord("temp_number", f"+44746065000{i}", "GB", f"https://t/gb/{i}", NOW - timedelta(minutes=2), sms_count=2)
                    for i in range(6)
                ]
                + [
                    NumberRecord("temp_number", f"+319705802000{i}", "NL", f"https://t/nl/{i}", NOW - timedelta(minutes=1), sms_count=0)
                    for i in range(6)
                ]
            )
            summary = radar.process_provider_result(
                AdapterFetchResult("temp_number", batch, complete_fetch=True), store, notifier, "sweep", NOW
            )
            self.assertEqual(summary["alerts_sent"], 8)
            self.assertEqual(summary["skipped"]["burst_cap"], 6)
            # All 14 saved to state
            self.assertEqual(len(store.get_provider("temp_number")["seen"]), 14)

            sent_e164s = [p["actions"][1]["value"] for p in notifier.payloads]
            # Zero NL numbers crowded out US/UK
            self.assertFalse(any(e.startswith("+31") for e in sent_e164s))
            # First 6 sent are Tier-2 UK (priority 4); LAST 2 sent are Tier-1 US (priority 5, top of feed!)
            self.assertTrue(all(e.startswith("+44") for e in sent_e164s[:6]))
            self.assertTrue(all(e.startswith("+1") for e in sent_e164s[6:]))
            self.assertTrue(all(p["priority"] == 4 for p in notifier.payloads[:6]))
            self.assertTrue(all(p["priority"] == 5 for p in notifier.payloads[6:]))
            # Absolute newest Tier-1 US (+12266410001) dispatched very last so it sits #1 at top of phone
            self.assertEqual(sent_e164s[-1], "+12266410001")

    def test_standalone_lower_tier_alerts_with_priority_3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            drops = [
                NumberRecord("proxied", "+380947100146", "UA", "https://proxied.com/tools/receive-sms-online/ukraine/380947100146", NOW - timedelta(minutes=1), 0),
                NumberRecord("anosim", "+40783802376", "RO", "https://anosim.net/online-sms/romania/40783802376", None, 0),
                NumberRecord("temp_number", "+3197058028393", "NL", "https://temp-number.com/temporary-numbers/netherlands/3197058028393", NOW - timedelta(minutes=2), 0),
                NumberRecord("proxied", "+85295097701", "HK", "https://proxied.com/tools/receive-sms-online/hong-kong/85295097701", NOW - timedelta(minutes=1), 0),
            ]
            for rec in drops:
                s = radar.process_provider_result(
                    AdapterFetchResult(rec.provider, [rec], complete_fetch=True), store, notifier, "sweep", NOW
                )
                self.assertEqual(s["alerts_sent"], 1)
            self.assertEqual(len(notifier.payloads), 4)
            for payload in notifier.payloads:
                self.assertEqual(payload["priority"], 3)
                self.assertNotIn("tags", payload)

    def test_28_countries_dial_codes_slugs_and_exclusions(self) -> None:
        self.assertEqual(len(ALLOWED_COUNTRIES), 28)
        # Verify Copy Local dial code stripping across all 8 new countries (1-, 2-, and 3-digit dial codes)
        dial_cases = [
            ("+61480090273", "AU", "480090273"),
            ("+353899820160", "IE", "899820160"),
            ("+380947100146", "UA", "947100146"),
            ("+40783802376", "RO", "783802376"),
            ("+37128297047", "LV", "28297047"),
            ("+35679001234", "MT", "79001234"),
            ("+5511910866651", "BR", "11910866651"),
            ("+85257040409", "HK", "57040409"),
        ]
        for e164, iso, expected_local in dial_cases:
            self.assertEqual(extract_local_digits(e164, iso), expected_local)

        # Every one of 28 ALLOWED_COUNTRIES has slug in Proxied & TempNumber
        tn_isos = set(TEMP_NUMBER_SLUG_TO_ISO.values())
        for iso, spec in ALLOWED_COUNTRIES.items():
            self.assertIn(iso, PROXIED_SLUGS, f"Missing {iso} in PROXIED_SLUGS")
            self.assertIn(iso, tn_isos, f"Missing {iso} in TEMP_NUMBER_SLUG_TO_ISO")
            self.assertTrue(spec.flag, f"Missing flag for {iso}")
            self.assertIn(spec.tier, (1, 2, 3, 4))
            self.assertIn(spec.ntfy_priority, (3, 4, 5))

        # Anosim only queries active countries (23; MT and PT intentionally omitted due to 0 active SIMs)
        self.assertEqual(len(ANOSIM_SLUGS), 23)
        self.assertNotIn("MT", ANOSIM_SLUGS)
        self.assertNotIn("PT", ANOSIM_SLUGS)
        for iso in ANOSIM_SLUGS:
            self.assertIn(iso, ALLOWED_COUNTRIES)

        # Explicitly excluded / sanctioned markets stay excluded
        for banned in ("IN", "GE", "IL", "AF", "MX", "PR", "RU", "BY", "IR", "KP", "SY", "CU"):
            self.assertNotIn(banned, ALLOWED_COUNTRIES)
            self.assertNotIn(banned, ANOSIM_SLUGS)

    def test_burst_morning_clamps_sleep_to_025950_and_handles_0300_delayed_start(self) -> None:
        # Case 1 (Bug #1): TempNumber captured at 02:58:20 UTC -> 120s backoff MUST clamp to 90s (02:59:50 UTC)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock = {"dt": datetime(2026, 12, 3, 2, 58, 20, tzinfo=timezone.utc), "mono": 0.0}
            sleeps: list[float] = []
            phase_calls: list[tuple[str, datetime]] = []

            def fake_now() -> datetime:
                return clock["dt"]

            def fake_mono() -> float:
                return clock["mono"]

            def fake_sleep(sec: float) -> None:
                sleeps.append(round(sec, 2))
                clock["mono"] += sec
                clock["dt"] += timedelta(seconds=sec)

            class RecordingAdapter(BaseAdapter):
                def __init__(self, name: str, first_drop: NumberRecord | None = None) -> None:
                    self.name = name
                    self._drop = first_drop
                    self._sent = False

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None) -> AdapterFetchResult:
                    phase_calls.append((self.name, now_utc or fake_now()))
                    if self._drop and not self._sent:
                        self._sent = True
                        return AdapterFetchResult(self.name, [self._drop], complete_fetch=True)
                    return AdapterFetchResult(self.name, [], complete_fetch=True)

            tn_rec = NumberRecord("temp_number", "+31611112222", "NL", "https://t/1", clock["dt"], 0)
            px_rec = NumberRecord("proxied", "+41781112222", "CH", "https://p/1", datetime(2026, 12, 3, 3, 0, 2, tzinfo=timezone.utc), 0)
            adapters = {
                "temp_number": RecordingAdapter("temp_number", tn_rec),
                "proxied": RecordingAdapter("proxied", px_rec),
                "anosim": RecordingAdapter("anosim"),
                "freeussms": RecordingAdapter("freeussms"),
            }
            radar.run_burst_morning(
                store, notifier, duration_minutes=10, allow_ip_handoff=False,
                now_fn=fake_now, sleep_fn=fake_sleep, monotonic_fn=fake_mono, adapters=adapters,
            )
            # First sleep after 02:58:20 UTC MUST be clamped to 90.0s (waking exactly at 02:59:50 UTC)
            self.assertEqual(sleeps[0], 90.0)
            proxied_times = [dt for name, dt in phase_calls if name == "proxied"]
            self.assertGreaterEqual(len(proxied_times), 1)
            self.assertEqual(proxied_times[0], datetime(2026, 12, 3, 2, 59, 50, tzinfo=timezone.utc))

        # Case 2 (Bug #2): Delayed start at 03:00:05 UTC -> skips Phase A and enters Proxied Phase B immediately
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock2 = {"dt": datetime(2026, 12, 3, 3, 0, 5, tzinfo=timezone.utc), "mono": 0.0}
            seen_order: list[str] = []

            class OrderAdapter(BaseAdapter):
                def __init__(self, name: str, rec: NumberRecord | None = None) -> None:
                    self.name = name
                    self._rec = rec

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None) -> AdapterFetchResult:
                    seen_order.append(self.name)
                    return AdapterFetchResult(self.name, [self._rec] if self._rec else [], complete_fetch=True)

            px_drop = NumberRecord("proxied", "+41789998888", "CH", "https://p/2", clock2["dt"], 0)
            adapters2 = {
                "temp_number": OrderAdapter("temp_number"),
                "proxied": OrderAdapter("proxied", px_drop),
                "anosim": OrderAdapter("anosim"),
                "freeussms": OrderAdapter("freeussms"),
            }
            radar.run_burst_morning(
                store, notifier, duration_minutes=36, allow_ip_handoff=False,
                now_fn=lambda: clock2["dt"],
                sleep_fn=lambda s: (clock2.__setitem__("mono", clock2["mono"] + s), clock2.__setitem__("dt", clock2["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock2["mono"],
                adapters=adapters2,
            )
            # Phase A skipped at 03:00:05Z -> enters Proxied Phase B immediately, then transitions seamlessly to Express handoff until 03:04:10Z!
            self.assertEqual(seen_order[0], "proxied")
            self.assertIn("freeussms", seen_order)
            self.assertLessEqual(clock2["dt"], datetime(2026, 12, 3, 3, 4, 15, tzinfo=timezone.utc))

    def test_full_pipeline_four_provider_synthetic_fresh_drop_end_to_end(self) -> None:
        """Full-pipeline proof: 1 seeded + 1 fresh drop per provider (incl. 0-SMS virgin Anosim)."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            seeded = {
                "proxied": [
                    NumberRecord("proxied", "+41780001000", "CH", "https://proxied.com/tools/receive-sms-online/switzerland/41780001000", NOW - timedelta(days=2), 12)
                ],
                "temp_number": [
                    NumberRecord("temp_number", "+447460001000", "GB", "https://temp-number.com/temporary-numbers/united-kingdom/447460001000", NOW - timedelta(hours=12), 45)
                ],
                "anosim": [
                    NumberRecord("anosim", "+491760001000", "DE", "https://anosim.net/online-sms/germany/491760001000", NOW - timedelta(days=3), 50, capped_at_50=True)
                ],
                "freeussms": [
                    NumberRecord("freeussms", "+15160001000", "US", "https://freeussms.com/numbers/15160001000/", None, 22)
                ],
            }

            # Step 1: Seed existing live pool -> 0 alerts
            store_seed = StateStore(state_dir)
            n_seed = RecordingNotifier()
            seed_adapters = {
                k: StubAdapter(k, AdapterFetchResult(k, list(v), complete_fetch=True))
                for k, v in seeded.items()
            }
            out_seed = radar.run_single_pass(
                list(seed_adapters.keys()), store_seed, n_seed, mode="seed", now_utc=NOW, adapters=seed_adapters
            )
            self.assertEqual(out_seed["total_alerts"], 0)
            self.assertEqual(len(n_seed.payloads), 0)

            # Step 2: Drop 1 brand-new fresh number on each of the 4 providers
            t_drop = NOW + timedelta(minutes=15)
            fresh_drops = {
                "proxied": NumberRecord(
                    "proxied", "+41789990001", "CH",
                    "https://proxied.com/tools/receive-sms-online/switzerland/41789990001",
                    t_drop - timedelta(minutes=1), 0,
                ),
                "temp_number": NumberRecord(
                    "temp_number", "+447460990002", "GB",
                    "https://temp-number.com/temporary-numbers/united-kingdom/447460990002",
                    t_drop - timedelta(minutes=3), 14,
                ),
                "anosim": NumberRecord(
                    "anosim", "+31699990003", "NL",
                    "https://anosim.net/online-sms/netherlands/31699990003",
                    None, 0,  # 0-SMS virgin Anosim inbox!
                ),
                "freeussms": NumberRecord(
                    "freeussms", "+15169990004", "US",
                    "https://freeussms.com/numbers/15169990004/",
                    None, 4,
                ),
            }
            drop_adapters = {
                k: StubAdapter(k, AdapterFetchResult(k, seeded[k] + [fresh_drops[k]], complete_fetch=True))
                for k in seeded
            }
            store_drop = StateStore(state_dir)
            n_drop = RecordingNotifier()
            out_drop = radar.run_single_pass(
                list(drop_adapters.keys()), store_drop, n_drop, mode="sweep", now_utc=t_drop, adapters=drop_adapters
            )
            self.assertEqual(out_drop["total_alerts"], 4)
            self.assertEqual(len(n_drop.payloads), 4)

            sent_e164s = {p["actions"][1]["value"] for p in n_drop.payloads}
            self.assertEqual(
                sent_e164s,
                {"+41789990001", "+447460990002", "+31699990003", "+15169990004"},
            )
            for payload in n_drop.payloads:
                self.assertNotIn("tags", payload)
                self.assertIn("PKT", payload["message"])
                self.assertEqual(len(payload["actions"]), 3)
            # Verify 0-SMS Anosim virgin badge + FreeUSSMS US priority 5
            by_e164 = {p["actions"][1]["value"]: p for p in n_drop.payloads}
            self.assertIn("Anosim \u2022 Netherlands \u2022 \U0001f7e2 Virgin (0 SMS)", by_e164["+31699990003"]["message"])
            self.assertIn("TempNumber \u2022 UK \u2022 \U0001f7e1 Active (14 SMS)", by_e164["+447460990002"]["message"])
            self.assertEqual(by_e164["+15169990004"]["priority"], 5)

            state_after_drop = {p.name: p.read_bytes() for p in state_dir.glob("*.json")}

            # Step 3: Immediate second pass emits 0 alerts and leaves state/ byte-for-byte identical
            store_re = StateStore(state_dir)
            n_re = RecordingNotifier()
            out_re = radar.run_single_pass(
                list(drop_adapters.keys()), store_re, n_re, mode="sweep",
                now_utc=t_drop + timedelta(minutes=5), adapters=drop_adapters,
            )
            self.assertEqual(out_re["total_alerts"], 0)
            self.assertFalse(out_re["state_changed"])
            self.assertEqual(state_after_drop, {p.name: p.read_bytes() for p in state_dir.glob("*.json")})

    def test_fast_first_streaming_alerts_freeussms_before_anosim_fetches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            events: list[str] = []

            class TimelineNotifier(RecordingNotifier):
                def send_payload(self, payload: dict) -> tuple[bool, int, str]:
                    events.append(f"alert:{payload['actions'][1]['value']}")
                    return super().send_payload(payload)

            class TimelineAdapter(BaseAdapter):
                def __init__(self, name: str, recs: list[NumberRecord]) -> None:
                    self.name = name
                    self._recs = recs

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    events.append(f"fetch:{self.name}")
                    return AdapterFetchResult(self.name, list(self._recs), complete_fetch=True)

            notifier = TimelineNotifier()
            f_rec = NumberRecord("freeussms", "+15167770001", "US", "https://freeussms.com/numbers/15167770001/", None, 0)
            a_rec = NumberRecord("anosim", "+447460770002", "GB", "https://anosim.net/online-sms/unitedkingdom/447460770002", None, 0)
            adapters = {
                "proxied": TimelineAdapter("proxied", []),
                "temp_number": TimelineAdapter("temp_number", []),
                "anosim": TimelineAdapter("anosim", [a_rec]),
                "freeussms": TimelineAdapter("freeussms", [f_rec]),
            }

            out = radar.run_single_pass(
                ["proxied", "temp_number", "anosim", "freeussms"],
                store,
                notifier,
                mode="sweep",
                now_utc=NOW,
                adapters=adapters,
            )
            self.assertEqual(out["total_alerts"], 2)
            # Fast-first fetch order: freeussms -> temp_number -> proxied -> anosim
            fetch_seq = [e.split(":")[1] for e in events if e.startswith("fetch:")]
            self.assertEqual(fetch_seq, ["freeussms", "temp_number", "proxied", "anosim"])
            # FreeUSSMS alert MUST fire BEFORE anosim even starts fetching!
            self.assertLess(events.index("alert:+15167770001"), events.index("fetch:anosim"))

    def test_express_fast_lane_quiet_passes_preserve_active_count_and_zero_commits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            store = StateStore(state_dir)
            # Seed 80 active anosim numbers + 1 freeussms number
            anosim_80 = [
                NumberRecord("anosim", f"+491761527{i:04d}", "DE", f"https://anosim.net/online-sms/germany/491761527{i:04d}", None, 5)
                for i in range(80)
            ]
            f_existing = [
                NumberRecord("freeussms", "+15163470001", "US", "https://freeussms.com/numbers/15163470001/", None, 4)
            ]
            tn_existing = [
                NumberRecord("temp_number", "+447460000001", "GB", "https://temp-number.com/temporary-numbers/united-kingdom/447460000001", NOW - timedelta(minutes=10), 2)
            ]
            seed_adapters = {
                "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [], complete_fetch=True)),
                "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", tn_existing, complete_fetch=True)),
                "anosim": StubAdapter("anosim", AdapterFetchResult("anosim", anosim_80, complete_fetch=True)),
                "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", f_existing, complete_fetch=True)),
            }
            radar.run_single_pass(list(seed_adapters.keys()), store, RecordingNotifier(), mode="seed", now_utc=NOW, adapters=seed_adapters)
            self.assertEqual(store.get_provider("anosim")["activeCount"], 80)
            before_bytes = {p.name: p.read_bytes() for p in state_dir.glob("*.json")}

            clock = {"dt": datetime(2026, 12, 3, 10, 0, 25, tzinfo=timezone.utc), "mono": 25.0}
            sleeps: list[float] = []
            polled_providers: list[str] = []

            class ExpressStub(BaseAdapter):
                def __init__(self, name: str, recs: list[NumberRecord]) -> None:
                    self.name = name
                    self._recs = recs

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    polled_providers.append(self.name)
                    return AdapterFetchResult(self.name, list(self._recs), complete_fetch=True)

            def fake_sleep(sec: float) -> None:
                sleeps.append(round(sec, 2))
                clock["mono"] += sec
                clock["dt"] += timedelta(seconds=sec)

            express_adapters = {
                "freeussms": ExpressStub("freeussms", f_existing),
                "temp_number": ExpressStub("temp_number", tn_existing),
                "proxied": ExpressStub("proxied", []),
                "anosim": ExpressStub("anosim", anosim_80),
            }
            notifier = RecordingNotifier()
            res = radar.run_express_fast_lane(
                store,
                notifier,
                run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 0, 10, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: clock["dt"],
                sleep_fn=fake_sleep,
                monotonic_fn=lambda: clock["mono"],
                adapters=express_adapters,
            )
            # Fast boot (10:00:10Z -> hard_stop=10:04:10Z): executes all 3 Express passes (T+70/140/205s) on freeussms, temp_number, proxied (never anosim!)
            self.assertEqual(res["passes_completed"], 3)
            self.assertEqual(res["total_alerts"], 0)
            self.assertIsNone(res["abort_reason"])
            self.assertEqual(res["exit_reason"], "completed_all_passes")
            self.assertFalse(res["state_changed"])
            self.assertEqual(sleeps, [45.0, 70.0, 65.0])
            self.assertEqual(
                polled_providers,
                [
                    "freeussms", "temp_number", "proxied",
                    "freeussms", "temp_number", "proxied",
                    "freeussms", "temp_number", "proxied",
                ],
            )
            self.assertLessEqual(clock["dt"], datetime(2026, 12, 3, 10, 4, 10, tzinfo=timezone.utc))
            self.assertEqual(store.get_provider("anosim")["activeCount"], 80)
            self.assertEqual(before_bytes, {p.name: p.read_bytes() for p in state_dir.glob("*.json")})

    def test_express_fast_lane_early_exit_on_drop_lockout_governor_and_zero_penalty_error(self) -> None:
        # 1. Early exit on real drop at T+70s (Passes 2 & 3 skipped!)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock = {"dt": datetime(2026, 12, 3, 10, 0, 20, tzinfo=timezone.utc), "mono": 20.0}
            f_drop = NumberRecord("freeussms", "+15169998888", "US", "https://freeussms.com/numbers/15169998888/", None, 0)

            class DropAdapter(BaseAdapter):
                def __init__(self, name: str, recs: list[NumberRecord]) -> None:
                    self.name = name
                    self._recs = recs
                    self.calls = 0

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    self.calls += 1
                    return AdapterFetchResult(self.name, list(self._recs), complete_fetch=True)

            fa = DropAdapter("freeussms", [f_drop])
            ta = DropAdapter("temp_number", [])
            pa = DropAdapter("proxied", [])
            res = radar.run_express_fast_lane(
                store, notifier, run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 0, 10, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: clock["dt"],
                sleep_fn=lambda s: (clock.__setitem__("mono", clock["mono"] + s), clock.__setitem__("dt", clock["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock["mono"],
                adapters={"freeussms": fa, "temp_number": ta, "proxied": pa},
            )
            self.assertEqual(res["passes_completed"], 1)
            self.assertEqual(res["total_alerts"], 1)
            self.assertEqual(res["abort_reason"], "drop_captured")
            self.assertTrue(res["state_changed"])
            self.assertEqual(fa.calls, 1)
            self.assertIn("+15169998888", store.get_provider("freeussms")["seen"])

        # 2. Burst-window lockout (02:25:30 UTC -> Pass 1 at 02:26:20 ok; Pass 2 at 02:27:30 blocked!)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock = {"dt": datetime(2026, 12, 3, 2, 25, 30, tzinfo=timezone.utc), "mono": 20.0}
            self.assertTrue(radar.is_in_burst_lockout(datetime(2026, 12, 3, 2, 27, 0, tzinfo=timezone.utc)))
            self.assertTrue(radar.is_in_burst_lockout(datetime(2026, 12, 3, 14, 27, 30, tzinfo=timezone.utc)))
            self.assertFalse(radar.is_in_burst_lockout(datetime(2026, 12, 3, 2, 26, 59, tzinfo=timezone.utc)))

            class QuietAdapter(BaseAdapter):
                def __init__(self, name: str) -> None:
                    self.name = name

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    return AdapterFetchResult(self.name, [], complete_fetch=True)

            res_lock = radar.run_express_fast_lane(
                store, notifier, run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 2, 25, 10, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: clock["dt"],
                sleep_fn=lambda s: (clock.__setitem__("mono", clock["mono"] + s), clock.__setitem__("dt", clock["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock["mono"],
                adapters={"freeussms": QuietAdapter("freeussms"), "temp_number": QuietAdapter("temp_number"), "proxied": QuietAdapter("proxied")},
            )
            self.assertEqual(res_lock["passes_completed"], 1)
            self.assertEqual(res_lock["abort_reason"], "burst_lockout")

        # 3a. Slow boot (10:02:10Z -> hard_stop=10:04:10Z): runs Pass 1 at 10:03:20Z, skips Pass 2 (10:04:30Z > hard_stop)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock_slow = {"dt": datetime(2026, 12, 3, 10, 2, 25, tzinfo=timezone.utc), "mono": 15.0}
            res_slow = radar.run_express_fast_lane(
                store, notifier, run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 2, 10, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: clock_slow["dt"],
                sleep_fn=lambda s: (clock_slow.__setitem__("mono", clock_slow["mono"] + s), clock_slow.__setitem__("dt", clock_slow["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock_slow["mono"],
                adapters={
                    "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], True)),
                    "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], True)),
                    "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [], True)),
                },
            )
            self.assertEqual(res_slow["passes_completed"], 1)
            self.assertEqual(res_slow["exit_reason"], "deadline_guard_stop")
            self.assertLessEqual(clock_slow["dt"], datetime(2026, 12, 3, 10, 4, 10, tzinfo=timezone.utc))

        # 3b. Ultra-slow boot (now >= hard_stop - 15s, e.g. 10:03:58Z): skips Express completely!
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            res_ultra = radar.run_express_fast_lane(
                store, notifier, run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 3, 40, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: datetime(2026, 12, 3, 10, 3, 58, tzinfo=timezone.utc),
                sleep_fn=lambda s: None,
                monotonic_fn=lambda: 18.0,
                adapters={
                    "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], True)),
                    "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], True)),
                },
            )
            self.assertEqual(res_ultra["passes_completed"], 0)
            self.assertEqual(res_ultra["exit_reason"], "deadline_guard_stop")

        # 4. Transient 503 during Express Pass 1 aborts cleanly with ZERO consecutiveFailures penalty
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock = {"dt": datetime(2026, 12, 3, 10, 0, 20, tzinfo=timezone.utc), "mono": 20.0}

            class FailTemp(BaseAdapter):
                name = "temp_number"

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    return AdapterFetchResult("temp_number", [], complete_fetch=False, error="HTTP 503")

            res_err = radar.run_express_fast_lane(
                store, notifier, run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 0, 10, tzinfo=timezone.utc),
                enable_sse=False,
                now_fn=lambda: clock["dt"],
                sleep_fn=lambda s: (clock.__setitem__("mono", clock["mono"] + s), clock.__setitem__("dt", clock["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock["mono"],
                adapters={
                    "freeussms": StubAdapter("freeussms", AdapterFetchResult("freeussms", [], True)),
                    "temp_number": FailTemp(),
                },
            )
            self.assertEqual(res_err["passes_completed"], 0)
            self.assertEqual(res_err["abort_reason"], "transient_error")
            self.assertEqual(store.get_provider("temp_number")["consecutiveFailures"], 0)

    def test_temp_number_1_50_seeded_failsafe_silently_absorbs_first_run_then_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            # Pre-existing state WITHOUT temp_number_1_50_seeded flag (simulates push race before pre-seed)
            tn_state = store.get_provider("temp_number")
            tn_state["seen"]["+447460000001"] = {"firstSeenAt": to_iso_utc(NOW - timedelta(hours=3)), "createdAt": None}
            self.assertNotIn("temp_number_1_50_seeded", tn_state)

            initial_zero_sms = [
                NumberRecord("temp_number", "+3197058020001", "NL", "https://temp-number.com/temporary-numbers/netherlands/3197058020001", NOW - timedelta(minutes=2), 0),
                NumberRecord("temp_number", "+447460000002", "GB", "https://temp-number.com/temporary-numbers/united-kingdom/447460000002", NOW - timedelta(minutes=1), 0),
            ]
            s1 = radar.process_provider_result(
                AdapterFetchResult("temp_number", initial_zero_sms, complete_fetch=True),
                store, notifier, mode="sweep", now_utc=NOW,
            )
            # Zero stale alerts emitted; cards silently absorbed & failsafe flag marked True!
            self.assertEqual(s1["alerts_sent"], 0)
            self.assertEqual(len(notifier.payloads), 0)
            self.assertTrue(store.get_provider("temp_number").get("temp_number_1_50_seeded"))
            self.assertIn("+3197058020001", store.get_provider("temp_number")["seen"])
            self.assertIn("+447460000002", store.get_provider("temp_number")["seen"])

            # Subsequent run with a brand-new 0-SMS drop alerts normally!
            new_drop = NumberRecord("temp_number", "+12266419999", "US", "https://temp-number.com/temporary-numbers/united-states/12266419999", NOW + timedelta(minutes=5), 0)
            s2 = radar.process_provider_result(
                AdapterFetchResult("temp_number", initial_zero_sms + [new_drop], complete_fetch=True),
                store, notifier, mode="sweep", now_utc=NOW + timedelta(minutes=5),
            )
            self.assertEqual(s2["alerts_sent"], 1)
            self.assertEqual(notifier.payloads[0]["actions"][1]["value"], "+12266419999")

    def test_sse_trailing_edge_15s_debounce_coalescing_and_max_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            clock = {"dt": datetime(2026, 12, 3, 10, 0, 20, tzinfo=timezone.utc), "mono": 20.0}
            sse_fetch_times: list[float] = []

            class FakeWatcher:
                def __init__(self, schedule: list[tuple[float, str]]) -> None:
                    self._schedule = list(schedule)
                    self.stopped = False

                def start(self) -> None:
                    pass

                def stop(self, timeout: float = 3.0) -> float:
                    self.stopped = True
                    return 0.01

                def drain_latest_revision(self) -> tuple[float, str] | None:
                    latest = None
                    remaining = []
                    for ev_m, rev in self._schedule:
                        if ev_m <= clock["mono"]:
                            latest = (ev_m, rev)
                        else:
                            remaining.append((ev_m, rev))
                    self._schedule = remaining
                    return latest

            class TrackingFreeUSSMS(BaseAdapter):
                name = "freeussms"

                def __init__(self) -> None:
                    self.calls = 0

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    self.calls += 1
                    sse_fetch_times.append(round(clock["mono"], 2))
                    return AdapterFetchResult("freeussms", [], complete_fetch=True, revision=f"rev-{self.calls}")

            # Last Pass-0 fetch was at T=20s; SSE events arrive during 15s cooldown at T=22s and T=25s!
            # Trailing-edge debounce MUST coalesce them and automatically fetch right at T=35s (NOT drop them!).
            # Also schedule 5 more revision bumps separated by 16s to verify max_sse_fetches=2 cap.
            watcher = FakeWatcher([
                (22.0, "rev-A"),
                (25.0, "rev-B"),
                (52.0, "rev-C"),
                (80.0, "rev-D"),
            ])
            fu_adapter = TrackingFreeUSSMS()
            res = radar.run_express_fast_lane(
                store,
                notifier,
                run_start_mono=0.0,
                run_start_utc=datetime(2026, 12, 3, 10, 0, 10, tzinfo=timezone.utc),
                pass_offsets=(120.0,),  # Single Express pass far out so we observe SSE fetches cleanly
                initial_freeussms_revision="rev-0",
                last_freeussms_fetch_mono=20.0,
                sse_watcher=watcher,  # type: ignore[arg-type]
                sse_debounce_seconds=15.0,
                max_sse_fetches=2,
                wake_interval_seconds=0.5,
                now_fn=lambda: clock["dt"],
                sleep_fn=lambda s: (clock.__setitem__("mono", clock["mono"] + s), clock.__setitem__("dt", clock["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock["mono"],
                adapters={
                    "freeussms": fu_adapter,
                    "temp_number": StubAdapter("temp_number", AdapterFetchResult("temp_number", [], True)),
                    "proxied": StubAdapter("proxied", AdapterFetchResult("proxied", [], True)),
                },
            )
            self.assertTrue(watcher.stopped)
            # Trailing-edge fetch #1 fired at exactly T=35.0s (20+15), fetch #2 at T=52.0s, T=80s capped by max_sse_fetches=2!
            self.assertEqual(res["sse_fetches_executed"], 2)
            self.assertEqual(sse_fetch_times[0], 35.0)
            self.assertEqual(sse_fetch_times[1], 52.0)
            # Plus 1 scheduled Express pass at T=120.0s
            self.assertEqual(sse_fetch_times[2], 120.0)

    def test_burst_evening_early_completion_handoff_zero_blackout_until_144910(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            notifier = RecordingNotifier()
            # Start evening burst at 14:29:00 UTC; TempNumber drops early at 14:30:30 UTC!
            clock = {"dt": datetime(2026, 12, 3, 14, 29, 0, tzinfo=timezone.utc), "mono": 0.0}
            anosim_times: list[datetime] = []
            freeussms_times: list[datetime] = []

            class EveningAdapter(BaseAdapter):
                def __init__(self, name: str) -> None:
                    self.name = name
                    self._dropped = False

                def fetch(self, client, mode="sweep", known_seen=None, now_utc=None, target_isos=None) -> AdapterFetchResult:
                    dt = now_utc or clock["dt"]
                    if self.name == "anosim":
                        anosim_times.append(dt)
                    elif self.name == "freeussms":
                        freeussms_times.append(dt)
                    elif self.name == "temp_number" and not self._dropped and dt >= datetime(2026, 12, 3, 14, 30, 30, tzinfo=timezone.utc):
                        self._dropped = True
                        rec = NumberRecord("temp_number", "+447460888001", "GB", "https://t/1", dt, 0)
                        return AdapterFetchResult(self.name, [rec], complete_fetch=True)
                    return AdapterFetchResult(self.name, [], complete_fetch=True)

            adapters = {k: EveningAdapter(k) for k in ("proxied", "temp_number", "anosim", "freeussms")}
            radar.run_burst_evening(
                store,
                notifier,
                duration_minutes=22,
                allow_ip_handoff=False,
                now_fn=lambda: clock["dt"],
                sleep_fn=lambda s: (clock.__setitem__("mono", clock["mono"] + s), clock.__setitem__("dt", clock["dt"] + timedelta(seconds=s))),
                monotonic_fn=lambda: clock["mono"],
                adapters=adapters,
            )
            # Zero-blackout proof: kept running Express & anosim refreshes seamlessly until 14:49:10Z (never went dark at 14:32Z!)
            self.assertGreaterEqual(clock["dt"], datetime(2026, 12, 3, 14, 49, 0, tzinfo=timezone.utc))
            self.assertLessEqual(clock["dt"], datetime(2026, 12, 3, 14, 49, 25, tzinfo=timezone.utc))
            self.assertGreaterEqual(len(freeussms_times), 5)
            self.assertGreaterEqual(len(anosim_times), 3)
            # Verify max gap between consecutive anosim sweeps during the 20m window never exceeded 5.5m
            for i in range(1, len(anosim_times)):
                gap = (anosim_times[i] - anosim_times[i - 1]).total_seconds()
                self.assertLessEqual(gap, 330.0, f"Anosim blackout gap too large: {gap}s")


if __name__ == "__main__":
    unittest.main()
