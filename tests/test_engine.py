"""Unit tests for all 5 anti-spam shields, health badges, formatting, outage/recovery, and IP handoff."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import radar
from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import classify_health, extract_local_digits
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

    def test_burst_cap_cleanest_top_6_all_20_saved(self) -> None:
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
            self.assertEqual(summary["alerts_sent"], 6)
            self.assertEqual(len(store.get_provider("temp_number")["seen"]), 20)
            # Cleanest 6 are i=0..5 (sms_count 0,2,4,6,8,10), dispatched oldest-to-newest (i=0 first, i=5 last)
            sent_e164s = [p["actions"][1]["value"] for p in notifier.payloads]
            self.assertEqual(sent_e164s, [f"+44746064{i:04d}" for i in range(6)])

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


if __name__ == "__main__":
    unittest.main()
