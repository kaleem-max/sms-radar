#!/usr/bin/env python3
"""sms-radar — Modular zero-cost multi-provider SMS drop-alert engine."""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from adapters import ALL_ADAPTERS
from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import (
    MAX_ALERTS_PER_PROVIDER_SWEEP,
    PROVIDER_FAILURE_ALERT_THRESHOLD,
)
from core.http_client import HttpClient
from core.notifier import NtfyNotifier, scrub_secret
from core.state import (
    StateStore,
    is_eligible_for_alert,
    prune_provider_seen,
    select_burst_alerts,
    to_iso_utc,
)

ALL_PROVIDER_NAMES = list(ALL_ADAPTERS.keys())
FAST_FIRST_PROVIDER_ORDER: tuple[str, ...] = ("freeussms", "temp_number", "proxied", "anosim")
EXPRESS_ANOSIM_ISOS: tuple[str, ...] = ("US", "GB", "CA", "AU")
EXPRESS_PASS_OFFSETS_SECONDS: tuple[float, ...] = (85.0, 170.0)
EXPRESS_WALL_CEILING_SECONDS: float = 185.0


def order_providers_fast_first(provider_names: list[str]) -> list[str]:
    """Order providers fastest-first so fast JSON/HTML alerts stream before slower 24-fragment polls."""
    rank = {name: idx for idx, name in enumerate(FAST_FIRST_PROVIDER_ORDER)}
    return sorted(provider_names, key=lambda n: (rank.get(n, len(rank)), provider_names.index(n)))


def is_in_burst_lockout(dt_utc: datetime) -> bool:
    """Return True inside or immediately preceding burst windows (02:27–03:06 & 14:27–14:52 UTC)."""
    utc = dt_utc.astimezone(timezone.utc) if dt_utc.tzinfo is not None else dt_utc.replace(tzinfo=timezone.utc)
    sec_of_day = utc.hour * 3600 + utc.minute * 60 + utc.second
    # Morning burst window: 02:27:00..03:06:00 UTC (8820..11160)
    if 8820 <= sec_of_day <= 11160:
        return True
    # Evening burst window: 14:27:00..14:52:00 UTC (52020..53520)
    if 52020 <= sec_of_day <= 53520:
        return True
    return False


def log(msg: str, secret: str | None = None) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{ts}] {scrub_secret(msg, secret)}", flush=True)


def clamp_duration_minutes(raw: int | None, default: int) -> int:
    val = default if raw is None else int(raw)
    return max(1, min(42, val))


def compute_handoff_minutes(remaining_seconds: float, mode: str) -> int:
    if mode in ("sweep", "seed"):
        return 1
    return max(3, min(42, math.ceil(max(0.0, remaining_seconds) / 60.0)))


def write_github_output(retry_needed: bool, remaining_minutes: int) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not gh_out:
        return
    with open(gh_out, "a", encoding="utf-8") as fh:
        fh.write(f"retry_needed={'true' if retry_needed else 'false'}\n")
        fh.write(f"remaining_minutes={int(remaining_minutes)}\n")


def parse_provider_list(raw: str) -> list[str]:
    text = (raw or "all").strip().lower()
    if not text or text == "all":
        return list(ALL_PROVIDER_NAMES)
    selected: list[str] = []
    for part in text.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in ALL_ADAPTERS:
            raise ValueError(f"Unknown provider: {name!r} (valid: {', '.join(ALL_PROVIDER_NAMES)})")
        if name not in selected:
            selected.append(name)
    return selected or list(ALL_PROVIDER_NAMES)


def should_trigger_ip_handoff(
    results: list[AdapterFetchResult],
    allow_ip_handoff: bool,
) -> bool:
    """Trigger IP handoff ONLY when >= 2 providers hit Cloudflare 403 simultaneously."""
    if not allow_ip_handoff:
        return False
    challenged = sum(1 for r in results if r.cf_challenged)
    return challenged >= 2


def process_provider_result(
    result: AdapterFetchResult,
    store: StateStore,
    notifier: NtfyNotifier,
    mode: str,
    now_utc: datetime,
    log_prefix: str = "",
    provider_label: str | None = None,
) -> dict[str, Any]:
    """Process one AdapterFetchResult through all 5 anti-spam shields."""
    provider = result.provider
    label = provider_label or provider
    pstate = store.get_provider(provider)
    skipped: dict[str, int] = {
        "country": int(getattr(result, "country_skipped", 0)),
        "sms_over_60": 0,
        "age_over_6h": 0,
        "global_dedup": 0,
        "burst_cap": 0,
    }
    elapsed_sec = float(getattr(result, "elapsed_seconds", 0.0))
    summary: dict[str, Any] = {
        "provider": provider,
        "ok": result.ok,
        "complete_fetch": result.complete_fetch,
        "cf_challenged": result.cf_challenged,
        "live_count": len(result.numbers),
        "new_seen": 0,
        "eligible_count": 0,
        "alerts_sent": 0,
        "pruned": 0,
        "skipped": skipped,
        "elapsed_seconds": elapsed_sec,
        "error": result.error,
    }

    if not result.ok:
        pstate["consecutiveFailures"] = int(pstate.get("consecutiveFailures", 0)) + 1
        fails = pstate["consecutiveFailures"]
        log(
            f"WARN [{provider}] fetch failed (consecutiveFailures={fails}, "
            f"cf_challenged={result.cf_challenged}, elapsed={elapsed_sec:.2f}s): {result.error}",
            notifier.topic,
        )
        if (
            mode != "seed"
            and fails >= PROVIDER_FAILURE_ALERT_THRESHOLD
            and not pstate.get("degradedAlertSent", False)
        ):
            ok, status, detail = notifier.send_degraded_alert(provider)
            log(f"HEALTH [{provider}] degraded alert ok={ok} status={status} ({detail})", notifier.topic)
            pstate["degradedAlertSent"] = True
        return summary

    # Provider succeeded: check recovery transition
    if pstate.get("degradedAlertSent", False):
        if mode != "seed":
            ok, status, detail = notifier.send_recovered_alert(provider)
            log(f"HEALTH [{provider}] recovery alert ok={ok} status={status} ({detail})", notifier.topic)
        pstate["degradedAlertSent"] = False
        pstate["consecutiveFailures"] = 0
    elif int(pstate.get("consecutiveFailures", 0)) > 0:
        pstate["consecutiveFailures"] = 0

    # Only update activeCount on complete fetches (or initial bootstrap) to prevent partial-fetch commit churn
    if result.complete_fetch or int(pstate.get("activeCount", 0)) == 0:
        pstate["activeCount"] = len(result.numbers)

    # Shield 1, 2, 3, 5: Discover unseen numbers, global E.164 dedup, freshness/SMS gate, immediate memory insert
    eligible: list[NumberRecord] = []
    live_e164s: set[str] = set()
    for rec in result.numbers:
        live_e164s.add(rec.e164)
        if rec.e164 in pstate["seen"]:
            continue

        summary["new_seen"] += 1
        already_global = rec.e164 in store.global_seen
        # Shield 5: immediate in-memory dedup for all unseen numbers (alerted or skipped)
        store.record_seen(provider, rec, now_utc)

        if mode == "seed":
            continue
        if already_global:
            skipped["global_dedup"] += 1
            continue

        ok_alert, reason = is_eligible_for_alert(rec, now_utc)
        if ok_alert:
            eligible.append(rec)
        elif reason == "country_excluded":
            skipped["country"] += 1
        elif reason.startswith("sms_count_exceeded"):
            skipped["sms_over_60"] += 1
        elif reason.startswith("age_exceeded"):
            skipped["age_over_6h"] += 1

    summary["eligible_count"] = len(eligible)

    # Shield 5: Burst cap (top 6 cleanest/newest, dispatched oldest-to-newest)
    to_dispatch = select_burst_alerts(eligible, limit=MAX_ALERTS_PER_PROVIDER_SWEEP)
    skipped["burst_cap"] = max(0, len(eligible) - len(to_dispatch))
    for rec in to_dispatch:
        ok, status, detail, _payload = notifier.send_number_alert(rec, now_utc, is_test=False)
        if ok:
            summary["alerts_sent"] += 1
            log(
                f"ALERT [{provider}] sent {rec.e164} ({rec.country_iso}, sms={rec.sms_count}) HTTP {status}",
                notifier.topic,
            )
        else:
            log(
                f"WARN [{provider}] alert failed for {rec.e164}: status={status} ({detail})",
                notifier.topic,
            )

    if summary["alerts_sent"] > 0:
        pstate["lastDropAt"] = to_iso_utc(now_utc)

    # Shield 4: Live-safe 60-day pruning (strictly disabled on partial fetches)
    pruned = prune_provider_seen(
        pstate["seen"],
        live_e164s,
        now_utc,
        complete_fetch=result.complete_fetch,
    )
    summary["pruned"] = pruned

    log(
        f"{log_prefix}[{label}] fetched={len(result.numbers)} unseen={summary['new_seen']} "
        f"alerted={summary['alerts_sent']} skipped={{country:{skipped['country']}, "
        f"sms_over_60:{skipped['sms_over_60']}, age_over_6h:{skipped['age_over_6h']}, "
        f"global_dedup:{skipped['global_dedup']}, burst_cap:{skipped['burst_cap']}}} "
        f"complete={result.complete_fetch} elapsed={elapsed_sec:.2f}s",
        notifier.topic,
    )
    return summary


def pick_test_alert_record(results: list[AdapterFetchResult]) -> NumberRecord | None:
    """Pick cleanest live number from proxied or freeussms (fallback: any succeeded provider)."""
    by_provider = {r.provider: r for r in results if r.ok and r.numbers}
    preferred_order = ("proxied", "freeussms", "temp_number", "anosim")
    candidates: list[NumberRecord] = []
    for pname in preferred_order:
        res = by_provider.get(pname)
        if res:
            candidates.extend(res.numbers)
            if pname in ("proxied", "freeussms") and candidates:
                break
    if not candidates:
        return None
    candidates.sort(
        key=lambda r: (
            r.sms_count if r.sms_count is not None else 999,
            -(r.created_at.timestamp() if r.created_at else 0.0),
            r.e164,
        )
    )
    return candidates[0]


def fetch_single_provider(
    name: str,
    store: StateStore,
    mode: str,
    now_utc: datetime,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
    target_isos: list[str] | tuple[str, ...] | None = None,
) -> AdapterFetchResult:
    registry = adapters if adapters is not None else ALL_ADAPTERS
    adapter = registry[name]
    known = set(store.get_provider(name)["seen"].keys())
    client = (
        client_factory(adapter)
        if client_factory is not None
        else HttpClient(timeout=20, persist_cookies=adapter.requires_cookies)
    )
    t0 = time.perf_counter()
    try:
        if target_isos is not None:
            res = adapter.fetch(client, mode=mode, known_seen=known, now_utc=now_utc, target_isos=target_isos)  # type: ignore[call-arg]
        else:
            res = adapter.fetch(client, mode=mode, known_seen=known, now_utc=now_utc)
    except Exception as exc:
        res = AdapterFetchResult(
            provider=name,
            numbers=[],
            complete_fetch=False,
            cf_challenged=False,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if client_factory is None:
            client.close()
    res.elapsed_seconds = round(time.perf_counter() - t0, 2)
    return res


def fetch_providers(
    provider_names: list[str],
    store: StateStore,
    mode: str,
    now_utc: datetime,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
) -> list[AdapterFetchResult]:
    results: list[AdapterFetchResult] = []
    for name in provider_names:
        results.append(
            fetch_single_provider(
                name,
                store,
                mode=mode,
                now_utc=now_utc,
                adapters=adapters,
                client_factory=client_factory,
            )
        )
    return results


def run_single_pass(
    provider_names: list[str],
    store: StateStore,
    notifier: NtfyNotifier,
    mode: str,
    allow_ip_handoff: bool = False,
    remaining_seconds: float = 0.0,
    send_test_alert: bool = False,
    now_utc: datetime | None = None,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
) -> dict[str, Any]:
    """Run one fast-first streaming sweep across provider_names with smart multi-provider IP handoff."""
    now = now_utc or datetime.now(timezone.utc)
    ordered_names = order_providers_fast_first(provider_names) if len(provider_names) > 1 else list(provider_names)

    results: list[AdapterFetchResult] = []
    failed_results: list[AdapterFetchResult] = []
    summaries: list[dict[str, Any]] = []
    total_alerts = 0
    handoff = False
    test_payload: dict[str, Any] | None = None
    changed = False

    try:
        # Strategy 5: Fetch fastest-first and stream alerts on each successful provider immediately
        # without waiting for slower 24-fragment polls (e.g. anosim) to finish.
        for name in ordered_names:
            res = fetch_single_provider(
                name,
                store,
                mode=mode,
                now_utc=now,
                adapters=adapters,
                client_factory=client_factory,
            )
            results.append(res)
            if res.ok:
                s = process_provider_result(res, store, notifier, mode=mode, now_utc=now)
                summaries.append(s)
                total_alerts += int(s["alerts_sent"])
            else:
                # Buffer failures until all providers finish so multi-provider CF 403 IP handoff
                # can suppress consecutiveFailures increments on a burned runner IP.
                failed_results.append(res)

        handoff = should_trigger_ip_handoff(results, allow_ip_handoff=allow_ip_handoff)
        for res in failed_results:
            if handoff and res.cf_challenged:
                log(
                    f"HANDOFF [{res.provider}] skipping failure increment due to multi-provider CF 403",
                    notifier.topic,
                )
                continue
            s = process_provider_result(res, store, notifier, mode=mode, now_utc=now)
            summaries.append(s)
            total_alerts += int(s["alerts_sent"])

        if send_test_alert and mode == "sweep" and not handoff:
            test_rec = pick_test_alert_record(results)
            if test_rec is not None:
                ok, status, detail, payload = notifier.send_number_alert(test_rec, now, is_test=True)
                test_payload = payload
                log(
                    f"TEST_ALERT ok={ok} status={status} ({detail}) | "
                    f"Title={payload['title']} | Message={payload['message']}",
                    notifier.topic,
                )
            else:
                log("TEST_ALERT skipped: no provider returned live numbers", notifier.topic)
    finally:
        changed = store.save_all(ALL_PROVIDER_NAMES, now)

    handoff_mins = compute_handoff_minutes(remaining_seconds, mode) if handoff else 0

    return {
        "results": results,
        "summaries": summaries,
        "total_alerts": total_alerts,
        "handoff": handoff,
        "handoff_minutes": handoff_mins,
        "state_changed": changed,
        "test_payload": test_payload,
    }


def run_express_fast_lane(
    store: StateStore,
    notifier: NtfyNotifier,
    run_start_mono: float,
    *,
    now_fn: Any = None,
    sleep_fn: Any = None,
    monotonic_fn: Any = None,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
) -> dict[str, Any]:
    """Strategy 4 Express Fast-Lane: T+85s & T+170s passes on freeussms + anosim Tier-1 (US/GB/CA/AU).

    Hard guardrails:
    - Burst-window lockout (02:27–03:06 & 14:27–14:52 UTC) checked before sleep and upon wake
    - 185s hard wall-clock ceiling so job finishes cleanly before next */5 cron tick
    - Early exit on first real drop for immediate state commit
    - Transient errors abort remaining Express passes with ZERO consecutiveFailures penalty
    - Subset Anosim fetches enforce complete_fetch=False -> zero pruning & zero activeCount churn
    """
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    passes_completed = 0
    total_alerts = 0
    abort_reason: str | None = None
    state_changed = False

    try:
        for pass_idx, target_offset in enumerate(EXPRESS_PASS_OFFSETS_SECONDS, start=1):
            elapsed = _mono() - run_start_mono
            if elapsed >= EXPRESS_WALL_CEILING_SECONDS:
                abort_reason = "wall_ceiling"
                log(
                    f"[express pass={pass_idx}/2] wall ceiling reached ({elapsed:.1f}s >= {EXPRESS_WALL_CEILING_SECONDS:.0f}s); exiting",
                    notifier.topic,
                )
                break

            sleep_sec = max(0.0, target_offset - elapsed)
            if elapsed + sleep_sec >= EXPRESS_WALL_CEILING_SECONDS:
                abort_reason = "wall_ceiling"
                log(
                    f"[express pass={pass_idx}/2] planned wake ({elapsed + sleep_sec:.1f}s) exceeds wall ceiling; exiting",
                    notifier.topic,
                )
                break

            now_utc = _now()
            wake_utc = now_utc + timedelta(seconds=sleep_sec)
            if is_in_burst_lockout(now_utc) or is_in_burst_lockout(wake_utc):
                abort_reason = "burst_lockout"
                log(
                    f"[express pass={pass_idx}/2] burst-window lockout ({wake_utc.strftime('%H:%M:%S UTC')}); exiting cleanly",
                    notifier.topic,
                )
                break

            if sleep_sec > 0.0:
                log(
                    f"[express pass={pass_idx}/2] sleeping {sleep_sec:.1f}s until T+{target_offset:.0f}s",
                    notifier.topic,
                )
                _sleep(sleep_sec)

            elapsed_after = _mono() - run_start_mono
            pass_now = _now()
            if elapsed_after >= EXPRESS_WALL_CEILING_SECONDS:
                abort_reason = "wall_ceiling"
                log(
                    f"[express pass={pass_idx}/2] wall ceiling reached after wake ({elapsed_after:.1f}s); exiting",
                    notifier.topic,
                )
                break
            if is_in_burst_lockout(pass_now):
                abort_reason = "burst_lockout"
                log(
                    f"[express pass={pass_idx}/2] entered burst-window lockout upon wake; exiting cleanly",
                    notifier.topic,
                )
                break

            prefix = f"[express pass={pass_idx}/2] "
            pass_alerts = 0

            # 1. FreeUSSMS (2 HTTP calls, fresh sticky-cookie session per pass)
            res_f = fetch_single_provider(
                "freeussms",
                store,
                mode="sweep",
                now_utc=pass_now,
                adapters=adapters,
                client_factory=client_factory,
            )
            if not res_f.ok:
                abort_reason = "transient_error"
                log(
                    f"{prefix}transient error on freeussms ({res_f.error}); aborting remaining express passes (zero failure penalty)",
                    notifier.topic,
                )
                break
            sf = process_provider_result(res_f, store, notifier, mode="sweep", now_utc=pass_now, log_prefix=prefix)
            pass_alerts += int(sf["alerts_sent"])

            if (_mono() - run_start_mono) >= EXPRESS_WALL_CEILING_SECONDS:
                abort_reason = "wall_ceiling"
                log(f"{prefix}wall ceiling reached before anosim-express; saving and exiting", notifier.topic)
                if pass_alerts > 0:
                    total_alerts += pass_alerts
                break

            # 2. Anosim Express Tier-1 subset (US, GB, CA, AU -> complete_fetch=False strictly enforced)
            res_a = fetch_single_provider(
                "anosim",
                store,
                mode="sweep",
                now_utc=pass_now,
                adapters=adapters,
                client_factory=client_factory,
                target_isos=list(EXPRESS_ANOSIM_ISOS),
            )
            if not res_a.ok:
                abort_reason = "transient_error"
                log(
                    f"{prefix}transient error on anosim-express ({res_a.error}); aborting remaining express passes (zero failure penalty)",
                    notifier.topic,
                )
                if pass_alerts > 0:
                    total_alerts += pass_alerts
                break
            sa = process_provider_result(
                res_a,
                store,
                notifier,
                mode="sweep",
                now_utc=pass_now,
                log_prefix=prefix,
                provider_label="anosim-express",
            )
            pass_alerts += int(sa["alerts_sent"])

            passes_completed += 1
            total_alerts += pass_alerts

            if store.save_all(ALL_PROVIDER_NAMES, pass_now):
                state_changed = True

            if pass_alerts > 0:
                abort_reason = "drop_captured"
                log(
                    f"{prefix}fresh drop captured ({pass_alerts} alert(s)); exiting Express Fast-Lane early for immediate state commit",
                    notifier.topic,
                )
                break
    finally:
        if store.save_all(ALL_PROVIDER_NAMES, _now()):
            state_changed = True

    return {
        "passes_completed": passes_completed,
        "total_alerts": total_alerts,
        "abort_reason": abort_reason,
        "state_changed": state_changed,
    }


def run_burst_morning(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
    now_fn: Any = None,
    sleep_fn: Any = None,
    monotonic_fn: Any = None,
    adapters: dict[str, BaseAdapter] | None = None,
) -> tuple[bool, int]:
    """Bounded morning burst: TempNumber pre-03:00 watch (12s) -> Proxied 02:59:50–03:02:00 (6s) -> Anosim+FreeUSSMS."""
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    clamped = clamp_duration_minutes(duration_minutes, default=36)
    deadline = _mono() + clamped * 60.0
    temp_drop_captured = False
    proxied_drop_captured = False

    log(f"START burst_morning (clamped_duration={clamped}m)", notifier.topic)

    try:
        # Phase A: TempNumber watch until 02:59:50 UTC (12s active in 02:30–02:55 UTC, 120s backoff)
        while True:
            rem = deadline - _mono()
            now = _now()
            # Delayed start inside 03:00:00–03:02:59 UTC -> skip Phase A immediately into Proxied Phase B
            if now.hour == 3 and now.minute < 3:
                log("burst_morning: started inside 03:00–03:02 UTC window; entering Proxied Phase B immediately", notifier.topic)
                break
            if now.hour == 2 and (now.minute > 59 or (now.minute == 59 and now.second >= 50)):
                break
            if (now.hour not in (2, 3) and rem <= 180.0) or rem <= 30.0:
                break

            outcome = run_single_pass(
                ["temp_number"],
                store,
                notifier,
                mode="sweep",
                allow_ip_handoff=False,
                now_utc=now,
                adapters=adapters,
            )
            if outcome["total_alerts"] > 0 and not temp_drop_captured:
                temp_drop_captured = True
                log("burst_morning: TempNumber fresh batch captured; backing off to 120s (clamped to 02:59:50 UTC)", notifier.topic)

            now_after = _now()
            rem_after = deadline - _mono()
            if rem_after <= 2.0:
                break

            if now_after.hour == 3 and now_after.minute < 3:
                break

            in_active_temp_window = now_after.hour == 2 and 30 <= now_after.minute < 55
            if temp_drop_captured:
                sleep_sec = 120.0
            elif now_after.hour == 2 and not in_active_temp_window:
                sleep_sec = 120.0
            else:
                sleep_sec = 12.0

            # Never sleep past 02:30:00 UTC active TempNumber start or 02:59:50 UTC Proxied handoff
            if now_after.hour == 2:
                proxied_handoff = now_after.replace(hour=2, minute=59, second=50, microsecond=0)
                sec_to_proxied = (proxied_handoff - now_after).total_seconds()
                if sec_to_proxied <= 0.0:
                    break
                sleep_sec = min(sleep_sec, sec_to_proxied)
                if not temp_drop_captured and now_after.minute < 30:
                    active_start = now_after.replace(hour=2, minute=30, second=0, microsecond=0)
                    sec_to_active = (active_start - now_after).total_seconds()
                    if sec_to_active > 0.0:
                        sleep_sec = min(sleep_sec, sec_to_active)

            sleep_sec = min(sleep_sec, max(0.0, rem_after - 1.0))
            if sleep_sec <= 0.0:
                break
            _sleep(sleep_sec)

        # Phase B: Proxied 02:59:50–03:02:00 UTC precision burst (or up to 150s off-hour), 6s cadence
        proxied_end = min(deadline, _mono() + 150.0)
        while _mono() < proxied_end and not proxied_drop_captured:
            now = _now()
            if now.hour == 3 and now.minute >= 2:
                break
            outcome = run_single_pass(
                ["proxied"],
                store,
                notifier,
                mode="sweep",
                allow_ip_handoff=False,
                now_utc=now,
                adapters=adapters,
            )
            if outcome["total_alerts"] > 0:
                proxied_drop_captured = True
                log("burst_morning: Proxied drop captured; exiting Phase B early", notifier.topic)
                break
            rem_b = proxied_end - _mono()
            if rem_b <= 1.0:
                break
            _sleep(min(6.0, rem_b))

        # Phase C: Clean final sweep of Anosim + FreeUSSMS (with IP handoff enabled across both)
        rem_c = max(0.0, deadline - _mono())
        outcome_c = run_single_pass(
            ["anosim", "freeussms"],
            store,
            notifier,
            mode="sweep",
            allow_ip_handoff=allow_ip_handoff,
            remaining_seconds=rem_c,
            now_utc=_now(),
            adapters=adapters,
        )
        if outcome_c["handoff"]:
            return True, outcome_c["handoff_minutes"]
        return False, 0
    finally:
        store.save_all(ALL_PROVIDER_NAMES, _now())


def run_burst_evening(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
    now_fn: Any = None,
    sleep_fn: Any = None,
    monotonic_fn: Any = None,
    adapters: dict[str, BaseAdapter] | None = None,
) -> tuple[bool, int]:
    """Bounded evening burst: poll TempNumber every 12s; after capture do 1 straggler pass at +60s and exit."""
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    clamped = clamp_duration_minutes(duration_minutes, default=22)
    deadline = _mono() + clamped * 60.0
    log(f"START burst_evening (clamped_duration={clamped}m)", notifier.topic)

    try:
        while _mono() < deadline:
            now = _now()
            outcome = run_single_pass(
                ["temp_number"],
                store,
                notifier,
                mode="sweep",
                allow_ip_handoff=False,
                now_utc=now,
                adapters=adapters,
            )
            if outcome["total_alerts"] > 0:
                rem = deadline - _mono()
                if rem > 5.0:
                    wait = min(60.0, rem)
                    log(
                        f"burst_evening: TempNumber drop captured; sleeping {int(wait)}s for final straggler check",
                        notifier.topic,
                    )
                    _sleep(wait)
                    run_single_pass(
                        ["temp_number"],
                        store,
                        notifier,
                        mode="sweep",
                        allow_ip_handoff=False,
                        now_utc=_now(),
                        adapters=adapters,
                    )
                log("burst_evening: exiting cleanly early after drop capture", notifier.topic)
                return False, 0

            rem = deadline - _mono()
            if rem <= 1.0:
                break
            _sleep(min(12.0, rem))

        return False, 0
    finally:
        store.save_all(ALL_PROVIDER_NAMES, _now())


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="sms-radar multi-provider drop alert engine")
    parser.add_argument(
        "--mode",
        choices=("sweep", "seed", "burst_morning", "burst_evening"),
        default="sweep",
    )
    parser.add_argument("--providers", default="all", help="Comma-separated providers or 'all'")
    parser.add_argument("--duration-minutes", type=int, default=None)
    parser.add_argument("--allow-ip-handoff", action="store_true")
    parser.add_argument("--send-test-alert", action="store_true")
    parser.add_argument("--express-loop", action="store_true")
    parser.add_argument("--state-dir", default="state")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    run_start_mono = time.monotonic()
    args = build_arg_parser().parse_args(argv)
    providers = parse_provider_list(args.providers)
    topic = os.environ.get("NTFY_TOPIC", "").strip()

    store = StateStore(Path(args.state_dir))
    notifier = NtfyNotifier(topic=topic, dry_run=args.dry_run)

    retry_needed = False
    remaining_minutes = 0

    if args.mode in ("sweep", "seed"):
        outcome = run_single_pass(
            providers,
            store,
            notifier,
            mode=args.mode,
            allow_ip_handoff=args.allow_ip_handoff,
            remaining_seconds=60.0,
            send_test_alert=bool(args.send_test_alert and args.mode == "sweep"),
        )
        retry_needed = bool(outcome["handoff"])
        remaining_minutes = int(outcome["handoff_minutes"])

        if (
            args.mode == "sweep"
            and args.express_loop
            and not args.send_test_alert
            and set(providers) == set(ALL_PROVIDER_NAMES)
            and not retry_needed
        ):
            if outcome["total_alerts"] > 0:
                log(
                    f"[express] T+0s captured {outcome['total_alerts']} alert(s); skipping Express passes for immediate state commit",
                    topic,
                )
            else:
                run_express_fast_lane(store, notifier, run_start_mono=run_start_mono)
    elif args.mode == "burst_morning":
        dur = clamp_duration_minutes(args.duration_minutes, default=36)
        retry_needed, remaining_minutes = run_burst_morning(
            store, notifier, duration_minutes=dur, allow_ip_handoff=args.allow_ip_handoff
        )
    elif args.mode == "burst_evening":
        dur = clamp_duration_minutes(args.duration_minutes, default=22)
        retry_needed, remaining_minutes = run_burst_evening(
            store, notifier, duration_minutes=dur, allow_ip_handoff=args.allow_ip_handoff
        )

    write_github_output(retry_needed=retry_needed, remaining_minutes=remaining_minutes)
    log(
        f"DONE mode={args.mode} alerts_sent={notifier.sent_count} "
        f"retry_needed={retry_needed} remaining_minutes={remaining_minutes}",
        topic,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
