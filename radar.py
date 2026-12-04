#!/usr/bin/env python3
"""sms-radar — Modular zero-cost multi-provider SMS drop-alert engine (Phase 2 hardened)."""

from __future__ import annotations

import argparse
import math
import os
import signal
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from adapters import ALL_ADAPTERS
from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from adapters.freeussms import FreeUSSMSSSEWatcher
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

# Phase 2 Express Fast-Lane:
# - Proxied promoted via Door P4 (2 parallel bulk active GETs, ~0.65s).
# - FreeUSSMS backed by main-thread cookie reuse + signal-only 1s SSE daemon.
# - TempNumber backed by Door T1a (/temporary-numbers/1/50, 50 cards incl. 0-SMS virgin SIMs).
# - Anosim stays strictly on fresh Azure runner IPs every 5 min (23 countries < ~25 req/IP IIS cap).
EXPRESS_FAST_PROVIDERS: tuple[str, ...] = ("freeussms", "temp_number", "proxied")
EXPRESS_PASS_OFFSETS_SECONDS: tuple[float, ...] = (70.0, 140.0, 205.0)

# True UTC-Clock-Aware Governor constants (anchored to Cloudflare */5 nominal second :00)
CF_CHECK_SECOND: int = 0
TEARDOWN_BUFFER_SEC: float = 50.0
PASS_MARGIN_SEC: float = 15.0
SSE_FETCH_MARGIN_SEC: float = 10.0

# Signal-only SSE unified trailing-edge debounce & hard per-run cap
SSE_DEBOUNCE_SECONDS: float = 15.0
SSE_WAKE_INTERVAL_SECONDS: float = 0.5
MAX_SSE_FETCHES_PER_RUN: int = 10

# Zero-blackout interleaved burst freshness constants
NON_BURST_FRESHNESS_SECONDS: float = 270.0  # 4.5 minutes
FINAL_SWEEP_STALE_SECONDS: float = 240.0    # 4.0 minutes
PROXIED_BURST_BASE_CADENCE_SEC: float = 2.0
PROXIED_BURST_MAX_BACKOFF_SEC: float = 16.0

# Backward-compatible constant alias
EXPRESS_WALL_CEILING_SECONDS: float = 242.0


def order_providers_fast_first(provider_names: list[str]) -> list[str]:
    """Order providers fastest-first so fast JSON/HTML alerts stream before slower 23-fragment polls."""
    rank = {name: idx for idx, name in enumerate(FAST_FIRST_PROVIDER_ORDER)}
    return sorted(provider_names, key=lambda n: (rank.get(n, len(rank)), provider_names.index(n)))


def is_in_cf_burst_suppression(dt_utc: datetime) -> bool:
    """Mirror cf-trigger/src/index.js exact */5 suppression windows (02:28–03:04 & 14:28–14:49 UTC)."""
    utc = dt_utc.astimezone(timezone.utc) if dt_utc.tzinfo is not None else dt_utc.replace(tzinfo=timezone.utc)
    min_of_day = utc.hour * 60 + utc.minute
    return (148 <= min_of_day <= 184) or (868 <= min_of_day <= 889)


def is_in_burst_lockout(dt_utc: datetime) -> bool:
    """Return True inside or immediately preceding burst windows (02:27–03:04:59 & 14:27–14:49:59 UTC)."""
    utc = dt_utc.astimezone(timezone.utc) if dt_utc.tzinfo is not None else dt_utc.replace(tzinfo=timezone.utc)
    sec_of_day = utc.hour * 3600 + utc.minute * 60 + utc.second
    # Morning burst window: 02:27:00..03:04:59 UTC (8820..11099); 03:05:00 UTC is active!
    if 8820 <= sec_of_day <= 11099:
        return True
    # Evening burst window: 14:27:00..14:49:59 UTC (52020..53399); 14:50:00 UTC is active!
    if 52020 <= sec_of_day <= 53399:
        return True
    return False


def compute_next_cf_check_utc(
    ref_utc: datetime,
    *,
    cf_check_second: int = CF_CHECK_SECOND,
    skip_suppressed: bool = False,
) -> datetime:
    """Compute the exact upcoming Cloudflare */5 cron tick strictly after `ref_utc`.

    Conservatively anchored to `cf_check_second=0` (:00, :05, :10, ..., :55) so even if
    Cloudflare shifts cron jitter between :00 and :57, teardown always completes first.
    When `skip_suppressed=True`, skips ticks suppressed by cf-trigger burst guards so burst
    runs hand off cleanly right before the next ACTIVE */5 tick (03:05:00Z / 14:50:00Z).
    """
    utc = ref_utc.astimezone(timezone.utc) if ref_utc.tzinfo is not None else ref_utc.replace(tzinfo=timezone.utc)
    base_min = (utc.minute // 5) * 5
    candidate = utc.replace(minute=base_min, second=cf_check_second, microsecond=0)
    if candidate <= utc:
        candidate += timedelta(minutes=5)
    if skip_suppressed:
        guard = 0
        while is_in_cf_burst_suppression(candidate) and guard < 24:
            candidate += timedelta(minutes=5)
            guard += 1
    return candidate


def compute_hard_stop_utc(
    ref_utc: datetime,
    *,
    cf_check_second: int = CF_CHECK_SECOND,
    teardown_buffer_sec: float = TEARDOWN_BUFFER_SEC,
    skip_suppressed: bool = False,
) -> tuple[datetime, datetime]:
    """Return (next_cf_check_utc, hard_stop_utc = next_cf_check_utc - teardown_buffer_sec)."""
    next_cf = compute_next_cf_check_utc(
        ref_utc,
        cf_check_second=cf_check_second,
        skip_suppressed=skip_suppressed,
    )
    hard_stop = next_cf - timedelta(seconds=teardown_buffer_sec)
    return next_cf, hard_stop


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


class ClientPool:
    """Manages one persistent, thread-safe HttpClient per provider for a runner lifecycle."""

    def __init__(self, client_factory: Callable[[BaseAdapter], Any] | None = None) -> None:
        self._client_factory = client_factory
        self._clients: dict[str, Any] = {}

    def get(self, adapter: BaseAdapter) -> Any:
        if self._client_factory is not None:
            return self._client_factory(adapter)
        client = self._clients.get(adapter.name)
        if client is None:
            client = HttpClient(timeout=(5.0, 15.0), persist_cookies=adapter.requires_cookies)
            self._clients[adapter.name] = client
        return client

    def close_all(self) -> None:
        for client in self._clients.values():
            try:
                client.close()
            except Exception:
                pass
        self._clients.clear()


def process_provider_result(
    result: AdapterFetchResult,
    store: StateStore,
    notifier: NtfyNotifier,
    mode: str,
    now_utc: datetime,
    log_prefix: str = "",
    provider_label: str | None = None,
) -> dict[str, Any]:
    """Process one AdapterFetchResult through all 5 anti-spam shields + TempNumber failsafe."""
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
    health_status = result.health_status
    summary: dict[str, Any] = {
        "provider": provider,
        "ok": result.ok,
        "status": health_status,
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
        "failed_countries": dict(result.failed_countries),
        "retry_recoveries": int(result.retry_recoveries),
        "revision": result.revision,
    }

    if not result.ok:
        pstate["consecutiveFailures"] = int(pstate.get("consecutiveFailures", 0)) + 1
        fails = pstate["consecutiveFailures"]
        log(
            f"WARN [{provider}] fetch failed (status=failed, consecutiveFailures={fails}, "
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

    # Loud observability for partial/degraded fetches (e.g., Anosim partial 503 or Proxied 1-of-2 pool failure)
    if health_status == "degraded":
        log(
            f"WARN {log_prefix}[{label}] DEGRADED partial fetch "
            f"(status=degraded, fetched={len(result.numbers)}, failed={result.failed_countries}, "
            f"retry_recoveries={result.retry_recoveries}, complete={result.complete_fetch}, elapsed={elapsed_sec:.2f}s)",
            notifier.topic,
        )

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

    # Layer 2 Cutover Failsafe for TempNumber /temporary-numbers/1/50:
    # If pre-1/50 state already has seen entries AND temp_number_1_50_seeded is absent,
    # silently absorb all currently unseen 0-SMS cards without firing alerts, then set flag=True.
    absorb_initial_zero_sms = False
    if provider == "temp_number":
        if mode == "seed" and result.complete_fetch:
            pstate["temp_number_1_50_seeded"] = True
        elif mode != "seed" and not pstate.get("temp_number_1_50_seeded", False):
            if len(pstate["seen"]) > 0:
                absorb_initial_zero_sms = True
            else:
                pstate["temp_number_1_50_seeded"] = True

    absorbed_zero_sms_count = 0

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
        if absorb_initial_zero_sms and rec.sms_count == 0:
            absorbed_zero_sms_count += 1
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

    if absorb_initial_zero_sms:
        pstate["temp_number_1_50_seeded"] = True
        log(
            f"{log_prefix}[temp_number] failsafe: temp_number_1_50_seeded absent on pre-existing state; "
            f"silently absorbed {absorbed_zero_sms_count} initial 0-SMS card(s) and set marker=true",
            notifier.topic,
        )

    summary["eligible_count"] = len(eligible)

    # Shield 5: Burst cap (top 8 cleanest/newest, dispatched immediately in reverse priority)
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

    # Shield 4: Live-safe 60-day pruning (strictly disabled on partial/degraded fetches)
    pruned = prune_provider_seen(
        pstate["seen"],
        live_e164s,
        now_utc,
        complete_fetch=result.complete_fetch,
    )
    summary["pruned"] = pruned

    log(
        f"{log_prefix}[{label}] status={health_status} fetched={len(result.numbers)} "
        f"unseen={summary['new_seen']} alerted={summary['alerts_sent']} "
        f"skipped={{country:{skipped['country']}, sms_over_60:{skipped['sms_over_60']}, "
        f"age_over_6h:{skipped['age_over_6h']}, global_dedup:{skipped['global_dedup']}, "
        f"burst_cap:{skipped['burst_cap']}}} complete={result.complete_fetch} elapsed={elapsed_sec:.2f}s",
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
    client_pool: ClientPool | None = None,
    target_isos: list[str] | tuple[str, ...] | None = None,
    deadline_mono: float | None = None,
) -> AdapterFetchResult:
    registry = adapters if adapters is not None else ALL_ADAPTERS
    adapter = registry[name]
    known = set(store.get_provider(name)["seen"].keys())

    owns_client = False
    if client_pool is not None:
        client = client_pool.get(adapter)
    elif client_factory is not None:
        client = client_factory(adapter)
    else:
        client = HttpClient(timeout=(5.0, 15.0), persist_cookies=adapter.requires_cookies)
        owns_client = True

    t0 = time.perf_counter()
    try:
        kwargs: dict[str, Any] = {"mode": mode, "known_seen": known, "now_utc": now_utc}
        if target_isos is not None:
            kwargs["target_isos"] = target_isos
        if deadline_mono is not None and name == "anosim":
            kwargs["deadline_mono"] = deadline_mono
        res = adapter.fetch(client, **kwargs)  # type: ignore[call-arg]
    except TypeError:
        # Backward compatibility for minimal StubAdapter.fetch(client, mode, known_seen, now_utc)
        res = adapter.fetch(client, mode=mode, known_seen=known, now_utc=now_utc)
    except Exception as exc:
        res = AdapterFetchResult(
            provider=name,
            numbers=[],
            complete_fetch=False,
            cf_challenged=False,
            error=f"{type(exc).__name__}: {exc}",
            degraded=True,
        )
    finally:
        if owns_client:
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
    client_pool: ClientPool | None = None,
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
                client_pool=client_pool,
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
    client_pool: ClientPool | None = None,
    deadline_mono: float | None = None,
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
    freeussms_revision: str | None = None

    try:
        # Fetch fastest-first and stream alerts on each successful provider immediately
        for name in ordered_names:
            res = fetch_single_provider(
                name,
                store,
                mode=mode,
                now_utc=now,
                adapters=adapters,
                client_factory=client_factory,
                client_pool=client_pool,
                deadline_mono=deadline_mono,
            )
            results.append(res)
            if res.ok:
                if name == "freeussms" and res.revision:
                    freeussms_revision = res.revision
                s = process_provider_result(res, store, notifier, mode=mode, now_utc=now)
                summaries.append(s)
                total_alerts += int(s["alerts_sent"])
                # Crash-safe atomic flush immediately whenever new numbers or alerts occur
                if s["alerts_sent"] > 0 or s["new_seen"] > 0:
                    if store.save_all(ALL_PROVIDER_NAMES, now):
                        changed = True
            else:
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
        if store.save_all(ALL_PROVIDER_NAMES, now):
            changed = True

    handoff_mins = compute_handoff_minutes(remaining_seconds, mode) if handoff else 0

    return {
        "results": results,
        "summaries": summaries,
        "total_alerts": total_alerts,
        "handoff": handoff,
        "handoff_minutes": handoff_mins,
        "state_changed": changed,
        "test_payload": test_payload,
        "freeussms_revision": freeussms_revision,
    }


def run_express_fast_lane(
    store: StateStore,
    notifier: NtfyNotifier,
    run_start_mono: float,
    *,
    run_start_utc: datetime | None = None,
    hard_stop_utc: datetime | None = None,
    next_cf_check_utc: datetime | None = None,
    cf_check_second: int = CF_CHECK_SECOND,
    teardown_buffer_sec: float = TEARDOWN_BUFFER_SEC,
    pass_offsets: tuple[float, ...] = EXPRESS_PASS_OFFSETS_SECONDS,
    express_providers: tuple[str, ...] = EXPRESS_FAST_PROVIDERS,
    initial_freeussms_revision: str | None = None,
    last_freeussms_fetch_mono: float | None = None,
    enable_sse: bool = True,
    sse_watcher: FreeUSSMSSSEWatcher | None = None,
    sse_debounce_seconds: float = SSE_DEBOUNCE_SECONDS,
    max_sse_fetches: int = MAX_SSE_FETCHES_PER_RUN,
    wake_interval_seconds: float = SSE_WAKE_INTERVAL_SECONDS,
    allow_in_burst_window: bool = False,
    last_swept_mono: dict[str, float] | None = None,
    stop_event: threading.Event | None = None,
    now_fn: Callable[[], datetime] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
    client_pool: ClientPool | None = None,
) -> dict[str, Any]:
    """True UTC-Clock-Aware Express Fast-Lane with Signal-Only FreeUSSMS SSE Daemon.

    - Anchors `hard_stop_utc = next_cf_check_utc - 50s` to prevent activeRun collisions.
    - Launches scheduled Express passes (T+70s, T+140s, T+205s on freeussms, temp_number, proxied)
      ONLY when `now_utc + 15s <= hard_stop_utc`.
    - Between passes, wakes every 0.5s to drain signal-only SSE revision updates with unified
      trailing-edge 15s debounce and hard per-run cap.
    - When `allow_in_burst_window=True` (burst handoff mode), also maintains <=270s freshness on
      anosim so no provider ever experiences a burst blackout.
    """
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    start_utc = run_start_utc or _now()
    if hard_stop_utc is None or next_cf_check_utc is None:
        calc_cf, calc_stop = compute_hard_stop_utc(
            start_utc,
            cf_check_second=cf_check_second,
            teardown_buffer_sec=teardown_buffer_sec,
            skip_suppressed=allow_in_burst_window,
        )
        next_cf_check_utc = next_cf_check_utc or calc_cf
        hard_stop_utc = hard_stop_utc or calc_stop

    passes_completed = 0
    sse_fetches_executed = 0
    total_alerts = 0
    abort_reason: str | None = None
    exit_reason = "completed_all_passes"
    state_changed = False

    # Unified trailing-edge debounce state shared between Express ticks and SSE triggers
    last_fu_fetch_m = last_freeussms_fetch_mono if last_freeussms_fetch_mono is not None else run_start_mono
    last_fetched_rev: str | None = initial_freeussms_revision
    pending_sse_rev: str | None = None

    # Active provider registry check (filter to available adapters for test stubs)
    registry = adapters if adapters is not None else ALL_ADAPTERS
    active_express = tuple(p for p in express_providers if p in registry)
    swept_tracker = last_swept_mono if last_swept_mono is not None else {}

    # Check if we are already past hard_stop_utc (or within PASS_MARGIN_SEC on ultra-slow boot)
    now_init = _now()
    if stop_event is not None and stop_event.is_set():
        return {
            "passes_completed": 0,
            "sse_fetches_executed": 0,
            "total_alerts": 0,
            "abort_reason": "sigterm_stop",
            "exit_reason": "sigterm_stop",
            "state_changed": False,
            "next_cf_check_utc": to_iso_utc(next_cf_check_utc),
            "hard_stop_utc": to_iso_utc(hard_stop_utc),
        }

    if now_init >= hard_stop_utc or (now_init + timedelta(seconds=PASS_MARGIN_SEC)) > hard_stop_utc:
        log(
            f"[governor] run_start_utc={to_iso_utc(start_utc)} next_cf_check_utc={to_iso_utc(next_cf_check_utc)} "
            f"hard_stop_utc={to_iso_utc(hard_stop_utc)} passes_executed=0 sse_fetches_executed=0 "
            f"exit_reason=deadline_guard_stop (ultra-slow boot; skipping Express)",
            notifier.topic,
        )
        return {
            "passes_completed": 0,
            "sse_fetches_executed": 0,
            "total_alerts": 0,
            "abort_reason": "deadline_guard_stop",
            "exit_reason": "deadline_guard_stop",
            "state_changed": False,
            "next_cf_check_utc": to_iso_utc(next_cf_check_utc),
            "hard_stop_utc": to_iso_utc(hard_stop_utc),
        }

    # Start signal-only SSE daemon (dedicated private session, never shares main HttpClient)
    watcher: FreeUSSMSSSEWatcher | None = None
    if sse_watcher is not None:
        watcher = sse_watcher
        watcher.start()
    elif enable_sse and "freeussms" in active_express and adapters is None:
        watcher = FreeUSSMSSSEWatcher(
            initial_revision=last_fetched_rev,
            log_fn=lambda m: log(m, notifier.topic),
        )
        watcher.start()

    def _service_sse_signal() -> bool:
        """Drain SSE signals & execute trailing-edge debounced fetch on main thread.

        Returns True if a real fresh drop was captured (triggers immediate early exit on standard sweeps).
        """
        nonlocal last_fu_fetch_m, last_fetched_rev, pending_sse_rev, sse_fetches_executed
        nonlocal total_alerts, state_changed, abort_reason, exit_reason

        if watcher is None or "freeussms" not in active_express:
            return False

        sig = watcher.drain_latest_revision()
        if sig is not None:
            _sig_mono, sig_rev = sig
            if sig_rev and sig_rev != last_fetched_rev:
                pending_sse_rev = sig_rev

        if pending_sse_rev is None or pending_sse_rev == last_fetched_rev:
            return False
        if sse_fetches_executed >= max_sse_fetches:
            return False

        now_c = _now()
        if (now_c + timedelta(seconds=SSE_FETCH_MARGIN_SEC)) > hard_stop_utc:
            return False
        if not allow_in_burst_window and is_in_burst_lockout(now_c):
            return False

        mono_c = _mono()
        if (mono_c - last_fu_fetch_m) < sse_debounce_seconds:
            return False

        # Trailing-edge cooldown elapsed -> fetch /sms-api/v1/numbers on main thread!
        target_rev = pending_sse_rev
        res = fetch_single_provider(
            "freeussms",
            store,
            mode="sweep",
            now_utc=now_c,
            adapters=adapters,
            client_factory=client_factory,
            client_pool=client_pool,
        )
        last_fu_fetch_m = _mono()
        swept_tracker["freeussms"] = last_fu_fetch_m
        sse_fetches_executed += 1

        if not res.ok:
            log(
                f"[express-sse] transient error on freeussms ({res.error}); retaining Express fallback",
                notifier.topic,
            )
            return False

        last_fetched_rev = res.revision or target_rev
        if pending_sse_rev == target_rev:
            pending_sse_rev = None

        summary = process_provider_result(
            res,
            store,
            notifier,
            mode="sweep",
            now_utc=now_c,
            log_prefix="[express-sse] ",
        )
        if summary["alerts_sent"] > 0 or summary["new_seen"] > 0:
            if store.save_all(ALL_PROVIDER_NAMES, now_c):
                state_changed = True
        if summary["alerts_sent"] > 0:
            total_alerts += int(summary["alerts_sent"])
            if not allow_in_burst_window:
                abort_reason = "drop_captured"
                exit_reason = "drop_captured"
                log(
                    f"[express-sse] fresh drop captured ({summary['alerts_sent']} alert(s)); "
                    "exiting Express Fast-Lane early for immediate state commit",
                    notifier.topic,
                )
                return True
        return False

    def _service_burst_anosim_if_due() -> None:
        """During burst handoff mode, keep anosim <= 270s fresh without blocking Express."""
        nonlocal total_alerts, state_changed
        if not allow_in_burst_window or "anosim" not in registry:
            return
        now_c = _now()
        if (now_c + timedelta(seconds=25.0)) > hard_stop_utc:
            return
        mono_c = _mono()
        last_an = swept_tracker.get("anosim", run_start_mono)
        if (mono_c - last_an) < NON_BURST_FRESHNESS_SECONDS:
            return
        rem_sec = max(0.0, (hard_stop_utc - now_c).total_seconds())
        res = fetch_single_provider(
            "anosim",
            store,
            mode="sweep",
            now_utc=now_c,
            adapters=adapters,
            client_factory=client_factory,
            client_pool=client_pool,
            deadline_mono=mono_c + rem_sec,
        )
        swept_tracker["anosim"] = _mono()
        if res.ok:
            summary = process_provider_result(
                res,
                store,
                notifier,
                mode="sweep",
                now_utc=now_c,
                log_prefix="[burst-handoff] ",
            )
            total_alerts += int(summary["alerts_sent"])
            if summary["alerts_sent"] > 0 or summary["new_seen"] > 0:
                if store.save_all(ALL_PROVIDER_NAMES, now_c):
                    state_changed = True

    def _wait_until(target_mono: float) -> str | None:
        """Interruptible 0.5s wake loop servicing SSE signals and hard_stop_utc guard."""
        while True:
            if stop_event is not None and stop_event.is_set():
                return "sigterm_stop"
            now_c = _now()
            if now_c >= hard_stop_utc:
                return "deadline_guard_stop"
            if not allow_in_burst_window and is_in_burst_lockout(now_c):
                return "burst_lockout"

            if _service_sse_signal():
                return "drop_captured"
            _service_burst_anosim_if_due()

            now_after = _now()
            if now_after >= hard_stop_utc:
                return "deadline_guard_stop"

            mono_now = _mono()
            rem_to_target = target_mono - mono_now
            if rem_to_target <= 0.0:
                return None

            rem_to_stop = (hard_stop_utc - now_after).total_seconds()
            if rem_to_stop <= 0.0:
                return "deadline_guard_stop"

            # When watcher is active (or in burst handoff), wake every 0.5s for responsive SSE;
            # when no watcher is active, still step cleanly so clock-mocked tests work fast.
            step = min(rem_to_target, rem_to_stop)
            if watcher is not None or allow_in_burst_window:
                step = min(step, max(0.05, wake_interval_seconds))
            if step <= 0.0:
                return None
            _sleep(step)
            if _mono() == mono_now and _now() == now_after:
                return "deadline_guard_stop"

    sse_teardown_sec = 0.0
    try:
        total_passes = len(pass_offsets)
        for pass_idx, target_offset in enumerate(pass_offsets, start=1):
            if stop_event is not None and stop_event.is_set():
                abort_reason = "sigterm_stop"
                exit_reason = "sigterm_stop"
                break

            now_pre = _now()
            if now_pre >= hard_stop_utc:
                abort_reason = "deadline_guard_stop"
                exit_reason = "deadline_guard_stop"
                break

            target_mono = run_start_mono + target_offset
            rem_wait = max(0.0, target_mono - _mono())
            planned_wake_utc = now_pre + timedelta(seconds=rem_wait)

            # Pre-launch margin guard: do NOT launch pass if wake + 15s exceeds hard_stop_utc
            if (planned_wake_utc + timedelta(seconds=PASS_MARGIN_SEC)) > hard_stop_utc:
                # If SSE is active, keep servicing SSE signals cleanly until hard_stop_utc!
                if watcher is not None or allow_in_burst_window:
                    rem_stop_sec = max(0.0, (hard_stop_utc - now_pre).total_seconds())
                    reason = _wait_until(_mono() + rem_stop_sec)
                    abort_reason = reason or "deadline_guard_stop"
                    exit_reason = abort_reason
                else:
                    abort_reason = "deadline_guard_stop"
                    exit_reason = "deadline_guard_stop"
                break

            if not allow_in_burst_window and (
                is_in_burst_lockout(now_pre) or is_in_burst_lockout(planned_wake_utc)
            ):
                abort_reason = "burst_lockout"
                exit_reason = "burst_lockout"
                log(
                    f"[express pass={pass_idx}/{total_passes}] burst-window lockout "
                    f"({planned_wake_utc.strftime('%H:%M:%S UTC')}); exiting cleanly",
                    notifier.topic,
                )
                break

            if rem_wait > 0.0:
                log(
                    f"[express pass={pass_idx}/{total_passes}] waiting {rem_wait:.1f}s until T+{target_offset:.0f}s "
                    f"(sse={'on' if watcher is not None else 'off'}, hard_stop={to_iso_utc(hard_stop_utc)})",
                    notifier.topic,
                )
                wait_stop_reason = _wait_until(target_mono)
                if wait_stop_reason is not None:
                    abort_reason = wait_stop_reason
                    exit_reason = wait_stop_reason
                    break

            pass_now = _now()
            if (pass_now + timedelta(seconds=PASS_MARGIN_SEC)) > hard_stop_utc:
                abort_reason = "deadline_guard_stop"
                exit_reason = "deadline_guard_stop"
                break
            if not allow_in_burst_window and is_in_burst_lockout(pass_now):
                abort_reason = "burst_lockout"
                exit_reason = "burst_lockout"
                break

            prefix = f"[express pass={pass_idx}/{total_passes}] "
            pass_alerts = 0
            aborted_mid_pass = False

            for pname in active_express:
                if stop_event is not None and stop_event.is_set():
                    abort_reason = "sigterm_stop"
                    exit_reason = "sigterm_stop"
                    aborted_mid_pass = True
                    break
                if _now() >= hard_stop_utc:
                    abort_reason = "deadline_guard_stop"
                    exit_reason = "deadline_guard_stop"
                    aborted_mid_pass = True
                    break

                res = fetch_single_provider(
                    pname,
                    store,
                    mode="sweep",
                    now_utc=pass_now,
                    adapters=adapters,
                    client_factory=client_factory,
                    client_pool=client_pool,
                )
                now_m = _mono()
                swept_tracker[pname] = now_m
                if pname == "freeussms":
                    # Unified cooldown reset: scheduled Express pass clears pending SSE duplicate
                    last_fu_fetch_m = now_m
                    if res.ok:
                        if res.revision:
                            last_fetched_rev = res.revision
                        pending_sse_rev = None

                if not res.ok:
                    abort_reason = "transient_error"
                    exit_reason = "transient_error"
                    log(
                        f"{prefix}transient error on {pname} ({res.error}); "
                        "aborting remaining express passes (zero failure penalty)",
                        notifier.topic,
                    )
                    aborted_mid_pass = True
                    break

                summary = process_provider_result(
                    res,
                    store,
                    notifier,
                    mode="sweep",
                    now_utc=pass_now,
                    log_prefix=prefix,
                )
                pass_alerts += int(summary["alerts_sent"])
                if summary["alerts_sent"] > 0 or summary["new_seen"] > 0:
                    if store.save_all(ALL_PROVIDER_NAMES, pass_now):
                        state_changed = True

            if aborted_mid_pass:
                if pass_alerts > 0:
                    total_alerts += pass_alerts
                break

            passes_completed += 1
            total_alerts += pass_alerts

            if store.save_all(ALL_PROVIDER_NAMES, pass_now):
                state_changed = True

            if pass_alerts > 0 and not allow_in_burst_window:
                abort_reason = "drop_captured"
                exit_reason = "drop_captured"
                log(
                    f"{prefix}fresh drop captured ({pass_alerts} alert(s)); "
                    "exiting Express Fast-Lane early for immediate state commit",
                    notifier.topic,
                )
                break

        # If in burst handoff mode and time remains before hard_stop_utc, keep polling Express + SSE
        if allow_in_burst_window and abort_reason is None:
            while True:
                now_rem = _now()
                if now_rem >= hard_stop_utc or (stop_event is not None and stop_event.is_set()):
                    exit_reason = "deadline_guard_stop"
                    break
                next_wake_m = _mono() + 70.0
                if (now_rem + timedelta(seconds=PASS_MARGIN_SEC)) > hard_stop_utc:
                    reason = _wait_until(_mono() + max(0.0, (hard_stop_utc - now_rem).total_seconds()))
                    exit_reason = reason or "deadline_guard_stop"
                    break
                reason = _wait_until(next_wake_m)
                if reason is not None:
                    exit_reason = reason
                    break
                pass_now = _now()
                if (pass_now + timedelta(seconds=PASS_MARGIN_SEC)) > hard_stop_utc:
                    exit_reason = "deadline_guard_stop"
                    break
                for pname in active_express:
                    if _now() >= hard_stop_utc:
                        break
                    res = fetch_single_provider(
                        pname,
                        store,
                        mode="sweep",
                        now_utc=pass_now,
                        adapters=adapters,
                        client_factory=client_factory,
                        client_pool=client_pool,
                    )
                    now_m = _mono()
                    swept_tracker[pname] = now_m
                    if pname == "freeussms":
                        last_fu_fetch_m = now_m
                        if res.ok and res.revision:
                            last_fetched_rev = res.revision
                        pending_sse_rev = None
                    if res.ok:
                        summary = process_provider_result(
                            res,
                            store,
                            notifier,
                            mode="sweep",
                            now_utc=pass_now,
                            log_prefix="[burst-handoff] ",
                        )
                        total_alerts += int(summary["alerts_sent"])
                        if summary["alerts_sent"] > 0 or summary["new_seen"] > 0:
                            if store.save_all(ALL_PROVIDER_NAMES, pass_now):
                                state_changed = True
                passes_completed += 1
    finally:
        if watcher is not None:
            sse_teardown_sec = watcher.stop(timeout=3.0)
        if store.save_all(ALL_PROVIDER_NAMES, _now()):
            state_changed = True
        log(
            f"[governor] run_start_utc={to_iso_utc(start_utc)} "
            f"next_cf_check_utc={to_iso_utc(next_cf_check_utc)} "
            f"hard_stop_utc={to_iso_utc(hard_stop_utc)} "
            f"passes_executed={passes_completed} sse_fetches_executed={sse_fetches_executed} "
            f"sse_teardown_sec={sse_teardown_sec:.3f}s exit_reason={exit_reason}",
            notifier.topic,
        )

    return {
        "passes_completed": passes_completed,
        "sse_fetches_executed": sse_fetches_executed,
        "sse_teardown_sec": sse_teardown_sec,
        "total_alerts": total_alerts,
        "abort_reason": abort_reason,
        "exit_reason": exit_reason,
        "state_changed": state_changed,
        "next_cf_check_utc": to_iso_utc(next_cf_check_utc),
        "hard_stop_utc": to_iso_utc(hard_stop_utc),
    }


def _sweep_stale_non_burst_providers(
    exclude: set[str],
    last_swept_mono: dict[str, float],
    store: StateStore,
    notifier: NtfyNotifier,
    now_utc: datetime,
    now_mono: float,
    threshold_sec: float,
    *,
    allow_ip_handoff: bool = False,
    remaining_seconds: float = 0.0,
    adapters: dict[str, BaseAdapter] | None = None,
    client_pool: ClientPool | None = None,
    deadline_mono: float | None = None,
) -> tuple[bool, int]:
    """Sweep any non-burst provider whose age >= threshold_sec so zero sites suffer blackouts."""
    registry = adapters if adapters is not None else ALL_ADAPTERS
    due = [
        p
        for p in FAST_FIRST_PROVIDER_ORDER
        if p in registry and p not in exclude and (now_mono - last_swept_mono.get(p, 0.0)) >= threshold_sec
    ]
    if not due:
        return False, 0
    outcome = run_single_pass(
        due,
        store,
        notifier,
        mode="sweep",
        allow_ip_handoff=allow_ip_handoff,
        remaining_seconds=remaining_seconds,
        now_utc=now_utc,
        adapters=adapters,
        client_pool=client_pool,
        deadline_mono=deadline_mono,
    )
    for p in due:
        last_swept_mono[p] = now_mono
    return bool(outcome["handoff"]), int(outcome["handoff_minutes"])


def run_burst_morning(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
    now_fn: Callable[[], datetime] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
    adapters: dict[str, BaseAdapter] | None = None,
    client_pool: ClientPool | None = None,
    stop_event: threading.Event | None = None,
    enable_sse: bool = True,
) -> tuple[bool, int]:
    """Zero-blackout morning burst:
    - Phase A (02:28..02:59:50Z): TempNumber watch (12s active, 120s backoff) + 4.5m freshness on all other sites.
    - Phase B (02:59:50..03:02:00Z): Proxied parallel bulk fast-path at adaptive 2.0s cadence (backoff on 429/5xx).
    - Phase C (seamless handoff): Express Fast-Lane + SSE + 4.5m non-burst freshness until 03:04:10Z (50s before active 03:05:00Z cron).
    """
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    clamped = clamp_duration_minutes(duration_minutes, default=36)
    start_mono = _mono()
    start_utc = _now()
    next_active_cf, hard_stop_utc = compute_hard_stop_utc(start_utc, skip_suppressed=True)
    # Clamp burst deadline to the earlier of duration_minutes and hard_stop_utc (when in real morning window)
    duration_deadline = start_mono + clamped * 60.0
    if start_utc.hour in (2, 3) and is_in_cf_burst_suppression(start_utc):
        utc_budget = max(30.0, (hard_stop_utc - start_utc).total_seconds())
        deadline = min(duration_deadline, start_mono + utc_budget)
    else:
        deadline = duration_deadline
        hard_stop_utc = start_utc + timedelta(seconds=clamped * 60.0)

    last_swept_mono: dict[str, float] = {p: start_mono for p in ALL_PROVIDER_NAMES}
    temp_drop_captured = False
    proxied_drop_captured = False

    log(
        f"START burst_morning (clamped_duration={clamped}m, next_active_cf={to_iso_utc(next_active_cf)}, "
        f"hard_stop={to_iso_utc(hard_stop_utc)})",
        notifier.topic,
    )

    try:
        # Phase A: TempNumber watch until 02:59:50 UTC (+ interleaved 4.5m freshness on non-burst sites)
        while True:
            if stop_event is not None and stop_event.is_set():
                return False, 0
            rem = deadline - _mono()
            now = _now()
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
                client_pool=client_pool,
            )
            last_swept_mono["temp_number"] = _mono()
            if outcome["total_alerts"] > 0 and not temp_drop_captured:
                temp_drop_captured = True
                log("burst_morning: TempNumber fresh batch captured; backing off to 120s (clamped to 02:59:50 UTC)", notifier.topic)

            # Interleaved 4.5m non-burst freshness sweep (skip if within 20s of 02:59:50 Proxied handoff)
            now_mid = _now()
            near_proxied = (
                now_mid.hour == 2
                and (now_mid.replace(hour=2, minute=59, second=50, microsecond=0) - now_mid).total_seconds() <= 20.0
            )
            if not near_proxied:
                _sweep_stale_non_burst_providers(
                    exclude={"temp_number"},
                    last_swept_mono=last_swept_mono,
                    store=store,
                    notifier=notifier,
                    now_utc=now_mid,
                    now_mono=_mono(),
                    threshold_sec=NON_BURST_FRESHNESS_SECONDS,
                    adapters=adapters,
                    client_pool=client_pool,
                    deadline_mono=deadline,
                )

            now_after = _now()
            rem_after = deadline - _mono()
            if rem_after <= 2.0 or (now_after.hour == 3 and now_after.minute < 3):
                break

            in_active_temp_window = now_after.hour == 2 and 30 <= now_after.minute < 55
            if temp_drop_captured:
                sleep_sec = 120.0
            elif now_after.hour == 2 and not in_active_temp_window:
                sleep_sec = 120.0
            else:
                sleep_sec = 12.0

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

        # Phase B: Proxied parallel bulk fast-path at adaptive 2.0s cadence (backoff on 429/5xx)
        proxied_end = min(deadline, _mono() + 150.0)
        proxied_cadence = PROXIED_BURST_BASE_CADENCE_SEC
        while _mono() < proxied_end and not proxied_drop_captured:
            if stop_event is not None and stop_event.is_set():
                return False, 0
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
                client_pool=client_pool,
            )
            last_swept_mono["proxied"] = _mono()
            if outcome["total_alerts"] > 0:
                proxied_drop_captured = True
                log("burst_morning: Proxied drop captured; transitioning seamlessly to Phase C handoff", notifier.topic)
                break
            # Adaptive exponential backoff on HTTP 429/5xx failure; reset to 2.0s on healthy fetch
            px_res = outcome["results"][0] if outcome["results"] else None
            if px_res is not None and (not px_res.ok or px_res.degraded):
                proxied_cadence = min(PROXIED_BURST_MAX_BACKOFF_SEC, proxied_cadence * 2.0)
            else:
                proxied_cadence = PROXIED_BURST_BASE_CADENCE_SEC

            rem_b = proxied_end - _mono()
            if rem_b <= 1.0:
                break
            _sleep(min(proxied_cadence, rem_b))

        # Phase C: Immediate non-burst sweep + seamless Express handoff until hard_stop_utc (03:04:10Z)
        now_c = _now()
        rem_c = max(0.0, deadline - _mono())
        outcome_c = run_single_pass(
            ["anosim", "freeussms"],
            store,
            notifier,
            mode="sweep",
            allow_ip_handoff=allow_ip_handoff,
            remaining_seconds=rem_c,
            now_utc=now_c,
            adapters=adapters,
            client_pool=client_pool,
            deadline_mono=deadline,
        )
        now_m_c = _mono()
        last_swept_mono["anosim"] = now_m_c
        last_swept_mono["freeussms"] = now_m_c
        if outcome_c["handoff"]:
            return True, outcome_c["handoff_minutes"]

        # If time remains before hard_stop_utc (e.g., Proxied captured early at 03:00:15Z),
        # transition seamlessly into Express Fast-Lane + SSE until 03:04:10Z (zero dead zone!)
        if (_now() + timedelta(seconds=PASS_MARGIN_SEC + 5.0)) < hard_stop_utc and (
            stop_event is None or not stop_event.is_set()
        ):
            run_express_fast_lane(
                store,
                notifier,
                run_start_mono=_mono(),
                run_start_utc=_now(),
                hard_stop_utc=hard_stop_utc,
                next_cf_check_utc=next_active_cf,
                initial_freeussms_revision=outcome_c.get("freeussms_revision"),
                last_freeussms_fetch_mono=now_m_c,
                enable_sse=enable_sse,
                allow_in_burst_window=True,
                last_swept_mono=last_swept_mono,
                stop_event=stop_event,
                now_fn=_now,
                sleep_fn=_sleep,
                monotonic_fn=_mono,
                adapters=adapters,
                client_pool=client_pool,
            )

        # Final freshness sweep for any site older than 240s if time permits
        now_fin = _now()
        if (now_fin + timedelta(seconds=20.0)) < hard_stop_utc and (stop_event is None or not stop_event.is_set()):
            _sweep_stale_non_burst_providers(
                exclude=set(),
                last_swept_mono=last_swept_mono,
                store=store,
                notifier=notifier,
                now_utc=now_fin,
                now_mono=_mono(),
                threshold_sec=FINAL_SWEEP_STALE_SECONDS,
                adapters=adapters,
                client_pool=client_pool,
                deadline_mono=deadline,
            )

        return False, 0
    finally:
        store.save_all(ALL_PROVIDER_NAMES, _now())


def run_burst_evening(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
    now_fn: Callable[[], datetime] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
    adapters: dict[str, BaseAdapter] | None = None,
    client_pool: ClientPool | None = None,
    stop_event: threading.Event | None = None,
    enable_sse: bool = True,
) -> tuple[bool, int]:
    """Zero-blackout evening burst:
    - Polls TempNumber every 12s while keeping anosim/proxied/freeussms <= 4.5m fresh.
    - When primary drop completes early, does NOT exit into a suppressed dead zone: runs 1 straggler
      check at +60s and transitions seamlessly into Express Fast-Lane + SSE until hard_stop_utc
      (14:49:10Z, 50s before active 14:50:00Z cron) with zero 8m 53s gap and zero 29.5m blackout!
    """
    _now = now_fn or (lambda: datetime.now(timezone.utc))
    _sleep = sleep_fn or time.sleep
    _mono = monotonic_fn or time.monotonic

    clamped = clamp_duration_minutes(duration_minutes, default=22)
    start_mono = _mono()
    start_utc = _now()
    next_active_cf, hard_stop_utc = compute_hard_stop_utc(start_utc, skip_suppressed=True)
    duration_deadline = start_mono + clamped * 60.0
    if start_utc.hour == 14 and is_in_cf_burst_suppression(start_utc):
        utc_budget = max(30.0, (hard_stop_utc - start_utc).total_seconds())
        deadline = min(duration_deadline, start_mono + utc_budget)
    else:
        deadline = duration_deadline
        hard_stop_utc = start_utc + timedelta(seconds=clamped * 60.0)

    last_swept_mono: dict[str, float] = {p: start_mono for p in ALL_PROVIDER_NAMES}
    log(
        f"START burst_evening (clamped_duration={clamped}m, next_active_cf={to_iso_utc(next_active_cf)}, "
        f"hard_stop={to_iso_utc(hard_stop_utc)})",
        notifier.topic,
    )

    try:
        drop_captured = False
        while _mono() < deadline and _now() < hard_stop_utc:
            if stop_event is not None and stop_event.is_set():
                return False, 0
            now = _now()
            outcome = run_single_pass(
                ["temp_number"],
                store,
                notifier,
                mode="sweep",
                allow_ip_handoff=False,
                now_utc=now,
                adapters=adapters,
                client_pool=client_pool,
            )
            last_swept_mono["temp_number"] = _mono()

            if outcome["total_alerts"] > 0:
                drop_captured = True
                rem = min(deadline - _mono(), max(0.0, (hard_stop_utc - _now()).total_seconds()))
                if rem > 15.0:
                    wait = min(60.0, rem - 10.0)
                    if wait > 0.0:
                        log(
                            f"burst_evening: TempNumber drop captured; sleeping {int(wait)}s for straggler check",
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
                        client_pool=client_pool,
                    )
                    last_swept_mono["temp_number"] = _mono()
                break

            # Interleaved 4.5m non-burst freshness sweep across freeussms, proxied, anosim
            handoff, handoff_mins = _sweep_stale_non_burst_providers(
                exclude={"temp_number"},
                last_swept_mono=last_swept_mono,
                store=store,
                notifier=notifier,
                now_utc=_now(),
                now_mono=_mono(),
                threshold_sec=NON_BURST_FRESHNESS_SECONDS,
                allow_ip_handoff=allow_ip_handoff,
                remaining_seconds=max(0.0, deadline - _mono()),
                adapters=adapters,
                client_pool=client_pool,
                deadline_mono=deadline,
            )
            if handoff:
                return True, handoff_mins

            rem = min(deadline - _mono(), max(0.0, (hard_stop_utc - _now()).total_seconds()))
            if rem <= 1.0:
                break
            _sleep(min(12.0, rem))

        # Seamless post-drop transition into Express Fast-Lane + SSE until hard_stop_utc (14:49:10Z)
        now_post = _now()
        if drop_captured and (now_post + timedelta(seconds=PASS_MARGIN_SEC + 5.0)) < hard_stop_utc and (
            stop_event is None or not stop_event.is_set()
        ):
            log(
                f"burst_evening: transitioning seamlessly to Express Fast-Lane until {to_iso_utc(hard_stop_utc)}",
                notifier.topic,
            )
            # First sweep all non-burst providers immediately so none are stale entering Express
            handoff, handoff_mins = _sweep_stale_non_burst_providers(
                exclude={"temp_number"},
                last_swept_mono=last_swept_mono,
                store=store,
                notifier=notifier,
                now_utc=now_post,
                now_mono=_mono(),
                threshold_sec=0.0,
                allow_ip_handoff=allow_ip_handoff,
                remaining_seconds=max(0.0, (hard_stop_utc - now_post).total_seconds()),
                adapters=adapters,
                client_pool=client_pool,
                deadline_mono=deadline,
            )
            if handoff:
                return True, handoff_mins

            run_express_fast_lane(
                store,
                notifier,
                run_start_mono=_mono(),
                run_start_utc=_now(),
                hard_stop_utc=hard_stop_utc,
                next_cf_check_utc=next_active_cf,
                last_freeussms_fetch_mono=last_swept_mono.get("freeussms", _mono()),
                enable_sse=enable_sse,
                allow_in_burst_window=True,
                last_swept_mono=last_swept_mono,
                stop_event=stop_event,
                now_fn=_now,
                sleep_fn=_sleep,
                monotonic_fn=_mono,
                adapters=adapters,
                client_pool=client_pool,
            )
        else:
            # Even if deadline reached without early drop, sweep any stale non-burst providers (>240s)
            now_fin = _now()
            if (now_fin + timedelta(seconds=10.0)) < hard_stop_utc and (stop_event is None or not stop_event.is_set()):
                handoff, handoff_mins = _sweep_stale_non_burst_providers(
                    exclude={"temp_number"},
                    last_swept_mono=last_swept_mono,
                    store=store,
                    notifier=notifier,
                    now_utc=now_fin,
                    now_mono=_mono(),
                    threshold_sec=FINAL_SWEEP_STALE_SECONDS,
                    allow_ip_handoff=allow_ip_handoff,
                    remaining_seconds=max(0.0, (hard_stop_utc - now_fin).total_seconds()),
                    adapters=adapters,
                    client_pool=client_pool,
                    deadline_mono=deadline,
                )
                if handoff:
                    return True, handoff_mins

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
    run_start_utc = datetime.now(timezone.utc)
    args = build_arg_parser().parse_args(argv)
    providers = parse_provider_list(args.providers)
    topic = os.environ.get("NTFY_TOPIC", "").strip()

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        log(f"SIGNAL {signum} received; setting stop_event for clean state flush", topic)
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    store = StateStore(Path(args.state_dir))
    notifier = NtfyNotifier(topic=topic, dry_run=args.dry_run)
    client_pool = ClientPool()

    retry_needed = False
    remaining_minutes = 0

    try:
        if args.mode in ("sweep", "seed"):
            next_cf, hard_stop = compute_hard_stop_utc(run_start_utc)
            rem_to_stop = max(15.0, (hard_stop - run_start_utc).total_seconds())
            pass0_deadline_mono = run_start_mono + rem_to_stop

            outcome = run_single_pass(
                providers,
                store,
                notifier,
                mode=args.mode,
                allow_ip_handoff=args.allow_ip_handoff,
                remaining_seconds=60.0,
                send_test_alert=bool(args.send_test_alert and args.mode == "sweep"),
                now_utc=run_start_utc,
                client_pool=client_pool,
                deadline_mono=pass0_deadline_mono,
            )
            retry_needed = bool(outcome["handoff"])
            remaining_minutes = int(outcome["handoff_minutes"])

            if (
                args.mode == "sweep"
                and args.express_loop
                and not args.send_test_alert
                and set(providers) == set(ALL_PROVIDER_NAMES)
                and not retry_needed
                and not stop_event.is_set()
            ):
                if outcome["total_alerts"] > 0:
                    log(
                        f"[express] T+0s captured {outcome['total_alerts']} alert(s); "
                        "skipping Express passes for immediate state commit",
                        topic,
                    )
                else:
                    run_express_fast_lane(
                        store,
                        notifier,
                        run_start_mono=run_start_mono,
                        run_start_utc=run_start_utc,
                        hard_stop_utc=hard_stop,
                        next_cf_check_utc=next_cf,
                        initial_freeussms_revision=outcome.get("freeussms_revision"),
                        last_freeussms_fetch_mono=run_start_mono,
                        stop_event=stop_event,
                        client_pool=client_pool,
                    )
        elif args.mode == "burst_morning":
            dur = clamp_duration_minutes(args.duration_minutes, default=36)
            retry_needed, remaining_minutes = run_burst_morning(
                store,
                notifier,
                duration_minutes=dur,
                allow_ip_handoff=args.allow_ip_handoff,
                client_pool=client_pool,
                stop_event=stop_event,
            )
        elif args.mode == "burst_evening":
            dur = clamp_duration_minutes(args.duration_minutes, default=22)
            retry_needed, remaining_minutes = run_burst_evening(
                store,
                notifier,
                duration_minutes=dur,
                allow_ip_handoff=args.allow_ip_handoff,
                client_pool=client_pool,
                stop_event=stop_event,
            )
    finally:
        client_pool.close_all()
        store.save_all(ALL_PROVIDER_NAMES, datetime.now(timezone.utc))

    write_github_output(retry_needed=retry_needed, remaining_minutes=remaining_minutes)
    log(
        f"DONE mode={args.mode} alerts_sent={notifier.sent_count} "
        f"retry_needed={retry_needed} remaining_minutes={remaining_minutes}",
        topic,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
