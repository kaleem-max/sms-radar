#!/usr/bin/env python3
"""sms-radar — Modular zero-cost multi-provider SMS drop-alert engine."""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from datetime import datetime, timezone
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
) -> dict[str, Any]:
    """Process one AdapterFetchResult through all 5 anti-spam shields."""
    provider = result.provider
    pstate = store.get_provider(provider)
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
        "error": result.error,
    }

    if not result.ok:
        pstate["consecutiveFailures"] = int(pstate.get("consecutiveFailures", 0)) + 1
        fails = pstate["consecutiveFailures"]
        log(
            f"WARN [{provider}] fetch failed (consecutiveFailures={fails}, "
            f"cf_challenged={result.cf_challenged}): {result.error}",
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

        if mode == "seed" or already_global:
            continue

        ok_alert, _reason = is_eligible_for_alert(rec, now_utc)
        if ok_alert:
            eligible.append(rec)

    summary["eligible_count"] = len(eligible)

    # Shield 5: Burst cap (top 6 cleanest/newest, dispatched oldest-to-newest)
    to_dispatch = select_burst_alerts(eligible, limit=MAX_ALERTS_PER_PROVIDER_SWEEP)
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
        f"OK [{provider}] live={len(result.numbers)} complete={result.complete_fetch} "
        f"new={summary['new_seen']} eligible={len(eligible)} alerts={summary['alerts_sent']} pruned={pruned}",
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


def fetch_providers(
    provider_names: list[str],
    store: StateStore,
    mode: str,
    now_utc: datetime,
    adapters: dict[str, BaseAdapter] | None = None,
    client_factory: Any = None,
) -> list[AdapterFetchResult]:
    registry = adapters if adapters is not None else ALL_ADAPTERS
    results: list[AdapterFetchResult] = []
    for name in provider_names:
        adapter = registry[name]
        known = set(store.get_provider(name)["seen"].keys())
        client = (
            client_factory(adapter)
            if client_factory is not None
            else HttpClient(timeout=20, persist_cookies=adapter.requires_cookies)
        )
        try:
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
        results.append(res)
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
    """Run one sweep across provider_names with smart multi-provider IP handoff."""
    now = now_utc or datetime.now(timezone.utc)
    results = fetch_providers(
        provider_names,
        store,
        mode=mode,
        now_utc=now,
        adapters=adapters,
        client_factory=client_factory,
    )

    handoff = should_trigger_ip_handoff(results, allow_ip_handoff=allow_ip_handoff)
    summaries: list[dict[str, Any]] = []
    total_alerts = 0

    for res in results:
        if handoff and res.cf_challenged:
            # Do NOT increment consecutiveFailures on a burned runner IP handoff
            log(
                f"HANDOFF [{res.provider}] skipping failure increment due to multi-provider CF 403",
                notifier.topic,
            )
            continue
        s = process_provider_result(res, store, notifier, mode=mode, now_utc=now)
        summaries.append(s)
        total_alerts += int(s["alerts_sent"])

    test_payload: dict[str, Any] | None = None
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


def run_burst_morning(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
) -> tuple[bool, int]:
    """Bounded morning burst: TempNumber pre-03:00 watch -> Proxied 03:00 UTC burst -> Anosim+FreeUSSMS."""
    clamped = clamp_duration_minutes(duration_minutes, default=36)
    deadline = time.monotonic() + clamped * 60.0
    temp_drop_captured = False
    proxied_drop_captured = False

    log(f"START burst_morning (clamped_duration={clamped}m)", notifier.topic)

    # Phase A: TempNumber watch until 02:59:45 UTC (or remaining <= 4 min if off-hour)
    while True:
        rem = deadline - time.monotonic()
        now = datetime.now(timezone.utc)
        in_window_hour = now.hour == 2
        if in_window_hour and (now.minute > 59 or (now.minute == 59 and now.second >= 45)):
            break
        if (not in_window_hour and rem <= 240.0) or rem <= 30.0:
            break

        outcome = run_single_pass(
            ["temp_number"],
            store,
            notifier,
            mode="sweep",
            allow_ip_handoff=False,
            now_utc=now,
        )
        if outcome["total_alerts"] > 0 and not temp_drop_captured:
            temp_drop_captured = True
            log("burst_morning: TempNumber fresh batch captured; backing off to 120s", notifier.topic)

        sleep_sec = 120.0 if temp_drop_captured else 25.0
        rem_after = deadline - time.monotonic()
        if rem_after <= 2.0:
            break
        time.sleep(min(sleep_sec, max(1.0, rem_after - 1.0)))

    # Phase B: Proxied 03:00:00–03:02:30 UTC burst (or final 3 min off-hour), 15s cadence
    proxied_end = min(deadline, time.monotonic() + 180.0)
    while time.monotonic() < proxied_end and not proxied_drop_captured:
        now = datetime.now(timezone.utc)
        if now.hour == 3 and (now.minute > 2 or (now.minute == 2 and now.second >= 30)):
            break
        outcome = run_single_pass(
            ["proxied"],
            store,
            notifier,
            mode="sweep",
            allow_ip_handoff=False,
            now_utc=now,
        )
        if outcome["total_alerts"] > 0:
            proxied_drop_captured = True
            log("burst_morning: Proxied drop captured; exiting Phase B early", notifier.topic)
            break
        rem_b = proxied_end - time.monotonic()
        if rem_b <= 1.0:
            break
        time.sleep(min(15.0, rem_b))

    # Phase C: Clean final sweep of Anosim + FreeUSSMS (with IP handoff enabled across both)
    rem_c = max(0.0, deadline - time.monotonic())
    outcome_c = run_single_pass(
        ["anosim", "freeussms"],
        store,
        notifier,
        mode="sweep",
        allow_ip_handoff=allow_ip_handoff,
        remaining_seconds=rem_c,
    )
    if outcome_c["handoff"]:
        return True, outcome_c["handoff_minutes"]
    return False, 0


def run_burst_evening(
    store: StateStore,
    notifier: NtfyNotifier,
    duration_minutes: int,
    allow_ip_handoff: bool,
) -> tuple[bool, int]:
    """Bounded evening burst: poll TempNumber every 25s; after capture do 1 straggler pass at +90s and exit."""
    clamped = clamp_duration_minutes(duration_minutes, default=22)
    deadline = time.monotonic() + clamped * 60.0
    log(f"START burst_evening (clamped_duration={clamped}m)", notifier.topic)

    while time.monotonic() < deadline:
        outcome = run_single_pass(
            ["temp_number"],
            store,
            notifier,
            mode="sweep",
            allow_ip_handoff=False,
        )
        if outcome["total_alerts"] > 0:
            rem = deadline - time.monotonic()
            if rem > 5.0:
                wait = min(90.0, rem)
                log(
                    f"burst_evening: TempNumber drop captured; sleeping {int(wait)}s for final straggler check",
                    notifier.topic,
                )
                time.sleep(wait)
                run_single_pass(
                    ["temp_number"],
                    store,
                    notifier,
                    mode="sweep",
                    allow_ip_handoff=False,
                )
            log("burst_evening: exiting cleanly early after drop capture", notifier.topic)
            return False, 0

        rem = deadline - time.monotonic()
        if rem <= 1.0:
            break
        time.sleep(min(25.0, rem))

    return False, 0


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
    parser.add_argument("--state-dir", default="state")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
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
