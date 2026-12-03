"""State persistence, 5 anti-spam shields, global E.164 dedup, and health snapshots."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from adapters.base import NumberRecord
from core.config import (
    ALLOWED_COUNTRIES,
    MAX_ALERT_AGE_HOURS,
    MAX_ALERT_SMS_COUNT,
    MAX_ALERTS_PER_PROVIDER_SWEEP,
    SEEN_RETENTION_DAYS,
)


def to_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def default_provider_state() -> dict[str, Any]:
    return {
        "activeCount": 0,
        "consecutiveFailures": 0,
        "degradedAlertSent": False,
        "lastDropAt": None,
        "seen": {},
    }


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json_if_changed(path: Path, payload: Any) -> bool:
    """Write deterministic sorted JSON ONLY if content differs byte-for-byte.

    Guarantees zero empty heartbeat commits on quiet sweeps.
    """
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if path.exists():
        try:
            existing = path.read_text(encoding="utf-8")
            if existing == serialized:
                return False
        except OSError:
            pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(serialized, encoding="utf-8")
    tmp.replace(path)
    return True


def is_eligible_for_alert(record: NumberRecord, now_utc: datetime) -> tuple[bool, str]:
    """Shield 3: Hard allowlist, verification, freshness (<= 6h), and cleanliness (<= 60 SMS) gate."""
    if record.country_iso not in ALLOWED_COUNTRIES:
        return False, "country_excluded"
    if record.unverified:
        return False, "unverified_overflow"
    if record.sms_count is not None and record.sms_count > MAX_ALERT_SMS_COUNT:
        return False, f"sms_count_exceeded({record.sms_count})"
    if record.created_at is not None:
        max_hours = (
            record.max_age_override_hours
            if record.max_age_override_hours is not None
            else MAX_ALERT_AGE_HOURS
        )
        age = now_utc - record.created_at.astimezone(timezone.utc)
        if age > timedelta(hours=max_hours):
            return False, f"age_exceeded({round(age.total_seconds() / 3600, 2)}h)"
    return True, "ok"


def prune_provider_seen(
    seen: dict[str, dict[str, Any]],
    current_live_e164s: set[str],
    now_utc: datetime,
    complete_fetch: bool,
) -> int:
    """Shield 4: Live-safe 60-day pruning (strictly disabled on partial fetches)."""
    if not complete_fetch:
        return 0
    cutoff = now_utc - timedelta(days=SEEN_RETENTION_DAYS)
    to_remove: list[str] = []
    for e164, meta in seen.items():
        if e164 in current_live_e164s:
            continue
        ref_dt = parse_iso_utc(meta.get("createdAt")) or parse_iso_utc(meta.get("firstSeenAt"))
        if ref_dt is not None and ref_dt < cutoff:
            to_remove.append(e164)
    for e164 in to_remove:
        del seen[e164]
    return len(to_remove)


def prune_global_seen(
    global_seen: dict[str, dict[str, Any]],
    all_provider_seen_keys: set[str],
    now_utc: datetime,
) -> int:
    """Prune global E.164 dedup entries older than 60d ONLY if absent from all providers."""
    cutoff = now_utc - timedelta(days=SEEN_RETENTION_DAYS)
    to_remove: list[str] = []
    for e164, meta in global_seen.items():
        if e164 in all_provider_seen_keys:
            continue
        first_dt = parse_iso_utc(meta.get("firstSeenAt"))
        if first_dt is not None and first_dt < cutoff:
            to_remove.append(e164)
    for e164 in to_remove:
        del global_seen[e164]
    return len(to_remove)


def select_burst_alerts(
    candidates: list[NumberRecord],
    limit: int = MAX_ALERTS_PER_PROVIDER_SWEEP,
) -> list[NumberRecord]:
    """Shield 5: Select top `limit` winners by (tier, sms_count, newest), then dispatch in reverse
    ranking order so the highest-value number (Tier-1 US / 0-SMS Virgin) lands at the top of ntfy.
    """
    if not candidates:
        return []

    def _rank_key(r: NumberRecord) -> tuple[int, int, float, str]:
        spec = ALLOWED_COUNTRIES.get(r.country_iso)
        tier = spec.tier if spec is not None else 99
        return (
            tier,
            r.sms_count if r.sms_count is not None else 999,
            -(r.created_at.timestamp() if r.created_at else 0.0),
            r.e164,
        )

    ranked = sorted(candidates, key=_rank_key)
    selected = ranked[:limit]
    # Reverse-priority dispatch: lowest-priority winner first -> Tier-1 US / Virgin 0-SMS LAST (top of feed)
    return list(reversed(selected))


class StateStore:
    """Manages per-provider JSON snapshots, global E.164 dedup, and health.json."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.providers: dict[str, dict[str, Any]] = {}
        self.global_seen: dict[str, dict[str, Any]] = load_json(
            self.state_dir / "global_seen.json", {}
        )

    def get_provider(self, provider: str) -> dict[str, Any]:
        if provider not in self.providers:
            raw = load_json(self.state_dir / f"{provider}.json", None)
            state = default_provider_state()
            if isinstance(raw, dict):
                state.update(raw)
                if not isinstance(state.get("seen"), dict):
                    state["seen"] = {}
            self.providers[provider] = state
        return self.providers[provider]

    def record_seen(
        self,
        provider: str,
        record: NumberRecord,
        now_utc: datetime,
    ) -> None:
        """Immediately record an unseen number into provider + global in-memory state."""
        pstate = self.get_provider(provider)
        now_iso = to_iso_utc(now_utc)
        if record.e164 not in pstate["seen"]:
            pstate["seen"][record.e164] = {
                "countryIso": record.country_iso,
                "createdAt": to_iso_utc(record.created_at) if record.created_at else None,
                "firstSeenAt": now_iso,
                "smsCount": record.sms_count,
            }
        if record.e164 not in self.global_seen:
            self.global_seen[record.e164] = {
                "firstSeenAt": now_iso,
                "provider": provider,
            }

    def build_health_snapshot(self, provider_names: list[str]) -> dict[str, Any]:
        """Build deterministic health.json (zero per-sweep timestamps!)."""
        snapshot: dict[str, Any] = {}
        for name in sorted(provider_names):
            pstate = self.get_provider(name)
            degraded = bool(pstate.get("degradedAlertSent", False))
            snapshot[name] = {
                "activeCount": int(pstate.get("activeCount", 0)),
                "consecutiveFailures": int(pstate.get("consecutiveFailures", 0)),
                "degradedAlertSent": degraded,
                "lastDropAt": pstate.get("lastDropAt"),
                "status": "degraded" if degraded else "healthy",
            }
        return snapshot

    def save_all(self, all_provider_names: list[str], now_utc: datetime) -> bool:
        """Persist only modified state files; return True if any file changed on disk."""
        # Collect all keys across ALL providers (loaded from disk if not already in memory)
        all_keys: set[str] = set()
        for name in all_provider_names:
            pstate = self.get_provider(name)
            all_keys.update(pstate["seen"].keys())

        prune_global_seen(self.global_seen, all_keys, now_utc)

        any_changed = False
        for name in sorted(all_provider_names):
            pstate = self.get_provider(name)
            if write_json_if_changed(self.state_dir / f"{name}.json", pstate):
                any_changed = True

        if write_json_if_changed(self.state_dir / "global_seen.json", self.global_seen):
            any_changed = True

        health = self.build_health_snapshot(all_provider_names)
        if write_json_if_changed(self.state_dir / "health.json", health):
            any_changed = True

        return any_changed
