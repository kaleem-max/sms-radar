"""Central configuration, Tier-1 country allowlist, and health scoring for sms-radar."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta, timezone

# ---------------------------------------------------------------------------
# Freshness, Anti-Spam & Reliability Constants
# ---------------------------------------------------------------------------

MAX_ALERT_AGE_HOURS = 6
MAX_ALERT_SMS_COUNT = 60
SEEN_RETENTION_DAYS = 60
MAX_ALERTS_PER_PROVIDER_SWEEP = 8
ALERT_PACE_SECONDS = 0.6
PROVIDER_FAILURE_ALERT_THRESHOLD = 5

PKT_TZ = timezone(timedelta(hours=5))
NTFY_PUBLISH_URL = "https://ntfy.sh"

PROVIDER_DISPLAY_NAMES: dict[str, str] = {
    "proxied": "Proxied",
    "temp_number": "TempNumber",
    "anosim": "Anosim",
    "freeussms": "FreeUSSMS",
}


@dataclass(frozen=True)
class CountrySpec:
    iso2: str
    name: str
    flag: str
    dial_code: str
    tier: int
    ntfy_priority: int

    @property
    def priority(self) -> int:
        return self.ntfy_priority


# Backward-compatible alias
CountryInfo = CountrySpec


# 4-Tier Country Allowlist (28 approved markets; excludes IN, GE, IL, AF, MX, PR & sanctioned prefixes)
ALLOWED_COUNTRIES: dict[str, CountrySpec] = {
    # Tier 1 (Urgent — ntfy priority 5)
    "US": CountrySpec("US", "USA", "\U0001f1fa\U0001f1f8", "1", 1, 5),
    # Tier 2 (High — Western & Core EU — ntfy priority 4)
    "GB": CountrySpec("GB", "UK", "\U0001f1ec\U0001f1e7", "44", 2, 4),
    "CA": CountrySpec("CA", "Canada", "\U0001f1e8\U0001f1e6", "1", 2, 4),
    "AU": CountrySpec("AU", "Australia", "\U0001f1e6\U0001f1fa", "61", 2, 4),
    "IE": CountrySpec("IE", "Ireland", "\U0001f1ee\U0001f1ea", "353", 2, 4),
    "DE": CountrySpec("DE", "Germany", "\U0001f1e9\U0001f1ea", "49", 2, 4),
    "CH": CountrySpec("CH", "Switzerland", "\U0001f1e8\U0001f1ed", "41", 2, 4),
    "FR": CountrySpec("FR", "France", "\U0001f1eb\U0001f1f7", "33", 2, 4),
    "IT": CountrySpec("IT", "Italy", "\U0001f1ee\U0001f1f9", "39", 2, 4),
    "SE": CountrySpec("SE", "Sweden", "\U0001f1f8\U0001f1ea", "46", 2, 4),
    "FI": CountrySpec("FI", "Finland", "\U0001f1eb\U0001f1ee", "358", 2, 4),
    "ES": CountrySpec("ES", "Spain", "\U0001f1ea\U0001f1f8", "34", 2, 4),
    "AT": CountrySpec("AT", "Austria", "\U0001f1e6\U0001f1f9", "43", 2, 4),
    "BE": CountrySpec("BE", "Belgium", "\U0001f1e7\U0001f1ea", "32", 2, 4),
    "DK": CountrySpec("DK", "Denmark", "\U0001f1e9\U0001f1f0", "45", 2, 4),
    "PT": CountrySpec("PT", "Portugal", "\U0001f1f5\U0001f1f9", "351", 2, 4),
    "CZ": CountrySpec("CZ", "Czechia", "\U0001f1e8\U0001f1ff", "420", 2, 4),
    "PL": CountrySpec("PL", "Poland", "\U0001f1f5\U0001f1f1", "48", 2, 4),
    "EE": CountrySpec("EE", "Estonia", "\U0001f1ea\U0001f1ea", "372", 2, 4),
    "LT": CountrySpec("LT", "Lithuania", "\U0001f1f1\U0001f1f9", "370", 2, 4),
    "SI": CountrySpec("SI", "Slovenia", "\U0001f1f8\U0001f1ee", "386", 2, 4),
    # Tier 3 (Normal — Secondary Active Markets — ntfy priority 3)
    "UA": CountrySpec("UA", "Ukraine", "\U0001f1fa\U0001f1e6", "380", 3, 3),
    "RO": CountrySpec("RO", "Romania", "\U0001f1f7\U0001f1f4", "40", 3, 3),
    "LV": CountrySpec("LV", "Latvia", "\U0001f1f1\U0001f1fb", "371", 3, 3),
    "MT": CountrySpec("MT", "Malta", "\U0001f1f2\U0001f1f9", "356", 3, 3),
    "BR": CountrySpec("BR", "Brazil", "\U0001f1e7\U0001f1f7", "55", 3, 3),
    # Tier 4 (Overflow Only — High-Volume Pools — ntfy priority 3)
    "NL": CountrySpec("NL", "Netherlands", "\U0001f1f3\U0001f1f1", "31", 4, 3),
    "HK": CountrySpec("HK", "Hong Kong", "\U0001f1ed\U0001f1f0", "852", 4, 3),
}


def classify_health(sms_count: int | None, capped_at_50: bool = False) -> str:
    """Return human-scannable health tier label with traffic-light badge."""
    if capped_at_50 and sms_count == 50:
        return "\U0001f7e0 Busy (50+ SMS)"
    if sms_count is None:
        return "\U0001f7e2 Fresh"
    if sms_count <= 0:
        return "\U0001f7e2 Virgin (0 SMS)"
    if sms_count <= 10:
        return f"\U0001f7e2 Fresh ({sms_count} SMS)"
    if sms_count <= 35:
        return f"\U0001f7e1 Active ({sms_count} SMS)"
    if sms_count <= 60:
        return f"\U0001f7e0 Busy ({sms_count} SMS)"
    return f"\U0001f534 Heavy ({sms_count} SMS)"


def normalize_e164(raw: str) -> str:
    """Normalize any phone string to canonical E.164 ('+<digits>')."""
    digits = re.sub(r"\D+", "", raw or "")
    if len(digits) < 7 or len(digits) > 15:
        return ""
    return f"+{digits}"


def extract_local_digits(e164: str, country_iso: str) -> str:
    """Strip exact numeric dial_code from an E.164 phone number."""
    digits = re.sub(r"\D+", "", e164 or "")
    cfg = ALLOWED_COUNTRIES.get(country_iso.upper())
    if cfg and digits.startswith(cfg.dial_code) and len(digits) > len(cfg.dial_code):
        return digits[len(cfg.dial_code):]
    return digits


def format_phone_display(e164: str, country_iso: str) -> str:
    """Format E.164 phone cleanly for notification titles."""
    digits = re.sub(r"\D+", "", e164 or "")
    cfg = ALLOWED_COUNTRIES.get(country_iso.upper())
    if not cfg:
        return f"+{digits}" if digits else e164

    dial = cfg.dial_code
    local = digits[len(dial):] if digits.startswith(dial) else digits

    if dial == "1" and len(local) == 10:
        return f"+1 {local[:3]}-{local[3:6]}-{local[6:]}"
    if dial == "44" and len(local) == 10:
        return f"+44 {local[:4]} {local[4:]}"
    if dial == "41" and len(local) == 9:
        return f"+41 {local[:2]} {local[2:5]} {local[5:7]} {local[7:]}"
    if len(local) >= 8:
        # Clean readable international grouping (e.g. +852 5704 0409, +61 480 090 273, +49 176 1527 7434)
        if len(local) == 8:
            return f"+{dial} {local[:4]} {local[4:]}"
        if len(local) == 9:
            return f"+{dial} {local[:3]} {local[3:6]} {local[6:]}"
        if len(local) == 10:
            return f"+{dial} {local[:2]} {local[2:5]} {local[5:]}"
        if len(local) == 11:
            return f"+{dial} {local[:3]} {local[3:7]} {local[7:]}"
        return f"+{dial} {local[:3]} {local[3:6]} {local[6:]}"
    return f"+{dial} {local}" if local else f"+{digits}"
