"""Base adapter abstractions and canonical record dataclasses."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.http_client import HttpClient


@dataclass
class NumberRecord:
    provider: str
    e164: str
    country_iso: str
    inbox_url: str
    created_at: datetime | None = None
    sms_count: int | None = None
    capped_at_50: bool = False
    pool: str | None = None
    max_age_override_hours: float | None = None
    unverified: bool = False


@dataclass
class AdapterFetchResult:
    provider: str
    numbers: list[NumberRecord] = field(default_factory=list)
    complete_fetch: bool = False
    cf_challenged: bool = False
    error: str | None = None
    country_skipped: int = 0
    elapsed_seconds: float = 0.0
    degraded: bool = False
    failed_countries: dict[str, str] = field(default_factory=dict)
    retry_recoveries: int = 0
    revision: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and not self.cf_challenged

    @property
    def health_status(self) -> str:
        """Canonical per-fetch adapter health: 'failed', 'degraded', or 'healthy'."""
        if not self.ok:
            return "failed"
        if self.degraded or not self.complete_fetch or bool(self.failed_countries):
            return "degraded"
        return "healthy"


class BaseAdapter(ABC):
    name: str = ""
    requires_cookies: bool = False

    @abstractmethod
    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        """Fetch currently live numbers from this provider."""
