"""FreeUSSMS.com catalog-session JSON adapter (in-memory cookie reuse) + Signal-Only SSE Daemon.

Door F1/F2 upgrades:
- Reuses the 30-minute (1800s) catalog-session cookie strictly in-memory across all passes in
  one runner lifecycle, with automatic single re-auth on HTTP 401/403 or expiry.
- NEVER writes or logs session cookies anywhere.
- FreeUSSMSSSEWatcher runs in a daemon thread with its OWN private HTTP session (never shared
  with the main thread) subscribed to GET /sms-api/v1/events (text/event-stream). It is strictly
  signal-only: pushes (event_mono, revision) onto a thread-safe queue and never fetches /numbers,
  mutates state, or sends alerts.
"""

from __future__ import annotations

import http.cookiejar
import json
import queue
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any, Callable

from adapters.base import AdapterFetchResult, BaseAdapter, NumberRecord
from core.config import normalize_e164
from core.http_client import DEFAULT_UA, HttpClient

SESSION_URL = "https://freeussms.com/sms-api/v1/catalog-session"
NUMBERS_URL = "https://freeussms.com/sms-api/v1/numbers"
EVENTS_URL = "https://freeussms.com/sms-api/v1/events"

CATALOG_HEADERS = {
    "Origin": "https://freeussms.com",
    "Referer": "https://freeussms.com/",
}
DEFAULT_SESSION_TTL_SECONDS = 1800.0
SESSION_REFRESH_SKEW_SECONDS = 60.0


def parse_freeussms_json(data: dict) -> list[NumberRecord]:
    """Parse /sms-api/v1/numbers JSON payload into US NumberRecords."""
    records: list[NumberRecord] = []
    seen_e164: set[str] = set()
    for item in data.get("numbers") or []:
        e164 = normalize_e164(str(item.get("number", "")))
        if not e164 or e164 in seen_e164:
            continue
        digits = re.sub(r"\D+", "", e164)
        raw_count = item.get("message_count")
        sms_count = int(raw_count) if raw_count is not None else None
        seen_e164.add(e164)
        records.append(
            NumberRecord(
                provider="freeussms",
                e164=e164,
                country_iso="US",
                inbox_url=f"https://freeussms.com/numbers/{digits}/",
                # Intentionally leave created_at=None (last_received_at is NOT SIM creation time)
                created_at=None,
                sms_count=sms_count,
            )
        )
    return records


def parse_sse_revision_line(line: str) -> str | None:
    """Extract catalog revision string from an SSE `data: {...}` line, or None."""
    text = (line or "").strip()
    if not text.startswith("data:"):
        return None
    payload = text[5:].strip()
    if not payload:
        return None
    try:
        obj = json.loads(payload)
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    rev = obj.get("revision")
    return str(rev).strip() if rev else None


class FreeUSSMSAdapter(BaseAdapter):
    name = "freeussms"
    requires_cookies = True

    def __init__(self, monotonic_fn: Callable[[], float] | None = None) -> None:
        self._mono = monotonic_fn or time.monotonic
        self._session_expires_mono: float = 0.0
        self._session_client_id: int | None = None
        self.session_mints: int = 0
        self.last_revision: str | None = None

    def _has_valid_session(self, client: HttpClient) -> bool:
        return (
            self._session_client_id == id(client)
            and self._mono() < (self._session_expires_mono - SESSION_REFRESH_SKEW_SECONDS)
        )

    def _mint_session(self, client: HttpClient) -> tuple[bool, bool, str | None]:
        """Mint an in-memory catalog-session cookie. Returns (ok, cf_challenged, error)."""
        sess_resp = client.post(SESSION_URL, headers=CATALOG_HEADERS)
        if sess_resp.cf_challenged:
            self._session_expires_mono = 0.0
            return False, True, f"catalog-session Cloudflare challenge HTTP {sess_resp.status}"
        if not sess_resp.ok:
            self._session_expires_mono = 0.0
            return False, False, f"catalog-session HTTP {sess_resp.status} {sess_resp.error or ''}".strip()

        ttl = DEFAULT_SESSION_TTL_SECONDS
        try:
            sdata = sess_resp.json()
            if isinstance(sdata, dict) and sdata.get("expires_in"):
                ttl = max(120.0, float(sdata["expires_in"]))
        except Exception:
            ttl = DEFAULT_SESSION_TTL_SECONDS

        self._session_client_id = id(client)
        self._session_expires_mono = self._mono() + ttl
        self.session_mints += 1
        return True, False, None

    def fetch(
        self,
        client: HttpClient,
        mode: str = "sweep",
        known_seen: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> AdapterFetchResult:
        # Step 1: Reuse in-memory 30-min session cookie when valid; mint once otherwise
        if not self._has_valid_session(client):
            ok, cf_ch, err = self._mint_session(client)
            if not ok:
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=[],
                    complete_fetch=False,
                    cf_challenged=cf_ch,
                    error=err,
                    degraded=True,
                )

        # Step 2: Fetch 12.4 KB JSON list of all live physical US SIMs
        num_resp = client.get(NUMBERS_URL, headers={"Referer": "https://freeussms.com/"})

        # Automatic re-auth once on HTTP 401 or non-CF HTTP 403 (expired/evicted cookie)
        if num_resp.status in (401, 403) and not num_resp.cf_challenged:
            ok, cf_ch, err = self._mint_session(client)
            if not ok:
                return AdapterFetchResult(
                    provider=self.name,
                    numbers=[],
                    complete_fetch=False,
                    cf_challenged=cf_ch,
                    error=f"re-auth failed: {err}",
                    degraded=True,
                )
            num_resp = client.get(NUMBERS_URL, headers={"Referer": "https://freeussms.com/"})

        if num_resp.cf_challenged:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=True,
                error=f"numbers Cloudflare challenge HTTP {num_resp.status}",
                degraded=True,
            )
        if not num_resp.ok:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"numbers HTTP {num_resp.status} {num_resp.error or ''}".strip(),
                degraded=True,
            )

        try:
            data = num_resp.json()
        except (ValueError, json.JSONDecodeError) as exc:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"numbers invalid JSON ({exc})",
                degraded=True,
            )

        # Health guard: never wipe state if backend reports unhealthy or empty catalog
        if data.get("healthy") is not True or not data.get("numbers"):
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error=f"unhealthy or empty catalog (healthy={data.get('healthy')}, count={len(data.get('numbers') or [])})",
                degraded=True,
            )

        records = parse_freeussms_json(data)
        if not records:
            return AdapterFetchResult(
                provider=self.name,
                numbers=[],
                complete_fetch=False,
                cf_challenged=False,
                error="parsed 0 valid US numbers",
                degraded=True,
            )

        raw_rev = data.get("revision")
        revision = str(raw_rev).strip() if raw_rev else None
        self.last_revision = revision

        return AdapterFetchResult(
            provider=self.name,
            numbers=records,
            complete_fetch=True,
            cf_challenged=False,
            error=None,
            revision=revision,
        )


class FreeUSSMSSSEWatcher:
    """Signal-only passive SSE daemon listening to https://freeussms.com/sms-api/v1/events.

    Architectural invariants:
    - Uses its OWN dedicated private session (never shares the main thread's HttpClient/cookies).
    - Strictly signal-only: NEVER calls /sms-api/v1/numbers, NEVER mutates StateStore, NEVER alerts.
    - Interruptible short-timeout read loop + active socket close on stop() guarantees <3s teardown.
    - Any network/EOF/non-200 error degrades silently so the main Express loop is never impacted.
    """

    def __init__(
        self,
        initial_revision: str | None = None,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 6.0,
        stream_opener: Callable[[threading.Event], Any] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.events_queue: queue.Queue[tuple[float, str]] = queue.Queue()
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._active_handle: Any = None
        self._active_session: Any = None
        self._thread: threading.Thread | None = None
        self._last_seen_revision: str | None = initial_revision
        self._connect_timeout = float(connect_timeout)
        self._read_timeout = float(read_timeout)
        self._stream_opener = stream_opener
        self._mono = monotonic_fn or time.monotonic
        self._log_fn = log_fn
        self.connected: bool = False
        self.events_received: int = 0
        self.last_error: str | None = None

    def _log(self, msg: str) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(msg)
            except Exception:
                pass

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="freeussms-sse-watcher",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> float:
        """Signal shutdown, close active stream/session immediately, and join within timeout."""
        t0 = time.perf_counter()
        self._stop_event.set()
        self._close_active_resources()
        th = self._thread
        if th is not None and th.is_alive():
            th.join(timeout=timeout)
        return round(time.perf_counter() - t0, 3)

    def is_alive(self) -> bool:
        return bool(self._thread is not None and self._thread.is_alive())

    def drain_latest_revision(self) -> tuple[float, str] | None:
        """Drain all queued SSE revision signals and return the newest (mono_ts, revision)."""
        latest: tuple[float, str] | None = None
        while True:
            try:
                latest = self.events_queue.get_nowait()
            except queue.Empty:
                break
        return latest

    def _set_active_resources(self, handle: Any, session: Any = None) -> None:
        with self._lock:
            self._active_handle = handle
            self._active_session = session

    def _close_active_resources(self) -> None:
        with self._lock:
            handle = self._active_handle
            session = self._active_session
            self._active_handle = None
            self._active_session = None
        for obj in (handle, session):
            if obj is None:
                continue
            try:
                # Best-effort immediate raw socket shutdown if urllib response
                fp = getattr(obj, "fp", None)
                raw = getattr(fp, "raw", None) if fp is not None else None
                sock = getattr(raw, "_sock", None) if raw is not None else None
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
            except Exception:
                pass
            try:
                obj.close()
            except Exception:
                pass

    def _emit_revision(self, rev: str) -> None:
        self.events_received += 1
        if rev != self._last_seen_revision:
            self._last_seen_revision = rev
            self.events_queue.put((self._mono(), rev))

    def _run_with_custom_opener(self) -> None:
        assert self._stream_opener is not None
        handle = self._stream_opener(self._stop_event)
        if handle is None:
            return
        self._set_active_resources(handle)
        self.connected = True
        try:
            for raw_line in handle:
                if self._stop_event.is_set():
                    break
                line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, (bytes, bytearray)) else str(raw_line)
                rev = parse_sse_revision_line(line)
                if rev:
                    self._emit_revision(rev)
        finally:
            self._close_active_resources()

    def _open_urllib_sse_stream(self) -> Any:
        """Mint private daemon-only catalog-session and open /sms-api/v1/events via urllib."""
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        sess_req = urllib.request.Request(
            SESSION_URL,
            data=b"",
            headers={
                "User-Agent": DEFAULT_UA,
                "Origin": "https://freeussms.com",
                "Referer": "https://freeussms.com/",
                "Accept": "application/json",
            },
            method="POST",
        )
        with opener.open(sess_req, timeout=self._connect_timeout) as sresp:
            if sresp.status != 200:
                self.last_error = f"SSE session HTTP {sresp.status}"
                return None
            sresp.read()

        if self._stop_event.is_set():
            return None

        ev_req = urllib.request.Request(
            EVENTS_URL,
            headers={
                "User-Agent": DEFAULT_UA,
                "Referer": "https://freeussms.com/",
                "Accept": "text/event-stream",
                "Cache-Control": "no-cache",
            },
            method="GET",
        )
        resp = opener.open(ev_req, timeout=self._read_timeout)
        if getattr(resp, "status", 0) != 200:
            self.last_error = f"SSE stream HTTP {getattr(resp, 'status', 0)}"
            try:
                resp.close()
            except Exception:
                pass
            return None
        return resp

    def _run_cffi_sse_stream(self) -> bool:
        """Mint private daemon-only catalog-session and stream /sms-api/v1/events via curl_cffi.

        Returns True if curl_cffi stream ran (or exited cleanly on stop), False to fall back to urllib.
        """
        try:
            from curl_cffi import requests as cf_requests  # type: ignore
        except ImportError:
            return False

        sess = cf_requests.Session(impersonate="chrome")
        self._set_active_resources(None, sess)
        try:
            sresp = sess.post(
                SESSION_URL,
                headers={**CATALOG_HEADERS, "Accept": "application/json"},
                timeout=(self._connect_timeout, self._read_timeout),
            )
            if sresp.status_code != 200:
                self.last_error = f"SSE cffi session HTTP {sresp.status_code}"
                return False
            if self._stop_event.is_set():
                return True

            ev_resp = sess.get(
                EVENTS_URL,
                headers={
                    "Referer": "https://freeussms.com/",
                    "Accept": "text/event-stream",
                    "Cache-Control": "no-cache",
                },
                stream=True,
                timeout=(self._connect_timeout, self._read_timeout),
            )
            self._set_active_resources(ev_resp, sess)
            if ev_resp.status_code != 200:
                self.last_error = f"SSE cffi stream HTTP {ev_resp.status_code}"
                return False

            self.connected = True
            self._log("[freeussms-sse] connected to /sms-api/v1/events (curl_cffi)")
            for raw_line in ev_resp.iter_lines():
                if self._stop_event.is_set():
                    break
                if not raw_line:
                    continue
                line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, (bytes, bytearray)) else str(raw_line)
                rev = parse_sse_revision_line(line)
                if rev:
                    self._emit_revision(rev)
            return True
        except Exception as exc:
            if not self._stop_event.is_set():
                self.last_error = f"cffi SSE: {type(exc).__name__}: {exc}"
            return False
        finally:
            self._close_active_resources()

    def _run(self) -> None:
        try:
            if self._stream_opener is not None:
                self._run_with_custom_opener()
                return

            # Prefer curl_cffi Chrome TLS session; fall back silently to stdlib urllib if needed
            if self._run_cffi_sse_stream() or self._stop_event.is_set():
                return

            resp = self._open_urllib_sse_stream()
            if resp is None or self._stop_event.is_set():
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
                return

            self._set_active_resources(resp)
            self.connected = True
            self._log("[freeussms-sse] connected to /sms-api/v1/events (urllib)")
            while not self._stop_event.is_set():
                try:
                    raw = resp.readline()
                except (socket.timeout, TimeoutError):
                    # Normal short read-timeout wakeup to check stop_event cleanly
                    continue
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace")
                rev = parse_sse_revision_line(line)
                if rev:
                    self._emit_revision(rev)
        except Exception as exc:
            if not self._stop_event.is_set():
                self.last_error = f"{type(exc).__name__}: {exc}"
                self._log(f"[freeussms-sse] stream ended gracefully ({self.last_error}); falling back to Express ticks")
        finally:
            self._close_active_resources()
