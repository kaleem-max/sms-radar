"""Multi-tier TLS-resilient, thread-safe HTTP/2 client: curl_cffi(chrome) -> curl_cffi(safari) -> urllib.

Thread safety:
- curl_cffi.Session is NOT safe to share concurrently across threads.
- Every thread receives its own persistent Session via threading.local() for full HTTP/2
  keep-alive connection reuse without cross-thread races.
- All created thread-local sessions are tracked in a locked registry and closed cleanly
  in close() / context manager exit so zero sockets leak.
"""

from __future__ import annotations

import http.cookiejar
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


@dataclass
class HttpResponse:
    status: int
    text: str
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    tier_used: str = "none"
    cf_challenged: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200 and not self.cf_challenged

    def json(self) -> Any:
        return json.loads(self.text)


def is_cloudflare_challenge(status: int, headers: dict[str, str], text: str) -> bool:
    """Detect Cloudflare Managed Challenge / Turnstile interstitial pages."""
    if status != 403:
        return False
    low_headers = {k.lower(): v.lower() for k, v in (headers or {}).items()}
    if low_headers.get("cf-mitigated") == "challenge":
        return True
    low_body = (text or "")[:8192].lower()
    markers = (
        "just a moment",
        "cdn-cgi/challenge-platform",
        "performing security verification",
        "attention required! | cloudflare",
    )
    return any(m in low_body for m in markers)


class HttpClient:
    """Resilient HTTP client with thread-local HTTP/2 session pooling and 3-tier TLS fallback."""

    def __init__(
        self,
        timeout: int | float | tuple[float, float] = (5.0, 15.0),
        persist_cookies: bool = False,
        connect_timeout: float | None = None,
    ) -> None:
        if isinstance(timeout, tuple):
            self.connect_timeout = float(timeout[0])
            self.read_timeout = float(timeout[1])
            self.timeout: float | tuple[float, float] = (self.connect_timeout, self.read_timeout)
        else:
            self.read_timeout = float(timeout)
            self.connect_timeout = float(connect_timeout) if connect_timeout is not None else min(5.0, self.read_timeout)
            self.timeout = (self.connect_timeout, self.read_timeout)

        self.persist_cookies = persist_cookies
        self._cffi_available = False
        self._cffi_requests: Any = None
        try:
            from curl_cffi import requests as cf_requests  # type: ignore

            self._cffi_available = True
            self._cffi_requests = cf_requests
        except ImportError:
            self._cffi_available = False

        # Thread-local curl_cffi sessions + locked global registry for leak-free teardown
        self._local = threading.local()
        self._sessions_lock = threading.Lock()
        self._all_sessions: list[Any] = []
        self._preferred_tier: str | None = None

        # Stdlib urllib cookie jar (used when curl_cffi unavailable or tier-3 fallback)
        self._cookie_jar = http.cookiejar.CookieJar()
        self._urllib_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self._cookie_jar)
        )

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _get_thread_sessions(self) -> dict[str, Any]:
        sessions = getattr(self._local, "sessions", None)
        if sessions is None:
            sessions = {}
            self._local.sessions = sessions
        return sessions

    def _get_cffi_session(self, impersonate: str) -> Any:
        """Return this thread's persistent curl_cffi.Session for `impersonate`."""
        sessions = self._get_thread_sessions()
        sess = sessions.get(impersonate)
        if sess is None:
            sess = self._cffi_requests.Session(impersonate=impersonate)
            sessions[impersonate] = sess
            with self._sessions_lock:
                self._all_sessions.append(sess)
        elif not self.persist_cookies:
            # Stateless cookie semantics while keeping TCP/TLS/HTTP2 connections pooled!
            try:
                sess.cookies.clear()
            except Exception:
                pass
        return sess

    def close(self) -> None:
        """Close every thread-local curl_cffi.Session created across all worker threads."""
        with self._sessions_lock:
            to_close = list(self._all_sessions)
            self._all_sessions.clear()
        for sess in to_close:
            try:
                sess.close()
            except Exception:
                pass
        sessions = getattr(self._local, "sessions", None)
        if isinstance(sessions, dict):
            sessions.clear()

    def _request_cffi(
        self,
        impersonate: str,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        tier = f"curl_cffi_{impersonate}"
        t0 = time.perf_counter()
        sess = self._get_cffi_session(impersonate)
        try:
            resp = sess.request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
                json=json_body,
                timeout=self.timeout,
            )
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            hdrs = {str(k): str(v) for k, v in resp.headers.items()}
            text = resp.text or ""
            cf_ch = is_cloudflare_challenge(resp.status_code, hdrs, text)
            return HttpResponse(
                status=resp.status_code,
                text=text,
                headers=hdrs,
                elapsed_ms=elapsed,
                tier_used=tier,
                cf_challenged=cf_ch,
            )
        except Exception as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            return HttpResponse(
                status=0,
                text="",
                headers={},
                elapsed_ms=elapsed,
                tier_used=tier,
                cf_challenged=False,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _request_urllib(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        full_url = url
        if params:
            sep = "&" if "?" in url else "?"
            full_url = f"{url}{sep}{urllib.parse.urlencode(params)}"

        req_headers = {
            "User-Agent": DEFAULT_UA,
            "Accept": "application/json, text/html, */*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if headers:
            req_headers.update(headers)

        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            body_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        elif method.upper() == "POST":
            body_bytes = b""

        req = urllib.request.Request(full_url, data=body_bytes, headers=req_headers, method=method.upper())
        t0 = time.perf_counter()
        opener = self._urllib_opener if self.persist_cookies else urllib.request.build_opener()
        try:
            with opener.open(req, timeout=self.read_timeout) as resp:
                raw = resp.read()
                elapsed = round((time.perf_counter() - t0) * 1000, 1)
                hdrs = {str(k): str(v) for k, v in resp.headers.items()}
                text = raw.decode("utf-8", errors="replace")
                cf_ch = is_cloudflare_challenge(resp.status, hdrs, text)
                return HttpResponse(
                    status=resp.status,
                    text=text,
                    headers=hdrs,
                    elapsed_ms=elapsed,
                    tier_used="urllib",
                    cf_challenged=cf_ch,
                )
        except urllib.error.HTTPError as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            try:
                text = exc.read().decode("utf-8", errors="replace")
            except Exception:
                text = ""
            hdrs = {str(k): str(v) for k, v in exc.headers.items()} if exc.headers else {}
            cf_ch = is_cloudflare_challenge(exc.code, hdrs, text)
            return HttpResponse(
                status=exc.code,
                text=text,
                headers=hdrs,
                elapsed_ms=elapsed,
                tier_used="urllib",
                cf_challenged=cf_ch,
                error=f"HTTPError {exc.code}",
            )
        except Exception as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            return HttpResponse(
                status=0,
                text="",
                headers={},
                elapsed_ms=elapsed,
                tier_used="urllib",
                cf_challenged=False,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _dispatch_tier(
        self,
        tier: str,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        if tier == "urllib":
            return self._request_urllib(method, url, headers, params, data, json_body)
        return self._request_cffi(tier, method, url, headers, params, data, json_body)

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        """Execute HTTP request through resilient fallback chain.

        When persist_cookies=True, pins the first tier that succeeds so multi-step
        cookie flows (e.g. FreeUSSMS catalog-session -> numbers) always stay on the
        cookie-holding session instead of retrying a cookieless tier first.
        """
        tiers: list[str] = ["chrome", "safari"] if self._cffi_available else []
        if self.persist_cookies and self._preferred_tier:
            if self._preferred_tier == "urllib":
                tiers = ["urllib"] + [t for t in tiers if t != "urllib"]
            elif self._preferred_tier in tiers:
                tiers = [self._preferred_tier] + [t for t in tiers if t != self._preferred_tier]

        last_resp: HttpResponse | None = None

        for tier in tiers:
            resp = self._dispatch_tier(tier, method, url, headers, params, data, json_body)
            if resp.ok:
                if self.persist_cookies:
                    self._preferred_tier = tier
                return resp
            if resp.status > 0 and resp.status != 403:
                return resp
            if last_resp is None or resp.status > 0 or last_resp.status == 0:
                last_resp = resp

        # Tier 3: stdlib urllib fallback (only when prior tiers failed with network/TLS error or cffi unavailable)
        if "urllib" not in tiers and (last_resp is None or last_resp.status == 0):
            resp3 = self._request_urllib(method, url, headers, params, data, json_body)
            if resp3.ok:
                if self.persist_cookies:
                    self._preferred_tier = "urllib"
                return resp3
            if last_resp is None or (resp3.status > 0 and last_resp.status == 0):
                return resp3

        return last_resp if last_resp is not None else HttpResponse(status=0, text="", error="no HTTP tiers available")

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, headers=headers, params=params)

    def post(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        return self.request("POST", url, headers=headers, data=data, json_body=json_body)
