"""Multi-tier TLS-resilient HTTP client: curl_cffi(chrome) -> curl_cffi(safari) -> urllib."""

from __future__ import annotations

import http.cookiejar
import json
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
    """Resilient HTTP client with optional session cookies and 3-tier TLS fallback."""

    def __init__(self, timeout: int = 20, persist_cookies: bool = False) -> None:
        self.timeout = timeout
        self.persist_cookies = persist_cookies
        self._cffi_available = False
        self._cffi_requests: Any = None
        try:
            from curl_cffi import requests as cf_requests  # type: ignore

            self._cffi_available = True
            self._cffi_requests = cf_requests
        except ImportError:
            self._cffi_available = False

        self._sessions: dict[str, Any] = {}
        self._cookie_jar = http.cookiejar.CookieJar()
        self._urllib_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self._cookie_jar)
        )

    def _get_cffi_session(self, impersonate: str) -> Any:
        if self.persist_cookies:
            sess = self._sessions.get(impersonate)
            if sess is None:
                sess = self._cffi_requests.Session(impersonate=impersonate)
                self._sessions[impersonate] = sess
            return sess
        return self._cffi_requests.Session(impersonate=impersonate)

    def close(self) -> None:
        for sess in self._sessions.values():
            try:
                sess.close()
            except Exception:
                pass
        self._sessions.clear()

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
        finally:
            if not self.persist_cookies:
                try:
                    sess.close()
                except Exception:
                    pass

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
            with opener.open(req, timeout=self.timeout) as resp:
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

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> HttpResponse:
        """Execute HTTP request through resilient fallback chain."""
        last_resp: HttpResponse | None = None

        if self._cffi_available:
            # Tier 1: curl_cffi(chrome)
            resp1 = self._request_cffi("chrome", method, url, headers, params, data, json_body)
            if resp1.ok or (resp1.status > 0 and resp1.status != 403):
                return resp1
            last_resp = resp1

            # Tier 2: curl_cffi(safari) on TLS reset (status==0) or HTTP 403
            resp2 = self._request_cffi("safari", method, url, headers, params, data, json_body)
            if resp2.ok or (resp2.status > 0 and resp2.status != 403):
                return resp2
            # Prefer a concrete HTTP 403 response over status 0 error
            if resp2.status > 0 or last_resp.status == 0:
                last_resp = resp2

        # Tier 3: stdlib urllib fallback (only when prior tiers failed with network/TLS error or cffi unavailable)
        if last_resp is None or last_resp.status == 0:
            resp3 = self._request_urllib(method, url, headers, params, data, json_body)
            if resp3.ok or last_resp is None or (resp3.status > 0 and last_resp.status == 0):
                return resp3

        return last_resp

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
