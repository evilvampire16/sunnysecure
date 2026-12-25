"""Browser-like TLS/HTTP2 impersonation adapter with an httpx-compatible API.

Uses ``curl_cffi.requests.AsyncSession`` with browser impersonation so account
sessions present a real Chrome/Edge/Firefox/Safari TLS + HTTP/2 fingerprint
instead of Python httpx/hyper. Falls back to httpx in ``get_session`` when
curl_cffi is unavailable or client construction fails.
"""

from __future__ import annotations

import json as _json
import logging
import time
from http.cookiejar import CookieJar
from typing import Any, NoReturn

import httpx

log = logging.getLogger(__name__)

try:  # pragma: no cover - import availability is environment-dependent
    from curl_cffi import requests as _curl_requests
    from curl_cffi.curl import CurlError as _CurlError
    from curl_cffi.requests import exceptions as _curl_exc
    from curl_cffi.requests.cookies import Cookies as _CurlCookies

    CURL_CFFI_AVAILABLE = True
except Exception as _import_exc:  # pragma: no cover
    _curl_requests = None  # type: ignore[assignment]
    _CurlError = None  # type: ignore[assignment]
    _curl_exc = None  # type: ignore[assignment]
    _CurlCookies = None  # type: ignore[assignment]
    CURL_CFFI_AVAILABLE = False
    log.warning(
        "TLS impersonation unavailable (%s: %s); account sessions will use httpx",
        _import_exc.__class__.__name__,
        _import_exc,
    )


def _raise_as_httpx(exc: BaseException) -> NoReturn:
    """Translate curl_cffi transport errors into httpx exception classes.

    Existing retry/logging code catches/matches ``httpx.TimeoutException``,
    ``httpx.TransportError``, ``httpx.ProxyError`` etc. (e.g. proxy rotation).
    """
    msg = str(exc) or exc.__class__.__name__
    low = msg.lower()
    if _curl_exc is not None:
        if isinstance(exc, _curl_exc.Timeout):
            if "connect" in low or "resolve" in low or "proxy" in low:
                raise httpx.ConnectTimeout(msg) from exc
            raise httpx.ReadTimeout(msg) from exc
        if isinstance(exc, _curl_exc.ProxyError):
            raise httpx.ProxyError(msg) from exc
        if isinstance(exc, _curl_exc.ConnectionError):
            if "proxy" in low or "407" in low or "connect tunnel" in low:
                raise httpx.ProxyError(msg) from exc
            raise httpx.ConnectError(msg) from exc
        if isinstance(exc, (_curl_exc.SSLError, _curl_exc.CertificateVerifyError)):
            raise httpx.ConnectError(msg) from exc
        if isinstance(exc, _curl_exc.TooManyRedirects):
            raise httpx.TooManyRedirects(msg) from exc
        if isinstance(exc, _curl_exc.InvalidURL):
            raise httpx.InvalidURL(msg) from exc
        if isinstance(exc, (_curl_exc.MissingSchema, _curl_exc.InvalidSchema)):
            raise httpx.UnsupportedProtocol(msg) from exc
        if isinstance(exc, _curl_exc.RequestException):
            raise httpx.TransportError(msg) from exc
        if isinstance(exc, _curl_exc.HTTPError):
            raise httpx.HTTPError(msg) from exc
    if _CurlError is not None and isinstance(exc, _CurlError):
        raise httpx.TransportError(msg) from exc
    raise exc


def _convert_timeout(timeout: Any) -> Any:
    """Convert httpx.Timeout (or numeric) to curl_cffi timeout argument."""
    if timeout is None:
        return None
    if isinstance(timeout, httpx.Timeout):
        candidates = [
            v
            for v in (
                timeout.connect,
                timeout.read,
                timeout.write,
                timeout.pool,
            )
            if v is not None
        ]
        if not candidates:
            return None
        total = max(candidates)
        connect = timeout.connect if timeout.connect is not None else total
        connect = min(connect, total)
        # curl_cffi sets total timeout = connect + read, so split the budget.
        return (float(connect), float(max(total - connect, 0.001)))
    if isinstance(timeout, (int, float)):
        return float(timeout)
    return timeout


def _extract_jar(cookies: Any) -> CookieJar:
    if cookies is None:
        return CookieJar()
    if isinstance(cookies, CookieJar):
        return cookies
    jar = getattr(cookies, "jar", None)
    if isinstance(jar, CookieJar):
        return jar
    if isinstance(cookies, dict):
        jar = CookieJar()
        for k, v in cookies.items():
            c = _CurlCookies()
            c.set(str(k), str(v))
            for morsel in c.jar:
                jar.set_cookie(morsel)
        return jar
    raise TypeError(f"Unsupported cookies argument: {type(cookies)!r}")


class _CookieAdapter:
    """httpx.Cookies-like wrapper around curl_cffi's CookieJar-backed Cookies."""

    def __init__(self, impl: Any) -> None:
        self._impl = impl

    @property
    def jar(self) -> CookieJar:
        return self._impl.jar

    def get(
        self,
        name: str,
        default: str | None = None,
        domain: str | None = None,
        path: str | None = None,
    ) -> str | None:
        try:
            return self._impl.get(name, default=default, domain=domain, path=path)
        except Exception as exc:
            if _curl_exc is not None and isinstance(exc, _curl_exc.CookieConflict):
                raise httpx.CookieConflict(str(exc)) from exc
            raise

    def set(
        self,
        name: str,
        value: str,
        domain: str = "",
        path: str = "/",
        secure: bool = False,
    ) -> None:
        self._impl.set(name, value, domain=domain, path=path, secure=secure)

    def delete(
        self,
        name: str,
        domain: str | None = None,
        path: str | None = None,
    ) -> None:
        self._impl.delete(name, domain=domain, path=path)

    def clear(
        self,
        domain: str | None = None,
        path: str | None = None,
        name: str | None = None,
    ) -> None:
        if name is None:
            self._impl.clear(domain=domain, path=path)
            return
        self.delete(name, domain=domain, path=path)

    def update(self, cookies: Any) -> None:
        jar = _extract_jar(cookies)
        for cookie in jar:
            self.jar.set_cookie(cookie)

    def __iter__(self):
        return iter(self.jar)

    def __len__(self) -> int:
        return len(self.jar)

    def __getitem__(self, name: str) -> str:
        return self.get(name)  # type: ignore[return-value]


class CurlCffiResponse:
    """httpx.Response-compatible view over a curl_cffi Response."""

    def __init__(self, raw: Any, client: "CurlCffiAsyncClient") -> None:
        self._raw = raw
        self._client = client
        self.status_code: int = raw.status_code
        self.headers = httpx.Headers(list(raw.headers.multi_items()))
        self.url = httpx.URL(raw.url)
        self.http_version = getattr(raw, "http_version", None)
        self.reason = getattr(raw, "reason", "") or ""
        self.cookies = raw.cookies if hasattr(raw, "cookies") else _CurlCookies()
        self.elapsed = getattr(raw, "elapsed", None)
        self.request = getattr(raw, "request", None)
        self.history = [
            CurlCffiResponse(r, client) for r in (getattr(raw, "history", None) or [])
        ]

    @property
    def content(self) -> bytes:
        return self._raw.content or b""

    @property
    def text(self) -> str:
        return self._raw.text or ""

    @property
    def encoding(self) -> str | None:
        return getattr(self._raw, "encoding", None)

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308) and "location" in self.headers

    def json(self, **kwargs: Any) -> Any:
        # Use stdlib json.loads so errors are json.JSONDecodeError (callers catch it).
        return _json.loads(self.content, **kwargs)

    def raise_for_status(self) -> "CurlCffiResponse":
        if 400 <= self.status_code < 600:
            raise httpx.HTTPStatusError(
                f"{self.status_code} {self.reason} for url {self.url}",
                request=self.request,
                response=self,  # type: ignore[arg-type]
            )
        return self

    async def aread(self) -> bytes:
        return self.content

    async def aclose(self) -> None:
        return None

    def iter_bytes(self, chunk_size: int | None = None):
        data = self.content
        step = chunk_size or len(data) or 1
        for i in range(0, len(data), step):
            yield data[i : i + step]

    def iter_text(self, chunk_size: int | None = None):
        for chunk in self.iter_bytes(chunk_size):
            yield chunk.decode(self.encoding or "utf-8", errors="replace")

    def __repr__(self) -> str:
        return f"<CurlCffiResponse [{self.status_code}]>"


class CurlCffiAsyncClient:
    """Async HTTP client backed by curl_cffi, exposing the httpx.AsyncClient API
    surface used by securing flows (get/post/request/delete, headers, cookies,
    event_hooks, aclose, context manager).
    """

    def __init__(
        self,
        *,
        headers: Any = None,
        timeout: Any = None,
        cookies: Any = None,
        proxy: str | None = None,
        event_hooks: dict[str, list[Any]] | None = None,
        trust_env: bool = False,
        impersonate: str | None = None,
        follow_redirects: bool = False,
        max_redirects: int = 30,
        verify: bool = True,
    ) -> None:
        if not CURL_CFFI_AVAILABLE:
            raise RuntimeError("curl_cffi is not available")

        self.headers = httpx.Headers(headers or {})
        self._timeout = _convert_timeout(timeout)
        jar = _extract_jar(cookies)
        kwargs: dict[str, Any] = {
            "headers": list(self.headers.multi_items()),
            "cookies": jar,
            "timeout": self._timeout if self._timeout is not None else 0,
            "allow_redirects": follow_redirects,
            "max_redirects": max_redirects,
            "trust_env": trust_env,
            "verify": verify,
        }
        if proxy:
            kwargs["proxy"] = proxy
        if impersonate:
            kwargs["impersonate"] = impersonate
        self._curl = _curl_requests.AsyncSession(**kwargs)
        self.impersonate = impersonate
        self.cookies = _CookieAdapter(self._curl.cookies)
        self.event_hooks = event_hooks or {}
        self._follow_redirects = follow_redirects
        self._closed = False
        # Populated by get_session so proxy helpers can read them.
        self._autosecure_proxy_url: str | None = None
        self._autosecure_proxy_line: str | None = None
        self._autosecure_proxy_email: str | None = None

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _request_kwargs(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        follow = kwargs.pop("follow_redirects", None)
        if follow is None:
            allow_redirects = kwargs.pop("allow_redirects", self._follow_redirects)
        else:
            kwargs.pop("allow_redirects", None)
            allow_redirects = follow

        timeout = kwargs.pop("timeout", self._timeout)
        if timeout is not self._timeout:
            timeout = _convert_timeout(timeout)

        req_headers = kwargs.pop("headers", None)
        merged = httpx.Headers(self.headers)
        if req_headers:
            merged.update(req_headers)

        params = kwargs.pop("params", None)
        if isinstance(params, httpx.QueryParams):
            params = list(params.multi_items())

        cookies = kwargs.pop("cookies", None)
        if cookies is not None and hasattr(cookies, "jar"):
            cookies = cookies.jar

        # httpx-only kwargs that curl_cffi doesn't accept.
        for ignored in ("extensions", "allow_redirects"):
            kwargs.pop(ignored, None)

        out: dict[str, Any] = {
            "params": params,
            "headers": list(merged.multi_items()),
            "timeout": timeout,
            "allow_redirects": allow_redirects,
        }
        for key in (
            "data",
            "content",
            "json",
            "files",
            "auth",
            "max_redirects",
            "verify",
            "stream",
        ):
            if key in kwargs:
                val = kwargs.pop(key)
                if key == "max_redirects" and val is None:
                    continue
                out[key] = val
        if cookies is not None:
            out["cookies"] = cookies
        if kwargs:
            log.debug("CurlCffiAsyncClient ignoring unsupported request kwargs: %s", list(kwargs))
        return out

    async def request(self, method: str, url: Any, **kwargs: Any) -> CurlCffiResponse:
        if self._closed:
            raise RuntimeError("Cannot send a request, as the client has been closed.")
        req_kwargs = self._request_kwargs(dict(kwargs))
        try:
            raw = await self._curl.request(method, str(url), **req_kwargs)
        except Exception as exc:
            if CURL_CFFI_AVAILABLE and isinstance(exc, (_CurlError, _curl_exc.RequestException)):
                _raise_as_httpx(exc)
            raise
        response = CurlCffiResponse(raw, self)
        for hook in list(self.event_hooks.get("response", [])):
            result = hook(response)
            if hasattr(result, "__await__"):
                await result
        return response

    async def get(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("GET", url, **kwargs)

    async def post(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("POST", url, **kwargs)

    async def put(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: Any = None, **kwargs: Any) -> CurlCffiResponse:
        if url is None and "url" in kwargs:
            url = kwargs.pop("url")
        return await self.request("OPTIONS", url, **kwargs)

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._curl.close()
        except Exception:
            log.debug("CurlCffiAsyncClient close failed", exc_info=True)

    async def close(self) -> None:
        await self.aclose()

    async def __aenter__(self) -> "CurlCffiAsyncClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()
