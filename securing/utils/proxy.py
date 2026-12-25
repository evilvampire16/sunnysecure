"""Sticky residential proxy helpers (host:port:user:pass).

Supports:
- niceproxy:     user ...-ssid-XXXX-sst-60
- vaultproxies:  user ...-s-XXXX-ttl-3600
- iproyal:       pass ..._session-XXXX_lifetime-30m  (session lives in password)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import re
import secrets
import string
import tempfile
import threading
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TypeVar
from urllib.parse import quote

import httpx

log = logging.getLogger(__name__)

_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "config.json"
_ASSIGN_LOCK = threading.Lock()
# niceproxy: ssid-XXXX ; vaultproxies: -s-XXXX-ttl-N (avoid matching -sst-)
_SSID_RE = re.compile(r"(ssid-)([A-Za-z0-9]+)", re.I)
_VAULT_S_RE = re.compile(r"(?<![A-Za-z0-9])(s-)([A-Za-z0-9]+)(?=-ttl-)", re.I)
# iproyal: password like 8cMH…_country-us_session-ljur4QXZ_lifetime-30m
_IPROYAL_SESSION_RE = re.compile(
    r"(_session-)([A-Za-z0-9]+)(?=_lifetime-)", re.I
)

T = TypeVar("T")

# Proxy TLS / tunnel flakes (VaultProxies start_tls hangs, etc.)
# Ensure RemoteProtocolError is treated as proxy-retryable
PROXY_TRANSPORT_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.PoolTimeout,
    httpx.ProxyError,
    httpx.RemoteProtocolError,
    httpx.TransportError,
    httpx.TimeoutException,
)


def is_proxy_transport_error(exc: BaseException) -> bool:
    """True if this error (or a wrapped __cause__) is a proxy/network flake."""
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, PROXY_TRANSPORT_ERRORS):
            return True
        seen.add(id(cur))
        cur = cur.__cause__
    return False


def unwrap_exception(exc: BaseException) -> BaseException:
    """Follow __cause__ so Discord does not show nested RuntimeError wrappers."""
    cur = exc
    seen: set[int] = set()
    while cur.__cause__ is not None and id(cur) not in seen:
        seen.add(id(cur))
        cur = cur.__cause__
    return cur


def format_exception_reason(exc: BaseException) -> str:
    """Human-readable exception text — httpx timeouts often have empty ``str(exc)``.

    Without this, Discord showed ``Securing step failed:`` with nothing after the colon.
    """
    cur = unwrap_exception(exc)
    name = cur.__class__.__name__
    msg = str(cur).strip()
    # httpx.ReadTimeout / ConnectTimeout frequently stringify to ""
    if not msg:
        if isinstance(cur, httpx.ReadTimeout):
            return f"{name} (request timed out reading response)"
        if isinstance(cur, httpx.ConnectTimeout):
            return f"{name} (timed out connecting)"
        if isinstance(cur, httpx.TimeoutException):
            return f"{name} (request timed out)"
        if isinstance(cur, httpx.TransportError):
            return f"{name} (network/proxy transport error)"
        return name
    if msg.startswith(name):
        out = msg
    else:
        out = f"{name}: {msg}"
    # Never dump Microsoft HTML (Abuse pages were ~40k) into Discord.
    if " snippet=" in out:
        out = re.sub(r" snippet=.*$", "", out, flags=re.S)
    if len(out) > 700:
        out = out[:700] + "…"
    return out


def _load_proxy_cfg() -> dict:
    try:
        cfg = json.loads(_CONFIG_PATH.read_text())
        return cfg.get("proxy") or {}
    except Exception:
        log.exception("Failed to load proxy config")
        return {}


def _random_ssid(length: int = 8, *, mixed_case: bool = False) -> str:
    alphabet = (
        (string.ascii_letters + string.digits)
        if mixed_case
        else (string.ascii_lowercase + string.digits)
    )
    return "".join(secrets.choice(alphabet) for _ in range(max(4, length)))


def _parse_line(line: str) -> dict | None:
    """Parse ``host:port:username:password`` (password may contain ``:``)."""
    line = (line or "").strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split(":", 3)
    if len(parts) != 4:
        log.warning("Invalid proxy line (need host:port:user:pass): %s", line[:60])
        return None
    host, port, user, password = parts
    if not host or not port.isdigit() or not user or not password:
        log.warning("Invalid proxy line fields: %s", line[:60])
        return None
    return {
        "host": host,
        "port": int(port),
        "username": user,
        "password": password,
    }


def _session_id_from_creds(username: str, password: str = "") -> str:
    for value in (username, password):
        if not value:
            continue
        for pat in (_SSID_RE, _VAULT_S_RE, _IPROYAL_SESSION_RE):
            m = pat.search(value)
            if m:
                return m.group(2)
    return "?"


def _session_id_from_user(username: str) -> str:
    """Back-compat helper — prefer ``_session_id_from_creds``."""
    return _session_id_from_creds(username, "")


def _has_rotatable_session(username: str, password: str) -> bool:
    return bool(
        _SSID_RE.search(username)
        or _VAULT_S_RE.search(username)
        or _IPROYAL_SESSION_RE.search(password)
        or _IPROYAL_SESSION_RE.search(username)
    )


def _rotate_sticky(username: str, password: str) -> tuple[str, str]:
    """Mint a fresh sticky session id for the configured provider.

    IPRoyal keeps ``_session-XXXX_lifetime-…`` in the *password*; Vault/Niceproxy
    keep it in the username. Never fall back to appending vault-style tags onto
    an IPRoyal username (that breaks auth).
    """
    if _SSID_RE.search(username):
        return (
            _SSID_RE.sub(
                lambda m: m.group(1) + _random_ssid(len(m.group(2)) or 10),
                username,
                count=1,
            ),
            password,
        )
    if _VAULT_S_RE.search(username):
        return (
            _VAULT_S_RE.sub(
                lambda m: m.group(1) + _random_ssid(len(m.group(2)) or 8),
                username,
                count=1,
            ),
            password,
        )
    # IPRoyal (and similar): session token in password
    if _IPROYAL_SESSION_RE.search(password):
        return (
            username,
            _IPROYAL_SESSION_RE.sub(
                lambda m: m.group(1)
                + _random_ssid(len(m.group(2)) or 8, mixed_case=True),
                password,
                count=1,
            ),
        )
    if _IPROYAL_SESSION_RE.search(username):
        return (
            _IPROYAL_SESSION_RE.sub(
                lambda m: m.group(1)
                + _random_ssid(len(m.group(2)) or 8, mixed_case=True),
                username,
                count=1,
            ),
            password,
        )
    # Unknown provider format: do not mutate credentials — providers like
    # suborbit.al reject the appended vault-style segment with 407 ProxyError.
    log.debug("rotate_sticky: unrecognized proxy credential format — keeping credentials as-is")
    return username, password


def _with_fresh_ssid(username: str) -> str:
    """Replace sticky session id in username (Vault/Niceproxy). Prefer ``_rotate_sticky``."""
    user, _ = _rotate_sticky(username, "")
    return user


def validate_proxy_line(line: str) -> bool:
    """True if ``line`` is a valid host:port:user:pass proxy entry."""
    return _parse_line(line) is not None


def get_assigned_proxy(email: str | None) -> str | None:
    """Return the proxy line assigned to ``email`` in config, if any."""
    if not email:
        return None
    cfg = _load_proxy_cfg()
    assignments = cfg.get("assignments") or {}
    if not isinstance(assignments, dict):
        return None
    target = email.strip().lower()
    lines = set(_proxy_lines_from_cfg(cfg))
    for key, value in assignments.items():
        if str(key).strip().lower() == target and value:
            val = str(value).strip()
            if lines and val not in lines:
                return None
            return val
    return None


def _proxy_lines_from_cfg(cfg: dict) -> list[str]:
    lines = cfg.get("proxies") or []
    if isinstance(lines, str):
        lines = [lines]
    return [str(x).strip() for x in lines if _parse_line(str(x).strip())]


def _write_full_config(root: dict) -> None:
    data = json.dumps(root, indent=2)
    fd, tmp_path = tempfile.mkstemp(dir=str(_CONFIG_PATH.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.replace(tmp_path, _CONFIG_PATH)
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        raise


def ensure_account_proxy(
    email: str | None,
    *,
    proxy_line: str | None = None,
    label: str | None = None,
) -> str | None:
    """Return the stable proxy line for an account, assigning one if needed."""
    explicit = (proxy_line or "").strip()
    if explicit and _parse_line(explicit):
        return explicit
    if not email or "@" not in email:
        return None
    key = email.strip().lower()

    with _ASSIGN_LOCK:
        try:
            root = json.loads(_CONFIG_PATH.read_text())
        except Exception:
            log.exception("ensure_account_proxy: failed reading config")
            return None
        proxy = root.get("proxy")
        if not isinstance(proxy, dict):
            proxy = {}
            root["proxy"] = proxy
        assignments = proxy.get("assignments")
        if not isinstance(assignments, dict):
            assignments = {}
            proxy["assignments"] = assignments

        lines = _proxy_lines_from_cfg(proxy)
        if not lines:
            return None
        existing = assignments.get(key)
        if existing and str(existing).strip() in lines:
            return str(existing).strip()

        labels = proxy.get("labels") if isinstance(proxy.get("labels"), dict) else {}
        chosen = None
        if label:
            target = label.strip().lower()
            for line in lines:
                if str(labels.get(line) or "").strip().lower() == target:
                    chosen = line
                    break
        if chosen is None:
            local = key.split("@", 1)[0]
            for line in lines:
                lab = str(labels.get(line) or "").strip().lower()
                if lab and (lab == key or lab == local or lab in key):
                    chosen = line
                    break
        if chosen is None:
            usage = {line: 0 for line in lines}
            for val in assignments.values():
                v = str(val).strip()
                if v in usage:
                    usage[v] += 1
            min_use = min(usage.values())
            candidates = [line for line in lines if usage[line] == min_use]
            digest = hashlib.sha256(key.encode("utf-8")).digest()
            chosen = candidates[digest[0] % len(candidates)]

        assignments[key] = chosen
        try:
            _write_full_config(root)
            print(f"[~] - Assigned proxy to {key}: {chosen.split(':', 1)[0]}")
            log.info("assigned proxy to %s", key)
        except Exception:
            log.exception("ensure_account_proxy: failed saving assignment")
        return chosen


def _build_proxy_url_from_line(line: str, cfg: dict) -> str | None:
    base = _parse_line(line)
    if not base:
        return None
    user, password = base["username"], base["password"]
    if cfg.get("rotate_ssid", True):
        user, password = _rotate_sticky(user, password)
    user_q = quote(user, safe="-._~")
    pass_q = quote(password, safe="-._~")
    scheme = (cfg.get("scheme") or "http").strip().lower()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        scheme = "http"
    host = (cfg.get("host_override") or base["host"]).strip()
    url = f"{scheme}://{user_q}:{pass_q}@{host}:{base['port']}"
    sid = _session_id_from_creds(user, password)
    if sid == "?":
        print(
            f"[~] - Proxy {host}:{base['port']} ({scheme}, static session — "
            "credentials do not contain a rotatable session id)"
        )
        log.info(
            "Using proxy %s:%s session=static scheme=%s",
            host,
            base["port"],
            scheme,
        )
    else:
        print(f"[~] - Proxy sticky s={sid} via {host}:{base['port']} ({scheme})")
        log.info("Using proxy %s:%s session=%s scheme=%s", host, base["port"], sid, scheme)
    return url


def build_proxy_url(
    email: str | None = None,
    proxy_line: str | None = None,
) -> str | None:
    """Build a sticky proxy URL.

    Resolution order:
      1. explicit ``proxy_line`` for this run
      2. per-account assignment in ``proxy.assignments[email]``
      3. random entry from ``proxy.proxies`` when ``proxy.enabled`` is true

    An explicit line or assignment is used even when the global proxy pool is
    disabled. Returns an httpx proxy URL like ``http://user:pass@host:port`` or
    None when no proxy applies.
    """
    cfg = _load_proxy_cfg()

    chosen = (proxy_line or "").strip()
    if not chosen and email:
        chosen = get_assigned_proxy(email) or ""
        if not chosen:
            chosen = ensure_account_proxy(email) or ""

    if chosen:
        url = _build_proxy_url_from_line(chosen, cfg)
        if not url:
            log.warning("Invalid explicit/assigned proxy line: %s", chosen[:60])
        return url

    lines = _proxy_lines_from_cfg(cfg)
    if lines:
        chosen = random.choice(lines)
        url = _build_proxy_url_from_line(chosen, cfg)
        if url:
            return url
    return None


def session_proxy_line(session: httpx.AsyncClient | None) -> str | None:
    if session is None:
        return None
    line = getattr(session, "_autosecure_proxy_line", None)
    if isinstance(line, str) and line.strip():
        return line.strip()
    email = getattr(session, "_autosecure_proxy_email", None)
    if email:
        return get_assigned_proxy(email)
    return None


def session_proxy_url(session: httpx.AsyncClient | None) -> str | None:
    """Sticky proxy URL attached to a ``get_session()`` client, if any."""
    if session is None:
        return None
    url = getattr(session, "_autosecure_proxy_url", None)
    if isinstance(url, str) and url.strip():
        return url.strip()
    return None


def microsoft_proxy_url(
    session: httpx.AsyncClient | None = None,
    *,
    email: str | None = None,
    proxy_line: str | None = None,
) -> str | None:
    """Proxy URL for login.live.com / account.live.com.

    Reuses the login sticky when ``session`` was created by ``get_session()``.
    Otherwise mints a new sticky using the explicit line / account assignment /
    global pool. Returns None when no proxy applies.
    """
    url = session_proxy_url(session)
    if url:
        return url
    return build_proxy_url(email=email, proxy_line=proxy_line)


def apply_requests_proxy(client, proxy_url: str | None, *, what: str) -> None:
    """Point a requests/cloudscraper session at the residential proxy.

    When proxy is enabled we refuse to proceed without a URL — Microsoft
    password-change mail was showing the VPS IP (208.84.101.140) because
    RecoverUser / ResetPassword ran on bare cloudscraper.
    """
    cfg = _load_proxy_cfg()
    if cfg.get("enabled", False) and not proxy_url:
        raise RuntimeError(
            f"{what}: proxy is enabled but no URL was available "
            "(refusing to hit account.live.com from the VPS)"
        )
    if not proxy_url:
        return
    proxies = {"http": proxy_url, "https": proxy_url}
    existing = getattr(client, "proxies", None)
    if isinstance(existing, dict):
        existing.update(proxies)
    else:
        client.proxies = proxies
    try:
        host = proxy_url.split("@")[-1].split("/")[0]
    except Exception:
        host = "proxy"
    print(f"[~] - {what} via residential proxy {host}")
    log.info("%s using residential proxy host=%s", what, host)


# Xbox/Minecraft CDNs often fail through residential HTTP CONNECT.
# login.live.com / account.live.com must NEVER go this path (VPS IP leak + Abuse).
_XBOX_DIRECT_HOSTS = (
    "xboxlive.com",
    "xbox.com",
    "minecraft.net",
    "mojang.com",
    "minecraftservices.com",
)


def _xbox_host_goes_direct(host: str) -> bool:
    h = (host or "").lower()
    if not h:
        return False
    for suffix in _XBOX_DIRECT_HOSTS:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


class LiveXboxSplitTransport(httpx.AsyncBaseTransport):
    """Live/Microsoft via sticky proxy; Xbox/Minecraft hosts direct."""

    def __init__(self, proxy_url: str) -> None:
        self._proxied = httpx.AsyncHTTPTransport(proxy=proxy_url, http2=False)
        self._direct = httpx.AsyncHTTPTransport(http2=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        transport = (
            self._direct if _xbox_host_goes_direct(host) else self._proxied
        )
        return await transport.handle_async_request(request)

    async def aclose(self) -> None:
        await self._proxied.aclose()
        await self._direct.aclose()


async def close_session(session: httpx.AsyncClient | None) -> None:
    if session is None:
        return
    try:
        await session.aclose()
    except Exception:
        pass


async def run_with_proxy_retry(
    session: httpx.AsyncClient,
    factory: Callable[[httpx.AsyncClient], Awaitable[T]],
    *,
    new_session: Callable[[], httpx.AsyncClient],
    attempts: int = 4,
    rotate_ssid_after: int = 2,
    label: str = "request",
    email: str | None = None,
) -> tuple[T, httpx.AsyncClient]:
    if attempts < 1:
        attempts = 1
    if rotate_ssid_after < 1:
        rotate_ssid_after = 1

    current = session
    last_exc: BaseException | None = None
    who = email or label

    for attempt in range(1, attempts + 1):
        try:
            result = await factory(current)
            return result, current
        except PROXY_TRANSPORT_ERRORS as exc:
            last_exc = exc
            err_text = str(getattr(exc, "__cause__", None) or exc)
            auth_failed = "407" in err_text or "proxy authentication required" in err_text.lower()
            if auth_failed:
                log.error(
                    "proxy auth failed (407) for %s (%s): %s — not retrying same credentials",
                    who,
                    label,
                    err_text[:200],
                )
                print(f"[X] - Proxy authentication failed (407) on {label} — check proxy credentials")
                break
            rotate = attempt >= rotate_ssid_after
            log.warning(
                "proxy retry %s/%s for %s (%s): %s — %s",
                attempt,
                attempts,
                who,
                label,
                exc.__class__.__name__,
                "rotating sticky SSID" if rotate else "new client (same pool)",
            )
            print(
                f"[!] - Proxy {exc.__class__.__name__} on {label} "
                f"({attempt}/{attempts})"
                + (" — new sticky SSID…" if rotate else " — retrying…")
            )
            if attempt >= attempts:
                break

            await close_session(current)
            # get_session() always mints a fresh SSID when rotate_ssid is enabled;
            # after rotate_ssid_after we call it again so the sticky exit changes.
            current = new_session()
            delay = 1.0 * attempt if not rotate else 1.5 * attempt
            await asyncio.sleep(delay)

    assert last_exc is not None
    raise last_exc
