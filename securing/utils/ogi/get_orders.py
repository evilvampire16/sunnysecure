"""Fetch full Microsoft Store / subscription purchase history."""

from __future__ import annotations

import logging
import re
from datetime import datetime

import httpx

log = logging.getLogger(__name__)

_ORDERS_URL = (
    "https://account.microsoft.com/billing/orders/list"
    "?period=AllTime&orderTypeFilter=All&filterChangeCount=1"
    "&isInD365Orders=true&isPiDetailsRequired=true&timeZoneOffsetMinutes=-480"
)
_BILLING_PAGE = "https://account.microsoft.com/billing/orders"


def _normalize_order(order: dict) -> list[dict]:
    items = order.get("items") if isinstance(order, dict) else None
    if not isinstance(items, list):
        return []
    currency = ""
    cinfo = order.get("currencyInfo")
    if isinstance(cinfo, dict):
        currency = str(cinfo.get("currencyCode") or "")
    order_price = order.get("localTotalInDecimal")
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        price = item.get("totalListPrice")
        if price in (None, ""):
            price = order_price
        out.append(
            {
                "name": item.get("localTitle") or item.get("title") or item.get("productId") or "Purchase",
                "productId": item.get("productId") or "",
                "date": order.get("localSubmittedDate") or order.get("submittedDate") or "",
                "category": item.get("itemTypeName") or item.get("itemType") or "",
                "price": price,
                "currency": currency,
                "status": item.get("itemState") or order.get("orderState") or "",
                "orderId": order.get("orderId") or "",
                "vanityOrderId": order.get("vanityOrderId") or "",
            }
        )
    return out


def _parse_date(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    iso = text.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(iso)
    except Exception:
        pass
    for fmt in (
        "%m/%d/%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
        "%d/%m/%Y",
        "%Y-%m-%d",
        "%Y-%m-%d %H:%M:%S",
        "%B %d, %Y",
        "%B %d, %Y %H:%M:%S",
        "%b %d, %Y",
        "%d %b %Y",
        "%d %B %Y",
    ):
        try:
            return datetime.strptime(text, fmt)
        except Exception:
            continue
    return None


def earliest_order_date(orders: list[dict]) -> str | None:
    """Return the earliest purchase date string, or None."""
    best: tuple[datetime, str] | None = None
    fallback: str | None = None
    for row in orders or []:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("date") or "").strip()
        if not raw:
            continue
        if fallback is None:
            fallback = raw
        parsed = _parse_date(raw)
        if parsed is None:
            continue
        if best is None or parsed < best[0]:
            best = (parsed, raw)
    return best[1] if best else fallback


async def _scrape_billing_token(session: httpx.AsyncClient) -> tuple[str | None, str | None]:
    """Load billing orders page and scrape its RequestVerificationToken.

    Returns (token, error). ``error`` describes a login redirect or missing token.
    """
    try:
        page_resp = await session.get(
            _BILLING_PAGE,
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US;q=1",
            },
            follow_redirects=True,
        )
    except Exception as exc:
        return None, f"billing page request failed ({exc.__class__.__name__})"
    final_url = str(page_resp.url or "")
    html = page_resp.text or ""
    if "login.live.com" in final_url or "login.microsoftonline.com" in final_url:
        return None, "billing page redirected to login"
    if page_resp.status_code != 200:
        return None, f"billing page HTTP {page_resp.status_code}"
    for pat in (
        r'name="__RequestVerificationToken"[^>]*value="([^"]+)"',
        r'value="([^"]+)"[^>]*name="__RequestVerificationToken"',
        r'name="__RequestVerificationToken"[^>]*content="([^"]+)"',
        r'"requestVerificationToken"\s*:\s*"([^"]+)"',
    ):
        m = re.search(pat, html, re.I)
        if m:
            return m.group(1), None
    return None, f"no RequestVerificationToken on billing page (len={len(html)})"


async def get_orders(
    session: httpx.AsyncClient,
    verification_token: str | None = None,
    *,
    on_progress=None,
) -> list[dict]:
    """Return normalized purchase-history rows (all pages)."""
    page_token, token_error = await _scrape_billing_token(session)
    if token_error:
        log.warning("get_orders: %s", token_error)
    candidate_tokens: list[str] = []
    for tok in (page_token, verification_token):
        if tok and tok not in candidate_tokens:
            candidate_tokens.append(tok)
    if not candidate_tokens:
        log.warning("get_orders: no RequestVerificationToken available (%s)", token_error)
        return []

    headers = {
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US;q=1",
        "Correlation-Context": "v=1,ms.b.tel.market=en-US",
        "X-Requested-With": "XMLHttpRequest",
    }
    cookies = {"market": "US"}

    orders: list[dict] = []
    continuation = None
    working_token: str | None = None
    for page in range(1, 21):
        url = _ORDERS_URL
        if continuation:
            url += f"&continuationToken={continuation}"
        resp = None
        if working_token is None:
            for idx, tok in enumerate(candidate_tokens):
                try:
                    resp = await session.get(
                        url,
                        headers={**headers, "__RequestVerificationToken": tok},
                        cookies=cookies,
                        follow_redirects=True,
                    )
                except Exception as exc:
                    log.warning("get_orders request failed page=%s: %s", page, exc.__class__.__name__)
                    return orders
                if resp.status_code == 200:
                    working_token = tok
                    break
                log.warning(
                    "get_orders token[%s] page=%s status=%s body=%r",
                    idx,
                    page,
                    resp.status_code,
                    (resp.text or "")[:240],
                )
        else:
            try:
                resp = await session.get(
                    url,
                    headers={**headers, "__RequestVerificationToken": working_token},
                    cookies=cookies,
                    follow_redirects=True,
                )
            except Exception as exc:
                log.warning("get_orders request failed page=%s: %s", page, exc.__class__.__name__)
                return orders
        if resp is None:
            break
        if resp.status_code != 200:
            # Token may have expired/rotated — refresh once.
            fresh_token, fresh_err = await _scrape_billing_token(session)
            if fresh_token and fresh_token != working_token:
                working_token = fresh_token
                try:
                    resp = await session.get(
                        url,
                        headers={**headers, "__RequestVerificationToken": working_token},
                        cookies=cookies,
                        follow_redirects=True,
                    )
                except Exception as exc:
                    log.warning("get_orders retry failed page=%s: %s", page, exc.__class__.__name__)
                    return orders
            if resp.status_code != 200:
                log.warning(
                    "get_orders page=%s status=%s body=%r",
                    page,
                    resp.status_code,
                    (resp.text or "")[:240],
                )
                break
        try:
            data = resp.json()
        except Exception:
            log.warning(
                "get_orders page=%s non-JSON status=%s url=%s body=%r",
                page,
                resp.status_code,
                resp.url,
                (resp.text or "")[:240],
            )
            break
        raw_orders = data.get("orders") if isinstance(data, dict) else None
        if not isinstance(raw_orders, list):
            break
        for order in raw_orders:
            orders.extend(_normalize_order(order))
        continuation = data.get("continuationToken") if isinstance(data, dict) else None
        if not continuation:
            break
    if on_progress is not None:
        try:
            on_progress(f"Purchase history: {len(orders)} transaction(s)")
        except Exception:
            pass
    return orders
