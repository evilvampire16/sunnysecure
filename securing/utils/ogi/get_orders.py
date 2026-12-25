"""Fetch full Microsoft Store / subscription purchase history."""

from __future__ import annotations

import logging
import re

import httpx

log = logging.getLogger(__name__)

_ORDERS_URL = (
    "https://account.microsoft.com/billing/orders/list"
    "?period=AllTime&orderTypeFilter=All&filterChangeCount=1"
    "&isInD365Orders=true&isPiDetailsRequired=true&timeZoneOffsetMinutes=-480"
)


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


async def get_orders(session: httpx.AsyncClient, verification_token: str | None = None) -> list[dict]:
    """Return normalized purchase-history rows (all pages)."""
    token = verification_token or ""
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US;q=1",
        "Correlation-Context": "v=1,ms.b.tel.market=en-US",
    }
    if token:
        headers["__RequestVerificationToken"] = token

    orders: list[dict] = []
    continuation = None
    for page in range(1, 21):
        url = _ORDERS_URL
        if continuation:
            url += f"&continuationToken={continuation}"
        try:
            resp = await session.get(url, headers=headers, follow_redirects=True)
        except Exception as exc:
            log.warning("get_orders request failed page=%s: %s", page, exc.__class__.__name__)
            break
        if resp.status_code in (401, 403) and page == 1:
            # Try refreshing the verification token from the order history page
            try:
                page_resp = await session.get(
                    "https://account.microsoft.com/billing/orders",
                    headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
                    follow_redirects=True,
                )
                m = re.search(
                    r'name="__RequestVerificationToken"[^>]*value="([^"]+)"',
                    page_resp.text or "",
                    re.I,
                )
                if m:
                    headers["__RequestVerificationToken"] = m.group(1)
                    resp = await session.get(url, headers=headers, follow_redirects=True)
            except Exception:
                pass
        if resp.status_code != 200:
            log.warning("get_orders page=%s status=%s", page, resp.status_code)
            break
        try:
            data = resp.json()
        except Exception:
            log.warning("get_orders page=%s non-JSON", page)
            break
        raw_orders = data.get("orders") if isinstance(data, dict) else None
        if not isinstance(raw_orders, list):
            break
        for order in raw_orders:
            orders.extend(_normalize_order(order))
        continuation = data.get("continuationToken") if isinstance(data, dict) else None
        if not continuation:
            break
    return orders
