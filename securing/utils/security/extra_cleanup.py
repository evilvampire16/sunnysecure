"""Best-effort extra account cleanup surfaces.

Covers:
- Microsoft Store content-device list (/devices/content) unlink
- Payment cards removal (/billing/payment-options)
- Billing address book email update (/billing/addresses)
- Xbox contact preferences marketing email (/user/settings/contact-preferences)

Every function emits progress and reports explicit found/updated/failed counts.
Failures never abort securing.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

log = logging.getLogger(__name__)


def _progress(cb, message: str) -> None:
    if cb is None:
        return
    try:
        cb(message)
    except Exception:
        pass


def _json_or_none(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:
        return None


def _list_from_payload(data: Any, keys: tuple[str, ...]) -> list | None:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            val = data.get(key)
            if isinstance(val, list):
                return val
    return None


async def remove_store_content_devices(
    session: httpx.AsyncClient,
    verification_token: str | None = None,
    on_progress=None,
) -> dict:
    """Try to unlink Microsoft Store content devices (/devices/content).

    Uses the account.microsoft.com authenticated session to query candidate
    content-device endpoints, then unlinks each returned device. Reports an
    explicit error if the content-device API is unavailable.
    """
    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Referer": "https://account.microsoft.com/devices/content",
        "Origin": "https://account.microsoft.com",
    }
    if verification_token:
        headers["__RequestVerificationToken"] = verification_token

    list_urls = (
        "https://account.microsoft.com/devices/content/api/devices",
        "https://account.microsoft.com/home/api/devices/content-summary",
        "https://account.microsoft.com/devices/api/contentdevices",
    )

    devices: list = []
    source_url = None
    last_status = None
    for url in list_urls:
        try:
            resp = await session.get(url, headers=headers, follow_redirects=True)
            last_status = resp.status_code
            if resp.status_code != 200:
                continue
            data = _json_or_none(resp)
            items = _list_from_payload(data, ("devices", "items", "value", "contentDevices"))
            if items is not None:
                devices = items
                source_url = url
                break
        except Exception as exc:
            log.debug("store content device query failed %s: %s", url, exc.__class__.__name__)

    if source_url is None:
        _progress(
            on_progress,
            f"Store content devices: could not query list (HTTP {last_status or 'error'})",
        )
        return {"found": 0, "removed": [], "failed": [], "error": "content device list unavailable"}

    valid = [d for d in devices if isinstance(d, dict)]
    if not valid:
        _progress(on_progress, "Store content devices: none found")
        return {"found": 0, "removed": [], "failed": []}

    _progress(
        on_progress,
        f"Store content devices: found {len(valid)} linked device(s) — unlinking…",
    )
    removed: list[str] = []
    failed: list[str] = []
    for dev in valid:
        dev_id = (
            dev.get("deviceId")
            or dev.get("id")
            or dev.get("contentDeviceId")
            or dev.get("hardwareId")
        )
        label = str(dev.get("name") or dev.get("deviceName") or dev.get("model") or dev_id or "Unknown")
        if not dev_id:
            failed.append(label)
            _progress(on_progress, f"Store content device {label}: missing id — failed")
            continue

        ok = False
        # Try the dedicated content unlink endpoint first, then JSON variants.
        attempts = (
            ("POST", "https://account.microsoft.com/devices/content/api/unlink", {"deviceId": dev_id}),
            ("POST", "https://account.microsoft.com/devices/content/api/disclaim", {"deviceId": dev_id}),
            ("DELETE", f"https://account.microsoft.com/devices/content/api/devices/{dev_id}", None),
        )
        for method, url, payload in attempts:
            try:
                resp = await session.request(
                    method,
                    url,
                    headers=headers,
                    json=payload,
                    follow_redirects=False,
                )
                if resp.status_code < 400:
                    # Check JSON error body if present
                    body = _json_or_none(resp)
                    if isinstance(body, dict) and body.get("error"):
                        continue
                    ok = True
                    break
            except Exception:
                continue

        if ok:
            removed.append(label)
            _progress(on_progress, f"Store content device unlinked: {label}")
        else:
            failed.append(label)
            _progress(on_progress, f"Store content device unlink failed: {label}")

    summary = f"Store content devices: unlinked {len(removed)} of {len(valid)}"
    if failed:
        summary += f" ({len(failed)} failed)"
    _progress(on_progress, summary)
    return {"found": len(valid), "removed": removed, "failed": failed}


async def remove_payment_cards(
    session: httpx.AsyncClient,
    cards: list,
    on_progress=None,
) -> dict:
    """Delete payment instruments via paymentinstruments.mp.microsoft.com."""
    cards = [c for c in (cards or []) if isinstance(c, dict)]
    if not cards:
        _progress(on_progress, "Payment cards: none found")
        return {"found": 0, "removed": [], "failed": []}

    from securing.utils.cookies.get_msadelegate import get_msadelegate

    token = await get_msadelegate(session)
    if not token:
        _progress(on_progress, f"Payment cards: found {len(cards)} — skipped (no MSADELEGATE token)")
        return {"found": len(cards), "removed": [], "failed": [str(len(cards))], "error": "no token"}

    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Authorization": f"MSADELEGATE1.0={token}",
        "Origin": "https://account.microsoft.com",
        "Referer": "https://account.microsoft.com/billing/payments",
    }

    _progress(on_progress, f"Payment cards: found {len(cards)} — removing…")
    removed: list[str] = []
    failed: list[str] = []
    blocked: list[str] = []
    previous_cards = [
        {
            "label": f"{c.get('paymentMethodType') or 'Card'} *{c.get('lastFourDigits') or '????'}",
            "id": c.get("id") or c.get("paymentInstrumentId") or c.get("instrumentId") or c.get("resourceId"),
            "status": c.get("status") or "",
        }
        for c in cards
        if isinstance(c, dict)
    ]
    for card in cards:
        status = str(card.get("status") or "").strip().lower()
        if status in ("removed", "deleted"):
            continue
        cid = (
            card.get("id")
            or card.get("paymentInstrumentId")
            or card.get("instrumentId")
            or card.get("resourceId")
        )
        label = f"{card.get('paymentMethodType') or 'Card'} *{card.get('lastFourDigits') or '????'}"
        if not cid:
            failed.append(label)
            _progress(on_progress, f"Payment card {label}: missing id — failed")
            continue
        url = (
            f"https://paymentinstruments.mp.microsoft.com/v6.0/users/me/"
            f"paymentInstrumentsEx/{cid}?partner=northstarweb&language=en-US"
        )
        try:
            resp = await session.delete(url, headers=headers, follow_redirects=False)
            body = _json_or_none(resp)
            err = body.get("error") if isinstance(body, dict) else None
            if resp.status_code < 400 and not err:
                removed.append(label)
                _progress(on_progress, f"Payment card removed: {label}")
            else:
                inner_code = ""
                inner_msg = ""
                if isinstance(body, dict):
                    ie = body.get("innererror") or body.get("innerError")
                    if isinstance(ie, dict):
                        inner_code = str(ie.get("code") or "")
                        inner_msg = str(ie.get("message") or "")
                        deeper = ie.get("innererror") or ie.get("innerError")
                        if isinstance(deeper, dict):
                            inner_code = str(deeper.get("code") or inner_code)
                            inner_msg = str(deeper.get("message") or inner_msg)
                if inner_code == "SubscriptionNotCanceled" or "subscription" in inner_msg.lower():
                    blocked.append(label)
                    _progress(
                        on_progress,
                        f"Payment card {label}: cannot remove while an active "
                        "subscription uses it (Microsoft SubscriptionNotCanceled)",
                    )
                else:
                    failed.append(label)
                    _progress(
                        on_progress,
                        f"Payment card removal failed: {label} (HTTP {resp.status_code}"
                        + (f", {inner_code}" if inner_code else "")
                        + ")",
                    )
        except Exception as exc:
            failed.append(label)
            _progress(on_progress, f"Payment card removal failed: {label} ({exc.__class__.__name__})")

    summary = f"Payment cards: removed {len(removed)} of {len(cards)}"
    if blocked:
        summary += f" ({len(blocked)} blocked by active subscription)"
    if failed:
        summary += f" ({len(failed)} failed)"
    _progress(on_progress, summary)
    return {
        "found": len(cards),
        "previous": previous_cards,
        "removed": removed,
        "blocked": blocked,
        "failed": failed,
    }


async def update_billing_address_emails(
    session: httpx.AsyncClient,
    new_primary_email: str,
    on_progress=None,
) -> dict:
    """Update the email on billing address book entries to the new primary."""
    new_email = (new_primary_email or "").strip()
    if not new_email or "@" not in new_email:
        _progress(on_progress, "Billing addresses: skipped (no new primary email)")
        return {"found": 0, "updated": [], "failed": [], "error": "no email"}

    from securing.utils.cookies.get_msadelegate import get_msadelegate

    token = await get_msadelegate(session)
    if not token:
        _progress(on_progress, "Billing addresses: skipped (no MSADELEGATE token)")
        return {"found": 0, "updated": [], "failed": [], "error": "no token"}

    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Authorization": f"MSADELEGATE1.0={token}",
        "Origin": "https://account.microsoft.com",
        "Referer": "https://account.microsoft.com/billing/addresses",
    }
    base = "https://paymentinstruments.mp.microsoft.com/v6.0/users/me/addresses"
    try:
        resp = await session.get(
            f"{base}?language=en-US&partner=northstarweb",
            headers=headers,
            follow_redirects=True,
        )
    except Exception as exc:
        _progress(on_progress, f"Billing addresses: load failed ({exc.__class__.__name__})")
        return {"found": 0, "updated": [], "failed": [], "error": str(exc)}

    data = _json_or_none(resp)
    addresses = _list_from_payload(data, ("addresses", "items", "value", "addressList"))
    if resp.status_code >= 400 or addresses is None:
        _progress(on_progress, f"Billing addresses: could not load address book (HTTP {resp.status_code})")
        return {"found": 0, "updated": [], "failed": [], "error": f"HTTP {resp.status_code}"}

    valid = [a for a in addresses if isinstance(a, dict)]
    if not valid:
        _progress(on_progress, "Billing addresses: none found")
        return {"found": 0, "updated": [], "failed": []}

    email_keys = (
        "emailAddress",
        "email_address",
        "email",
        "contactEmail",
        "contact_email",
        "EmailAddress",
        "Email",
    )
    previous_addresses = []
    for idx, addr in enumerate(valid, 1):
        aid = addr.get("id") or addr.get("addressId") or addr.get("address_id") or addr.get("resourceId")
        label = str(addr.get("name") or addr.get("addressName") or aid or f"Address {idx}")
        old_emails = {
            k: str(addr.get(k))
            for k in email_keys
            if k in addr and addr.get(k) is not None
        }
        previous_addresses.append({"label": label, "emails": old_emails})
    _progress(on_progress, f"Billing addresses: found {len(valid)} — updating email…")
    updated: list[str] = []
    failed: list[str] = []
    already: list[str] = []

    for idx, addr in enumerate(valid, 1):
        aid = addr.get("id") or addr.get("addressId") or addr.get("address_id") or addr.get("resourceId")
        label = str(addr.get("name") or addr.get("addressName") or aid or f"Address {idx}")
        present_keys = [k for k in email_keys if k in addr and isinstance(addr.get(k), (str, type(None)))]
        if not present_keys:
            failed.append(label)
            _progress(on_progress, f"Billing address {label}: no email field found — skipped")
            continue
        if all((str(addr.get(k) or "").strip().lower() == new_email.lower()) for k in present_keys):
            already.append(label)
            _progress(on_progress, f"Billing address {label}: email already current")
            continue
        if not aid:
            failed.append(label)
            _progress(on_progress, f"Billing address {label}: missing id — failed")
            continue

        payload = dict(addr)
        for k in present_keys:
            payload[k] = new_email

        ok = False
        for method in ("PATCH", "PUT"):
            try:
                r = await session.request(
                    method,
                    f"{base}/{aid}?language=en-US&partner=northstarweb",
                    headers={**headers, "Content-Type": "application/json"},
                    json=payload,
                    follow_redirects=False,
                )
                body = _json_or_none(r)
                err = body.get("error") if isinstance(body, dict) else None
                if r.status_code < 400 and not err:
                    ok = True
                    break
                if r.status_code not in (404, 405, 501):
                    break
            except Exception:
                continue

        if ok:
            updated.append(label)
            _progress(on_progress, f"Billing address {label}: email updated")
        else:
            failed.append(label)
            _progress(on_progress, f"Billing address {label}: email update failed")

    summary = (
        f"Billing addresses: updated {len(updated)} of {len(valid)}"
        + (f" ({len(already)} already current)" if already else "")
        + (f" ({len(failed)} failed)" if failed else "")
    )
    _progress(on_progress, summary)
    return {
        "found": len(valid),
        "previous": previous_addresses,
        "updated": updated,
        "failed": failed,
        "already": already,
    }


async def _xbox_emerald_auth(
    session: httpx.AsyncClient,
    security_email: str | None = None,
) -> dict[str, str] | None:
    """Get XBL3.0 token for Xbox web (emerald) APIs.

    get_xbl returns per-relying-party XSTS tokens; emerald requires the
    ``http://mp.microsoft.com/`` audience plus an ``ms-cv`` header.
    """
    try:
        from minecraft.get_xbl import get_xbl
        from securing.utils.secure import _minecraft_sso_client

        xc = await _minecraft_sso_client(session)
        try:
            xbl = await get_xbl(xc, security_email=security_email)
        finally:
            await xc.aclose()
    except Exception as exc:
        log.warning("xbox emerald auth failed: %s", exc)
        return None
    if not isinstance(xbl, dict):
        return None
    token = (xbl.get("rp_tokens") or {}).get("http://mp.microsoft.com/")
    xbl_xbox = str(xbl.get("xbl_xbox") or "")
    uhs = ""
    m = re.search(r"x=([^;]+);", xbl_xbox)
    if m:
        uhs = m.group(1)
    if not token or not uhs:
        return None
    return {
        "Authorization": f"XBL3.0 x={uhs};{token}",
        "ms-cv": "autosecure.1",
    }


async def update_xbox_contact_preferences(
    session: httpx.AsyncClient,
    new_primary_email: str,
    on_progress=None,
    *,
    security_email: str | None = None,
) -> dict:
    """Update Xbox contact preferences marketing email via Xbox emerald API."""
    new_email = (new_primary_email or "").strip()
    if not new_email or "@" not in new_email:
        _progress(on_progress, "Xbox contact preferences: skipped (no new primary email)")
        return {"updated": False, "error": "no email"}

    url = "https://emerald.xboxservices.com/xboxcomfd/settings/contactpreferences"
    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": "https://www.xbox.com",
        "Referer": "https://www.xbox.com/en-GB/user/settings/contact-preferences",
        "x-ms-api-version": "1.0",
    }
    emerald_auth = await _xbox_emerald_auth(session, security_email)
    if not emerald_auth:
        _progress(on_progress, "Xbox contact preferences: skipped (no Xbox web token)")
        return {"updated": False, "error": "no xbox auth"}
    headers.update(emerald_auth)
    try:
        get_resp = await session.get(url, headers=headers, follow_redirects=True)
    except Exception as exc:
        _progress(on_progress, f"Xbox contact preferences: load failed ({exc.__class__.__name__})")
        return {"updated": False, "error": str(exc)}

    data = _json_or_none(get_resp)
    if get_resp.status_code >= 400 or not isinstance(data, dict):
        _progress(on_progress, f"Xbox contact preferences: could not load (HTTP {get_resp.status_code})")
        return {"updated": False, "error": f"HTTP {get_resp.status_code}"}

    prefs = data.get("contactPreferences") if isinstance(data.get("contactPreferences"), dict) else data
    if not isinstance(prefs, dict):
        _progress(on_progress, "Xbox contact preferences: unexpected response")
        return {"updated": False, "error": "unexpected response"}

    current_email = str(prefs.get("marketingEmail") or "")
    previous = {
        "marketingEmail": current_email,
        "firstPartyOptin": bool(prefs.get("firstPartyOptin")),
        "thirdPartyOptin": bool(prefs.get("thirdPartyOptin")),
    }
    if current_email.strip().lower() == new_email.lower():
        _progress(on_progress, "Xbox contact preferences: email already current")
        return {"updated": True, "already": True, "email": new_email, "previous": previous}

    payload = {
        "firstPartyOptin": bool(prefs.get("firstPartyOptin")),
        "thirdPartyOptin": bool(prefs.get("thirdPartyOptin")),
        "marketingEmail": new_email,
    }
    try:
        post_resp = await session.post(
            url,
            headers={**headers, "Content-Type": "application/json"},
            json=payload,
            follow_redirects=False,
        )
        if post_resp.status_code < 400:
            _progress(on_progress, f"Xbox contact preferences: email updated to {new_email}")
            return {"updated": True, "email": new_email, "previous": previous}
        _progress(on_progress, f"Xbox contact preferences: update failed (HTTP {post_resp.status_code})")
        return {"updated": False, "error": f"HTTP {post_resp.status_code}", "previous": previous}
    except Exception as exc:
        _progress(on_progress, f"Xbox contact preferences: update failed ({exc.__class__.__name__})")
        return {"updated": False, "error": str(exc), "previous": previous}
