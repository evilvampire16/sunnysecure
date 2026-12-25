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
        nested = data.get("data")
        if isinstance(nested, (dict, list)):
            return _list_from_payload(nested, keys)
    return None


def _payload_error(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    for key in ("error", "errorCode", "error_code"):
        val = body.get(key)
        if val:
            if isinstance(val, dict):
                return str(val.get("code") or val.get("message") or val)
            return str(val)
    if body.get("success") is False:
        return str(body.get("message") or "success=false")
    inner = body.get("innererror") or body.get("innerError")
    if isinstance(inner, dict):
        code = inner.get("code") or inner.get("errorCode")
        if code and str(code).lower() not in ("none", "ok", "success"):
            return str(code)
    return None


def _device_id(dev: dict) -> str | None:
    info = dev.get("info") if isinstance(dev.get("info"), dict) else {}
    for src in (info, dev):
        for key in ("id", "deviceId", "contentDeviceId", "hardwareId"):
            val = src.get(key)
            if val not in (None, ""):
                return str(val)
    return None


def _device_label(dev: dict) -> str:
    info = dev.get("info") if isinstance(dev.get("info"), dict) else {}
    for src in (info, dev):
        for key in (
            "friendlyName",
            "name",
            "deviceName",
            "modelName",
            "model",
            "displayName",
        ):
            val = src.get(key)
            if val:
                return str(val)
    return _device_id(dev) or "Unknown"


def _device_list(data: Any) -> list | None:
    return _list_from_payload(
        data,
        (
            "appDevices",
            "devices",
            "items",
            "value",
            "contentDevices",
            "androidIosDevices",
        ),
    )


async def remove_store_content_devices(
    session: httpx.AsyncClient,
    verification_token: str | None = None,
    on_progress=None,
) -> dict:
    """Unlink Microsoft Store content devices via the real DevicesXS APIs.

    Endpoints verified from the account.microsoft.com DevicesXS bundle:
    - GET  /devices/api/app-devices + POST /devices/api/app-device/deauthorize
      ({"deviceId": id}, operation Devices.UnlinkAppDevice; 429 is treated as
      success by Microsoft's own client).
    - GET  /devices/api/android-ios-devices + POST /devices/api/disclaim
      ({"deviceId": id}).
    - GET  /devices/api/devices?getAll=false + POST /devices/api/delete-device-link
      ({"data": {"deviceId": id}}).
    """
    from securing.utils.ogi.amc_headers import amc_api_headers

    headers = amc_api_headers(session, verification_token, qos_root="GLOBAL.DEVICES")
    headers.update(
        {
            "Accept": "application/json, text/plain, */*",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://account.microsoft.com",
            "Referer": "https://account.microsoft.com/devices/content",
        }
    )
    base = "https://account.microsoft.com/devices/api"
    categories = (
        (
            "App devices",
            f"{base}/app-devices",
            f"{base}/app-device/deauthorize",
            "PUT",
            lambda did: {"deviceId": did},
            True,
        ),
        (
            "Android/iOS devices",
            f"{base}/android-ios-devices",
            f"{base}/disclaim",
            "POST",
            lambda did: {"deviceId": did},
            False,
        ),
        (
            "Registered devices",
            f"{base}/devices?getAll=false",
            f"{base}/delete-device-link",
            "DELETE",
            lambda did: {"data": {"deviceId": did}},
            False,
        ),
    )

    removed: list[str] = []
    failed: list[str] = []
    errors: list[str] = []
    categories_out: dict[str, dict] = {}
    total_found = 0
    loaded_any = False

    for kind, list_url, unlink_url, unlink_method, payload_fn, rate_limit_ok in categories:
        try:
            resp = await session.get(list_url, headers=headers, follow_redirects=True)
        except Exception as exc:
            errors.append(f"{kind}: {exc.__class__.__name__}")
            log.debug("device list query failed %s: %s", list_url, exc.__class__.__name__)
            continue
        if resp.status_code != 200:
            errors.append(f"{kind}: HTTP {resp.status_code}")
            continue
        data = _json_or_none(resp)
        err = _payload_error(data)
        if err:
            errors.append(f"{kind}: {err}")
            continue
        items = _device_list(data)
        if items is None:
            errors.append(f"{kind}: unexpected response")
            continue

        loaded_any = True
        valid = [d for d in items if isinstance(d, dict)]
        total_found += len(valid)
        cat_removed: list[str] = []
        cat_failed: list[str] = []

        for dev in valid:
            did = _device_id(dev)
            label = _device_label(dev)
            if not did:
                cat_failed.append(label)
                failed.append(label)
                _progress(on_progress, f"{kind} {label}: missing id — failed")
                continue
            try:
                r = await session.request(
                    unlink_method,
                    unlink_url,
                    headers={**headers, "Content-Type": "application/json"},
                    json=payload_fn(did),
                    follow_redirects=False,
                )
                body = _json_or_none(r)
                body_err = _payload_error(body)
                if r.status_code == 429 and rate_limit_ok:
                    ok = True
                    body_err = None
                else:
                    ok = r.status_code < 400 and not body_err
                if ok:
                    cat_removed.append(label)
                    removed.append(label)
                    _progress(on_progress, f"{kind} unlinked: {label}")
                else:
                    reason = body_err or f"HTTP {r.status_code}"
                    cat_failed.append(label)
                    failed.append(label)
                    _progress(on_progress, f"{kind} unlink failed: {label} ({reason})")
            except Exception as exc:
                cat_failed.append(label)
                failed.append(label)
                _progress(
                    on_progress,
                    f"{kind} unlink failed: {label} ({exc.__class__.__name__})",
                )

        categories_out[kind] = {
            "found": len(valid),
            "removed": cat_removed,
            "failed": cat_failed,
        }

    if not loaded_any:
        detail = "; ".join(errors) or "error"
        _progress(
            on_progress,
            f"Store content devices: could not query device lists ({detail})",
        )
        return {
            "found": 0,
            "removed": [],
            "failed": [],
            "errors": errors,
            "categories": categories_out,
            "error": "device lists unavailable",
        }

    if total_found == 0:
        msg = "Store content devices: none found"
        if errors:
            msg += f" ({len(errors)} list(s) unavailable)"
        _progress(on_progress, msg)
        return {
            "found": 0,
            "removed": [],
            "failed": [],
            "errors": errors,
            "categories": categories_out,
        }

    _progress(
        on_progress,
        f"Store content devices: found {total_found} linked device(s) — unlinking…",
    )
    summary = f"Store content devices: unlinked {len(removed)} of {total_found}"
    if failed:
        summary += f" ({len(failed)} failed)"
    if errors:
        summary += f" ({len(errors)} list(s) unavailable)"
    _progress(on_progress, summary)
    return {
        "found": total_found,
        "removed": removed,
        "failed": failed,
        "errors": errors,
        "categories": categories_out,
    }


def _card_label(card: dict) -> str:
    details = card.get("details") if isinstance(card.get("details"), dict) else {}
    pm = card.get("paymentMethod") if isinstance(card.get("paymentMethod"), dict) else {}
    display = pm.get("display") if isinstance(pm.get("display"), dict) else {}
    method = (
        card.get("paymentMethodType")
        or display.get("name")
        or pm.get("paymentMethodType")
        or "Card"
    )
    last4 = (
        card.get("lastFourDigits")
        or details.get("lastFourDigits")
        or display.get("lastFourDigits")
        or "????"
    )
    return f"{method} *{last4}"


def _error_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key.lower() in ("code", "message", "errorcode", "error") and isinstance(
                val, (str, int)
            ):
                out.append(str(val))
            elif isinstance(val, (dict, list)):
                out.extend(_error_strings(val))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_error_strings(item))
    return out


async def remove_payment_cards(
    session: httpx.AsyncClient,
    cards: list,
    on_progress=None,
) -> dict:
    """Delete payment instruments via paymentinstruments.mp.microsoft.com.

    Microsoft's billing frontend (BillingXS_AMC_UX bundle) only exposes
    DELETE /users/me/paymentInstrumentsEx/{id} for removal. When subscriptions
    or pre-orders reference the instrument, the service rejects it with
    SubscriptionNotCanceled. The only alternative UI flow is "replace" with
    another active, non-expired credit card in the same country (POST
    /paymentInstrumentsEx/{id}/replace?scenario=hasSubsOrPreOrders), which
    moves the subscriptions to that other card rather than removing this one;
    if no eligible replacement card exists, removal is disabled entirely.
    """
    cards = [c for c in (cards or []) if isinstance(c, dict)]
    if not cards:
        _progress(on_progress, "Payment cards: none found")
        return {
            "found": 0,
            "active": 0,
            "skipped": [],
            "removed": [],
            "blocked": [],
            "failed": [],
        }

    from securing.utils.cookies.get_msadelegate import get_msadelegate

    token = await get_msadelegate(session)
    if not token:
        _progress(on_progress, f"Payment cards: found {len(cards)} — skipped (no MSADELEGATE token)")
        return {
            "found": len(cards),
            "active": len(cards),
            "skipped": [],
            "removed": [],
            "blocked": [],
            "failed": [str(len(cards))],
            "error": "no token",
        }

    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Authorization": f"MSADELEGATE1.0={token}",
        "Origin": "https://account.microsoft.com",
        "Referer": "https://account.microsoft.com/billing/payments",
    }

    previous_cards = [
        {
            "label": _card_label(c),
            "id": c.get("id")
            or c.get("paymentInstrumentId")
            or c.get("instrumentId")
            or c.get("resourceId"),
            "status": c.get("status") or "",
        }
        for c in cards
    ]

    tx_cache: dict[str, list[str]] | None = None

    async def blocking_subscription_names(card_id: str) -> list[str]:
        nonlocal tx_cache
        if tx_cache is None:
            tx_cache = {}
            try:
                r = await session.get(
                    "https://paymentinstruments.mp.microsoft.com/v6.0/users/me/paymentTransactions",
                    headers=headers,
                    follow_redirects=True,
                )
                data = _json_or_none(r)
                if isinstance(data, dict):
                    for sub in data.get("subscriptions") or []:
                        if not isinstance(sub, dict):
                            continue
                        piid = sub.get("piid") or sub.get("csvTopOffPaymentInstrumentId")
                        if not piid:
                            continue
                        title = (
                            sub.get("title")
                            or sub.get("productName")
                            or sub.get("name")
                        )
                        blocking = sub.get("isBlockingPi")
                        state = str(
                            sub.get("recurrenceState") or sub.get("status") or ""
                        ).lower()
                        if blocking is True or (
                            blocking is None and state in ("active", "enabled", "trial")
                        ):
                            names = tx_cache.setdefault(str(piid), [])
                            if title and str(title) not in names:
                                names.append(str(title))
                    for order in data.get("orders") or []:
                        if not isinstance(order, dict):
                            continue
                        piid = order.get("piid") or order.get("csvTopOffPaymentInstrumentId")
                        if piid and order.get("checkPiResult"):
                            desc = order.get("description") or order.get("title")
                            names = tx_cache.setdefault(str(piid), [])
                            if desc and str(desc) not in names:
                                names.append(str(desc))
            except Exception:
                log.debug("paymentTransactions lookup failed", exc_info=True)
                tx_cache = {}
        return tx_cache.get(str(card_id), [])

    skipped: list[str] = []
    removed: list[str] = []
    failed: list[str] = []
    blocked: list[str] = []
    blocked_subscriptions: dict[str, list[str]] = {}

    for card in cards:
        status = str(card.get("status") or "").strip().lower()
        cid = (
            card.get("id")
            or card.get("paymentInstrumentId")
            or card.get("instrumentId")
            or card.get("resourceId")
        )
        label = _card_label(card)
        if status in ("removed", "deleted"):
            skipped.append(label)
            continue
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
            err = _payload_error(body)
            if resp.status_code < 400 and not err:
                removed.append(label)
                _progress(on_progress, f"Payment card removed: {label}")
            else:
                err_text = " ".join(_error_strings(body)) if body is not None else (
                    resp.text or ""
                )
                err_lower = err_text.lower()
                err_compact = err_lower.replace(" ", "")
                blocked_by_sub = (
                    "subscriptionnotcanceled" in err_compact
                    or "modernsubscriptionsnotcanceled" in err_compact
                    or (
                        "cannot be removed" in err_lower
                        and "subscription" in err_lower
                    )
                )
                if blocked_by_sub:
                    names = await blocking_subscription_names(str(cid))
                    entry = label
                    if names:
                        joined = ", ".join(names)
                        entry = f"{label} — blocking subscription(s): {joined}"
                        blocked_subscriptions[label] = names
                        _progress(
                            on_progress,
                            f"Payment card {label}: blocked by active subscription(s): "
                            f"{joined} (Microsoft SubscriptionNotCanceled)",
                        )
                    else:
                        _progress(
                            on_progress,
                            f"Payment card {label}: cannot remove while an active "
                            "subscription uses it (Microsoft SubscriptionNotCanceled)",
                        )
                    blocked.append(entry)
                else:
                    detail = err or f"HTTP {resp.status_code}"
                    failed.append(label)
                    _progress(on_progress, f"Payment card removal failed: {label} ({detail})")
        except Exception as exc:
            failed.append(label)
            _progress(on_progress, f"Payment card removal failed: {label} ({exc.__class__.__name__})")

    active_count = len(cards) - len(skipped)
    summary = f"Payment cards: found {len(cards)}"
    if skipped:
        summary += f" ({len(skipped)} already removed)"
    summary += f" — removed {len(removed)} of {active_count}"
    if blocked:
        summary += f" ({len(blocked)} blocked by active subscription)"
    if failed:
        summary += f" ({len(failed)} failed)"
    _progress(on_progress, summary)
    return {
        "found": len(cards),
        "active": active_count,
        "skipped": skipped,
        "previous": previous_cards,
        "removed": removed,
        "blocked": blocked,
        "blocked_subscriptions": blocked_subscriptions,
        "failed": failed,
    }


async def update_billing_address_emails(
    session: httpx.AsyncClient,
    new_primary_email: str,
    on_progress=None,
) -> dict:
    """Update the account's billing address-book email to the new primary.

    The old paymentinstruments /addresses resource only stores street
    address fields (no email). The real address book UI reads and updates
    account.microsoft.com /billing/api/shipping/address-list, whose shape is:
      {"addresses": [...], "emails": [{"emailId": ..., "email": ...}],
       "defaultEmailId": "...", "signedInMsa": "..."}
    Setting the billing email is PUT /billing/api/shipping/set-default-email
    with JSON {"email": "..."} (operation
    BILLING.MAKESHIPPINGADDRESSDEFAULTEMAIL).
    """
    new_email = (new_primary_email or "").strip()
    if not new_email or "@" not in new_email or any(ch.isspace() for ch in new_email):
        _progress(on_progress, "Billing addresses: skipped (no new primary email)")
        return {"found": 0, "updated": [], "failed": [], "error": "no email"}

    from securing.utils.cookies.ensure_amc_jwt import (
        ensure_amc_jwt,
        has_amc_api_cookies,
    )
    from securing.utils.ogi.amc_headers import amc_api_headers

    if not has_amc_api_cookies(session):
        try:
            await ensure_amc_jwt(session)
        except Exception:
            pass

    base = "https://account.microsoft.com"
    token = None
    try:
        page = await session.get(
            f"{base}/billing/addresses?lang=en-US",
            follow_redirects=True,
        )
        m = re.search(
            r'name="__RequestVerificationToken"[^>]*value="([^"]+)"',
            page.text or "",
        )
        if m:
            token = m.group(1)
    except Exception as exc:
        _progress(on_progress, f"Billing addresses: load failed ({exc.__class__.__name__})")
        return {"found": 0, "updated": [], "failed": [], "error": str(exc)}

    if not token:
        try:
            from securing.utils.cookies.get_amc import get_amc

            tokens = await get_amc(session) or {}
            token = tokens.get("home") or tokens.get("profile")
        except Exception:
            token = None

    if not token:
        _progress(on_progress, "Billing addresses: skipped (no RequestVerificationToken)")
        return {"found": 0, "updated": [], "failed": [], "error": "no token"}

    headers = amc_api_headers(session, token, qos_root="GLOBAL.BILLING.GETADDRESSES")
    headers.update(
        {
            "Accept": "application/json, text/plain, */*",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://account.microsoft.com",
            "Referer": "https://account.microsoft.com/billing/addresses",
        }
    )
    list_url = f"{base}/billing/api/shipping/address-list"
    try:
        resp = await session.get(list_url, headers=headers, follow_redirects=False)
    except Exception as exc:
        _progress(on_progress, f"Billing addresses: load failed ({exc.__class__.__name__})")
        return {"found": 0, "updated": [], "failed": [], "error": str(exc)}

    data = _json_or_none(resp)
    if resp.status_code >= 400 or not isinstance(data, dict):
        detail = _payload_error(data) or f"HTTP {resp.status_code}"
        _progress(on_progress, f"Billing addresses: could not load address book ({detail})")
        return {"found": 0, "updated": [], "failed": [], "error": detail}

    addresses_raw = data.get("addresses")
    valid_addresses = (
        [a for a in addresses_raw if isinstance(a, dict)]
        if isinstance(addresses_raw, list)
        else []
    )

    email_ids: list[str] = []
    emails_raw = data.get("emails")
    if isinstance(emails_raw, list):
        for item in emails_raw:
            if isinstance(item, str):
                val = item
            elif isinstance(item, dict):
                val = item.get("emailId") or item.get("email") or item.get("address")
            else:
                val = None
            if val:
                val = str(val).strip()
                if val and val.lower() not in {e.lower() for e in email_ids}:
                    email_ids.append(val)

    default_email = data.get("defaultEmailId")
    if isinstance(default_email, str):
        default_email = default_email.strip() or None
    else:
        default_email = None

    all_emails = list(email_ids)
    if default_email and default_email.lower() not in {e.lower() for e in all_emails}:
        all_emails.append(default_email)

    previous_addresses: list[dict] = []
    if default_email or email_ids:
        emails_prev: dict = {}
        if default_email:
            emails_prev["defaultEmailId"] = default_email
        if email_ids:
            emails_prev["emails"] = email_ids
        previous_addresses.append({"label": "Billing email", "emails": emails_prev})
    else:
        for idx, addr in enumerate(valid_addresses, 1):
            aid = (
                addr.get("addressId")
                or addr.get("id")
                or addr.get("address_id")
                or addr.get("resourceId")
            )
            label = str(addr.get("name") or addr.get("addressName") or aid or f"Address {idx}")
            previous_addresses.append({"label": label, "emails": {}})

    found = len(all_emails)
    if found == 0:
        _progress(on_progress, "Billing addresses: no billing email field found")
        return {
            "found": 0,
            "addresses": len(valid_addresses),
            "previous": previous_addresses,
            "updated": [],
            "failed": [],
            "already": [],
            "error": "no billing email field",
        }

    updated: list[str] = []
    failed: list[str] = []
    already: list[str] = []
    current = default_email or all_emails[0]

    if current.strip().lower() == new_email.lower():
        already.append(current)
        _progress(on_progress, f"Billing email {current}: already current")
        summary = (
            f"Billing addresses: updated 0 of {found} billing email(s) "
            f"(1 already current)"
        )
        _progress(on_progress, summary)
        return {
            "found": found,
            "addresses": len(valid_addresses),
            "previous": previous_addresses,
            "updated": updated,
            "failed": failed,
            "already": already,
        }

    _progress(on_progress, f"Billing email: updating {current} -> {new_email}…")
    put_headers = amc_api_headers(
        session,
        token,
        qos_root="GLOBAL.BILLING.MAKESHIPPINGADDRESSDEFAULTEMAIL",
    )
    put_headers.update(
        {
            "Accept": "application/json, text/plain, */*",
            "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/json",
            "Origin": "https://account.microsoft.com",
            "Referer": "https://account.microsoft.com/billing/addresses",
        }
    )
    try:
        r = await session.put(
            f"{base}/billing/api/shipping/set-default-email",
            headers=put_headers,
            json={"email": new_email},
            follow_redirects=False,
        )
        body = _json_or_none(r)
        err = _payload_error(body)
        if r.status_code < 400 and not err:
            updated.append(f"{current} -> {new_email}")
            _progress(on_progress, f"Billing email updated: {current} -> {new_email}")
        else:
            detail = err or f"HTTP {r.status_code}"
            failed.append(current)
            _progress(on_progress, f"Billing email update failed ({detail})")
    except Exception as exc:
        failed.append(current)
        _progress(on_progress, f"Billing email update failed ({exc.__class__.__name__})")

    summary = (
        f"Billing addresses: updated {len(updated)} of {found} billing email(s)"
        + (f" ({len(already)} already current)" if already else "")
        + (f" ({len(failed)} failed)" if failed else "")
    )
    _progress(on_progress, summary)
    return {
        "found": found,
        "addresses": len(valid_addresses),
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
