"""Detect the exact Microsoft account creation date when an API exposes it.

Live Microsoft consumer-account endpoints (checked Dec 2026) do **not** expose
an account creation / signup timestamp:

* ``/profile/api/v1/personal-info`` only has name, birthday, region, language.
* ``/profile/api/v1/personal-info/msa-profile`` only has age group, birthdate,
  country and date order.
* ``/profile/api/v1/contact-info`` only has aliases/phones.
* ``/profile/api/msa/credential-info`` only has password flags.
* ``/home/api/profile/personal-info`` only has name/email.
* ``/privacy/api/user/settings`` only has advertising/sharing flags.
* AMCSecAuthJWT claims have ``iat``/``nbf`` (token issue time), not signup.

Earliest order date is therefore only a fallback *upper bound* (the account
was created on or before that date), not the account creation date. This module
still probes the account APIs for creation-like fields in case Microsoft adds
one, and returns explicit source/confidence metadata so callers never present
the order fallback as exact.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import httpx

from securing.utils.cookies.safe_cookies import get_cookie
from securing.utils.ogi.amc_headers import amc_api_headers

log = logging.getLogger(__name__)

# Field names Microsoft has used (or plausibly would use) for an account
# creation timestamp. Never include JWT iat/nbf/exp here: those are token issue
# times, not account creation.
_CREATION_FIELDS = (
    "accountCreatedDate",
    "accountCreated",
    "accountCreationDate",
    "accountCreation",
    "creationDate",
    "createdDate",
    "createdDateTime",
    "dateCreated",
    "createdOn",
    "signupDate",
    "signUpDate",
    "signupDateTime",
    "memberSince",
    "memberSinceDate",
    "joinedDate",
    "joinedOn",
)

_PROFILE_ENDPOINTS = (
    (
        "profile.personal-info",
        "https://account.microsoft.com/profile/api/v1/personal-info",
        "profile",
        "GLOBAL.PROFILE.PERSONALINFO.GETPERSONALINFO",
    ),
    (
        "profile.msa-profile",
        "https://account.microsoft.com/profile/api/v1/personal-info/msa-profile",
        "profile",
        "GLOBAL.PROFILE.PERSONALINFO.GETMSAPROFILE",
    ),
    (
        "profile.contact-info",
        "https://account.microsoft.com/profile/api/v1/contact-info"
        "?includeEmails=true&includePhones=true&includeAddresses=true&includePermissionLink=true",
        "profile",
        "GLOBAL.PROFILE.CONTACTINFO",
    ),
    (
        "home.profile.personal-info",
        "https://account.microsoft.com/home/api/profile/personal-info",
        "home",
        "GLOBAL.HOME.PROFILE.GETPERSONALINFO",
    ),
    (
        "privacy.user-settings",
        "https://account.microsoft.com/privacy/api/user/settings",
        "profile",
        "PRIVACY.USER.GETSETTINGS",
    ),
)


def _coerce_value(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, (int, float)) and value > 0:
        # Unix epoch seconds or milliseconds, if MS ever switches to numeric.
        secs = float(value) / 1000.0 if value > 10_000_000_000 else float(value)
        try:
            return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, dict):
        y, m, d = value.get("year"), value.get("month"), value.get("day")
        if y and m and d:
            try:
                return f"{int(y):04d}-{int(m):02d}-{int(d):02d}"
            except (TypeError, ValueError):
                return None
    return None


def _scan_for_creation(data: Any, path: str = "", depth: int = 0) -> tuple[str, str] | None:
    """Return (field_path, value) for the first creation-like field."""
    if depth > 4:
        return None
    if isinstance(data, dict):
        # Direct fields first so top-level account metadata wins over nested blobs.
        by_lower = {str(k).lower(): k for k in data.keys()}
        for wanted in _CREATION_FIELDS:
            key = by_lower.get(wanted.lower())
            if key is None:
                continue
            val = _coerce_value(data.get(key))
            if val:
                return (f"{path}.{key}" if path else key, val)
        for key, value in data.items():
            if isinstance(value, (dict, list)):
                found = _scan_for_creation(value, f"{path}.{key}" if path else key, depth + 1)
                if found:
                    return found
    elif isinstance(data, list):
        for index, item in enumerate(data[:8]):
            found = _scan_for_creation(item, f"{path}[{index}]", depth + 1)
            if found:
                return found
    return None


def _jwt_creation_claims(session: httpx.AsyncClient) -> tuple[dict[str, str], dict[str, Any]]:
    """Look for creation-like claims in AMCSecAuthJWT (excluding iat/nbf/exp)."""
    import base64
    import json

    raw = get_cookie(session, "AMCSecAuthJWT")
    if not raw or raw.count(".") < 2:
        return {}, {}
    try:
        segment = raw.split(".")[1]
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return {}, {}
    if not isinstance(claims, dict):
        return {}, {}
    found: dict[str, str] = {}
    ignored: dict[str, Any] = {}
    for key, value in claims.items():
        lower = key.lower()
        if lower in {"iat", "nbf", "exp", "auth_time"}:
            ignored[key] = value
            continue
        if any(tag in lower for tag in ("creat", "signup", "joined", "member_since", "membersince")):
            coerced = _coerce_value(value)
            if coerced:
                found[key] = coerced
    return found, ignored


async def probe_account_created(session: httpx.AsyncClient, *, tokens: dict | None = None) -> dict:
    """Probe read-only account APIs for an exact account creation date.

    Returns a dict:
        value: exact date string or None
        source: endpoint + JSON path when found, else None
        confidence: "exact" when a creation field was returned, else "none"
        checked: per-endpoint probe results (status/error/field)
        jwt_creation_claims: any creation-like AMCSecAuthJWT claims
        jwt_ignored_claims: iat/nbf/exp values observed (not creation dates)
    """
    tokens = tokens or {}
    checked: list[dict] = []
    result: dict[str, Any] = {
        "value": None,
        "source": None,
        "confidence": "none",
        "checked": checked,
        "jwt_creation_claims": {},
        "jwt_ignored_claims": {},
    }

    for name, url, token_key, qos_root in _PROFILE_ENDPOINTS:
        headers = amc_api_headers(session, tokens.get(token_key), qos_root=qos_root)
        entry: dict[str, Any] = {"name": name, "url": url}
        try:
            resp = await session.get(url, headers=headers, follow_redirects=True)
        except Exception as exc:
            entry.update({"status": None, "error": f"{exc.__class__.__name__}: {exc}"})
            checked.append(entry)
            continue
        entry["status"] = resp.status_code
        if resp.status_code != 200:
            entry["error"] = (resp.text or "").strip()[:160] or f"HTTP {resp.status_code}"
            checked.append(entry)
            continue
        try:
            data = resp.json()
        except Exception:
            entry["error"] = "non-JSON response"
            checked.append(entry)
            continue
        if isinstance(data, dict) and data.get("error"):
            entry["error"] = str(data.get("error"))[:160]
            checked.append(entry)
            continue
        found = _scan_for_creation(data)
        if found:
            field, value = found
            entry["field"] = field
            checked.append(entry)
            result.update(
                {
                    "value": value,
                    "source": f"{name}:{field}",
                    "confidence": "exact",
                }
            )
            log.info("account creation date found via %s:%s", name, field)
            return result
        entry["field"] = None
        checked.append(entry)

    jwt_found, jwt_ignored = _jwt_creation_claims(session)
    result["jwt_creation_claims"] = jwt_found
    result["jwt_ignored_claims"] = jwt_ignored
    if jwt_found:
        # A creation-like claim is stronger evidence than nothing, but keep the
        # source explicit so callers can decide whether to trust it.
        claim, value = next(iter(jwt_found.items()))
        result.update(
            {
                "value": value,
                "source": f"AMCSecAuthJWT:{claim}",
                "confidence": "exact",
            }
        )
        log.info("account creation date found via AMCSecAuthJWT:%s", claim)
    else:
        log.info(
            "account creation date not exposed by account APIs (%s)",
            ", ".join(f"{c['name']}={c.get('status')}" for c in checked),
        )
    return result


async def get_exact_account_created(session: httpx.AsyncClient, *, tokens: dict | None = None) -> str | None:
    """Return exact creation date if exposed, otherwise None."""
    probe = await probe_account_created(session, tokens=tokens)
    return probe.get("value")


def fallback_account_created(orders: list[dict] | None) -> dict:
    """Earliest order date fallback, clearly labelled as an estimate/upper bound."""
    raw = None
    if orders:
        try:
            from securing.utils.ogi.get_orders import earliest_order_date

            raw = earliest_order_date(orders)
        except Exception as exc:
            log.debug("fallback_account_created failed: %s", exc)
    if raw:
        return {
            "value": raw,
            "source": "orders.earliest_order_fallback",
            "confidence": "estimate",
            "is_exact": False,
            "note": "Earliest purchase date; account creation is on or before this date.",
        }
    return {
        "value": None,
        "source": None,
        "confidence": "none",
        "is_exact": False,
        "note": "No exact creation source and no order history available.",
    }


async def resolve_account_created(
    session: httpx.AsyncClient,
    orders: list[dict] | None = None,
    *,
    tokens: dict | None = None,
) -> dict:
    """Try exact API sources, then fall back to earliest order with metadata.

    Returns value/source/confidence/is_exact plus the exact probe evidence so a
    caller can persist e.g. ``secure_log['summary']['account_created_source']``.
    """
    probe = await probe_account_created(session, tokens=tokens)
    if probe.get("value"):
        return {
            "value": probe["value"],
            "source": probe["source"],
            "confidence": "exact",
            "is_exact": True,
            "exact_probe": probe,
        }
    fallback = fallback_account_created(orders)
    fallback["exact_probe"] = probe
    return fallback
