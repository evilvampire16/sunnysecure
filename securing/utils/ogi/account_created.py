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

import base64
import hashlib
import json
import logging
import secrets
import urllib.parse
import uuid
from datetime import date, datetime, timedelta, timezone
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


# ---------------------------------------------------------------------------
# Outlook mailbox evidence
#
# The original Microsoft registration / welcome email is the only first-party
# exact evidence older accounts have (Microsoft support can also look up the
# creation date internally, but no public API returns it). When the welcome
# email was deleted, the oldest surviving message in the mailbox is still a
# much tighter upper bound than the earliest purchase date. OWA exposes its
# search API to the signed-in session via a silent OAuth code flow using the
# same first-party client id the web app uses.
# ---------------------------------------------------------------------------

_OUTLOOK_CLIENT_ID = "9199bf20-a13f-4107-85dc-02114787ef48"
_OUTLOOK_REDIRECT_URI = "https://outlook.live.com/mail/oauthRedirect.html"
_OUTLOOK_SCOPE = "service::outlook.office.com::MBI_SSL openid profile offline_access"
_OUTLOOK_SEARCH_URL = "https://outlook.live.com/searchservice/api/v2/query"
_ANCHOR_TENANT = "84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa"
_MAILBOX_SEARCH_FROM = date(1990, 1, 1)


def _puid_from_session(session: httpx.AsyncClient) -> str | None:
    raw = get_cookie(session, "AMCSecAuthJWT")
    if not raw or raw.count(".") < 2:
        return None
    try:
        segment = raw.split(".")[1]
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None
    if not isinstance(claims, dict):
        return None
    puid = str(claims.get("puid") or "").strip()
    return puid or None


async def _outlook_access_token(session: httpx.AsyncClient) -> str | None:
    """Acquire an Outlook web access token from the existing signed-in session."""
    verifier = (
        base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    )
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    state = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "id": secrets.token_hex(16),
                    "meta": {"interactionType": "silent"},
                }
            ).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    params = {
        "client_id": _OUTLOOK_CLIENT_ID,
        "scope": _OUTLOOK_SCOPE,
        "redirect_uri": _OUTLOOK_REDIRECT_URI,
        "response_type": "code",
        "response_mode": "fragment",
        "client_info": "1",
        "clidata": "1",
        "prompt": "none",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "nonce": secrets.token_urlsafe(16),
        "state": state,
    }
    resp = await session.get(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize",
        params=params,
        headers={"Accept": "text/html"},
        follow_redirects=True,
        timeout=30.0,
    )
    final = str(getattr(resp, "url", "") or "")
    code = None
    if "#" in final:
        code = urllib.parse.parse_qs(final.split("#", 1)[1]).get("code", [None])[0]
    if not code and "?" in final:
        code = urllib.parse.parse_qs(final.split("?", 1)[1]).get("code", [None])[0]
    if not code:
        log.info("outlook oauth silent flow returned no code (status=%s)", resp.status_code)
        return None
    tok_resp = await session.post(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
        data={
            "client_id": _OUTLOOK_CLIENT_ID,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _OUTLOOK_REDIRECT_URI,
            "code_verifier": verifier,
        },
        headers={
            "Origin": "https://outlook.live.com",
            "Referer": "https://outlook.live.com/",
        },
        timeout=30.0,
    )
    if tok_resp.status_code != 200:
        log.info("outlook oauth token exchange failed: %s", tok_resp.status_code)
        return None
    data = tok_resp.json()
    token = data.get("access_token") if isinstance(data, dict) else None
    return str(token) if token else None


async def _owa_search(
    session: httpx.AsyncClient,
    token: str,
    anchor: str,
    query: str,
    *,
    size: int = 1,
) -> int | None:
    """Run an OWA KQL search and return the total conversation count."""
    payload = {
        "Cvid": str(uuid.uuid4()),
        "Scenario": {"Name": "owa.react"},
        "TimeZone": "Central Standard Time",
        "TextDecorations": "Off",
        "EntityRequests": [
            {
                "EntityType": "Conversation",
                "ContentSources": ["Exchange"],
                "Filter": {
                    "Or": [
                        {"Term": {"DistinguishedFolderName": "msgfolderroot"}},
                        {"Term": {"DistinguishedFolderName": "DeletedItems"}},
                    ]
                },
                "From": 0,
                "Query": {"QueryString": query},
                "RefiningQueries": None,
                "Size": size,
                "Sort": [
                    {"Field": "Score", "SortDirection": "Desc", "Count": 7},
                    {"Field": "Time", "SortDirection": "Desc"},
                ],
                "EnableTopResults": True,
                "TopResultsCount": 7,
            }
        ],
        "QueryAlterationOptions": {
            "EnableSuggestion": True,
            "EnableAlteration": True,
            "SupportedRecourseDisplayTypes": [
                "Suggestion",
                "NoResultModification",
                "NoResultFolderRefinerModification",
                "NoRequeryModification",
                "Modification",
                "Extension",
            ],
        },
        "LogicalId": str(uuid.uuid4()),
    }
    resp = await session.post(
        f"{_OUTLOOK_SEARCH_URL}?n=1&cri={uuid.uuid4()}&cv=autosecure",
        json=payload,
        headers={
            "Authorization": f'MSAuth1.0 usertoken="{token}", type="MSACT"',
            "X-AnchorMailbox": anchor,
            "x-owa-canary": "X-OWA-CANARY_cookie_is_null_or_empty",
            "x-ms-appname": "owa-reactmail",
            "x-req-source": "Mail",
            "Accept": "*/*",
            "Origin": "https://outlook.live.com",
            "Referer": "https://outlook.live.com/",
        },
        timeout=30.0,
    )
    if resp.status_code != 200:
        log.info("owa search failed: status=%s", resp.status_code)
        return None
    try:
        data = resp.json()
    except Exception:
        return None
    sets = (data.get("EntitySets") or [{}])[0].get("ResultSets") or [{}]
    total = sets[0].get("Total")
    return int(total) if isinstance(total, (int, float)) else 0


async def probe_mailbox_oldest_email(session: httpx.AsyncClient) -> dict:
    """Find the oldest surviving email in the account's Outlook mailbox.

    This is an upper bound on the account creation date (the account must
    have existed when the first email was delivered). It is the best
    available evidence when the original welcome email is gone.
    """
    result: dict[str, Any] = {
        "value": None,
        "source": None,
        "confidence": "none",
        "is_exact": False,
        "note": "Outlook mailbox probe did not run.",
    }
    puid = _puid_from_session(session)
    if not puid:
        result["note"] = "Outlook mailbox probe skipped: no PUID in session."
        return result
    token = await _outlook_access_token(session)
    if not token:
        result["note"] = "Outlook mailbox probe skipped: silent OAuth failed."
        return result
    anchor = f"PUID:{puid}@{_ANCHOR_TENANT}"

    today = date.today()
    total = await _owa_search(
        session,
        token,
        anchor,
        f"received:{_MAILBOX_SEARCH_FROM.isoformat()}..{today.isoformat()}",
    )
    if total is None:
        result["note"] = "Outlook mailbox probe failed: search request error."
        return result
    if total == 0:
        result["note"] = "Outlook mailbox has no messages."
        return result

    low, high = _MAILBOX_SEARCH_FROM, today
    while low < high:
        mid = low + timedelta(days=(high - low).days // 2)
        count = await _owa_search(
            session,
            token,
            anchor,
            f"received:{_MAILBOX_SEARCH_FROM.isoformat()}..{mid.isoformat()}",
        )
        if count is None:
            result["note"] = "Outlook mailbox probe failed during date search."
            return result
        if count > 0:
            high = mid
        else:
            low = mid + timedelta(days=1)

    oldest = low
    result.update(
        {
            "value": f"{oldest:%B} {oldest.day}, {oldest.year}",
            "source": "mailbox.oldest_email",
            "confidence": "estimate",
            "is_exact": False,
            "oldest_email_date": oldest.isoformat(),
            "note": (
                "Earliest surviving email in the Outlook mailbox; the account "
                "was created on or before this date."
            ),
        }
    )
    log.info("oldest mailbox email dated %s", oldest.isoformat())
    return result


def _parse_display_date(value: Any) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%d", "%B %d, %Y", "%b %d, %Y", "%m/%d/%Y", "%m/%d/%y"):
        try:
            return datetime.strptime(str(value).strip()[:20], fmt)
        except ValueError:
            continue
    return None


async def resolve_account_created(
    session: httpx.AsyncClient,
    orders: list[dict] | None = None,
    *,
    tokens: dict | None = None,
) -> dict:
    """Try exact API sources, then fall back to earliest evidence with metadata.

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
    mailbox: dict[str, Any] = {}
    try:
        mailbox = await probe_mailbox_oldest_email(session)
    except Exception as exc:
        log.warning("probe_mailbox_oldest_email failed: %s", exc)
        mailbox = {"value": None, "note": f"Mailbox probe error: {exc.__class__.__name__}"}

    chosen = fallback
    mailbox_date = _parse_display_date(mailbox.get("value"))
    fallback_date = _parse_display_date(fallback.get("value"))
    if mailbox_date and (fallback_date is None or mailbox_date <= fallback_date):
        chosen = dict(mailbox)
    chosen["exact_probe"] = probe
    chosen["mailbox_probe"] = {
        k: mailbox.get(k) for k in ("value", "source", "confidence", "note")
    }
    return chosen
