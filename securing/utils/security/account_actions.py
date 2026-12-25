"""Lifecycle helpers for already-secured accounts.

These operate on an authenticated account.live.com session:
- enable / disable the 2FA requirement without touching authenticator proofs
- remove authenticator (TOTP) proofs
"""

from __future__ import annotations

import json
import logging
import re

import httpx

from securing.utils.security.remove_proof import (
    _PROOFS_PAGE,
    _PROOF_ARRAY_KEYS,
    _decode_ms,
    _delete_proof,
    _extract_json_value,
    _page_meta,
    _proof_id,
)
from securing.utils.security.remove_2fa import remove_2fa

logger = logging.getLogger(__name__)

_TOTP_KEYS = frozenset({"totpProofs", "appProofs", "msAuthApp", "alternateAuthApp"})
_TOTP_TYPES = frozenset({"totp", "authenticator", "authapp", "msauthapp", "app", "10", "14"})


async def enable_tfa_requirement(session: httpx.AsyncClient) -> tuple[bool, str | None]:
    """Turn on the 2FA requirement using an existing authenticator proof."""
    try:
        resp = await session.get(
            "https://account.live.com/proofs/EnableTfa",
            headers={"host": "account.live.com"},
            follow_redirects=True,
        )
    except Exception as exc:
        return False, f"EnableTfa request failed ({exc.__class__.__name__})."

    body = resp.text or ""
    final_url = str(resp.url or "")
    if "login.live.com" in final_url or "error.aspx" in final_url:
        return False, (
            "EnableTfa page redirected to "
            f"{final_url.split('?', 1)[0]} — account.live.com session not authorized."
        )

    link_m = re.search(r'"EnableTfa"\s*:\s*"([^"]+)"', body)
    if not link_m:
        lower = body.lower()
        if any(
            phrase in lower
            for phrase in (
                "already enabled",
                "already turned on",
                "two-step verification is on",
                "2-step verification is on",
            )
        ) or "proofs/manage" in final_url.lower():
            logger.info("EnableTfa: 2FA requirement appears to already be enabled")
            return True, None
        logger.warning(
            "EnableTfa: link missing status=%s url=%s len=%s snippet=%r",
            resp.status_code,
            final_url,
            len(body),
            body[:300],
        )
        return False, "Microsoft EnableTfa page did not include an enable link."

    enable_url = link_m.group(1)
    try:
        enable_url = json.loads(f'"{enable_url}"')
    except Exception:
        pass

    try:
        enable_resp = await session.get(
            url=enable_url,
            headers={"host": "account.live.com"},
            follow_redirects=True,
        )
    except Exception as exc:
        return False, f"EnableTfa link request failed ({exc.__class__.__name__})."

    if enable_resp.status_code >= 400:
        return False, f"Microsoft rejected enabling 2FA (HTTP {enable_resp.status_code})."
    try:
        data = enable_resp.json()
    except Exception:
        data = None
    if isinstance(data, dict):
        err = data.get("error") or data.get("Error")
        if err:
            return False, f"Microsoft rejected enabling 2FA ({str(err)[:160]})."

    logger.info("EnableTfa: 2FA requirement enabled")
    return True, None


async def disable_tfa_requirement(
    session: httpx.AsyncClient, apicanary: str | None
) -> tuple[bool, str | None]:
    """Turn off the 2FA requirement; leaves the authenticator proof in place."""
    if not apicanary:
        return False, "No apiCanary available to disable the 2FA requirement."

    ok = await remove_2fa(session, apicanary)
    if ok:
        return True, None

    # DisableTfa reports an error when 2FA is already off; the EnableTfa page
    # exposes an enable link only while the requirement is disabled.
    try:
        probe = await session.get(
            "https://account.live.com/proofs/EnableTfa",
            headers={"host": "account.live.com"},
            follow_redirects=True,
        )
        probe_body = probe.text or ""
        if "login.live.com" not in str(probe.url or "") and re.search(
            r'"EnableTfa"\s*:\s*"([^"]+)"', probe_body
        ):
            logger.info("DisableTfa failed but EnableTfa link is present — already disabled")
            return True, None
    except Exception:
        logger.exception("DisableTfa verification probe failed")

    return False, "Microsoft DisableTfa request failed (2FA requirement may still be enabled)."


async def remove_totp_proofs(
    session: httpx.AsyncClient, apicanary: str | None
) -> dict:
    """Remove authenticator/TOTP proofs only; keeps email/phone/passkeys."""
    if not apicanary:
        return {
            "found": 0,
            "removed": [],
            "failed": [],
            "error": "No apiCanary available to remove authenticator proofs.",
        }

    try:
        resp = await session.get(
            _PROOFS_PAGE,
            headers={
                "Accept-Language": "en-US,en;q=0.5",
                "Referer": "https://login.live.com/",
            },
            follow_redirects=True,
        )
    except Exception as exc:
        return {
            "found": 0,
            "removed": [],
            "failed": [],
            "error": f"Could not load Microsoft proofs page ({exc.__class__.__name__}).",
        }

    html = resp.text or ""
    if "login.live.com/login.srf" in str(resp.url) or "Help us protect" in html:
        return {
            "found": 0,
            "removed": [],
            "failed": [],
            "error": "Microsoft proofs page is not accessible in this session.",
        }

    meta = _page_meta(html, session)
    removed: list[str] = []
    failed: list[str] = []
    found = 0
    handled: set[str] = set()

    for key in _PROOF_ARRAY_KEYS:
        entries = _extract_json_value(html, key) or []
        for proof in entries:
            if not isinstance(proof, dict):
                continue
            pid = _proof_id(proof)
            if not pid or pid in handled:
                continue
            ptype = str(
                proof.get("proofType")
                or proof.get("channelType")
                or proof.get("type")
                or key
            )
            ptype_l = re.sub(r"[^a-z0-9]", "", ptype.lower())
            is_totp = (
                key in _TOTP_KEYS
                or ptype_l in _TOTP_TYPES
                or any(t in ptype_l for t in ("totp", "authenticator", "authapp"))
            )
            if not is_totp:
                continue

            handled.add(pid)
            found += 1
            display = _decode_ms(
                str(
                    proof.get("displayProofName")
                    or proof.get("display")
                    or proof.get("displayProofId")
                    or proof.get("friendlyName")
                    or ""
                )
            )
            label = f"{ptype}:{display or pid[:40]}"
            try:
                ok = await _delete_proof(
                    session,
                    apicanary,
                    pid,
                    label=label,
                    kind="proof",
                    meta=meta,
                )
            except Exception as exc:
                logger.warning("remove_totp_proofs failed for %s: %s", label, exc)
                ok = False
            if ok:
                removed.append(label)
            else:
                failed.append(label)

    return {
        "found": found,
        "removed": removed,
        "failed": failed,
        "error": None if found else "No authenticator/TOTP proof found on account.",
    }
