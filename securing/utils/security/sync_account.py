"""Backfill data and run cleanup for an already-secured account.

Used after logging in for the Add TOTP flow so older accounts pick up the
newer order-history/profile capture and extra cleanup steps without a full
re-secure.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from database.database import DBConnection

log = logging.getLogger(__name__)


def _progress(cb, message: str) -> None:
    if cb is None:
        return
    try:
        cb(message)
    except Exception:
        pass


async def bootstrap_proofs_session(session, on_progress=None) -> tuple[dict, str | None]:
    """Establish the account.live.com/proofs session (AMC, canary, AMRP)."""
    tokens: dict = {}
    apicanary: str | None = None

    try:
        from securing.utils.cookies.get_amc import get_amc

        tokens = await get_amc(session) or {}
    except Exception as exc:
        log.warning("bootstrap_proofs_session get_amc failed: %s", exc)
        _progress(on_progress, f"Account session bootstrap: AMC tokens failed ({exc.__class__.__name__})")

    try:
        from securing.utils.cookies.get_cookies import get_cookies

        apicanary = await get_cookies(session)
    except Exception as exc:
        log.warning("bootstrap_proofs_session get_cookies failed: %s", exc)

    try:
        from securing.utils.cookies.get_amrp import get_amrp
        from securing.utils.cookies.get_t import get_t

        t = await get_t(session)
        if t:
            await get_amrp(session, t)
    except Exception as exc:
        log.warning("bootstrap_proofs_session AMRP failed: %s", exc)

    if not apicanary:
        try:
            from securing.utils.cookies.get_cookies import get_cookies

            apicanary = await get_cookies(session)
        except Exception:
            pass
    return tokens, apicanary


async def sync_existing_account(
    session,
    account_id: str,
    row: dict,
    *,
    tokens: dict | None = None,
    apicanary: str | None = None,
    on_progress=None,
) -> dict:
    """Fetch orders/profile metadata, run cleanup, and report phone proofs."""
    summary: dict[str, Any] = {
        "orders": None,
        "mc_uuid": None,
        "account_created": None,
        "cards_removed": [],
        "billing_addresses_updated": [],
        "xbox_contact_updated": False,
        "content_devices_removed": [],
        "phone_proofs_remaining": None,
    }
    if tokens is None:
        tokens, apicanary = await bootstrap_proofs_session(session, on_progress)
    email = str(row.get("ms_email") or "").strip()
    secure_log = row.get("ms_secure_log") if isinstance(row.get("ms_secure_log"), dict) else {}
    secure_log = dict(secure_log)
    prev_info = secure_log.setdefault("previous", {})
    prev_info.setdefault("login_email", email)
    home_token = tokens.get("home") if isinstance(tokens, dict) else None
    profile_token = tokens.get("profile") if isinstance(tokens, dict) else None

    orders = None
    if home_token:
        try:
            from securing.utils.ogi.get_orders import get_orders

            _progress(on_progress, "Syncing purchase history…")
            orders = await get_orders(session, home_token, on_progress=on_progress)
            summary["orders"] = len(orders)
            if len(orders):
                _progress(on_progress, f"Purchases synced: {len(orders)} transaction(s)")
            else:
                _progress(on_progress, "Purchases sync returned 0 transactions")
        except Exception as exc:
            log.warning("sync_existing_account orders failed: %s", exc)
            _progress(on_progress, f"Purchase history sync failed ({exc.__class__.__name__})")
    else:
        _progress(on_progress, "Purchase history sync skipped (no home token)")

    mc_uuid = row.get("mc_uuid")
    ssid = str(row.get("mc_ssid") or "").strip()
    if ssid and ssid != "false":
        try:
            from minecraft.get_profile import get_profile
            from securing.utils.proxy import microsoft_proxy_url

            prof = await get_profile(ssid, proxy_url=microsoft_proxy_url(session))
            if isinstance(prof, dict) and prof.get("uuid"):
                mc_uuid = str(prof["uuid"])
        except Exception as exc:
            log.warning("sync_existing_account MC profile failed: %s", exc)
    summary["mc_uuid"] = mc_uuid

    account_created = row.get("ms_account_created")
    try:
        from securing.utils.ogi.account_created import resolve_account_created

        created = await resolve_account_created(session, orders, tokens=tokens)
        if created.get("value"):
            account_created = created.get("value")
        summary["account_created_meta"] = {
            k: created.get(k)
            for k in ("source", "confidence", "is_exact", "note")
        }
        secure_log.setdefault("summary", {}).update(
            {
                "account_created_source": created.get("source"),
                "account_created_confidence": created.get("confidence"),
                "account_created_is_exact": created.get("is_exact"),
            }
        )
    except Exception as exc:
        log.warning("sync_existing_account account_created resolve failed: %s", exc)
    summary["account_created"] = account_created

    try:
        with DBConnection() as db:
            db.update_account_sync(
                account_id,
                orders=orders,
                mc_uuid=mc_uuid,
                account_created=account_created,
                secure_log=secure_log,
            )
    except Exception as exc:
        log.exception("sync_existing_account DB update failed: %s", exc)

    try:
        from securing.utils.security.extra_cleanup import (
            remove_payment_cards,
            remove_store_content_devices,
            update_billing_address_emails,
            update_xbox_contact_preferences,
        )

        _progress(on_progress, "Running extra account cleanup…")
        cards = row.get("ms_cards") if isinstance(row.get("ms_cards"), list) else []
        if home_token:
            try:
                from securing.utils.ogi.get_cards import get_cards

                fresh = await get_cards(session, home_token)
                if isinstance(fresh, dict) and isinstance(fresh.get("paymentInstruments"), list):
                    cards = fresh.get("paymentInstruments")
            except Exception as exc:
                log.warning("sync_existing_account get_cards failed: %s", exc)

        card_res = await remove_payment_cards(session, cards, on_progress=on_progress)
        summary["cards_removed"] = (card_res or {}).get("removed") or []
        secure_log.setdefault("removed", {})["payment_cards"] = summary["cards_removed"]
        if (card_res or {}).get("blocked"):
            secure_log.setdefault("blocked", {})["payment_cards"] = (
                (card_res or {}).get("blocked") or []
            )
        if (card_res or {}).get("previous"):
            prev_info["payment_cards"] = (card_res or {}).get("previous") or []

        addr_res = await update_billing_address_emails(session, email, on_progress=on_progress)
        summary["billing_addresses_updated"] = (addr_res or {}).get("updated") or []
        secure_log.setdefault("updated", {})["billing_addresses"] = summary["billing_addresses_updated"]
        if (addr_res or {}).get("previous"):
            prev_info["billing_addresses"] = (addr_res or {}).get("previous") or []

        xbox_res = await update_xbox_contact_preferences(
            session,
            email,
            on_progress=on_progress,
            security_email=row.get("ms_security_email"),
        )
        summary["xbox_contact_updated"] = bool((xbox_res or {}).get("updated"))
        secure_log.setdefault("updated", {})["xbox_contact_email"] = summary["xbox_contact_updated"]
        if (xbox_res or {}).get("previous"):
            prev_info["xbox_contact"] = (xbox_res or {}).get("previous") or {}

        dev_res = await remove_store_content_devices(session, home_token, on_progress=on_progress)
        summary["content_devices_removed"] = (dev_res or {}).get("removed") or []
        secure_log.setdefault("removed", {})["store_content_devices"] = summary["content_devices_removed"]
    except Exception as exc:
        log.warning("sync_existing_account cleanup soft-fail: %s", exc)
        _progress(on_progress, f"Extra cleanup failed ({exc.__class__.__name__})")

    # Refresh the stored security snapshot after cleanup so cards / devices /
    # phones reflect what remains on the account.
    snapshot_cards = None
    snapshot_devices = None
    snapshot_phones = None
    if home_token:
        try:
            from securing.utils.ogi.get_cards import get_cards

            fresh = await get_cards(session, home_token)
            if isinstance(fresh, dict) and isinstance(fresh.get("paymentInstruments"), list):
                snapshot_cards = fresh.get("paymentInstruments")
        except Exception as exc:
            log.warning("sync_existing_account refresh cards failed: %s", exc)
        try:
            from securing.utils.ogi.get_devices import get_devices

            fresh_devices = await get_devices(session, home_token)
            if isinstance(fresh_devices, dict) and isinstance(fresh_devices.get("devices"), list):
                snapshot_devices = fresh_devices.get("devices")
        except Exception as exc:
            log.warning("sync_existing_account refresh devices failed: %s", exc)
        try:
            from securing.utils.ogi.get_contacts import get_contacts

            contacts = await get_contacts(session, home_token)
            if isinstance(contacts, dict):
                snapshot_phones = (contacts.get("msaPhones") or []) + (
                    contacts.get("mmxPhones") or []
                )
        except Exception as exc:
            log.warning("sync_existing_account refresh phones failed: %s", exc)

    if snapshot_cards is not None:
        summary["cards_remaining"] = len(snapshot_cards)
        _progress(
            on_progress,
            f"Payment cards remaining: {len(snapshot_cards)}",
        )
    if snapshot_devices is not None:
        summary["devices_remaining"] = len(snapshot_devices)
        _progress(on_progress, f"Devices remaining: {len(snapshot_devices)}")
    if snapshot_phones is not None:
        summary["phones_remaining"] = len(snapshot_phones)

    try:
        from securing.utils.security.remove_proof import _extract_json_value

        proofs_resp = await session.get(
            "https://account.live.com/proofs/manage/additional"
            "?mkt=en-US&refd=account.microsoft.com&refp=security",
            headers={
                "Accept-Language": "en-US,en;q=0.5",
                "Referer": "https://login.live.com/",
            },
            follow_redirects=True,
        )
        html = proofs_resp.text or ""
        if "login.live.com/login.srf" in str(proofs_resp.url) or "Help us protect" in html:
            summary["phone_proofs_remaining"] = None
            _progress(on_progress, "Phone proof check: security page not accessible in this session")
        else:
            phone_count = 0
            for key in ("smsProofs", "phoneProofs"):
                for proof in _extract_json_value(html, key) or []:
                    if isinstance(proof, dict) and (
                        proof.get("proofId") or proof.get("encryptedProofId")
                    ):
                        phone_count += 1
            summary["phone_proofs_remaining"] = phone_count
            secure_log.setdefault("summary", {})["phone_proofs_remaining"] = phone_count
            if phone_count:
                _progress(
                    on_progress,
                    f"Phone proofs remaining: {phone_count} — remove them in Microsoft security settings",
                )
            else:
                _progress(on_progress, "Phone proofs: none remaining (HasPhone flag is stale)")
    except Exception as exc:
        log.warning("sync_existing_account phone proof check soft-fail: %s", exc)

    try:
        with DBConnection() as db:
            db.update_account_sync(
                account_id,
                secure_log=secure_log,
                cards=snapshot_cards,
                devices=snapshot_devices,
                phones=snapshot_phones,
            )
        logging.info(
            "sync secure_log %s: %s",
            email,
            json.dumps(secure_log, default=str)[:3000],
        )
        print(f"[+] - Sync change log: {json.dumps(secure_log, default=str)[:1200]}")
    except Exception as exc:
        log.warning("failed saving sync secure_log: %s", exc)
    _progress(on_progress, "Account data sync/cleanup finished")
    return summary
