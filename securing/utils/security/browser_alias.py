"""Browser-assisted primary alias changes.

Microsoft's account.live.com AddAssocId flow now depends on browser-executed
JavaScript (fraud-prevention cookies + auto-submitted SSO forms). The same
logged-in cookies work in headless Chrome but plain HTTP gets
``error.aspx?e=404`` / ``errcode=1078``. Reuse the active session cookies in
Chrome to add the alias and promote it.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import time
from http.cookiejar import Cookie
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

logger = logging.getLogger(__name__)

_CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


def _find_chrome() -> str | None:
    for path in _CHROME_CANDIDATES:
        if shutil.which(path):
            return path
    return (
        shutil.which("google-chrome")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )


def _proxy_config(session) -> dict | None:
    url = getattr(session, "_autosecure_proxy_url", None)
    if not url:
        return None
    try:
        parsed = urlsplit(str(url))
        host = parsed.hostname
        if not host:
            return None
        server = f"{parsed.scheme or 'http'}://{host}"
        if parsed.port:
            server += f":{parsed.port}"
        cfg = {"server": server}
        if parsed.username:
            cfg["username"] = unquote(parsed.username)
        if parsed.password:
            cfg["password"] = unquote(parsed.password)
        return cfg
    except Exception:
        return None


def _browser_cookies(session) -> list[dict]:
    out: list[dict] = []
    try:
        jar = session.cookies.jar
    except Exception:
        return out
    for c in jar:
        if not c.name or not c.domain:
            continue
        item = {
            "name": c.name,
            "value": c.value or "",
            "domain": c.domain,
            "path": c.path or "/",
        }
        if c.secure:
            item["secure"] = True
        if c.expires:
            item["expires"] = float(c.expires)
        out.append(item)
    return out


def _sync_cookies(session, cookies: list[dict]) -> None:
    try:
        jar = session.cookies.jar
    except Exception:
        return
    for c in cookies:
        domain = c.get("domain") or ""
        name = c.get("name")
        if not domain or not name:
            continue
        path = c.get("path") or "/"
        value = c.get("value") or ""
        try:
            jar.clear(domain, path, name)
        except Exception:
            pass
        try:
            expires = c.get("expires")
            expires = float(expires) if expires and expires > 0 else None
            cookie = Cookie(
                0,
                name,
                value,
                None,
                False,
                domain,
                domain.startswith("."),
                domain.startswith("."),
                path,
                True,
                bool(c.get("secure")),
                expires,
                expires is None,
                None,
                None,
                {},
                False,
            )
            jar.set_cookie(cookie)
        except Exception:
            continue


async def _browser_page(session, timeout_ms: int = 60000):
    """Start Chrome with the session cookies + proxy.

    Returns ``(playwright, browser, context, page)``.
    """
    from playwright.async_api import async_playwright

    chrome = _find_chrome()
    if not chrome:
        raise RuntimeError("Chrome/Chromium not installed")
    pw = await async_playwright().start()
    try:
        launch_kwargs = {
            "executable_path": chrome,
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        }
        browser = await pw.chromium.launch(**launch_kwargs)
        ctx_kwargs = {"locale": "en-US", "viewport": {"width": 1280, "height": 1000}}
        proxy = _proxy_config(session)
        if proxy:
            ctx_kwargs["proxy"] = proxy
        context = await browser.new_context(**ctx_kwargs)
        cookies = _browser_cookies(session)
        if cookies:
            await context.add_cookies(cookies)
        page = await context.new_page()
        page.set_default_timeout(timeout_ms)
        return pw, browser, context, page
    except Exception:
        try:
            await pw.stop()
        except Exception:
            pass
        raise


async def _close_browser(session, pw, browser, context) -> None:
    try:
        cookies = await context.cookies()
        _sync_cookies(session, cookies)
    except Exception:
        pass
    try:
        await browser.close()
    except Exception:
        pass
    try:
        await pw.stop()
    except Exception:
        pass


async def _handle_auth_pages(
    page,
    *,
    password: str | None,
    totp_secret: str | None,
    account_email: str | None,
    security_email: str | None = None,
    timeout_s: float = 180.0,
    ready=None,
) -> bool:
    """Advance login/MFA pages until the target page is ready."""
    async def _ready() -> bool:
        if ready is not None:
            try:
                return bool(await ready())
            except Exception:
                return False
        return await page.locator("#AssociatedIdLive").count() > 0

    deadline = asyncio.get_running_loop().time() + timeout_s
    email_sent_at: float | None = None
    while asyncio.get_running_loop().time() < deadline:
        if await _ready():
            return True
        try:
            body = (await page.locator("body").inner_text()).lower()
        except Exception:
            body = ""

        async def _visible_code_input():
            for sel in (
                'input[autocomplete="one-time-code"]:visible',
                'input[name="otc"]:visible',
                'input[id*="code" i]:visible',
                'input[aria-label*="code" i]:visible',
                'input[type="tel"]:visible',
                'input[inputmode="numeric"]:visible',
                'input[type="text"]:visible',
            ):
                loc = page.locator(sel)
                if await loc.count() > 0:
                    return loc.first, sel
            return None, None

        # After requesting an email OTP, submit it on whichever code page
        # Microsoft shows next (the wording often changes from "Almost there").
        if email_sent_at is not None and security_email:
            code_input, _code_sel = await _visible_code_input()
            if code_input is not None:
                try:
                    from securing.utils.cookies.get_email_code import (
                        get_email_code,
                    )

                    code = await get_email_code(
                        security_email,
                        timeout=90,
                        since=email_sent_at,
                    )
                except Exception:
                    code = None
                if code:
                    await code_input.fill(code)
                    btn = page.locator(
                        '#idSIButton9:visible, button[type="submit"]:visible, '
                        'button:has-text("Next"):visible, '
                        'button:has-text("Sign in"):visible, '
                        'button:has-text("Verify"):visible, '
                        'button:has-text("Continue"):visible'
                    ).first
                    if await btn.count() > 0:
                        await btn.click()
                    else:
                        await page.keyboard.press("Enter")
                    await page.wait_for_timeout(3500)
                    email_sent_at = None
                    continue
            await page.wait_for_timeout(1500)
            continue

        # New "Almost there / Send a code" email step-up page
        if (
            "almost there" in body
            or "send a code to" in body
            or "one more step to verify" in body
        ):
            code_input, _code_sel = await _visible_code_input()
            if code_input is None:
                send_btn = page.locator(
                    'button:has-text("Send a code"):visible, '
                    'a:has-text("Send a code"):visible, '
                    '[role="button"]:has-text("Send a code"):visible, '
                    'button:has-text("Send code"):visible'
                ).first
                if await send_btn.count() == 0:
                    try:
                        send_btn = page.get_by_text(
                            "Send a code", exact=False
                        ).first
                    except Exception:
                        pass
                if send_btn is not None and await send_btn.count() > 0:
                    await send_btn.click()
                    email_sent_at = time.time()
                    await page.wait_for_timeout(3000)
                    continue
                have_btn = page.locator(
                    'button:has-text("Already have a code"):visible, '
                    'a:has-text("Already have a code"):visible, '
                    '[role="button"]:has-text("Already have a code"):visible'
                ).first
                if await have_btn.count() > 0:
                    await have_btn.click()
                    email_sent_at = time.time()
                    await page.wait_for_timeout(2000)
                    continue
        # Email step on a signed-out browser page
        if account_email and await page.locator("#usernameEntry").count() > 0:
            await page.fill("#usernameEntry", account_email)
            await page.keyboard.press("Enter")
            await page.wait_for_timeout(2500)
            continue
        # Password re-auth
        if password and await page.locator('input[type="password"]:visible').count() > 0:
            await page.fill('input[type="password"]:visible', password)
            btn = page.locator(
                '#idSIButton9:visible, button[type="submit"]:visible, '
                'button:has-text("Next"):visible'
            ).first
            if await btn.count() > 0:
                await btn.click()
            else:
                await page.keyboard.press("Enter")
            await page.wait_for_timeout(3000)
            continue
        # Authenticator / email code step
        code_input = None
        for sel in (
            'input[autocomplete="one-time-code"]:visible',
            'input[name="otc"]:visible',
            'input[id*="code" i]:visible',
            'input[aria-label*="code" i]:visible',
            'input[type="tel"]:visible',
            'input[type="text"]:visible',
        ):
            loc = page.locator(sel)
            if await loc.count() > 0:
                if sel == 'input[type="text"]:visible' and (
                    "code" not in body and "authenticator" not in body
                ):
                    continue
                code_input = loc.first
                break
        if (
            code_input is not None
            and totp_secret
            and email_sent_at is None
            and ("code" in body or "authenticator" in body or "verify" in body)
        ):
            try:
                from shared.gen_totp import fresh_totp

                code = await fresh_totp(totp_secret)
            except Exception:
                code = None
            if code:
                await code_input.fill(code)
                btn = page.locator(
                    '#idSIButton9:visible, button[type="submit"]:visible, '
                    'button:has-text("Next"):visible, button:has-text("Sign in"):visible'
                ).first
                if await btn.count() > 0:
                    await btn.click()
                else:
                    await page.keyboard.press("Enter")
                await page.wait_for_timeout(3500)
                continue
        # Keep me signed in / KMSI
        if "stay signed in" in body or "signed in?" in body:
            btn = page.locator(
                '#idSIButton9:visible, button:has-text("Yes"):visible'
            ).first
            if await btn.count() > 0:
                await btn.click()
                await page.wait_for_timeout(3000)
                continue
        # Email proof confirmation (ask for address, then OTP)
        if await page.locator("#proof-confirmation-email-input").count() > 0:
            target = account_email
            if not target:
                logger.warning("browser_alias: proof confirmation without email")
            if target:
                await page.fill("#proof-confirmation-email-input", target)
                btn = page.locator(
                    'button[type="submit"]:visible, button:has-text("Send code"):visible'
                ).first
                if await btn.count() > 0:
                    await btn.click()
                    await page.wait_for_timeout(3000)
                    continue
        await page.wait_for_timeout(1500)
    return await _ready()



async def _manage_has_alias(page, full: str) -> bool:
    try:
        await page.goto(
            "https://account.live.com/names/manage",
            wait_until="domcontentloaded",
            timeout=60000,
        )
        await page.wait_for_timeout(2500)
        row = page.locator(f'li[data-alias-name="{full.lower()}"]')
        if await row.count() > 0:
            return True
        body = ((await page.locator("body").inner_text()) or "").lower()
        return full.lower() in body
    except Exception:
        return False


async def _manage_primary_is(page, full: str) -> bool:
    try:
        await page.goto(
            "https://account.live.com/names/manage",
            wait_until="domcontentloaded",
            timeout=60000,
        )
        await page.wait_for_timeout(2500)
        primary = page.locator("#idManageNamesMemberName")
        if await primary.count() > 0:
            txt = ((await primary.first.inner_text()) or "").lower()
            if full.lower() in txt and "primary" in txt:
                return True
        body = ((await page.locator("body").inner_text()) or "").lower()
        return full.lower() in body and f"{full.lower()} (primary)" in body.replace("\n", " ")
    except Exception:
        return False

async def browser_add_alias(
    session,
    local: str,
    *,
    password: str | None = None,
    totp_secret: str | None = None,
    account_email: str | None = None,
    security_email: str | None = None,
) -> bool:
    """Create a new @outlook.com alias through the real AddAssocId page."""
    local = (local or "").strip().split("@", 1)[0]
    if not local:
        return False
    full = f"{local}@outlook.com"
    pw = browser = context = None
    try:
        print("[~] - Retrying alias add in browser (AddAssocId requires JS session)…")
        pw, browser, context, page = await _browser_page(session)
        try:
            await page.goto(
                "https://account.live.com/AddAssocId",
                wait_until="domcontentloaded",
                timeout=60000,
            )
            if not await _handle_auth_pages(
                page,
                password=password,
                totp_secret=totp_secret,
                account_email=account_email,
                security_email=security_email,
            ):
                body = ""
                try:
                    body = (await page.locator("body").inner_text())[:200]
                except Exception:
                    pass
                logger.warning(
                    "browser_add_alias: AddAssocId form not reached (%s) %r",
                    page.url[:120],
                    body,
                )
                print("[X] - Browser alias add could not reach AddAssocId form")
                return False
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            await page.wait_for_timeout(1000)
            await page.check("#idLiveOption")
            await page.fill("#AssociatedIdLive", local)
            # The AddAssocId page has a domain selection control (@outlook.de /
            # @outlook.com on localized accounts). Handle native selects,
            # custom comboboxes, radios, and hidden domain fields generically.
            domain_debug: list[str] = []
            try:
                controls = await page.evaluate(
                    """() => {
                        const out = [];
                        document.querySelectorAll('select').forEach((sel) => {
                            out.push({
                                kind: 'select',
                                id: sel.id || '',
                                name: sel.name || '',
                                options: Array.from(sel.options).map(
                                    (o) => [o.value, o.text]
                                ),
                            });
                        });
                        document.querySelectorAll(
                            'input[type="radio"], [role="combobox"], [role="listbox"], button'
                        ).forEach((el) => {
                            const txt = (el.innerText || el.value || '')
                                .trim()
                                .slice(0, 80);
                            if (/outlook|domain/i.test(txt + ' ' + (el.id || '') + ' ' + (el.name || ''))) {
                                out.push({
                                    kind: el.tagName.toLowerCase(),
                                    id: el.id || '',
                                    name: el.name || '',
                                    text: txt,
                                });
                            }
                        });
                        return out;
                    }"""
                )
                domain_debug = [str(c)[:180] for c in controls[:8]]
            except Exception:
                controls = []
            # Pick outlook.com in every native <select> that offers it.
            for _sel_i in range(await page.locator("select").count()):
                sel = page.locator("select").nth(_sel_i)
                try:
                    options = await sel.evaluate(
                        """(s) => Array.from(s.options).map(
                            (o) => ({ value: o.value, text: o.text })
                        )"""
                    )
                    pick = None
                    for opt in options:
                        val = (opt.get("value") or "").lower()
                        txt = (opt.get("text") or "").lower()
                        if (
                            val == "outlook.com"
                            or "@outlook.com" in txt
                            or "outlook.com" in txt
                        ):
                            pick = opt.get("value")
                            break
                    if pick is not None:
                        await sel.select_option(value=pick)
                        await sel.dispatch_event("change")
                        print(
                            f"[~] - Selected domain option outlook.com in "
                            f"{await sel.get_attribute('id') or await sel.get_attribute('name') or 'select'}"
                        )
                except Exception:
                    continue
            # Custom dropdown/button showing @outlook.de: open it and choose
            # the @outlook.com option if present.
            try:
                domain_btn = page.locator(
                    '[role="combobox"]:visible, [aria-haspopup="listbox"]:visible, '
                    'button:has-text("@outlook"):visible'
                ).first
                if await domain_btn.count() > 0:
                    btn_txt = (await domain_btn.inner_text()).strip()
                    if "outlook.com" not in btn_txt.lower():
                        await domain_btn.click()
                        await page.wait_for_timeout(800)
                        opt = page.locator(
                            '[role="option"]:visible:has-text("outlook.com"), '
                            'li:visible:has-text("outlook.com"), '
                            'button:visible:has-text("@outlook.com")'
                        ).first
                        if await opt.count() > 0:
                            await opt.click()
                            await page.wait_for_timeout(500)
                            print(
                                f"[~] - Selected @outlook.com from domain dropdown "
                                f"(was {btn_txt[:30]})"
                            )
                        else:
                            await page.keyboard.press("Escape")
            except Exception:
                pass
            # Check any outlook.com radio option.
            try:
                radio = page.locator(
                    'label:has-text("outlook.com") input[type="radio"]'
                ).first
                if await radio.count() > 0 and not await radio.is_checked():
                    await radio.check()
            except Exception:
                pass
            # Force all hidden/domain-named inputs + suffix, and rebuild the
            # submitted SingleDomain field inside the form.
            await page.evaluate(
                """(local) => {
                    const live = document.querySelector('#AssociatedIdLive');
                    const form = live ? live.closest('form') : null;
                    document.querySelectorAll(
                        'input'
                    ).forEach((el) => {
                        const key = ((el.name || '') + ' ' + (el.id || '')).toLowerCase();
                        if (key.includes('domain')) {
                            el.disabled = false;
                            if (el.tagName === 'SELECT') {
                                for (const opt of el.options) {
                                    if (
                                        (opt.value || '').toLowerCase() === 'outlook.com' ||
                                        (opt.text || '').toLowerCase().includes('outlook.com')
                                    ) {
                                        el.value = opt.value;
                                        break;
                                    }
                                }
                            } else {
                                el.value = 'outlook.com';
                            }
                            el.dispatchEvent(new Event('change', { bubbles: true }));
                        }
                    });
                    if (form) {
                        form.querySelectorAll(
                            'input[name="SingleDomain"], #SingleDomain'
                        ).forEach((el) => el.remove());
                        const input = document.createElement('input');
                        input.type = 'hidden';
                        input.id = 'SingleDomain';
                        input.name = 'SingleDomain';
                        input.value = 'outlook.com';
                        form.appendChild(input);
                        const radio = document.querySelector('#idLiveOption');
                        if (radio) radio.checked = true;
                        if (live) live.value = local;
                    }
                    const suffix = document.querySelector('#idSingleDomain');
                    if (suffix) suffix.textContent = '@outlook.com';
                }""",
                local,
            )
            if domain_debug:
                print(f"[~] - Domain controls: {domain_debug}")
            post_info: dict = {}

            async def _force_domain_route(route):
                req = route.request
                if req.method.upper() == "POST" and "addassocid" in req.url.lower():
                    raw = req.post_data or ""
                    pairs = parse_qsl(raw, keep_blank_values=True)
                    before_domain = {
                        k: v
                        for k, v in pairs
                        if "domain" in k.lower()
                        or re.search(r"outlook\.[a-z]{2,3}", str(v), re.I)
                    }
                    post_info["before"] = before_domain
                    new_pairs = []
                    for k, v in pairs:
                        kl = k.lower()
                        if "domain" in kl:
                            new_pairs.append((k, "outlook.com"))
                        elif re.search(r"@?outlook\.[a-z]{2,3}", str(v), re.I) and kl in (
                            "associatedidlive",
                            "associatedideasi",
                        ):
                            new_pairs.append(
                                (k, re.sub(r"@?outlook\.[a-z]{2,3}", "", str(v), flags=re.I))
                            )
                        else:
                            new_pairs.append((k, v))
                    if not any("domain" in k.lower() for k, _ in new_pairs):
                        new_pairs.append(("SingleDomain", "outlook.com"))
                    post_info["rewritten"] = True
                    if before_domain:
                        print(
                            f"[~] - Rewrote AddAssocId POST domain "
                            f"{before_domain} → outlook.com"
                        )
                    else:
                        print(
                            "[~] - AddAssocId POST had no domain field — "
                            "adding SingleDomain=outlook.com"
                        )
                    body = urlencode(new_pairs)
                    headers = dict(req.headers)
                    headers["content-length"] = str(len(body.encode("utf-8")))
                    try:
                        await route.continue_(post_data=body, headers=headers)
                    except Exception:
                        await route.continue_(post_data=body)
                else:
                    await route.continue_()

            await page.route("**/AddAssocId**", _force_domain_route)
            await page.click("#SubmitYes")
            deadline = asyncio.get_running_loop().time() + 15.0
            while asyncio.get_running_loop().time() < deadline:
                await page.wait_for_timeout(1000)
                url = page.url or ""
                try:
                    body = (await page.locator("body").inner_text()) or ""
                except Exception:
                    body = ""
                lower = body.lower()
                if (
                    "note_associatedidaddedwl" in url.lower()
                    or "associated the alias" in lower
                ):
                    if post_info.get("before") and any(
                        str(v).lower() != "outlook.com"
                        for v in post_info["before"].values()
                    ):
                        print(
                            f"[~] - AddAssocId POST sent SingleDomain "
                            f"{post_info['before']} (rewritten)"
                        )
                    if await _manage_has_alias(page, full):
                        print(f"[+] - Added alias via browser ({full})")
                        return True
                    # Page says success but names/manage doesn't list the exact
                    # @outlook.com address. Check whether Microsoft created a
                    # localized domain (e.g. @outlook.de) instead.
                    actual_aliases: list[str] = []
                    try:
                        actual_aliases = await page.evaluate(
                            """() => Array.from(
                                document.querySelectorAll('li[data-alias-name]')
                            ).map(li => (
                                li.getAttribute('data-alias-name') || ''
                            ).toLowerCase())"""
                        )
                    except Exception:
                        actual_aliases = []
                    same_local = [
                        a
                        for a in actual_aliases
                        if a.split("@", 1)[0] == local.lower()
                    ]
                    if same_local:
                        actual = same_local[0]
                        session._alias_invalid = (
                            f"Microsoft created {actual}, not {full} "
                            "(localized domain)."
                        )
                        session._alias_last_error = session._alias_invalid
                        print(
                            f"[X] - Browser alias add created {actual} "
                            f"instead of {full}"
                        )
                    else:
                        print(
                            f"[X] - Browser alias add reported success but "
                            f"{full} is not on names/manage"
                        )
                    return False
                if "we limit how frequently you can add aliases" in lower:
                    if await _manage_has_alias(page, full):
                        print(
                            f"[+] - Alias present after refresh ({full}) — "
                            "ignoring stale alias-add limit error"
                        )
                        return True
                    session._alias_add_rate_limited = True
                    session._alias_last_error = (
                        "Microsoft temporarily limited adding aliases — wait "
                        "a few minutes and retry."
                    )
                    print(
                        "[!] - Microsoft alias-add limit reached — try again later."
                    )
                    return False
                try:
                    errs = await page.locator(
                        ".alert-error:visible, [role='alert']:visible"
                    ).all_inner_texts()
                except Exception:
                    errs = []
                err_text = " ".join(e.strip() for e in errs if e and e.strip())
                if err_text:
                    session._alias_last_error = err_text.strip()[:240]
                    if "needs to start with a letter" in err_text.lower():
                        session._alias_invalid = (
                            "Primary alias must start with a letter and end "
                            "with a letter or number."
                        )
                        print(
                            "[X] - Browser alias add rejected: alias must "
                            "start with a letter"
                        )
                        return False
                    if "already an alias" in err_text.lower():
                        if await _manage_has_alias(page, full):
                            print(
                                f"[+] - Alias already present ({full}) — "
                                "continuing to MakePrimary"
                            )
                            return True
                    if "limit how frequently" in err_text.lower():
                        if await _manage_has_alias(page, full):
                            print(
                                f"[+] - Alias present after refresh ({full}) — "
                                "ignoring stale alias-add limit error"
                            )
                            return True
                        session._alias_add_rate_limited = True
                    print(f"[X] - Browser alias add rejected: {err_text[:200]}")
                    return False
            print("[X] - Browser alias add timed out waiting for result")
            return False
        finally:
            if pw is not None:
                await _close_browser(session, pw, browser, context)
    except Exception as exc:
        logger.warning("browser_add_alias failed: %s", exc)
        print(f"[X] - Browser alias add failed ({exc.__class__.__name__})")
        return False


async def browser_make_primary(
    session,
    full: str,
    *,
    password: str | None = None,
    totp_secret: str | None = None,
    account_email: str | None = None,
    security_email: str | None = None,
) -> bool:
    """Promote an existing alias to primary via the names/manage UI."""
    full = (full or "").strip().lower()
    if "@" not in full:
        return False
    pw = browser = context = None
    try:
        print(f"[~] - Retrying MakePrimary in browser ({full})…")
        pw, browser, context, page = await _browser_page(session)
        try:
            await page.goto(
                "https://account.live.com/names/manage",
                wait_until="domcontentloaded",
                timeout=60000,
            )
            async def _manage_ready() -> bool:
                return await page.evaluate(
                    """() => {
                        if (location.pathname.toLowerCase().includes('error')) return false;
                        return !!document.querySelector('#ManageNamesForm, #idManageNamesMemberName');
                    }"""
                )

            if not await _handle_auth_pages(
                page,
                password=password,
                totp_secret=totp_secret,
                account_email=account_email,
                security_email=security_email,
                ready=_manage_ready,
            ):
                print("[X] - Browser MakePrimary could not load names/manage")
                return False
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            await page.wait_for_timeout(1200)
            row = page.locator(f'li[data-alias-name="{full}"]')
            if await row.count() == 0:
                row = page.locator("li.container", has_text=full)
            if await row.count() == 0:
                body = (await page.locator("body").inner_text()) or ""
                if f"{full} (primary)" in body.replace("\n", " ").lower():
                    return True
                print(f"[X] - Browser MakePrimary: alias row missing ({full})")
                return False
            if "(primary)" in (await row.first.inner_text()).lower():
                return True
            link = row.first.locator("a.aliasMakePrimaryLink").first
            if await link.count() == 0:
                link = row.first.locator(
                    '[data-aa-control="ManageNames.MakePrimary"]'
                ).first
            if await link.count() == 0:
                print(f"[X] - Browser MakePrimary: Make primary link missing ({full})")
                return False
            await link.click()
            await page.wait_for_timeout(1200)
            # Confirm dialog: "Do you want to make this your primary alias?"
            yes = page.locator(
                '[role="dialog"]:visible button:has-text("Yes"), '
                '[role="dialog"]:visible input[type="button"][value="Yes"], '
                'button:visible:text-is("Yes"), input[type="button"]:visible[value="Yes"]'
            ).first
            if await yes.count() == 0:
                # Some variants submit directly without a dialog.
                try:
                    body = (await page.locator("body").inner_text()) or ""
                except Exception:
                    body = ""
                if "make this your primary alias" in body.lower():
                    yes = page.locator(
                        'button:has-text("Yes"):visible, '
                        'input[type="button"]:visible[value="Yes"]'
                    ).first
            if await yes.count() > 0:
                await yes.click()
            deadline = asyncio.get_running_loop().time() + 12.0
            while asyncio.get_running_loop().time() < deadline:
                await page.wait_for_timeout(1000)
                url = page.url or ""
                try:
                    body = (await page.locator("body").inner_text()) or ""
                except Exception:
                    body = ""
                lower = body.lower()
                if (
                    "note_makeprimarysuccess" in url.lower()
                    or "you've made" in lower
                    or "primary alias" in lower
                    and full in lower
                    and "(primary)" in lower
                ):
                    print(f"[+] - Promoted alias via browser ({full})")
                    return True
                if (
                    "was unable to make" in lower
                    or "temporarily unavailable" in lower
                    or "limit how frequently" in lower
                ):
                    if await _manage_primary_is(page, full):
                        print(
                            f"[+] - Primary confirmed after refresh ({full}) — "
                            "ignoring stale Microsoft error"
                        )
                        return True
                    print("[X] - Browser MakePrimary was rejected by Microsoft")
                    return False
            # Final page check
            try:
                body = (await page.locator("body").inner_text()) or ""
            except Exception:
                body = ""
            if "(primary)" in body.lower() and full in body.lower():
                print(f"[+] - Promoted alias via browser ({full})")
                return True
            if await _manage_primary_is(page, full):
                print(
                    f"[+] - Primary confirmed after refresh ({full}) — "
                    "ignoring stale Microsoft error"
                )
                return True
            print(f"[X] - Browser MakePrimary timed out ({full})")
            return False
        finally:
            if pw is not None:
                await _close_browser(session, pw, browser, context)
    except Exception as exc:
        logger.warning("browser_make_primary failed: %s", exc)
        print(f"[X] - Browser MakePrimary failed ({exc.__class__.__name__})")
        return False

async def browser_remove_app_access(
    session,
    on_progress=None,
    *,
    password: str | None = None,
    totp_secret: str | None = None,
    account_email: str | None = None,
    security_email: str | None = None,
) -> dict:
    """Remove connected apps via the consent/Manage UI in real Chrome.

    consent/Manage also gets error.aspx?e=404 for plain HTTP sessions now; a
    browser with the active cookies renders the app list and the Edit form.
    """
    def _progress(msg: str) -> None:
        if on_progress:
            try:
                on_progress(msg)
            except Exception:
                pass

    result = {"found": 0, "removed": [], "failed": [], "names": []}
    pw = browser = context = None
    try:
        pw, browser, context, page = await _browser_page(session)
        try:
            await page.goto(
                "https://account.live.com/consent/Manage?guat=1",
                wait_until="domcontentloaded",
                timeout=60000,
            )
            await page.wait_for_timeout(2000)

            async def _consent_ready() -> bool:
                return await page.evaluate(
                    """() => {
                        if (location.pathname.toLowerCase().includes('error')) return false;
                        return !!document.querySelector('.consentManageMiddleArea, .consentManageHeading');
                    }"""
                )

            await _handle_auth_pages(
                page,
                password=password,
                totp_secret=totp_secret,
                account_email=account_email,
                security_email=security_email,
                ready=_consent_ready,
            )
            await page.wait_for_timeout(2000)
            try:
                body = (await page.locator("body").inner_text()) or ""
            except Exception:
                body = ""
            if (
                "error.aspx" in (page.url or "").lower()
                or "temporarily unavailable" in body.lower()
                or "can't sign you in" in body.lower()
            ):
                raise RuntimeError("consent Manage returned an error page")
            links = page.locator("a.consentManageServiceLink")
            count = await links.count()
            clients: list[tuple[str, str, str]] = []
            for i in range(count):
                link = links.nth(i)
                href = (await link.get_attribute("href")) or ""
                cid_m = re.search(r"client_id=([A-Fa-f0-9]{16})", href)
                if not cid_m:
                    continue
                name = ""
                try:
                    txt = (await link.inner_text()).strip()
                    name = txt.split("\n", 1)[0].strip()
                except Exception:
                    pass
                clients.append((cid_m.group(1), href, name))
            result["found"] = len(clients)
            result["names"] = [c[2] for c in clients if c[2]]
            if not clients:
                _progress("Privacy app access: none found")
                return result
            _progress(
                f"Privacy app access: found {len(clients)} app(s) — removing…"
            )
            for cid, href, name in clients:
                label = name or cid
                if href.startswith("/"):
                    href = "https://account.live.com" + href
                try:
                    await page.goto(
                        href, wait_until="domcontentloaded", timeout=60000
                    )
                    await page.wait_for_timeout(1500)
                    revoke = page.locator("#revokePermissions")
                    if await revoke.count() > 0:
                        await revoke.first.click()
                    else:
                        submitted = await page.evaluate(
                            """() => {
                                const f = document.querySelector('form[name="editConsentForm"]');
                                if (!f) return false;
                                f.submit();
                                return true;
                            }"""
                        )
                        if not submitted:
                            raise RuntimeError("removal form missing")
                    await page.wait_for_timeout(2500)
                    await page.goto(
                        "https://account.live.com/consent/Manage?guat=1",
                        wait_until="domcontentloaded",
                        timeout=60000,
                    )
                    await page.wait_for_timeout(2500)
                    still = await page.locator(
                        f'a.consentManageServiceLink[href*="{cid}"]'
                    ).count()
                    if still == 0:
                        result["removed"].append(cid)
                        print(f"[~] - Removed app access {label}")
                        _progress(f"Privacy app access {label}: removed")
                    else:
                        result["failed"].append(cid)
                        _progress(f"Privacy app access {label}: failed")
                except Exception as exc:
                    result["failed"].append(cid)
                    _progress(
                        f"Privacy app access {label}: failed "
                        f"({exc.__class__.__name__})"
                    )
            summary = (
                f"Privacy app access: removed {len(result['removed'])} "
                f"of {len(clients)}"
            )
            if result["failed"]:
                summary += f" ({len(result['failed'])} failed)"
            _progress(summary)
            return result
        finally:
            if pw is not None:
                await _close_browser(session, pw, browser, context)
    except Exception as exc:
        logger.warning("browser_remove_app_access failed: %s", exc)
        result["error"] = str(exc)
        _progress(f"Privacy app access: check failed ({exc.__class__.__name__})")
        return result

async def browser_warm_amc_session(
    session,
    *,
    password: str | None = None,
    totp_secret: str | None = None,
    account_email: str | None = None,
    security_email: str | None = None,
) -> bool:
    """Complete account.microsoft.com SSO in Chrome and sync cookies back.

    When password login has no TOTP challenge (2FA requirement off), the
    session lands on account.microsoft.com APIs without AMCSecAuth/AMCSecAuthJWT.
    Running the OAuth/MFA step-up in a real browser finishes it and gives the
    HTTP session the cookies get_amc() needs.
    """
    pw = browser = context = None
    try:
        print("[~] - Completing Microsoft account verification in browser…")
        pw, browser, context, page = await _browser_page(session)
        try:
            await page.goto(
                "https://account.microsoft.com/profile?lang=en-US",
                wait_until="domcontentloaded",
                timeout=60000,
            )
            await page.wait_for_timeout(2500)

            async def _is_rate_limited() -> bool:
                try:
                    html = await page.content()
                except Exception:
                    return False
                low = html.lower()
                return (
                    "80041002" in html
                    or "too many repeated authentication attempts" in low
                )

            if await _is_rate_limited():
                session._amc_auth_rate_limited = True
                print(
                    "[!] - Microsoft temporarily rate-limited sign-in attempts "
                    "(80041002) — wait a few minutes."
                )
                return False

            async def _amc_ready() -> bool:
                url = (page.url or "").lower()
                if "account.microsoft.com" not in url:
                    return False
                if "/auth/" in url:
                    return False
                try:
                    body = (
                        (await page.locator("body").inner_text()) or ""
                    ).lower()
                except Exception:
                    return False
                if "almost there" in body or "sign in to your microsoft account" in body:
                    return False
                return True

            ok = await _handle_auth_pages(
                page,
                password=password,
                totp_secret=totp_secret,
                account_email=account_email,
                security_email=security_email,
                ready=_amc_ready,
                timeout_s=180.0,
            )
            if await _is_rate_limited():
                session._amc_auth_rate_limited = True
                print(
                    "[!] - Microsoft temporarily rate-limited sign-in attempts "
                    "(80041002) — wait a few minutes."
                )
                return False
            if not ok:
                print("[X] - Browser account verification did not complete")
                return False
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            await page.wait_for_timeout(1500)
            return True
        finally:
            if pw is not None:
                await _close_browser(session, pw, browser, context)
    except Exception as exc:
        logger.warning("browser_warm_amc_session failed: %s", exc)
        print(f"[X] - Browser account verification failed ({exc.__class__.__name__})")
        return False


async def browser_complete_i5600_otp(
    session,
    security_email: str,
    *,
    label: str = "Proofs MFA",
    otp_timeout_s: float = 90.0,
) -> bool:
    """Complete an i5600 email-OTP challenge in Chrome and sync cookies back.

    HTTP ``type=18`` / GetOneTimeCode often returns State 203 without sending
    mail on accounts with a registered passkey/authenticator. The real browser
    flow asks to confirm the full email address, clicks Send code, shows six
    single-digit inputs, and may then show KMSI. We drive that UI, feed the
    code through the bound OTP prompt, and sync elevated cookies to the HTTP
    session so proofs/Manage becomes accessible.
    """
    from securing.utils.cookies.get_email_code import get_email_code

    email = (security_email or "").strip()
    if not email or "@" not in email:
        return False

    async def _visible_code_inputs() -> list:
        for sel in (
            'input[maxlength="1"]',
            'input[autocomplete="one-time-code"]',
            'input[inputmode="numeric"]',
            'input[type="tel"]',
            'input[type="text"]',
            "input:not([type])",
        ):
            loc = page.locator(sel)
            try:
                n = await loc.count()
            except Exception:
                n = 0
            found = []
            for i in range(n):
                el = loc.nth(i)
                try:
                    if await el.is_visible() and await el.is_enabled():
                        found.append(el)
                except Exception:
                    continue
            if found:
                return found
        return []

    async def _body_lower() -> str:
        try:
            return (
                (await page.locator("body").inner_text(timeout=2500)) or ""
            ).lower()
        except Exception:
            return ""

    pw = browser = context = None
    try:
        print(f"[~] - {label}: opening Microsoft verification in browser…")
        pw, browser, context, page = await _browser_page(session, timeout_ms=45000)
        page.set_default_timeout(8000)
        await page.goto(
            "https://account.live.com/proofs/Manage/additional?mkt=en-US",
            wait_until="domcontentloaded",
            timeout=60000,
        )
        await page.wait_for_timeout(3500)
        if "account.live.com/proofs" in (page.url or "").lower():
            print(f"[+] - {label}: proofs page already accessible in browser")
            return True

        send_tile = page.locator('[role="button"]').filter(
            has_text=re.compile(r"Send a code", re.I)
        )
        for _ in range(3):
            try:
                if await send_tile.count() > 0:
                    break
            except Exception:
                pass
            await page.wait_for_timeout(1500)
        if await send_tile.count() == 0:
            print(f"[X] - {label}: browser Send-a-code control not found")
            return False

        await send_tile.first.click()
        await page.wait_for_timeout(3000)
        body = await _body_lower()

        # Microsoft may ask to confirm the full security email first.
        if "verify your email" in body or "email address" in body:
            email_el = None
            for sel in (
                'input[type="email"]',
                'input[autocomplete="email"]',
                'input[name="email"]',
                'input[type="text"]',
                "input:not([type])",
            ):
                loc = page.locator(sel)
                try:
                    n = await loc.count()
                except Exception:
                    n = 0
                for i in range(min(n, 4)):
                    el = loc.nth(i)
                    try:
                        if await el.is_visible() and await el.is_enabled():
                            email_el = el
                            break
                    except Exception:
                        continue
                if email_el is not None:
                    break
            if email_el is not None:
                await email_el.click()
                await email_el.fill(email)
                await page.wait_for_timeout(250)
                btn = page.locator("button").filter(
                    has_text=re.compile(r"^Send code$", re.I)
                )
                if await btn.count() == 0:
                    btn = page.locator('[role="button"]').filter(
                        has_text=re.compile(r"^Send code$", re.I)
                    )
                if await btn.count() > 0:
                    await btn.first.click()
                    await page.wait_for_timeout(3000)
                else:
                    print(f"[X] - {label}: browser Send code button missing")
                    return False

        code_inputs = []
        for _ in range(12):
            code_inputs = await _visible_code_inputs()
            if code_inputs:
                break
            await page.wait_for_timeout(1000)
        if not code_inputs:
            print(f"[X] - {label}: browser code entry not reached")
            return False

        print(f"[~] - {label}: waiting for security-email OTP in browser…")
        code = await get_email_code(email, timeout=otp_timeout_s)
        if not code:
            print(f"[X] - {label}: no email OTP received (browser)")
            return False

        if len(code_inputs) >= 2:
            for i, ch in enumerate(code):
                if i >= len(code_inputs):
                    break
                box = code_inputs[i]
                await box.click()
                await box.fill(ch)
                await page.wait_for_timeout(120)
        else:
            await code_inputs[0].click()
            await code_inputs[0].fill(code)
        await page.wait_for_timeout(500)

        reached = False
        for _ in range(14):
            await page.wait_for_timeout(1500)
            url = (page.url or "").lower()
            if "account.live.com/proofs" in url:
                reached = True
                break
            body = await _body_lower()
            if (
                "ways to prove who you are" in body
                or "additional security options" in body
            ):
                reached = True
                break
            if "enter the code" in body and any(
                w in body for w in ("incorrect", "didn't work", "did not work")
            ):
                print(f"[X] - {label}: Microsoft rejected the email code")
                return False
            yes = page.locator(
                "button, input[type=submit], [role=button]"
            ).filter(
                has_text=re.compile(r"^(Yes|No|Continue|Next|Done|Accept)$", re.I)
            )
            try:
                if await yes.count() > 0 and await yes.first.is_visible():
                    await yes.first.click()
            except Exception:
                pass

        if not reached:
            print(f"[X] - {label}: browser did not reach proofs page after OTP")
            return False
        print(f"[+] - {label}: cleared in browser — syncing session cookies")
        return True
    except Exception as exc:
        logger.warning("browser_complete_i5600_otp failed: %s", exc)
        print(f"[X] - {label}: browser OTP failed ({exc.__class__.__name__})")
        return False
    finally:
        if pw is not None:
            try:
                await _close_browser(session, pw, browser, context)
            except Exception:
                pass

