import urllib.parse
import httpx
import re


async def remove_services(
    session: httpx.AsyncClient,
    on_progress=None,
    *,
    password: str | None = None,
    totp_secret: str | None = None,
    account_email: str | None = None,
    security_email: str | None = None,
):
    # Removes third party services like minecraft launchers
    def _progress(msg):
        if on_progress:
            try:
                on_progress(msg)
            except Exception:
                pass

    try:
        uatRequest = await session.get(
            url="https://account.live.com/consent/Manage?guat=1",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": "https://login.live.com/"
            }
        )
    except Exception as exc:
        _progress(f"Privacy app access: check failed ({exc.__class__.__name__})")
        return {"found": 0, "removed": [], "failed": [], "error": str(exc)}

    body = uatRequest.text or ""
    client_ids = re.findall(
        r'client_id=([A-F0-9]{16})',
        body
    )
    client_ids = list(dict.fromkeys(client_ids))

    if not client_ids:
        valid_page = (
            "consentManageServiceLink" in body
            or "Apps and services you" in body
        ) and "temporarily unavailable" not in body.lower()
        if not valid_page:
            from securing.utils.security.browser_alias import (
                browser_remove_app_access,
            )

            return await browser_remove_app_access(
                session,
                on_progress=on_progress,
                password=password,
                totp_secret=totp_secret,
                account_email=account_email,
                security_email=security_email,
            )
        print("[+] - No Services Found")
        _progress("Privacy app access: none found")
        return {"found": 0, "removed": [], "failed": []}

    print("[~] - Removing Services")
    _progress(f"Privacy app access: found {len(client_ids)} app(s) — removing…")
    removed = []
    failed = []

    for ID in client_ids:
        try:
            response = await session.get(
                url=f"https://account.live.com/consent/Edit?client_id={ID}",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                follow_redirects=False
            )

            action_m = re.search(r'name="editConsentForm"[^>]*action="([^"]+)"', response.text or "")
            canary_m = re.search(r'canary"[^>]*value="([^"]+)"', response.text or "")
            if not action_m or not canary_m:
                failed.append(ID)
                _progress(f"Privacy app access {ID}: failed to parse removal form")
                continue
            postURL = action_m.group(1)
            canary = urllib.parse.quote(canary_m.group(1), safe="")

            post_resp = await session.post(
                url=postURL,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                data=f"canary={canary}",
                follow_redirects=False
            )
            if post_resp.status_code < 400:
                removed.append(ID)
                print(f"[~] - Removed {ID}")
                _progress(f"Privacy app access {ID}: removed")
            else:
                failed.append(ID)
                _progress(f"Privacy app access {ID}: failed (HTTP {post_resp.status_code})")
        except Exception as exc:
            failed.append(ID)
            _progress(f"Privacy app access {ID}: failed ({exc.__class__.__name__})")

    summary = f"Privacy app access: removed {len(removed)} of {len(client_ids)}"
    if failed:
        summary += f" ({len(failed)} failed)"
    _progress(summary)
    return {"found": len(client_ids), "removed": removed, "failed": failed}
