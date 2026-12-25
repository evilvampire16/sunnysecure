from shared.gen_totp import totp
import httpx
import json
import logging
import re

log = logging.getLogger("bot")


async def add_authenticator(session: httpx.AsyncClient, enable_tfa: bool = True) -> str:
    """Add an authenticator TOTP proof. Optionally enable the 2FA requirement."""
    proof_add = await session.get(
        url="https://account.live.com/proofs/Add?mpsplit=2&apt=3&mkt=en-US",
        headers={
            "host": "account.live.com",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": "https://account.live.com/proofs/Manage",
        },
        follow_redirects=True,
    )
    body = proof_add.text or ""
    final_url = str(proof_add.url or "")
    if "login.live.com" in final_url or "error.aspx" in final_url:
        raise RuntimeError(
            "add_authenticator: Add page redirected to "
            f"{final_url.split('?', 1)[0]} — account.live.com session not authorized"
        )

    secret_m = re.search(r"[a-z0-9]{4}(?:&nbsp;[a-z0-9]{4}){3}", body, re.I)
    if not secret_m:
        secret_m = re.search(
            r"otpauth://totp/[^\"']*?[?&]secret=([A-Z2-7]{16,64})",
            body,
            re.I,
        )
    if not secret_m:
        # Alternate layouts: JSON/data-secret attrs or spaced secret groups
        secret_m = re.search(
            r"(?:secretKey|secret_key|totpSecret|secret)[^A-Z0-9]{0,20}([A-Z2-7]{16,64})",
            body,
            re.I,
        )
    if not secret_m:
        log.warning(
            "add_authenticator: Add page missing secret status=%s url=%s len=%s snippet=%r",
            proof_add.status_code,
            proof_add.url,
            len(body),
            body[:300],
        )
        raise RuntimeError(
            "add_authenticator: could not find TOTP secret "
            f"(status={proof_add.status_code}, url={proof_add.url})"
        )
    secret_key = secret_m.group(0).replace("&nbsp;", "").replace(" ", "").strip()
    # If we captured a long otpauth match group, prefer group 1
    if secret_m.lastindex:
        secret_key = secret_m.group(1).replace(" ", "").strip()

    proof_m = re.search(r'id="ProofId"[^>]*value="(\d+)"', body)
    if not proof_m:
        proof_m = re.search(r'"ProofId"\s*:\s*"?(\d+)"?', body)
    if not proof_m:
        raise RuntimeError("add_authenticator: ProofId missing on Add page")
    proof_id = proof_m.group(1)

    canary_m = re.search(r'"apiCanary"\s*:\s*"([^"]+)"', body)
    tcxt_m = re.search(r'"tcxt"\s*:\s*"([^"]+)"', body)
    if not canary_m or not tcxt_m:
        raise RuntimeError("add_authenticator: apiCanary/tcxt missing on Add page")
    canary = json.loads(f'"{canary_m.group(1)}"')
    tcxt = json.loads(f'"{tcxt_m.group(1)}"')

    otp = await totp(secret_key)
    verify = await session.post(
        url="https://account.live.com/API/AddVerifyTotp",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
            "Canary": canary,
            "Tcxt": tcxt,
        },
        json={
            "ProofId": proof_id,
            "TotpCode": otp,
            "uiflvr": 1001,
            "scid": 100109,
            "hpgid": 200335,
        },
        follow_redirects=True,
    )
    verify_text = verify.text or ""
    if verify.status_code >= 400:
        log.warning(
            "AddVerifyTotp status=%s body=%s",
            verify.status_code,
            verify_text[:200],
        )
        raise RuntimeError(
            f"add_authenticator: AddVerifyTotp failed "
            f"(status={verify.status_code}, body={verify_text[:160]})"
        )
    try:
        verify_data = verify.json()
    except Exception:
        verify_data = None
    if isinstance(verify_data, dict):
        err = verify_data.get("error") or verify_data.get("Error")
        if err:
            raise RuntimeError(
                f"add_authenticator: AddVerifyTotp rejected code ({str(err)[:160]})"
            )
        success = verify_data.get("Success")
        if success is None:
            success = verify_data.get("isSuccess")
        if success is False:
            raise RuntimeError(
                f"add_authenticator: AddVerifyTotp did not succeed ({verify_text[:160]})"
            )
    log.info("AddVerifyTotp response: %s", verify_text[:300])

    if enable_tfa:
        default_url = await session.get(
            url="https://account.live.com/proofs/EnableTfa",
            headers={"host": "account.live.com"},
            follow_redirects=True,
        )
        enable_body = default_url.text or ""
        enable_m = re.search(r'"EnableTfa"\s*:\s*"([^"]+)"', enable_body)
        if enable_m:
            enable_2fa = enable_m.group(1)
            # Unescape JSON unicode if present
            try:
                enable_2fa = json.loads(f'"{enable_2fa}"')
            except Exception:
                pass
            await session.get(url=enable_2fa)
        else:
            # Some accounts already have TFA toggled after AddVerifyTotp
            log.warning("EnableTfa link missing — secret may still be valid")
            print("[!] - EnableTfa link missing after AddVerifyTotp (continuing with secret)")
    else:
        print("[~] - Added authenticator without enabling the 2FA requirement")

    return secret_key.lower()
