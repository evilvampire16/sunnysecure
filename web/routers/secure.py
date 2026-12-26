from fastapi import APIRouter, Depends, HTTPException
from web.config import require_auth
from web.models import (
    RecoveryRequest,
    RecoveryFlowRequest,
    FinishFlowRequest,
    TotpFlowRequest,
    AccountActionRequest,
    TfaFlowRequest,
    ChangePasswordFlowRequest,
    OtpSubmitRequest,
    AccountCheckRequest,
    PasswordRequest,
    BulkRequest,
)
from securing.recovery_secure import (
    recovery_secure,
    add_totp_secure,
    remove_totp_secure,
    set_tfa_secure,
    change_password_secure,
    sync_account_secure,
)
from securing.auth.check_locked import check_locked
from securing.auth.account_status import lock_reason_from_check_api
from securing.utils.security.recovery import check_recovery_code_valid
from securing.utils.proxy import validate_proxy_line
from database.database import DBConnection
import asyncio
import re
import time
import uuid

router = APIRouter()

_FLOWS: dict[str, dict] = {}
_FLOW_TTL_SECONDS = 3600
_PRIMARY_ALIAS_RE = re.compile(r"^[a-z][a-z0-9._-]{0,62}[a-z0-9]$")


def _normalize_primary_alias(raw: str | None) -> str | None:
    value = (raw or "").strip().lower()
    if not value:
        return None
    if "@" in value:
        local, _, domain = value.partition("@")
        if domain != "outlook.com":
            raise HTTPException(400, "Primary alias must be a local name or end with @outlook.com.")
        value = local
    if not _PRIMARY_ALIAS_RE.fullmatch(value):
        raise HTTPException(
            400,
            "Invalid primary alias. Use 2-64 characters: letters, numbers, dots, hyphens, underscores; must start with a letter and end with a letter or number.",
        )
    return value


class _OtpPrompt:
    """Bridges get_email_code() to an HTTP OTP prompt for external mailboxes."""

    def __init__(self, state: dict, mail: str):
        self.state = state
        self.mail = (mail or "").strip().lower()

    def handles(self, mail: str) -> bool:
        return (mail or "").strip().lower() == self.mail

    async def get_code(self, mail: str, timeout: float) -> str | None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self.state["otp_future"] = fut
        self.state["otp_email"] = mail
        try:
            return await asyncio.wait_for(asyncio.shield(fut), timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            if not fut.done():
                fut.cancel()
            if self.state.get("otp_future") is fut:
                self.state["otp_future"] = None


def _prune_flows() -> None:
    now = time.time()
    stale = [
        fid
        for fid, st in _FLOWS.items()
        if now - st.get("created", now) > _FLOW_TTL_SECONDS
        and (st.get("task") is None or st["task"].done())
    ]
    for fid in stale:
        _FLOWS.pop(fid, None)


def _flow_response(current_flow_id: str, state: dict) -> dict:
    steps = list(state.get("steps") or [])
    step = state.get("step") or ""
    credentials = state.get("credentials")
    action = state.get("action")
    action_fields = {"action": action} if action else {}
    if state.get("cancelled"):
        return {
            "status": "done",
            "ok": False,
            "cancelled": True,
            "detail": "Cancelled by you. Steps already applied remain.",
            "step": step,
            "steps": steps,
            "credentials": credentials,
            **action_fields,
        }
    fut = state.get("otp_future")
    if fut is not None and not fut.done():
        return {
            "status": "otp_required",
            "flow_id": current_flow_id,
            "email": state.get("otp_email"),
            "step": step,
            "steps": steps,
            "credentials": credentials,
            **action_fields,
        }

    task = state.get("task")
    if task is not None and not task.done():
        return {
            "status": "pending",
            "flow_id": current_flow_id,
            "step": step,
            "steps": steps,
            "credentials": credentials,
            **action_fields,
        }

    err = state.get("error")
    result = state.get("result")
    if err:
        return {"status": "done", "ok": False, "detail": err, "step": step, "steps": steps, "credentials": credentials, **action_fields}

    if result == "invalid":
        return {"status": "done", "ok": False, "detail": "Invalid Recovery Code", "step": step, "steps": steps, "credentials": credentials, **action_fields}

    if isinstance(result, dict) and result.get("failed"):
        detail = result.get("reason") or result.get("error") or "Failed to secure account."
        return {"status": "done", "ok": False, "detail": detail, "step": step, "steps": steps, "credentials": credentials, **action_fields}

    if not result:
        return {"status": "done", "ok": False, "detail": "Failed to secure account.", "step": step, "steps": steps, "credentials": credentials, **action_fields}

    mc = result.get("minecraft") if isinstance(result, dict) else None
    mc_name = mc.get("name") if isinstance(mc, dict) else None
    summary = None
    account_id = result.get("account_id") if isinstance(result, dict) else None
    if account_id:
        try:
            with DBConnection() as db:
                row = db.get_secured_account(account_id)
            if row:
                summary = {
                    "account_id": account_id,
                    "primary_email": row.get("ms_email"),
                    "security_email": row.get("ms_security_email"),
                    "password": row.get("ms_password"),
                    "recovery_code": row.get("ms_recovery_code"),
                    "auth_secret": row.get("ms_auth_secret"),
                    "mc_name": row.get("mc_name") or mc_name,
                    "mc_method": row.get("mc_method"),
                    "mc_gamertag": row.get("mc_gamertag"),
                }
        except Exception:
            summary = None
    if summary is None:
        early = state.get("credentials") or {}
        summary = {
            "primary_email": None,
            "security_email": early.get("security_email"),
            "password": early.get("password"),
            "recovery_code": early.get("recovery_code"),
            "auth_secret": None,
            "mc_name": mc_name,
            "mc_method": None,
            "mc_gamertag": None,
        }
    response = {
        "status": "done",
        "ok": True,
        "mc_name": mc_name,
        "step": step,
        "steps": steps,
        "credentials": credentials,
        "summary": summary,
        **action_fields,
    }
    if action and isinstance(result, dict):
        response["action_result"] = result
    return response


def _persist_flow(flow_id: str, state: dict) -> None:
    try:
        with DBConnection() as db:
            db.save_secure_flow(
                flow_id,
                {
                    "created": state.get("created", time.time()),
                    "response": _flow_response(flow_id, state),
                },
                state.get("created", time.time()),
                time.time(),
            )
    except Exception:
        log.warning("failed to persist flow %s", flow_id, exc_info=True)


@router.post("/api/secure/check")
async def check_account_readonly(body: AccountCheckRequest, user: str = Depends(require_auth)):
    email = (body.email or "").strip()
    recovery_code = (body.recovery_code or "").strip()
    if not email or "@" not in email:
        raise HTTPException(400, "Valid email is required.")
    if not recovery_code:
        raise HTTPException(400, "Recovery code is required.")

    proxy = (body.proxy or "").strip() or None
    if proxy and not validate_proxy_line(proxy):
        raise HTTPException(400, "Invalid proxy format (need host:port:user:pass).")

    lock_info = await check_locked(email, proxy_line=proxy)
    lock_reason = lock_reason_from_check_api(lock_info)
    lock_status = "locked" if lock_reason else ("clear" if lock_info is not None else "unknown")

    rc_status, rc_reason = await check_recovery_code_valid(email, recovery_code, proxy_line=proxy)

    return {
        "email": email,
        "locked": bool(lock_reason),
        "lock_status": lock_status,
        "lock_reason": lock_reason,
        "recovery_code_status": rc_status,
        "recovery_code_ok": rc_status == "ok",
        "recovery_code_reason": rc_reason,
    }


def _new_flow_state() -> dict:
    return {
        "created": time.time(),
        "otp_future": None,
        "otp_email": None,
        "result": None,
        "error": None,
        "step": "Starting secure flow…",
        "steps": ["Starting secure flow…"],
        "credentials": None,
    }


def _make_progress(state: dict, flow_id: str | None = None):
    def _progress(message: str) -> None:
        if not message:
            return
        state["step"] = message
        steps = state.setdefault("steps", [])
        if not steps or steps[-1] != message:
            steps.append(message)
            if len(steps) > 120:
                del steps[:-120]
        if flow_id:
            _persist_flow(flow_id, state)
    return _progress


@router.post("/api/secure/finish-flow")
async def finish_existing_flow(body: FinishFlowRequest, user: str = Depends(require_auth)):
    email = (body.email or "").strip()
    password = (body.password or "").strip()
    security_email = (body.security_email or "").strip()
    recovery_code = (body.recovery_code or "").strip()
    totp_secret = (body.totp_secret or "").strip()
    if not email or "@" not in email:
        raise HTTPException(400, "Valid email is required.")
    if not password:
        raise HTTPException(400, "Current password is required.")
    if not security_email or "@" not in security_email:
        raise HTTPException(400, "Valid security email is required.")
    if not recovery_code:
        raise HTTPException(400, "Recovery code is required.")
    proxy = (body.proxy or "").strip() or None
    if proxy and not validate_proxy_line(proxy):
        raise HTTPException(400, "Invalid proxy format (need host:port:user:pass).")
    primary_alias = _normalize_primary_alias(body.primary_alias)

    _prune_flows()
    flow_id = uuid.uuid4().hex
    state = _new_flow_state()
    provider = _OtpPrompt(state, security_email)

    def _progress(message: str) -> None:
        _make_progress(state, flow_id)(message)

    async def _on_credentials(creds: dict) -> None:
        state["credentials"] = creds
        _persist_flow(flow_id, state)

    async def _runner() -> None:
        try:
            state["result"] = await recovery_secure(
                email,
                "finish",
                {
                    "password": password,
                    "security_email": security_email,
                    "recovery_code": recovery_code,
                    "totp_secret": totp_secret or None,
                },
                proxy=proxy,
                primary_alias=primary_alias,
                otp_provider=provider,
                on_progress=_progress,
                on_credentials=_on_credentials,
            )
        except Exception as exc:
            state["error"] = f"{exc.__class__.__name__}: {exc}"
        finally:
            steps = state.setdefault("steps", [])
            if state.get("cancelled"):
                final = "Cancelled"
            elif state.get("error"):
                final = "Failed"
            else:
                res = state.get("result")
                if isinstance(res, dict) and res.get("failed"):
                    final = "Failed"
                else:
                    mc_name = None
                    if isinstance(res, dict):
                        mc = res.get("minecraft")
                        mc_name = mc.get("name") if isinstance(mc, dict) else None
                    final = f"Finished — {mc_name}" if mc_name else "Finished"
            if not steps or steps[-1] != final:
                steps.append(final)
            state["task"] = None
            _persist_flow(flow_id, state)

    state["task"] = asyncio.create_task(_runner())
    _FLOWS[flow_id] = state
    _persist_flow(flow_id, state)
    return {"status": "pending", "flow_id": flow_id}


@router.post("/api/secure/totp-flow")
async def add_totp_flow(body: TotpFlowRequest, user: str = Depends(require_auth)):
    account_id = (body.account_id or "").strip()
    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        raise HTTPException(404, "Account not found.")
    security_email = str(row.get("ms_security_email") or "").strip()
    if not security_email or "@" not in security_email:
        raise HTTPException(400, "Account has no stored security email.")

    proxy = (body.proxy or "").strip() or None
    if proxy and not validate_proxy_line(proxy):
        raise HTTPException(400, "Invalid proxy format (need host:port:user:pass).")

    _prune_flows()
    flow_id = uuid.uuid4().hex
    state = _new_flow_state()
    provider = _OtpPrompt(state, security_email)

    def _progress(message: str) -> None:
        _make_progress(state, flow_id)(message)

    async def _runner() -> None:
        try:
            state["result"] = await add_totp_secure(
                account_id,
                proxy=proxy,
                enable_tfa=bool(body.enable_tfa),
                otp_provider=provider,
                on_progress=_progress,
            )
        except Exception as exc:
            state["error"] = f"{exc.__class__.__name__}: {exc}"
        finally:
            steps = state.setdefault("steps", [])
            res = state.get("result")
            if state.get("cancelled"):
                final = "Cancelled"
            elif state.get("error"):
                final = "Failed"
            elif isinstance(res, dict) and res.get("totp_only"):
                final = "Authenticator added"
            elif isinstance(res, dict) and not res.get("failed"):
                final = "Finished"
            else:
                final = "Failed"
            if not steps or steps[-1] != final:
                steps.append(final)
            state["task"] = None
            _persist_flow(flow_id, state)

    state["task"] = asyncio.create_task(_runner())
    _FLOWS[flow_id] = state
    _persist_flow(flow_id, state)
    return {"status": "pending", "flow_id": flow_id}


def _load_action_account(account_id: str, proxy_raw: str | None) -> tuple[dict, str | None]:
    account_id = (account_id or "").strip()
    if not account_id:
        raise HTTPException(400, "Account id is required.")
    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        raise HTTPException(404, "Account not found.")
    proxy = (proxy_raw or "").strip() or None
    if proxy and not validate_proxy_line(proxy):
        raise HTTPException(400, "Invalid proxy format (need host:port:user:pass).")
    return row, proxy


def _action_final_label(action: str, state: dict) -> str:
    if action == "remove_totp":
        return "Authenticator removed"
    if action == "set_tfa":
        return "2FA requirement enabled" if state.get("tfa_enabled") else "2FA requirement disabled"
    if action == "change_password":
        return "Password changed"
    if action == "sync":
        return "Sync & cleanup finished"
    return "Finished"


def _start_account_action_flow(
    *,
    action: str,
    security_email: str | None,
    run,
    extra_state: dict | None = None,
) -> dict:
    _prune_flows()
    flow_id = uuid.uuid4().hex
    state = _new_flow_state()
    state["action"] = action
    state["step"] = "Starting account action…"
    state["steps"] = ["Starting account action…"]
    if extra_state:
        state.update(extra_state)
    provider = (
        _OtpPrompt(state, security_email)
        if security_email and "@" in security_email
        else None
    )
    progress = _make_progress(state, flow_id)

    async def _runner() -> None:
        try:
            state["result"] = await run(provider, progress)
        except Exception as exc:
            state["error"] = f"{exc.__class__.__name__}: {exc}"
        finally:
            steps = state.setdefault("steps", [])
            res = state.get("result")
            if state.get("cancelled"):
                final = "Cancelled"
            elif state.get("error"):
                final = "Failed"
            elif isinstance(res, dict) and res.get("failed"):
                final = "Failed"
            else:
                final = _action_final_label(action, state)
            if not steps or steps[-1] != final:
                steps.append(final)
            state["task"] = None
            _persist_flow(flow_id, state)

    state["task"] = asyncio.create_task(_runner())
    _FLOWS[flow_id] = state
    _persist_flow(flow_id, state)
    return {"status": "pending", "flow_id": flow_id}


@router.post("/api/secure/remove-totp-flow")
async def remove_totp_flow(body: AccountActionRequest, user: str = Depends(require_auth)):
    row, proxy = _load_action_account(body.account_id, body.proxy)
    return _start_account_action_flow(
        action="remove_totp",
        security_email=str(row.get("ms_security_email") or ""),
        run=lambda provider, progress: remove_totp_secure(
            row["account_id"],
            proxy=proxy,
            otp_provider=provider,
            on_progress=progress,
        ),
    )


@router.post("/api/secure/tfa-flow")
async def set_tfa_flow(body: TfaFlowRequest, user: str = Depends(require_auth)):
    row, proxy = _load_action_account(body.account_id, body.proxy)
    enabled = bool(body.enabled)
    return _start_account_action_flow(
        action="set_tfa",
        security_email=str(row.get("ms_security_email") or ""),
        extra_state={"tfa_enabled": enabled},
        run=lambda provider, progress: set_tfa_secure(
            row["account_id"],
            enabled=enabled,
            proxy=proxy,
            otp_provider=provider,
            on_progress=progress,
        ),
    )


@router.post("/api/secure/change-password-flow")
async def change_password_flow(
    body: ChangePasswordFlowRequest, user: str = Depends(require_auth)
):
    row, proxy = _load_action_account(body.account_id, body.proxy)
    new_password = (body.new_password or "").strip() or None
    if new_password and len(new_password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters.")
    if new_password and len(new_password) > 128:
        raise HTTPException(400, "Password must be 128 characters or fewer.")
    return _start_account_action_flow(
        action="change_password",
        security_email=str(row.get("ms_security_email") or ""),
        run=lambda provider, progress: change_password_secure(
            row["account_id"],
            new_password=new_password,
            proxy=proxy,
            otp_provider=provider,
            on_progress=progress,
        ),
    )


@router.post("/api/secure/sync-flow")
async def sync_account_flow(body: AccountActionRequest, user: str = Depends(require_auth)):
    row, proxy = _load_action_account(body.account_id, body.proxy)
    return _start_account_action_flow(
        action="sync",
        security_email=str(row.get("ms_security_email") or ""),
        run=lambda provider, progress: sync_account_secure(
            row["account_id"],
            proxy=proxy,
            otp_provider=provider,
            on_progress=progress,
        ),
    )


@router.post("/api/secure/recovery-flow")
async def secure_recovery_flow(body: RecoveryFlowRequest, user: str = Depends(require_auth)):
    email = (body.email or "").strip()
    recovery_code = (body.recovery_code or "").strip()
    if not email or not recovery_code:
        raise HTTPException(400, "Email and recovery code are required.")

    proxy = (body.proxy or "").strip() or None
    if proxy and not validate_proxy_line(proxy):
        raise HTTPException(400, "Invalid proxy format (need host:port:user:pass).")

    security_email = (body.security_email or "").strip() or None
    if security_email and ("@" not in security_email or " " in security_email):
        raise HTTPException(400, "Invalid security email.")

    new_password = (body.new_password or "").strip() or None
    if new_password and len(new_password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters.")

    primary_alias = _normalize_primary_alias(body.primary_alias)

    _prune_flows()
    flow_id = uuid.uuid4().hex
    state: dict = {
        "created": time.time(),
        "otp_future": None,
        "otp_email": None,
        "result": None,
        "error": None,
        "step": "Starting secure flow…",
        "steps": ["Starting secure flow…"],
        "credentials": None,
    }
    provider = _OtpPrompt(state, security_email) if security_email else None

    async def _on_credentials(creds: dict) -> None:
        state["credentials"] = creds
        _persist_flow(flow_id, state)

    def _progress(message: str) -> None:
        _make_progress(state, flow_id)(message)

    async def _runner() -> None:
        try:
            state["result"] = await recovery_secure(
                email,
                "rcode",
                {"recovery_code": recovery_code},
                security_email=security_email,
                new_password=new_password,
                proxy=proxy,
                primary_alias=primary_alias,
                otp_provider=provider,
                on_progress=_progress,
                on_credentials=_on_credentials,
            )
        except Exception as exc:
            state["error"] = f"{exc.__class__.__name__}: {exc}"
        finally:
            if state.get("step"):
                steps = state.setdefault("steps", [])
                if state.get("cancelled"):
                    final = "Cancelled"
                elif state.get("error"):
                    final = "Failed"
                else:
                    res = state.get("result")
                    if isinstance(res, dict) and res.get("failed"):
                        final = "Failed"
                    else:
                        mc_name = None
                        if isinstance(res, dict):
                            mc = res.get("minecraft")
                            mc_name = mc.get("name") if isinstance(mc, dict) else None
                        final = f"Finished — {mc_name}" if mc_name else "Finished"
                if not steps or steps[-1] != final:
                    steps.append(final)
            state["task"] = None
            _persist_flow(flow_id, state)

    state["task"] = asyncio.create_task(_runner())
    _FLOWS[flow_id] = state
    _persist_flow(flow_id, state)
    return {"status": "pending", "flow_id": flow_id}


@router.get("/api/secure/recovery-flow/{flow_id}")
async def get_recovery_flow(flow_id: str, user: str = Depends(require_auth)):
    state = _FLOWS.get(flow_id)
    if state:
        response = _flow_response(flow_id, state)
        try:
            with DBConnection() as db:
                db.save_secure_flow(
                    flow_id,
                    {"created": state.get("created", time.time()), "response": response},
                    state.get("created", time.time()),
                    time.time(),
                )
        except Exception:
            log.warning("failed to persist polled flow %s", flow_id, exc_info=True)
        return response

    with DBConnection() as db:
        saved = db.get_secure_flow(flow_id)
    if saved and isinstance(saved.get("response"), dict):
        response = dict(saved["response"])
        if response.get("status") in ("pending", "otp_required"):
            response.update({
                "status": "done",
                "ok": False,
                "detail": (
                    "Securing flow was interrupted (server restarted). "
                    "Start again."
                ),
            })
        return response
    raise HTTPException(
        404,
        "Securing flow not found or expired. Start the flow again.",
    )


@router.post("/api/secure/recovery-flow/{flow_id}/cancel")
async def cancel_recovery_flow(flow_id: str, user: str = Depends(require_auth)):
    state = _FLOWS.get(flow_id)
    if not state:
        with DBConnection() as db:
            saved = db.get_secure_flow(flow_id)
        if saved:
            response = saved.get("response") if isinstance(saved.get("response"), dict) else {}
            if response.get("cancelled"):
                return response
            raise HTTPException(409, "Flow already finished or expired.")
        raise HTTPException(404, "Securing flow not found or expired.")
    task = state.get("task")
    if task is None or task.done() or state.get("cancelled"):
        return _flow_response(flow_id, state)
    state["cancelled"] = True
    state["step"] = "Cancelled"
    steps = state.setdefault("steps", [])
    if not steps or steps[-1] != "Cancelled":
        steps.append("Cancelled")
    fut = state.get("otp_future")
    if fut is not None and not fut.done():
        fut.cancel()
    state["otp_future"] = None
    task.cancel()
    _persist_flow(flow_id, state)
    return _flow_response(flow_id, state)


@router.post("/api/secure/recovery-flow/{flow_id}/otp")
async def submit_recovery_flow_otp(
    flow_id: str,
    body: OtpSubmitRequest,
    user: str = Depends(require_auth),
):
    state = _FLOWS.get(flow_id)
    if not state:
        with DBConnection() as db:
            saved = db.get_secure_flow(flow_id)
        if saved:
            response = saved.get("response") if isinstance(saved.get("response"), dict) else {}
            detail = response.get("detail") if response.get("status") == "done" else None
            if response.get("status") in ("pending", "otp_required"):
                detail = "Securing flow was interrupted (server restarted). Start again."
            raise HTTPException(409, detail or "Securing flow expired — start the flow again.")
        raise HTTPException(404, "Securing flow not found or expired. Start the flow again.")

    code = (body.code or "").strip()
    if not code:
        raise HTTPException(400, "OTP code is required.")

    fut = state.get("otp_future")
    if fut is None or fut.done():
        raise HTTPException(409, "No OTP prompt is currently waiting.")
    fut.set_result(code)
    return {"ok": True}


@router.post("/api/secure/recovery")
async def secure_recovery(body: RecoveryRequest, user: str = Depends(require_auth)):
    try:
        primary_alias = _normalize_primary_alias(body.primary_alias)
        result = await recovery_secure(
            body.email,
            "rcode",
            {"recovery_code": body.recovery_code},
            security_email=(body.security_email or "").strip() or None,
            new_password=(body.new_password or "").strip() or None,
            proxy=(body.proxy or "").strip() or None,
            primary_alias=primary_alias,
        )
        if result is None:
            raise HTTPException(400, detail="Invalid Recovery Code")

        if isinstance(result, dict) and result.get("failed"):
            raise HTTPException(400, detail=result.get("reason") or result.get("error") or "Failed to secure account.")

        mc = result["minecraft"]
        return {
            "status": "secured",
            "mc_name": mc["name"]
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(400, detail="Invalid Recovery Code")


@router.post("/api/secure/password")
async def secure_password(body: PasswordRequest, user: str = Depends(require_auth)):
    result = await recovery_secure(
        email = body.email,
        method = "authpwd",
        data = {
            "password": body.password,
            "auth_secret": body.totp_secret
        }
    )

    if not result or (isinstance(result, dict) and result.get("failed")):
        detail = result.get("reason") if isinstance(result, dict) else None
        raise HTTPException(400, detail or "Failed to secure account.")

    mc = result["minecraft"]
    return {
        "status": "secured",
        "mc_name": mc["name"]
    }


@router.post("/api/secure/recovery-bulk")
async def secure_recovery_bulk(body: BulkRequest, user: str = Depends(require_auth)):
    secured, failed = 0, 0

    for entry in body.entries:
        parts = entry.split(":")
        if len(parts) != 2:
            failed += 1
            continue

        result = await recovery_secure(parts[0].strip(), "rcode", {"recovery_code": parts[1].strip()})
        if result and not (isinstance(result, dict) and result.get("failed")):
            secured += 1
        else:
            failed += 1

    return {
        "secured": secured,
        "failed": failed
    }


@router.post("/api/secure/password-bulk")
async def secure_password_bulk(body: BulkRequest, user: str = Depends(require_auth)):
    secured, failed = 0, 0

    for entry in body.entries:
        parts = entry.split(":")

        if len(parts) != 3:
            failed += 1
            continue

        result = await recovery_secure(
            email = parts[0].strip(),
            method = "authpwd",
            data = {
                "password": parts[1].strip(),
                "auth_secret": parts[2].strip()
            }
        )

        if result and not (isinstance(result, dict) and result.get("failed")):
            secured += 1
        else:
            failed += 1

    return {
        "secured": secured,
        "failed": failed
    }
