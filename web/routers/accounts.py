from minecraft.get_hypixel import get_hypixel_stats
from minecraft.get_donut import get_donut_stats

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from database.database import DBConnection
from web.config import require_auth
from datetime import datetime
import asyncio
import httpx
import json
import time
import logging

router = APIRouter()
log = logging.getLogger(__name__)

_CATALOG_CACHE: dict[str, dict] = {}


class BulkDeleteRequest(BaseModel):
    account_ids: list[str] = Field(default_factory=list)


class ValidateRequest(BaseModel):
    account_ids: list[str] = Field(default_factory=list)


class CatalogRequest(BaseModel):
    product_ids: list[str] = Field(default_factory=list)


class MinecraftProfilesRequest(BaseModel):
    account_ids: list[str] = Field(default_factory=list)


class AccountMetaRequest(BaseModel):
    account_label: str | None = None
    seller_username: str | None = None


_MC_PROFILE_CACHE: dict[str, tuple[float, dict]] = {}
_MC_RENDER_CACHE: dict[str, tuple[float, bytes]] = {}
_RENDER_UA = "SunnySecure/1.0 (+https://jsec.ppagtool.sbs)"


@router.post("/api/accounts/minecraft-profiles")
async def accounts_minecraft_profiles(body: MinecraftProfilesRequest, user: str = Depends(require_auth)):
    ids = []
    for aid in body.account_ids:
        s = str(aid or "").strip()
        if s and s not in ids:
            ids.append(s)
    ids = ids[:100]
    if not ids:
        return {"profiles": {}}

    sem = asyncio.Semaphore(8)
    now = time.time()

    async def one(aid: str):
        cached = _MC_PROFILE_CACHE.get(aid)
        if cached and now - cached[0] < 300:
            return aid, cached[1]
        try:
            async with sem:
                prof = await account_minecraft_profile(aid, user)
            if isinstance(prof, dict):
                _MC_PROFILE_CACHE[aid] = (now, prof)
            return aid, prof
        except HTTPException:
            return aid, None
        except Exception:
            return aid, None

    pairs = await asyncio.gather(*(one(aid) for aid in ids))
    return {"profiles": {aid: prof for aid, prof in pairs if prof}}


@router.post("/api/catalog/products")
async def catalog_products(body: CatalogRequest, user: str = Depends(require_auth)):
    ids = []
    for pid in body.product_ids:
        p = str(pid or "").strip()
        if p and len(p) <= 80 and p not in ids:
            ids.append(p)
    ids = ids[:50]
    if not ids:
        return {"products": {}}

    async with httpx.AsyncClient(timeout=12.0) as client:
        async def fetch(pid: str):
            if pid in _CATALOG_CACHE:
                return pid, _CATALOG_CACHE[pid]
            try:
                resp = await client.get(
                    f"https://displaycatalog.mp.microsoft.com/v7.0/products/{pid}",
                    params={
                        "market": "US",
                        "languages": "en-US",
                        "fieldsTemplate": "Details",
                    },
                )
                if resp.status_code != 200:
                    return pid, {}
                data = resp.json()
                product = (data or {}).get("Product") or {}
                localized = (product.get("LocalizedProperties") or [{}])[0] or {}
                title = localized.get("ProductTitle") or ""
                images = localized.get("Images") or []
                image = None
                for img in images:
                    if not isinstance(img, dict) or not img.get("Uri"):
                        continue
                    if str(img.get("ImagePurpose") or "").lower() in ("tile", "logo", "boxart"):
                        image = img.get("Uri")
                        break
                if not image and images and isinstance(images[0], dict):
                    image = images[0].get("Uri")
                if isinstance(image, str) and image.startswith("//"):
                    image = "https:" + image
                info = {
                    "title": title,
                    "image": image,
                    "product_type": product.get("ProductType") or "",
                }
                if info["title"] or info["image"]:
                    _CATALOG_CACHE[pid] = info
                    return pid, info
            except Exception as exc:
                log.debug("catalog lookup failed for %s: %s", pid, exc.__class__.__name__)
            return pid, {}

        pairs = await asyncio.gather(*(fetch(pid) for pid in ids))
    return {"products": {pid: info for pid, info in pairs if info}}


def _usable_rc(value: str | None) -> str | None:
    rc = (value or "").strip().upper().replace(" ", "")
    if not rc or rc in (
        "INVALID",
        "COULDN'T CHANGE!",
        "COULDNT CHANGE!",
        "N/A",
        "UNKNOWN",
        "FAILED TO GENERATE",
    ):
        return None
    compact = rc.replace("-", "")
    if len(compact) < 20:
        return None
    return rc


async def _validate_one_account(row: dict) -> dict:
    """RC-first validation — same workflow as autobuy pullback hold check.

    Never changes credentials. Never password-checks (locks / rate-limits).

    status: valid | partial | invalid | locked | unknown
    """
    account_id = row["account_id"]
    email = (row.get("ms_email") or "").strip()
    sec = (row.get("ms_security_email") or "").strip()
    rc = _usable_rc(row.get("ms_recovery_code"))

    from securing.auth.account_status import get_account_lock_reason
    from securing.autobuy_hold_check import check_pullback_intact

    if not email:
        return {
            "account_id": account_id,
            "status": "invalid",
            "detail": "Missing Microsoft email",
            "rc_ok": False,
            "email_ok": False,
            "locked": False,
        }

    try:
        lock_reason = await get_account_lock_reason(email)
    except Exception as exc:
        log.warning("lock check failed for %s: %s", email, exc)
        lock_reason = None

    if lock_reason:
        return {
            "account_id": account_id,
            "status": "locked",
            "detail": lock_reason,
            "rc_ok": None,
            "email_ok": None,
            "locked": True,
        }

    try:
        status, detail = await check_pullback_intact(
            email,
            recovery_code=rc,
            expected_security_email=sec,
        )
    except Exception as exc:
        log.exception("validation crashed for %s", email)
        return {
            "account_id": account_id,
            "status": "unknown",
            "detail": f"Validation error ({exc.__class__.__name__})",
            "rc_ok": None,
            "email_ok": None,
            "locked": False,
        }

    if status == "ok":
        return {
            "account_id": account_id,
            "status": "valid",
            "detail": detail or "Recovery code valid",
            "rc_ok": True,
            "email_ok": None,
            "locked": False,
        }
    if status == "partial":
        return {
            "account_id": account_id,
            "status": "partial",
            "detail": detail or "Recovery code invalid; security email still present",
            "rc_ok": False if rc else None,
            "email_ok": True,
            "locked": False,
        }
    if status == "unknown":
        return {
            "account_id": account_id,
            "status": "unknown",
            "detail": detail or "Validation inconclusive",
            "rc_ok": None,
            "email_ok": None,
            "locked": False,
        }
    return {
        "account_id": account_id,
        "status": "invalid",
        "detail": detail or "Recovery code and security email both failed",
        "rc_ok": False if rc else None,
        "email_ok": False,
        "locked": False,
    }


@router.get("/api/accounts")
def accounts(user: str = Depends(require_auth)):
    with DBConnection() as db:
        return db.get_all_secured_accounts()


@router.get("/api/accounts/autobuy")
def autobuy_accounts(user: str = Depends(require_auth)):
    """Accounts sold through the Discord autobuy panel."""
    with DBConnection() as db:
        return db.get_autobuy_secured_accounts()


@router.get("/api/accounts/{account_id}/minecraft-profile")
async def account_minecraft_profile(account_id: str, user: str = Depends(require_auth)):
    """Live Minecraft skin/cape texture info for the account viewer."""
    with DBConnection() as db:
        row = db.get_secured_account(account_id)
    if not row:
        raise HTTPException(404, detail="Account not found.")

    name = (row.get("mc_name") or "").strip()
    uuid = (row.get("mc_uuid") or "").strip()
    ssid = (row.get("mc_ssid") or "").strip()

    from securing.utils.proxy import build_proxy_url

    proxy_url = None
    try:
        proxy_url = build_proxy_url(email=row.get("ms_email"))
    except Exception as exc:
        log.warning("MC profile proxy resolve failed for %s: %s", account_id, exc.__class__.__name__)
    client_kwargs: dict = {"timeout": 15.0}
    if proxy_url:
        client_kwargs["proxy"] = proxy_url
    async with httpx.AsyncClient(**client_kwargs) as client:
        if ssid and ssid != "false":
            try:
                resp = await client.get(
                    "https://api.minecraftservices.com/minecraft/profile",
                    headers={"Authorization": f"Bearer {ssid}"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    skins = [
                        {
                            "url": str(s.get("url") or "").replace("http://", "https://"),
                            "state": s.get("state") or "",
                            "variant": str(s.get("variant") or "").upper(),
                        }
                        for s in (data.get("skins") or [])
                        if isinstance(s, dict) and s.get("url")
                    ]
                    capes = [
                        {
                            "alias": c.get("alias") or c.get("id") or "Cape",
                            "state": c.get("state") or "",
                            "url": str(c.get("url") or "").replace("http://", "https://"),
                        }
                        for c in (data.get("capes") or [])
                        if isinstance(c, dict)
                    ]
                    active_skin = next((s for s in skins if s.get("state") == "ACTIVE"), skins[0] if skins else None)
                    return {
                        "name": data.get("name") or name,
                        "uuid": data.get("id") or uuid,
                        "skin_url": active_skin["url"] if active_skin else None,
                        "model": "slim" if active_skin and active_skin.get("variant") == "SLIM" else "default",
                        "capes": capes,
                    }
            except Exception as exc:
                log.debug("live MC profile failed for %s: %s", account_id, exc.__class__.__name__)

        if name and not uuid:
            try:
                lookup = await client.get(
                    f"https://api.mojang.com/users/profiles/minecraft/{name}"
                )
                if lookup.status_code == 200:
                    uuid = str((lookup.json() or {}).get("id") or "")
            except Exception:
                pass

        if uuid:
            try:
                prof = await client.get(
                    f"https://sessionserver.mojang.com/session/minecraft/profile/{uuid}"
                )
                if prof.status_code == 200:
                    pdata = prof.json()
                    import base64
                    textures = {}
                    for prop in pdata.get("properties") or []:
                        if prop.get("name") == "textures" and prop.get("value"):
                            try:
                                textures = json.loads(base64.b64decode(prop["value"]).decode("utf-8"))
                            except Exception:
                                textures = {}
                            break
                    tex = textures.get("textures") or {}
                    skin = tex.get("SKIN") or {}
                    cape = tex.get("CAPE") or {}
                    skin_url = str(skin.get("url") or "").replace("http://", "https://") or None
                    cape_url = str(cape.get("url") or "").replace("http://", "https://") or None
                    model = "slim" if str((skin.get("metadata") or {}).get("model") or "").lower() == "slim" else "default"
                    capes = []
                    if cape_url:
                        capes.append({"alias": "Active Cape", "state": "ACTIVE", "url": cape_url})
                    stored_capes = [c.strip() for c in str(row.get("mc_capes") or "").split(",") if c.strip()]
                    if not capes and stored_capes and stored_capes != ["No capes"]:
                        capes = [{"alias": c, "state": "STORED", "url": None} for c in stored_capes]
                    return {
                        "name": pdata.get("name") or name,
                        "uuid": pdata.get("id") or uuid,
                        "skin_url": skin_url,
                        "model": model,
                        "capes": capes,
                    }
            except Exception as exc:
                log.debug("session server MC profile failed for %s: %s", account_id, exc.__class__.__name__)

    stored_capes = [c.strip() for c in str(row.get("mc_capes") or "").split(",") if c.strip()]
    capes = (
        [{"alias": c, "state": "STORED", "url": None} for c in stored_capes]
        if stored_capes and stored_capes != ["No capes"]
        else []
    )
    return {
        "name": name or None,
        "uuid": uuid or None,
        "skin_url": None,
        "model": "auto-detect",
        "capes": capes,
    }


@router.get("/api/accounts/{account_id}/minecraft-render/{view}")
async def account_minecraft_render(account_id: str, view: str, user: str = Depends(require_auth)):
    """Proxy an angled 3D bust/head render of the account's live skin."""
    if view not in ("bust", "head"):
        raise HTTPException(404, detail="Unknown render type.")

    cached_profile = _MC_PROFILE_CACHE.get(account_id)
    if cached_profile and time.time() - cached_profile[0] < 300:
        prof = cached_profile[1]
    else:
        prof = await account_minecraft_profile(account_id, user)

    uuid = str(prof.get("uuid") or "")
    skin_url = str(prof.get("skin_url") or "")
    if not uuid or not skin_url:
        raise HTTPException(404, detail="Minecraft skin unavailable.")

    key = f"{view}:{uuid}:{skin_url}"
    now = time.time()
    cached = _MC_RENDER_CACHE.get(key)
    if cached and now - cached[0] < 1800:
        return Response(
            content=cached[1],
            media_type="image/png",
            headers={"Cache-Control": "private, max-age=1800"},
        )

    png: bytes | None = None
    async with httpx.AsyncClient(
        timeout=15.0,
        headers={"User-Agent": _RENDER_UA},
        follow_redirects=True,
    ) as client:
        try:
            resp = await client.get(f"https://visage.surgeplay.com/{view}/256/{uuid}")
            if resp.status_code == 200 and resp.content[:8] == b"\x89PNG\r\n\x1a\n":
                png = resp.content
        except Exception as exc:
            log.debug("visage render failed for %s: %s", account_id, exc.__class__.__name__)
        if png is None and view == "bust":
            try:
                resp = await client.get(f"https://crafthead.net/bust/{uuid}")
                if resp.status_code == 200 and resp.content[:8] == b"\x89PNG\r\n\x1a\n":
                    png = resp.content
            except Exception as exc:
                log.debug("crafthead render failed for %s: %s", account_id, exc.__class__.__name__)

    if png is None:
        raise HTTPException(404, detail="Render unavailable.")

    if len(_MC_RENDER_CACHE) > 300:
        for old_key, _ in sorted(_MC_RENDER_CACHE.items(), key=lambda kv: kv[1][0])[:100]:
            _MC_RENDER_CACHE.pop(old_key, None)
    _MC_RENDER_CACHE[key] = (now, png)
    return Response(
        content=png,
        media_type="image/png",
        headers={"Cache-Control": "private, max-age=1800"},
    )


@router.post("/api/accounts/bulk-delete")
def bulk_delete_accounts(body: BulkDeleteRequest, user: str = Depends(require_auth)):
    ids = [aid.strip() for aid in body.account_ids if aid and aid.strip()]
    if not ids:
        raise HTTPException(400, detail="No account IDs provided.")
    with DBConnection() as db:
        deleted = db.delete_secured_accounts(ids)
        return {"ok": True, "deleted": deleted}


@router.post("/api/accounts/validate")
async def validate_accounts(body: ValidateRequest, user: str = Depends(require_auth)):
    """Check RecoveryCode (read-only), then security email if RC fails.

    Marks each account: valid | partial | invalid | locked | unknown
    """
    ids = [aid.strip() for aid in body.account_ids if aid and aid.strip()]
    if not ids:
        raise HTTPException(400, detail="No account IDs provided.")
    if len(ids) > 25:
        raise HTTPException(400, detail="Max 25 accounts per validate request.")

    results: list[dict] = []
    rows = []
    with DBConnection() as db:
        for aid in ids:
            row = db.get_secured_account(aid)
            if not row:
                results.append(
                    {
                        "account_id": aid,
                        "status": "invalid",
                        "detail": "Account not found",
                        "rc_ok": False,
                        "email_ok": False,
                        "locked": False,
                    }
                )
                continue
            rows.append(row)

    for row in rows:
        result = await _validate_one_account(row)
        if result["status"] != "unknown":
            with DBConnection() as db:
                db.set_account_validation(
                    result["account_id"],
                    result["status"],
                    result.get("detail"),
                )
        results.append(result)

    return {"ok": True, "results": results}


@router.put("/api/accounts/{account_id}/meta")
def update_account_meta(account_id: str, body: AccountMetaRequest, user: str = Depends(require_auth)):
    label = (body.account_label or "").strip() or None
    seller = (body.seller_username or "").strip() or None
    if label and len(label) > 40:
        raise HTTPException(400, detail="Label must be 40 characters or fewer.")
    if seller and len(seller) > 64:
        raise HTTPException(400, detail="Seller username must be 64 characters or fewer.")
    with DBConnection() as db:
        if not db.set_account_meta(account_id, label, seller):
            raise HTTPException(404, detail="Account not found.")
    return {"ok": True, "account_label": label, "seller_username": seller}


@router.get("/api/accounts/{account_id}")
def account_detail(account_id: str, user: str = Depends(require_auth)):
    with DBConnection() as db:
        row = db.get_secured_account(account_id)
        if not row:
            raise HTTPException(404, detail="Account not found.")

        try:
            from securing.utils.proxy import _load_proxy_cfg, get_assigned_proxy

            cfg = _load_proxy_cfg()
            labels = cfg.get("labels") if isinstance(cfg.get("labels"), dict) else {}
            current_line = get_assigned_proxy(row.get("ms_email")) or ""
            used_line = str(row.get("ms_proxy_used") or "").strip()
            row["account_proxy"] = current_line or None
            row["account_proxy_label"] = labels.get(current_line) if current_line else None
            row["secure_proxy_used"] = used_line or None
            row["secure_proxy_used_label"] = labels.get(used_line) if used_line else None
        except Exception:
            row.setdefault("account_proxy", None)
            row.setdefault("account_proxy_label", None)
            row.setdefault("secure_proxy_used", row.get("ms_proxy_used") or None)
            row.setdefault("secure_proxy_used_label", None)
        return row


@router.delete("/api/accounts/{account_id}")
def delete_account(account_id: str, user: str = Depends(require_auth)):
    with DBConnection() as db:
        if not db.delete_secured_account(account_id):
            raise HTTPException(404, detail="Account not found.")
        return {"ok": True}


@router.get("/api/accounts/{account_id}/stats")
async def account_stats(account_id: str, user: str = Depends(require_auth)):
    with DBConnection() as db:
        account = db.get_secured_account(account_id)
        if not account:
            raise HTTPException(404, detail="Account not found.")

        mc_name = account["mc_name"]
        has_minecraft = (mc_name != "No Minecraft")
        stats = db.get_stats_for_account(account_id)

        def check_stats(game_stats):
            last_updated = datetime.strptime(game_stats["last_updated"], "%Y-%m-%d %H:%M:%S")
            age_seconds = time.time() - last_updated.timestamp()
            return age_seconds < 3600

        stats_payload = {}

        for game, fetch_stats in [("hypixel", get_hypixel_stats), ("donut", get_donut_stats)]:
            if game in stats and check_stats(stats[game]):
                stats_payload[game] = stats[game]["stats"]
            elif has_minecraft:
                nstats = await fetch_stats(mc_name)
                stats_payload[game] = nstats
                db.save_stats(account_id, mc_name, game, json.dumps(nstats))

        return {
            "mc_name": mc_name,
            "stats": stats_payload
        }
