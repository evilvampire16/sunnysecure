from fastapi import APIRouter, Body, Depends, HTTPException
from web.config import require_auth, get_config
from web.models import ProxySettingsRequest, DomainSettingsRequest
from securing.utils.proxy import (
    PROXY_TEST_URL,
    get_proxy_health,
    save_proxy_health,
    test_proxies,
    validate_proxy_line,
)
import json
import re

router = APIRouter()

VALID_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)

@router.get("/api/config")
def handle_get_config(user: str = Depends(require_auth)):
    cfg = get_config()["main"]

    return {
        "domain": cfg["domain"]
    }


@router.put("/api/config/domain")
def save_domain_settings(body: DomainSettingsRequest, user: str = Depends(require_auth)):
    domain = (body.domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.fullmatch(domain):
        raise HTTPException(400, "Invalid domain. Use a hostname like yourdomain.com (no scheme or path).")

    config = get_config()["main"]
    config["domain"] = domain
    with open("config/config.json", "w") as f:
        json.dump(config, f, indent=2)

    return {"ok": True, "domain": domain}


@router.get("/api/settings/proxy")
def get_proxy_settings(user: str = Depends(require_auth)):
    cfg = get_config()["main"]
    proxy = cfg.get("proxy") or {}
    return {
        "enabled": bool(proxy.get("enabled", False)),
        "rotate_ssid": bool(proxy.get("rotate_ssid", True)),
        "scheme": proxy.get("scheme") or "http",
        "proxies": list(proxy.get("proxies") or []),
        "assignments": dict(proxy.get("assignments") or {}),
        "labels": dict(proxy.get("labels") or {}),
        "health": get_proxy_health(),
    }


@router.put("/api/settings/proxy")
def save_proxy_settings(body: ProxySettingsRequest, user: str = Depends(require_auth)):
    scheme = (body.scheme or "http").strip().lower()
    if scheme not in VALID_PROXY_SCHEMES:
        raise HTTPException(400, f"Invalid scheme. Use: {', '.join(sorted(VALID_PROXY_SCHEMES))}")

    proxies = [line.strip() for line in body.proxies if line.strip()]
    for line in proxies:
        if not validate_proxy_line(line):
            raise HTTPException(400, f"Invalid proxy line (need host:port:user:pass): {line[:60]}")

    assignments: dict[str, str] = {}
    for email, line in body.assignments.items():
        key = (email or "").strip().lower()
        value = (line or "").strip()
        if not key and not value:
            continue
        if not key or "@" not in key:
            raise HTTPException(400, f"Invalid email in proxy assignment: {email!r}")
        if not validate_proxy_line(value):
            raise HTTPException(400, f"Invalid proxy for {key} (need host:port:user:pass)")
        assignments[key] = value

    labels: dict[str, str] = {}
    for line in proxies:
        label = (body.labels.get(line) or "").strip()
        if label:
            labels[line] = label[:60]

    config = get_config()["main"]
    proxy = config.setdefault("proxy", {})
    proxy["enabled"] = bool(body.enabled)
    proxy["rotate_ssid"] = bool(body.rotate_ssid)
    proxy["scheme"] = scheme
    proxy["proxies"] = proxies
    proxy["assignments"] = assignments
    proxy["labels"] = labels

    with open("config/config.json", "w") as f:
        json.dump(config, f, indent=2)

    return {
        "ok": True,
        "enabled": proxy["enabled"],
        "rotate_ssid": proxy["rotate_ssid"],
        "scheme": proxy["scheme"],
        "proxies": proxy["proxies"],
        "assignments": proxy["assignments"],
        "labels": proxy["labels"],
    }


@router.post("/api/settings/proxy/test")
async def test_proxy_settings(
    payload: dict | None = Body(default=None),
    user: str = Depends(require_auth),
):
    cfg = get_config()["main"]
    proxy = cfg.get("proxy") or {}
    raw = payload.get("proxies") if isinstance(payload, dict) else None
    if raw is None:
        raw = proxy.get("proxies") or []
    if not isinstance(raw, list):
        raise HTTPException(400, "proxies must be a list of proxy lines")

    proxies: list[str] = []
    for item in raw:
        line = str(item or "").strip()
        if not line:
            continue
        if not validate_proxy_line(line):
            raise HTTPException(
                400, f"Invalid proxy line (need host:port:user:pass): {line[:60]}"
            )
        if line not in proxies:
            proxies.append(line)

    timeout = 12.0
    if isinstance(payload, dict) and payload.get("timeout") is not None:
        try:
            timeout = max(3.0, min(30.0, float(payload["timeout"])))
        except (TypeError, ValueError):
            raise HTTPException(400, "timeout must be a number of seconds")

    results = await test_proxies(proxies, timeout=timeout)
    health = save_proxy_health(results) if results else get_proxy_health()
    ok_count = sum(1 for r in results if r.get("ok"))
    return {
        "ok": bool(results) and ok_count == len(results),
        "target": PROXY_TEST_URL,
        "tested_at": health.get("tested_at"),
        "results": results,
    }
