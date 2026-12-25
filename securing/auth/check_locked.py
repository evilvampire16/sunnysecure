import httpx
import logging

log = logging.getLogger(__name__)


async def check_locked(email: str, *, proxy_line: str | None = None) -> dict | None:
    
    # Times out sometimes...
    try:
        from securing.utils.fingerprint import fingerprint_headers
        from securing.utils.proxy import build_proxy_url

        proxy_url = build_proxy_url(email=email, proxy_line=proxy_line)
        if not proxy_url:
            log.warning("check_locked: no proxy available for %s — skipping to avoid VPS IP", email)
            return None
        client_kwargs: dict = {"timeout": None, "proxy": proxy_url}

        async with httpx.AsyncClient(**client_kwargs) as session:

            lockedInfo = await session.post(
                url = "https://support.microsoft.com/nl-NL/api/contactus/v1/ExecuteAlchemySAFAction?SourceApp=soc2",
                headers = {
                    "Accept": "*/*",
                    "Accept-Encoding": "gzip, deflate",
                    **fingerprint_headers(email),
                    "Host": "support.microsoft.com",
                    "Content-Type": "application/json"
                },
                json = {
                    "Locale": "nl-NL",
                    "Parameters": {
                        "emailaddress": email
                    },  
                    "ActionId": "signinhelperemailv2",
                    "CorrelationId": "1b846a60-a752-45ee-95cb-b3ddd5b0bacd",
                    "ContextVariables": [],
                    "V2": True
                },
                timeout = 5
            )

            return lockedInfo.json()

    except Exception as exc:
        log.warning("check_locked failed for %s: %s: %s", email, exc.__class__.__name__, exc)
        return None
