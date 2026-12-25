import httpx

from minecraft.retry import TransientMCError, with_retries


async def _get_capes_once(ssid: str, proxy_url: str | None = None) -> list:
    kwargs = {"timeout": 30.0}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    async with httpx.AsyncClient(**kwargs) as session:
        response = await session.get(
            url="https://api.minecraftservices.com/minecraft/profile",
            headers={"Authorization": f"Bearer {ssid}"},
        )

        if response.status_code in (408, 425, 429, 500, 502, 503, 504):
            raise TransientMCError(
                f"capes status {response.status_code}",
                status=response.status_code,
            )

        if response.status_code == 404:
            return []

        if response.status_code != 200:
            raise TransientMCError(f"capes unexpected status {response.status_code}")

        jresponse = response.json()
        capes = jresponse.get("capes")
        return capes if isinstance(capes, list) else []


async def get_capes(ssid: str, proxy_url: str | None = None) -> list:
    result = await with_retries(
        "get_capes",
        lambda: _get_capes_once(ssid, proxy_url),
        attempts=3,
        base_delay=1.5,
        retry_on_none=False,
    )
    return result if isinstance(result, list) else []
