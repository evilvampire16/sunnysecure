import httpx
import logging

from securing.auth.initial_session import get_session
from securing.utils.cookies.get_livedata import livedata, livedata_with_mspok
from securing.utils.proxy import close_session

log = logging.getLogger(__name__)


async def check_authenticator(
    flowtoken: str,
    session: httpx.AsyncClient | None = None,
) -> dict:
    # Sends a request to check wether the authenticator request has been confirmed
    owns_session = session is None
    if session is None:
        session = get_session()

    try:
        # Prime the session jar with a fresh MSPOK cookie (no hardcoded cookie).
        _live, mspok = await livedata_with_mspok(session)
        if not mspok:
            log.warning("check_authenticator: proceeding without MSPOK")

        response = await session.post(
            url = f"https://login.live.com/GetSessionState.srf?mkt=EN-US&lc=1033&slk={flowtoken}&slkt=NGC",
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Language": "en-US,en;q=0.9",
                "Origin": "https://login.live.com",
                "Referer": "https://login.live.com/"
            },
            json = {
                "DeviceCode": flowtoken
            }
        )

        return response.json()
    finally:
        if owns_session:
            await close_session(session)
        

