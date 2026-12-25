import time
import hmac
import hashlib
import base64
import struct
import asyncio


# Microsoft rejects a TOTP code that was already submitted in the same 30s
# window (replay protection). Track the last code we sent per secret so the
# follow-up MFA step-up (AddAssocId / names manage) waits for a fresh window.
_last_used: dict[str, tuple[str, int]] = {}


def _norm_secret(secret: str) -> str:
    return (secret or "").upper().replace(" ", "").replace("\n", "").replace("\r", "")


async def totp(secret: str) -> str | None:

    try:
        secret = _norm_secret(secret)

        padding = (8 - len(secret) % 8) % 8
        secret_padded = secret + "=" * padding
        
        k = base64.b32decode(secret_padded)
        c = int(time.time()) // 30
        h = hmac.new(k, struct.pack(">Q", c), hashlib.sha1).digest()
        
        o = h[-1] & 15
        code = struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff
        return f"{code % 1000000:06d}"
    except Exception:
        return None


def mark_totp_used(secret: str, code: str | None = None) -> None:
    key = _norm_secret(secret)
    if not key:
        return
    win = int(time.time()) // 30
    _last_used[key] = (code or "", win)


async def fresh_totp(secret: str) -> str | None:
    code = await totp(secret)
    if not code:
        return None
    key = _norm_secret(secret)
    win = int(time.time()) // 30
    last = _last_used.get(key)
    if last and last[0] == code and last[1] == win:
        wait = 30 - (time.time() % 30) + 1.0
        await asyncio.sleep(wait)
        code = await totp(secret)
        if not code:
            return None
        win = int(time.time()) // 30
    _last_used[key] = (code, win)
    return code
