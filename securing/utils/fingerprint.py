"""Deterministic per-account browser fingerprint for httpx sessions."""

from __future__ import annotations

import hashlib
import secrets

_PROFILES = [
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "Windows",
        "ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.9",
    },
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "platform": "Windows",
        "ch_ua": '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.8",
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "macOS",
        "ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.9",
    },
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "platform": None,
        "ch_ua": None,
        "lang": "en-US,en;q=0.5",
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
        "platform": None,
        "ch_ua": None,
        "lang": "en-US,en;q=0.7",
    },
]


def fingerprint_headers(email: str | None) -> dict[str, str]:
    if email:
        digest = hashlib.sha256(email.strip().lower().encode("utf-8")).digest()
        profile = _PROFILES[digest[0] % len(_PROFILES)]
    else:
        profile = _PROFILES[secrets.randbelow(len(_PROFILES))]

    headers = {
        "User-Agent": profile["ua"],
        "Accept-Language": profile["lang"],
    }
    if profile.get("ch_ua"):
        headers.update(
            {
                "sec-ch-ua": profile["ch_ua"],
                "sec-ch-ua-mobile": "?0",
                "sec-ch-ua-platform": f'"{profile["platform"]}"',
            }
        )
    return headers
