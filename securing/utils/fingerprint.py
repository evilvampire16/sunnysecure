"""Deterministic per-account browser fingerprint for account sessions."""

from __future__ import annotations

import hashlib
import secrets

_PROFILES = [
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "Windows",
        "ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.9",
        "impersonate": "chrome131",
    },
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "platform": "Windows",
        "ch_ua": '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.8",
        # Edge is Chromium-based; chrome131 matches the same TLS/HTTP2 stack.
        "impersonate": "chrome131",
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "macOS",
        "ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "lang": "en-US,en;q=0.9",
        "impersonate": "chrome131",
    },
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "platform": None,
        "ch_ua": None,
        "lang": "en-US,en;q=0.5",
        "impersonate": "firefox133",
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
        "platform": None,
        "ch_ua": None,
        "lang": "en-US,en;q=0.7",
        "impersonate": "safari17_0",
    },
]


def select_profile(email: str | None) -> dict:
    if email:
        digest = hashlib.sha256(email.strip().lower().encode("utf-8")).digest()
        return _PROFILES[digest[0] % len(_PROFILES)]
    return _PROFILES[secrets.randbelow(len(_PROFILES))]


def headers_for_profile(profile: dict) -> dict[str, str]:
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


def impersonate_for_profile(profile: dict) -> str | None:
    return profile.get("impersonate")


def fingerprint_headers(email: str | None) -> dict[str, str]:
    return headers_for_profile(select_profile(email))


def fingerprint_impersonate(email: str | None) -> str | None:
    return impersonate_for_profile(select_profile(email))
