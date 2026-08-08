"""Captchaly recaptcha-v3 solver — standalone alternative to solve_captcha.py
(which uses capsolver). Drop-in: same `solve_recap_enterprise` signature.

Swap by changing the import in callers:
    from utils.solve_captcha import solve_recap_enterprise   # capsolver
    from utils.captchaly      import solve_recap_enterprise  # captchaly
"""
import asyncio
import time
from urllib.parse import urlencode

from utils.custom_log_format import logger
from utils.tools import rnet_client, send_request, CAPTCHALY_API_KEY

LOG = logger(name='CAPTCHALY')

_CAPTCHALY_BASE = "https://v1.captchaly.com"

# Lazy-initialised, never proxied — captchaly is a public API.
_CLIENT = None


def _get_client():
    global _CLIENT
    if _CLIENT is None:
        _CLIENT = rnet_client(proxy=None, verify=False)
    return _CLIENT


async def solve_recap_enterprise(
        url: str = "https://www.ticketmaster.com/login",
        website_key: str = "6LcvL3UrAAAAAO_9u8Seiuf-I6F_tP_jSS-zndXV",
        page_action: str = 'login',
):
    """Solve reCAPTCHA v3 Enterprise via captchaly. Returns the token string."""
    started = time.monotonic()
    qs = urlencode({"sitekey": website_key, "action": page_action, "url": url})
    resp = await send_request(
        client=_get_client(),
        headers={"Authorization": f"Bearer {CAPTCHALY_API_KEY}"},
        url=f"{_CAPTCHALY_BASE}/recaptchav3?{qs}",
        method="GET",
        return_json=True,
        good_statuses=[200],
        timeout=120,
        tries=2,
        log=LOG,
    )

    if not resp:
        raise Exception("Captchaly returned no response")

    token = resp.get("token")
    if not token:
        raise Exception(f"Captchaly response missing token: {resp}")

    LOG.info(
        "reCAPTCHA solved in %.2fs (captchaly duration=%s, deducted=%s)",
        time.monotonic() - started,
        resp.get("duration"),
        resp.get("deducted"),
    )
    return token


if __name__ == "__main__":
    async def _test():
        # token = await solve_recap_enterprise(
        #     website_key="6LcvL3UrAAAAAO_9u8Seiuf-I6F_tP_jSS-zndXV",
        #     url="https://auth.ticketmaster.com",
        #     page_action="LoginPage",
        # )
        # print(f"{token}")

        token = await solve_recap_enterprise(
            website_key="6LdoaXQrAAAAADQviABd-eByJu6kPL8awKDyc1zb",
            url="https://auth.ticketmaster.com",
            page_action="login",
        )
        print(f"{token}")

    asyncio.run(_test())
