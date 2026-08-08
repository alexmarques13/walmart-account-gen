"""captcha.fun recaptcha-v3 enterprise solver — standalone alternative to
solve_captcha.py (capsolver) and captchaly.py.

Drop-in: same `solve_recap_enterprise` signature.
    from utils.captcha_fun import solve_recap_enterprise

Docs:
    https://docs.captcha.fun/docs/api/create-request
    https://docs.captcha.fun/docs/api/get-response
"""
import asyncio
import time

from utils.custom_log_format import logger
from utils.tools import rnet_client, send_request, CAPTCHA_FUN_API_KEY

LOG = logger(name='CAPFUN')

_BASE = "https://api.captcha.fun"
_POLL_INTERVAL_S = 1.0
_POLL_TIMEOUT_S = 120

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
    """Solve reCAPTCHA v3 Enterprise via captcha.fun. Returns the token string."""
    client = _get_client()
    headers = {
        "API_KEY": CAPTCHA_FUN_API_KEY,
        "content-type": "application/json",
    }
    started = time.monotonic()

    create = await send_request(
        client,
        method="POST",
        url=f"{_BASE}/v1/request",
        headers=headers,
        json_body={
            "kind": "recap_v3_enterprise",
            "url": url,
            "siteKey": website_key,
            "action": page_action,
        },
        return_json=True,
        good_statuses=[200],
        timeout=30,
        tries=2,
        log=LOG,
    )
    if not create:
        raise Exception("captcha.fun create request returned no response")

    request_id = create.get("id")
    if not request_id:
        raise Exception(f"captcha.fun create missing id: {create}")
    LOG.info("captcha.fun task created: %s", request_id)

    poll_headers = {"API_KEY": CAPTCHA_FUN_API_KEY, "accept": "application/json"}
    deadline = time.monotonic() + _POLL_TIMEOUT_S
    while time.monotonic() < deadline:
        await asyncio.sleep(_POLL_INTERVAL_S)
        result = await send_request(
            client,
            method="GET",
            url=f"{_BASE}/v2/response/{request_id}",
            headers=poll_headers,
            return_json=True,
            good_statuses=[200, 202],
            timeout=30,
            tries=2,
            log=LOG,
        )
        if not result:
            continue

        if not result.get("ready"):
            continue

        if result.get("success") and result.get("status") == "SUCCESS":
            token = result.get("token")
            if not token:
                raise Exception(f"captcha.fun ready but no token: {result}")
            LOG.info("reCAPTCHA solved in %.1fs (id=%s)", time.monotonic() - started, request_id)
            return token

        raise Exception(f"captcha.fun task failed: {result}")

    raise Exception(f"captcha.fun task {request_id} timed out after {_POLL_TIMEOUT_S}s")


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
