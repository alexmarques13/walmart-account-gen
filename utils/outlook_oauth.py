"""OAuth2 (XOAUTH2) IMAP access for the Outlook/Hotmail account pool.

Microsoft killed basic-auth IMAP for consumer (MSA) mailboxes, so the accounts
in ``user_data/outlooks.csv`` cannot be read with their plain password. Each row
instead carries an OAuth2 *refresh token* plus a client id (Thunderbird's public
MSA client, ``9e5f94bc-...``). The read path is:

    refresh_token  --(token endpoint)-->  access_token  --(IMAP XOAUTH2)-->  inbox

Access tokens live ~1h, so we cache them per-account and only hit the token
endpoint when the cached one is near expiry. Refresh tokens are rotated by the
endpoint on each use; the new one is persisted back into the CSV so the pool
stays usable long-term.

Public API:
    is_oauth_account(email)                 -> bool
    get_access_token(email, force=False)    -> str | None
    open_mailbox(email, initial_folder)     -> imap_tools.MailBox | None
    check_walmart_otp(email, max_age_min)   -> str | None   (6-digit code)
    reload_accounts()                       -> int
"""
import csv
import os
import re
import threading
import time
from datetime import datetime, timezone, timedelta

import requests
from imap_tools import MailBox, AND

from utils.custom_log_format import logger
from utils.root import get_project_root

LOG = logger(name='OUTLOOK_OAUTH')

IMAP_HOST = 'outlook.office365.com'
# The consumers/ tenant is the one that accepts these MSA (hotmail) refresh
# tokens; common/ and login.live.com either 400 or return an AAD-only token.
TOKEN_ENDPOINT = 'https://login.microsoftonline.com/consumers/oauth2/v2.0/token'
SCOPE = 'https://outlook.office.com/IMAP.AccessAsUser.All offline_access'
CSV_PATH = f'{get_project_root()}/user_data/outlooks.csv'

# CSV column headers we read from (tab-separated file).
_COL_EMAIL = 'Username'
_COL_REFRESH = 'OAuth2 Refresh Token'
_COL_CLIENT = 'OAuth2 Client ID'

_accounts: dict[str, dict] | None = None
_accounts_lock = threading.RLock()
_token_cache: dict[str, tuple[str, float]] = {}  # email -> (access_token, expires_at_epoch)
_token_lock = threading.Lock()


def _load_accounts(force: bool = False) -> dict[str, dict]:
    global _accounts
    with _accounts_lock:
        if _accounts is not None and not force:
            return _accounts
        acc: dict[str, dict] = {}
        try:
            with open(CSV_PATH, newline='', encoding='utf-8') as f:
                for row in csv.DictReader(f, delimiter='\t'):
                    email = (row.get(_COL_EMAIL) or '').strip().lower()
                    refresh = (row.get(_COL_REFRESH) or '').strip()
                    client_id = (row.get(_COL_CLIENT) or '').strip()
                    if email and refresh and client_id:
                        acc[email] = {'email': email, 'refresh': refresh, 'client_id': client_id}
        except FileNotFoundError:
            LOG.warning(f'outlooks.csv not found at {CSV_PATH}')
        _accounts = acc
        return _accounts


def reload_accounts() -> int:
    """Force-reload the CSV (e.g. after it was edited). Returns account count."""
    return len(_load_accounts(force=True))


def is_oauth_account(email: str) -> bool:
    return bool(email) and email.strip().lower() in _load_accounts()


def list_emails() -> list[str]:
    """All usable account usernames from outlooks.csv (force-reloads the file so
    UI edits / a freshly-dropped CSV take effect). Used by the runner's
    'outlooks' email-source mode to populate the signup queue."""
    return list(_load_accounts(force=True))


def _persist_rotated_refresh(email: str, new_refresh: str) -> None:
    """Write a rotated refresh token back into the CSV atomically.

    MSA rotates the refresh token on each redemption. Persisting keeps the pool
    alive across restarts. We rewrite via a temp file + os.replace so a crash
    mid-write can't truncate the credentials file.
    """
    with _accounts_lock:
        try:
            with open(CSV_PATH, newline='', encoding='utf-8') as f:
                reader = csv.DictReader(f, delimiter='\t')
                fieldnames = reader.fieldnames
                rows = list(reader)
            changed = False
            for row in rows:
                if (row.get(_COL_EMAIL) or '').strip().lower() == email:
                    if (row.get(_COL_REFRESH) or '').strip() != new_refresh:
                        row[_COL_REFRESH] = new_refresh
                        changed = True
                    break
            if not changed:
                return
            tmp = f'{CSV_PATH}.tmp'
            with open(tmp, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter='\t')
                writer.writeheader()
                writer.writerows(rows)
            os.replace(tmp, CSV_PATH)
            if _accounts is not None and email in _accounts:
                _accounts[email]['refresh'] = new_refresh
            LOG.debug(f'Persisted rotated refresh token for {email}')
        except Exception as e:
            LOG.warning(f'Could not persist rotated refresh token for {email}: {e!r}')


def get_access_token(email: str, force: bool = False) -> str | None:
    """Return a valid access token for the account, refreshing if needed."""
    email = (email or '').strip().lower()
    now = time.time()
    if not force:
        with _token_lock:
            cached = _token_cache.get(email)
            if cached and cached[1] - 60 > now:
                return cached[0]

    acct = _load_accounts().get(email)
    if not acct:
        LOG.error(f'No OAuth account in outlooks.csv for {email}')
        return None

    data = {
        'client_id': acct['client_id'],
        'grant_type': 'refresh_token',
        'refresh_token': acct['refresh'],
        'scope': SCOPE,
    }
    try:
        r = requests.post(TOKEN_ENDPOINT, data=data, timeout=30)
    except Exception as e:
        LOG.error(f'Token request error for {email}: {e!r}')
        return None
    if r.status_code != 200:
        LOG.error(f'Token refresh failed for {email}: {r.status_code} {r.text[:200]}')
        return None

    j = r.json()
    token = j.get('access_token')
    if not token:
        LOG.error(f'No access_token in token response for {email}: {j}')
        return None
    expires_in = int(j.get('expires_in', 3600))
    with _token_lock:
        _token_cache[email] = (token, now + expires_in)

    new_refresh = j.get('refresh_token')
    if new_refresh and new_refresh != acct['refresh']:
        _persist_rotated_refresh(email, new_refresh)

    return token


def open_mailbox(email: str, initial_folder: str = 'INBOX') -> MailBox | None:
    """Log into the account's mailbox via IMAP XOAUTH2. Caller must .logout()."""
    email = (email or '').strip().lower()
    for force in (False, True):  # retry once with a forced token refresh on failure
        token = get_access_token(email, force=force)
        if not token:
            return None
        try:
            return MailBox(IMAP_HOST).xoauth2(email, token, initial_folder=initial_folder)
        except Exception as e:
            LOG.warning(f'IMAP xoauth2 login failed for {email} (force={force}): {e!r}')
    return None


# Clock-skew slack between the mail server's received-time and our local clock,
# applied when honoring a received_after floor so we don't reject a genuinely
# fresh OTP whose server timestamp is a few seconds behind ours.
_RECEIVED_AFTER_SKEW_S = 90


def _extract_walmart_otp(msg, max_age_minutes: int, received_after: float | None) -> str | None:
    """Pull the 6-digit Walmart verification code out of a message, or None.

    Mirrors utils.mail.EmailHandler._check_email: Walmart puts the code in the
    subject; body is a fallback. iCloud hide-my-email relays count as Walmart.
    `received_after` (epoch seconds) rejects OTPs from a prior attempt on a
    retried account — only mail newer than the current poll's start is accepted.
    """
    frm = (msg.from_ or '').lower()
    if 'walmart' not in frm and 'icloud' not in frm:
        return None
    if 'verification code' not in (msg.subject or '').lower():
        return None
    try:
        if msg.date < datetime.now(timezone.utc) - timedelta(minutes=max_age_minutes):
            return None
        if received_after is not None and msg.date.timestamp() < received_after - _RECEIVED_AFTER_SKEW_S:
            return None
    except (TypeError, AttributeError, OSError):
        pass  # naive/odd datetime — skip the freshness gate rather than crash
    m = re.search(r'(\d{6})', msg.subject or '')
    if m:
        return m.group(1)
    m = re.search(r'\b(\d{6})\b', msg.text or '')
    return m.group(1) if m else None


def check_walmart_otp(email: str, max_age_minutes: int = 15,
                      received_after: float | None = None) -> str | None:
    """Open the account's own mailbox and return a fresh Walmart OTP, or None.

    received_after: epoch seconds; only OTP emails newer than this (minus a small
    clock-skew slack) are accepted. Pass the poll's start time to avoid grabbing
    a stale code left in the inbox by a previous attempt on the same account.
    """
    mb = open_mailbox(email)
    if mb is None:
        return None
    try:
        for folder in ('INBOX', 'Junk'):
            try:
                if folder != 'INBOX':
                    mb.folder.set(folder)
            except Exception:
                continue
            criteria = AND(date_gte=datetime.today().date() - timedelta(days=1))
            try:
                for msg in mb.fetch(criteria, reverse=True, limit=25, mark_seen=False):
                    code = _extract_walmart_otp(msg, max_age_minutes, received_after)
                    if code:
                        return code
            except Exception as e:
                LOG.warning(f'fetch failed for {email} folder={folder}: {e!r}')
    finally:
        try:
            mb.logout()
        except Exception:
            pass
    return None


if __name__ == '__main__':
    import sys

    n = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    emails = list(_load_accounts())
    LOG.info(f'Loaded {len(emails)} OAuth accounts; health-checking first {n}')
    ok = 0
    for em in emails[:n]:
        tok = get_access_token(em)
        if not tok:
            print(f'  FAIL(token) {em}')
            continue
        mb = open_mailbox(em)
        if mb is None:
            print(f'  FAIL(imap)  {em}')
            continue
        try:
            status = mb.folder.status('INBOX')
            print(f'  OK          {em}  (INBOX msgs={status.get("MESSAGES")})')
            ok += 1
        finally:
            mb.logout()
    print(f'{ok}/{min(n, len(emails))} accounts healthy')
