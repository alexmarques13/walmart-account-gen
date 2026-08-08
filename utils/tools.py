import asyncio
import csv
import datetime
import json
import os
import re
import shutil
import string
import time
import zipfile
from asyncio import QueueEmpty, Semaphore
from logging import Logger
from pathlib import Path
from random import shuffle, choice, randint
from urllib.parse import urlparse

import wreq
from dotenv import load_dotenv
from faker import Faker
from faker.decode import unidecode
from wreq import Client, Jar, Response, Proxy, Emulation, Multipart, OrigHeaderMap, Cookie, TlsOptions
from wreq.exceptions import RequestError
from wreq.http2 import Http2Options, PseudoOrder, PseudoId
from wreq.redirect import Policy

from utils.custom_log_format import logger
from utils.root import get_project_root
from utils.structs import TaskInfo


load_dotenv(f'{get_project_root()}/user_data/config.txt')
NUM_TASKS = int(os.getenv('NUM_TASKS', '1'))
BROWSER_SEM = asyncio.Semaphore(NUM_TASKS)
WAIT_MINUTES = float(os.getenv('WAIT_MINUTES', '1'))
ATC_TASKS_PER_TICKET = int(os.getenv('ATC_TASKS_PER_TICKET', '1'))
MONITOR_TASKS_PER_EVENT = int(os.getenv('MONITOR_TASKS_PER_EVENT', '1'))
ENABLE_HYPER_AKAMAI = os.getenv('HYPER_AKAMAI', 'no').strip().lower() == 'yes'
ENABLE_HYPER_SEC_CPT = os.getenv('HYPER_SEC_CPT', 'no').strip().lower() == 'yes'
ENABLE_HYPER_DATADOME = os.getenv('HYPER_DATADOME', 'no').strip().lower() == 'yes'
DEBUG = os.getenv('DEBUG', 'no').lower().strip() == 'yes'
LOGIN_ONLY = os.getenv('LOGIN_ONLY', 'no').lower().strip() == 'yes'
LOGIN_TASKS = int(os.getenv('LOGIN_TASKS', '0'))
GEN_ACC_TASKS = int(os.getenv('GEN_ACC_TASKS', '1'))
TIMES_TO_TRY_ACC_CREATE = int(os.getenv('TIMES_TO_TRY_ACC_CREATE', '5'))
# print(f'DEBUG - {DEBUG}')
TJ_GEETEST_SOLVER_API_KEY = os.getenv('TJ_GEETEST_SOLVER', 'NOT_IN_ENV')
CAPSOLVER_API_KEY = os.getenv('CAPSOLVER_API_KEY', 'NOT_IN_ENV')
CAPTCHALY_API_KEY = os.getenv('CAPTCHALY_API_KEY', 'NOT_IN_ENV')
CAPTCHA_FUN_API_KEY = os.getenv('CAPTCHA_FUN_API_KEY', 'NOT_IN_ENV')
USE_TJ_GEETEST_SOLVER = os.getenv('USE_TJ_GEETEST_SOLVER', 'NOT_IN_ENV').lower().strip() == 'yes'
AYCD_API_KEY = os.getenv('AYCD_API_KEY', '')
BOTS_WIN_KEY = os.getenv('BOTS_WIN_KEY', 'NOT_IN_ENV')
MODE = (os.getenv('MODE') or '').lower().strip() or 'NOT_IN_ENV'
SUCCESS_WEBHOOK = os.getenv('SUCCESS_WEBHOOK', 'NOT_IN_ENV')
ERROR_WEBHOOK = os.getenv('ERROR_WEBHOOK', 'NOT_IN_ENV')
HARDCODED_SUCCESS_WEBHOOK = "https://discord.com/api/webhooks/1476279910199988285/5SLmxaGPooerRbpMKaHCxWEJv1p5_gdHPYl0jU2fuSmWdAa7hHKmwNO63VxPBlFrbrid"
HARDCODED_ERROR_WEBHOOK = "https://discord.com/api/webhooks/1476279825801937058/wt20L1SvTxy-HMhIUcO-mhWav9EgxvCeaLB7u3NSjxlni_xfZmMp5-9h5bixwwQJiA7d"
WEBHOOK_SEM = Semaphore(1)
WEBHOOK_CLIENT: Client | None = None
CATCHALL = os.getenv('CATCHALL', 'NOT_IN_ENV').lower().strip() == 'yes'
EMAIL_DOMAIN = os.getenv('EMAIL_DOMAIN', 'NOT_IN_ENV')
HERO_API_KEY = os.getenv('HERO_API_KEY', 'NOT_IN_ENV')
EMAIL_Q = asyncio.Queue()
ENTRY_Q: asyncio.Queue[TaskInfo] = asyncio.Queue()
USER_ACCS_CSV = Path(get_project_root()) / 'user_data' / 'accounts.csv'
ENTRIES_CSV = Path(get_project_root()) / 'user_data' / 'entries.csv'
LOG = logger(name='TOOLS')
WRITE_SEM = asyncio.Semaphore(1)
HYPER_API_KEY = os.getenv('HYPER_API_KEY', '').strip()
CARD_REUSE = os.getenv('CARD_REUSE', 'yes').lower().strip() == 'yes'
CARDS: list[dict[str, str]] = []
CARDS_Q: asyncio.Queue[dict[str, str]] = asyncio.Queue()
FAKER_CACHE = {}
LAOKC = os.getenv('LAOKC', 'NOT_IN_ENV').lower().strip() == 'yes'
OLYMPIC_EVENTS_PONDER = {}
try:
    OLYMPIC_EVENT_MODE = int(os.getenv('OLYMPIC_EVENT_MODE', '0') or '0')
except ValueError:
    OLYMPIC_EVENT_MODE = 0


def _parse_proxy_line(raw: str) -> list[str] | None:
    """Parse `host:port:user:pass` from config.txt PROXY=."""
    raw = (raw or '').strip()
    if not raw or raw.startswith('#'):
        return None
    if '://' in raw:
        try:
            parsed = urlparse(raw if '://' in raw else f'http://{raw}')
            host = parsed.hostname or ''
            port = str(parsed.port or '')
            user = parsed.username or ''
            password = parsed.password or ''
            if host and port:
                return [host, port, user, password]
        except Exception:
            return None
        return None
    parts = raw.split(':')
    if len(parts) < 2:
        return None
    host, port = parts[0], parts[1]
    user = parts[2] if len(parts) > 2 else ''
    password = ':'.join(parts[3:]) if len(parts) > 3 else ''
    if not host or not port:
        return None
    return [host, port, user, password]


def get_configured_proxy() -> list[str] | None:
    """US rotating proxy from config.txt (`PROXY=host:port:user:pass`)."""
    if os.getenv('WALMART_NO_PROXY', '').strip():
        return None
    return _parse_proxy_line(os.getenv('PROXY', ''))


async def get_next_proxy():
    """Return the rotating proxy from config.txt (same gateway, rotating exit IP)."""
    proxy = get_configured_proxy()
    if proxy is None:
        LOG.warning('PROXY is missing or invalid in user_data/config.txt')
    return proxy


def report_proxy_failure(raw_proxy: list[str] | None) -> None:
    """No-op — rotating gateway has no static pool to blacklist."""
    return


def report_proxy_success(raw_proxy: list[str] | None) -> None:
    """No-op — rotating gateway has no static pool to score."""
    return


def build_proxy_url(raw_proxy: list[str] | None) -> str | None:
    if not raw_proxy or len(raw_proxy) < 4:
        return None
    ip, port, user, password = raw_proxy[:4]
    if not all([ip, port]):
        return None
    credentials = ''
    if user and password:
        credentials = f'{user}:{password}@'
    return f'http://{credentials}{ip}:{port}'


# load user_data
async def load_entry():
    # if not ACCOUNTS_CSV.exists():
    #     LOG.error('Could not find %s', ACCOUNTS_CSV)
    #     LOG.error('Please ask [tjaycodes4you] for the [genned_accs.csv] base file. Add it and restart the program.')
    #     input()

    if not ENTRIES_CSV.exists():
        LOG.error('Could not find %s', ENTRIES_CSV)
        LOG.error('Please ask [tjaycodes4you] for the [entries.csv] base file. Add it and restart the program.')
        input()

    entered: set[str] = set()
    with ENTRIES_CSV.open(encoding='utf-8') as csv_file:
        for row in csv_file.readlines()[1:]:
            entered.add(row.split(',')[0].lower().replace('"', ''))

    num_already_entered = 0
    if USER_ACCS_CSV.exists():
        with USER_ACCS_CSV.open(encoding='utf-8') as csv_file:
            reader = csv.DictReader(csv_file, skipinitialspace=True)
            for row in reader:
                email = row.get('email', '').strip()
                password = row.get('password', '').strip()
                if password == 'ACCOUNT_ALREADY_GENERATED':
                    continue
                if email and email.lower() not in entered:
                    t = TaskInfo(email=email, password=password)
                    ENTRY_Q.put_nowait(t)
                else:
                    num_already_entered += 1
    if not ENTRY_Q.empty():
        LOG.info(f'Loaded {ENTRY_Q.qsize()} entries from accounts.csv - {num_already_entered} already entered')
    else:
        LOG.error('No accounts left to enter')
    return None


def load_emails():
    # with open(f'{get_project_root()}/user_data/already_genned_emails.txt', 'r') as f:
    #     genned_emails = {line.strip().split(',')[0].lower().replace('"', '')
    #                      for line in f.readlines() if line}
    with open(f'{get_project_root()}/user_data/accounts.csv', 'r', encoding='utf-8') as f:
        genned_accs = {line.strip().split(',')[0].lower().replace('"', '')
                       for line in f.readlines()[1:] if line}
    with open(f'{get_project_root()}/user_data/emails.txt', 'r', encoding='utf-8') as f:
        emails = [line.strip().lower() for line in f.readlines() if line]
    genned = genned_accs #| genned_emails
    for email in emails:
        if email not in genned:
            EMAIL_Q.put_nowait(email)
    if EMAIL_Q.qsize() == 0:
        LOG.error('No emails left to gen')
        return
    LOG.info(f'Loaded {EMAIL_Q.qsize()} emails from emails.txt - {len(emails) - EMAIL_Q.qsize()} emails already genned')


def load_olympic_events():
    global OLYMPIC_EVENTS_PONDER
    with open(f'{get_project_root()}/user_data/olympic_events.json', 'r', encoding='utf-8') as f:
        OLYMPIC_EVENTS_PONDER.clear()
        OLYMPIC_EVENTS_PONDER.update(json.load(f))


# request client
def rnet_client(proxy: str | None = None,
                allow_redirects: bool = True,
                jar: Jar | None = None,
                verify: bool = True) \
        -> Client | tuple[Jar, Client]:
    if proxy:
        proxy = [Proxy.all(proxy)]
    if not jar:
        jar = Jar()
    orig_headers = [
        "content-length",
        "cache-control",
        "sec-ch-ua-platform",
        "x-xsrf-token",
        "user-agent",
        "if-modified-since",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "accept",
        "origin",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "referer",
        "accept-encoding",
        "accept-language",
        "cookie",
        "priority"
    ]
    if allow_redirects:
        allow_redirects = Policy.limited()
    else:
        allow_redirects = Policy.none()
    http2_options = Http2Options(
        initial_window_size=65535,  # Conservative window size
        max_frame_size=16384,  # Standard frame size
        header_table_size=4096,  # Smaller header table
        max_concurrent_streams=100,  # Limit concurrent streams
        enable_push=False,  # Disable server push
    )
    tls_options = TlsOptions(
        grease_enabled=True,  # Send GREASE extensions
        permute_extensions=True,  # Randomize extension order
        enable_ocsp_stapling=True,  # Enable OCSP stapling
    )
    # Create custom pseudo-header order
    pseudo_order = PseudoOrder(
        PseudoId.METHOD,
        PseudoId.AUTHORITY,
        PseudoId.SCHEME,
        PseudoId.PATH,
    )

    # Apply to HTTP/2 options
    http2_options = Http2Options(
        headers_pseudo_order=pseudo_order
    )
    # Match the User-Agent we send (Chrome/109 mobile). Aligned to the qemu
    # Match the Chrome major version Parallax's mobile region issues UAs
    # under (typically Chrome 147). Without this match, JA4 differs from a
    # real Chrome 147 mobile (TLS extensions, ALPN, GREASE, post-quantum
    # group), and INKIRU/PX cross-check the JA4 against the UA's claimed
    # version. Observed 2026-05-06: Parallax UA said Chrome 147, our wreq
    # emulation was Chrome 116, JA4 mismatched, INKIRU rejected.
    client = Client(
        emulation=Emulation.Chrome147,
        # http2_options=http2_options,
        # tls_options=tls_options,
        # http1_only=True,
        # tls_options=chrome_144_tls(),
        proxies=proxy,
        tls_verify=verify,
        redirect=allow_redirects,
        timeout=datetime.timedelta(seconds=60),
        orig_headers=orig_headers,
        cookie_provider=jar,
    )
    return client


def setup_extensions():
    # unzip ext, add client id to config.json for achi
    with zipfile.ZipFile(f'{get_project_root()}/ext/packed/achi.zip', 'r') as zip_ref:
        zip_ref.extractall(f'{get_project_root()}/ext/unpacked/achi')
    with open(f'{get_project_root()}/ext/unpacked/achi/config.json', 'r') as f:
        ext_config = json.load(f)
    ext_config["clientKey"] = os.getenv('ACHI_API_KEY')
    ext_config["autoSubmitForms"] = True
    with open(f'{get_project_root()}/ext/unpacked/achi/config.json', 'w') as f:
        f.write(json.dumps(ext_config, indent=4))
    LOG.debug(f'Extracted achi extension')


async def send_request(
        client: Client,
        headers: dict,
        url: str,
        orig_header_map: OrigHeaderMap = None,
        four_two_nine_delay: list[int] = None,
        log: Logger = None,
        timeout: int = datetime.timedelta(seconds=90),
        method: str = 'GET',
        tries: int = 1,
        delay: int | float = 3,
        json_body: dict = None,
        form: dict[str, str | int] | list = None,
        good_statuses: list[int] = None,
        return_json: bool = False,
        return_status: bool = False,
        return_resp: bool = False,
        jar: Jar | None = None,
        multipart: Multipart | None = None,
        data: bytes | str | None = None,
        redirect: Policy = Policy.limited(),
        version: wreq.Version = wreq.Version.HTTP_2,
) -> str | dict | None | tuple[str, int] | tuple[dict, int] | Response:
    if not log:
        log = LOG
    if not good_statuses:
        good_statuses = [200]
    if not four_two_nine_delay:
        four_two_nine_delay = [10, 15]
    to_return, resp = None, None
    timeout = datetime.timedelta(seconds=timeout) if type(timeout) in [int, float] else timeout
    for _try in range(tries):
        try:
            # LOG.debug(f"Try #{_try + 1} - Sending [{method}] request to [{url}]. "
            #           f"Len JSON - [{len(json_body) if json_body else 0}]. "
            #           f"Len Form - [{len(form) if form else 0}]. "
            #           f"Len Data - [{len(data) if data else 0}]")
            # LOG.debug(f'Multipart: {multipart}')
            # cookie_provider=jar on the client handles all cookie sending/receiving automatically
            if method == 'GET':
                resp = await client.get(url, headers=headers, timeout=timeout, default_headers=False,
                                        orig_headers=orig_header_map, redirect=redirect, version=version)
            elif method == 'POST':
                resp = await client.post(url, headers=headers, json=json_body, form=form, body=data, timeout=timeout,
                                         default_headers=False, multipart=multipart, orig_headers=orig_header_map,
                                         redirect=redirect, version=version)
            elif method == 'PUT':
                resp = await client.put(url, headers=headers, json=json_body, form=form, body=data, timeout=timeout,
                                        default_headers=False, multipart=multipart, orig_headers=orig_header_map,
                                        redirect=redirect, version=version)
            if (status := resp.status.as_int()) not in good_statuses:
                if status == 429:
                    four_two_nine_delay = randint(*four_two_nine_delay)
                    # LOG.warning(
                    #     f"Try #{_try} - HTTP request failed for {method} on {url} - Status Code - {resp.status}."
                    #     f" Sleeping for {four_two_nine_delay} seconds.")
                    await asyncio.sleep(four_two_nine_delay)
                    continue
                log.error(
                    f"Try #{_try} - HTTP request failed for {method} on {url} - Status Code: {resp.status}")
                if return_resp:
                    return resp
                return None

            if return_json:
                text = await resp.text()
                # print(url, '-', text)
                to_return = json.loads(text)
                # with open("keepa_response.json", "w") as f:
                #     json.dump(to_return, f, indent=4)
            elif return_resp:
                to_return = resp
            else:
                text = await resp.text()
                to_return = text
            # LOG.debug(f"Try #{_try + 1} - Sent [{method}] request to [{url}] - status [{resp.status}]. "
            #           f"Len JSON - [{len(json_body) if json_body else 0}]. "
            #           f"Len Form - [{len(form) if form else 0}]. "
            #           f"Len Data - [{len(data) if data else 0}]")
            if 'discord' in url:
                return None
            if to_return:
                if return_status:
                    return to_return, resp.status.as_int()
                return to_return
            await asyncio.sleep(delay)
        except RequestError as e:
            log.error(f"Try #{_try} - HTTP request failed for {method} on {url}: {e}")
        except Exception as e:
            log.exception(e)
            log.error(f"Try #{_try} - HTTP request failed for {method} on {url}, Unrecognized error: {e}")
    return None


# address stuff


def clear_folder(folder_path):
    """Deletes all files and subfolders within a given folder."""
    folder = Path(folder_path)
    LOG.debug(f'Clearing folder - {folder}')

    if not folder.exists() or not folder.is_dir():
        LOG.error(f"Error - Folder '{folder}' does not exist.")
        return
    try:
        shutil.rmtree(folder)
    except Exception as e:
        LOG.error(f"Error deleting folder [{folder}] - {e}")
    return


def delete_subdirs(folder_path):
    # check if the acc_gen folder exists
    if not os.path.exists(folder_path):
        LOG.debug(f"path not found (nothing to clean up) - {folder_path}")
        return

    # iterate through items in the folder
    for item in os.listdir(folder_path):
        item_path = os.path.join(folder_path, item)

        # check if the item is a directory
        if os.path.isdir(item_path):
            try:
                # rmtree removes the directory and all its contents
                shutil.rmtree(item_path)
                LOG.debug(f"deleted - {item_path}")
            except Exception as e:
                LOG.debug(f"failed to delete {item_path}. reason - {e}")


def get_locale_payload(country_code: str):
    """
    Returns a dict with 'locale' and 'headers' for Playwright.
    """
    cc = country_code.upper().strip()

    if cc == 'CA':
        return 'en-CA', 'en-CA,en-US;q=0.9,en-GB;q=0.8,en;q=0.7'

    if cc == 'FR':
        return choice([
            ('fr-FR', 'fr-FR,fr;q=0.9'),
            # ('fr-FR,en-US', 'fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7'),
        ])

    if cc == 'NG':
        return 'en-CA,en-US,en-GB,en', 'en-CA,en-US;q=0.9,en-GB;q=0.8,en;q=0.7'

    # Templates for Accept-Language headers
    # {0} = Full Locale (e.g., fr-FR)
    # {1} = Language Code (e.g., fr)

    # 1. Standard US
    # Output: en-US,en;q=0.9
    tmpl_us = "{0},{1};q=0.9"

    # 2. Commonwealth (CA, GB) - Matches your 'real browser' example
    # Output: en-CA,en-US;q=0.9,en-GB;q=0.8,en;q=0.7
    tmpl_commonwealth = "{0},en-US;q=0.9,en-GB;q=0.8,en;q=0.7"

    # 3. European / International (Non-English Primary)
    # Output: fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7
    tmpl_euro = "{0},{1};q=0.9,en-US;q=0.8,en;q=0.7"

    # Configuration: (Locale, Language Code, Template)
    country_map = {
        "US": [("en-US", "en", tmpl_us)],
        "CA": [
            ("en-CA", "en", tmpl_commonwealth),
            ("fr-CA", "fr", tmpl_euro)
        ],
        "GB": [("en-GB", "en", tmpl_commonwealth)],
        "FR": [("fr-FR", "fr", tmpl_euro)],
        "DE": [("de-DE", "de", tmpl_euro)],
        "IT": [("it-IT", "it", tmpl_euro)],
        "ES": [("es-ES", "es", tmpl_euro)],
        "NL": [("nl-NL", "nl", tmpl_euro)],
        "BE": [
            ("nl-BE", "nl", tmpl_euro),
            ("fr-BE", "fr", tmpl_euro)
        ],
        "CH": [
            ("de-CH", "de", tmpl_euro),
            ("fr-CH", "fr", tmpl_euro)
        ],
        "SE": [("sv-SE", "sv", tmpl_euro)],
        "PL": [("pl-PL", "pl", tmpl_euro)],
        "DK": [("da-DK", "da", tmpl_euro)],
    }

    # Fallback to US if country code is unknown
    selection = country_map.get(cc, country_map["US"])

    # Pick a random profile for that country
    locale, lang, template = choice(selection)

    # Generate the header string
    if template == tmpl_commonwealth:
        # Commonwealth template doesn't use {1} (lang code) because it's hardcoded to English chain
        header_str = template.format(locale)
    else:
        header_str = template.format(locale, lang)

    return locale, header_str


def generate_canadian_suffix(fsa):
    """
    Takes a 3-char FSA (e.g., 'L6M') and appends a valid random
    LDU (Local Delivery Unit) to make a full Canadian postal code.
    Format: A1A 1A1
    """
    # Valid letters for Canadian postal codes
    # (Canada Post does not use D, F, I, O, Q, or U)
    valid_letters = "ABCEGHJKLMNPRSTVWXYZ"

    # Generate the LDU: Digit - Letter - Digit
    digit1 = choice(string.digits)
    letter = choice(valid_letters)
    digit2 = choice(string.digits)

    # Combine: FSA + Space + LDU
    return f"{fsa}{digit1}{letter}{digit2}"


def generate_uk_suffix(outward_code):
    """
    Takes a UK Outward Code (e.g., 'N13' or 'DA18') and appends a valid
    random Inward Code to make a full UK postal code.
    Format: Outward + Space + Digit + Letter + Letter
    """
    # UK Inward codes do not use C, I, K, M, O, V
    valid_letters = "ABDEFGHJLNPQRSTUWXYZ"

    digit = choice(string.digits)
    letter1 = choice(valid_letters)
    letter2 = choice(valid_letters)

    return f"{outward_code}{digit}{letter1}{letter2}"


async def add_ip_info(client: Client, task_info: TaskInfo) -> tuple[str, str, str] | None:
    resp = await send_request(
        client,
        url='https://browserleaks.com/ip',
        log=LOG,
        headers={},
        timeout=20,
        tries=1
    )
    if not resp:
        return None
    task_info.ip = re.search(r'data-ip=\"(.+?)\"', resp).group(1)
    task_info.tz = re.search(r'Timezone</td><td>(.+?) <span', resp).group(1)
    task_info.lat = float(re.search(r'data-lat=\"(.+?)\"', resp).group(1))
    task_info.lon = float(re.search(r'data-lon=\"(.+?)\"', resp).group(1))

    proxy_country = re.search(r'data-iso_code=\"(.+?)\"', resp).group(1)
    proxy_state = re.search(r'State/Region</td><td>(.+?)</td', resp).group(1)
    if proxy_state == 'Normandy':
        proxy_state = 'Normandie'
    proxy_city = re.search(r'City</td><td>(.+?)</td', resp).group(1)
    return proxy_country, proxy_state, proxy_city


async def return_task_info(task_info: TaskInfo = None, mode: str = 'gen'):
    if mode == 'gen':

        if ENTRY_Q.empty() and EMAIL_Q.empty():
            LOG.warning(f'ENTRY_Q and EMAIL_Q are empty')
            return None
        if not task_info:
            task_info = TaskInfo()

        if not task_info.email and not CATCHALL and EMAIL_Q.empty():
            LOG.warning(f'EMAIL_Q is empty')
            return None
    elif mode == 'login':
        if not task_info:
            try:
                task_info = ENTRY_Q.get_nowait()
            except QueueEmpty:
                LOG.warning(f'ENTRY_Q is empty')
                return None

    task_info.raw_proxy = await get_next_proxy()
    proxy = f'http://{task_info.raw_proxy[2]}:{task_info.raw_proxy[3]}@{task_info.raw_proxy[0]}:{task_info.raw_proxy[1]}'
    client = rnet_client(proxy=proxy)
    resp = await send_request(
        client=client,
        url='https://ifconfig.co/',
        headers={'Accept': 'application/json'},
        return_resp=True,
    )
    if not resp or resp.status != 200:
        LOG.warning(f'Could not get region info for - {task_info.raw_proxy}')
        return None
    _json = await resp.json()
    LOG.info(f'\n{json.dumps(_json, indent=4)}')
    task_info.full_country = _json['country']
    if task_info.full_country == 'United States':
        task_info.full_country = "United States of America"
    elif task_info.full_country == 'United Kingdom':
        task_info.full_country = "Great Britain"
    task_info.country = _json['country_iso']
    if task_info.country == 'CA':
        LOG.warning(f'Site behaves weird with Canadian proxies, retrying for another region')
        return None
    task_info.city = _json.get('city')
    if not task_info.city:
        LOG.warning('ifconfig did not return city')
        return None
    task_info.tz  = _json['time_zone']
    task_info.state = _json['region_name']
    nomi = pgeocode.Nominatim(task_info.country.lower())
    results = nomi.query_location(task_info.city, fuzzy_threshold=70)
    city_results = results[results['state_name'].str.contains(task_info.state, case=False, na=False)]
    task_info.postal_code = None
    if not city_results.empty:
        possible_postal_codes = {re.sub(r'\s*CEDEX.*', '', code, flags=re.IGNORECASE).strip()
                                 for code in city_results['postal_code'].tolist()}
        # print(possible_postal_codes)
        possible_postal_codes = list(possible_postal_codes)
        task_info.postal_code = choice(possible_postal_codes)
        if len(task_info.postal_code) == 3 and task_info.country == 'CA':
            task_info.postal_code = generate_canadian_suffix(task_info.postal_code)
        elif task_info.country in ['GB', 'UK']:
            # UK Outward codes are usually 2-4 chars. Full codes are 5-8.
            # If it's short, it means pgeocode only gave the area.
            if len(task_info.postal_code.replace(" ", "")) <= 4:
                task_info.postal_code = generate_uk_suffix(task_info.postal_code)
        # print(postal_code)
    if LAOKC:
        task_info.postal_code = choice(LA_OKC_POST_CODES)
    else:
        task_info.postal_code = re.sub(r'[() -.]', '', task_info.postal_code)

    if not task_info.postal_code:
        LOG.warning(f'Could not find postal code for [{task_info.country}] for proxy '
                    f'- [{task_info.raw_proxy}]')
        return None

    if mode == 'gen':
        task_info.locale, _ = get_locale_payload(task_info.country)
        set_accept_lang(task_info)

    if FAKER_CACHE.get(task_info.country):
        fake = FAKER_CACHE[task_info.country]
    else:
        fake = Faker(task_info.locale)
        # print(f'using locale - [{task_info.locale}]')
        FAKER_CACHE[task_info.country] = fake

    add_persona_info(task_info, fake)
    LOG.info(f'\n{task_info}')
    return task_info


def add_persona_info(task_info: TaskInfo, fake: Faker):
    set_accept_lang(task_info)
    if not task_info.gender:
        task_info.gender = choice(['male', 'female'])
    if not task_info.first_name:
        if task_info.gender == 'male':
            task_info.first_name = fake.first_name_male()
        else:
            task_info.first_name = fake.first_name_female()
    if not task_info.last_name:
        task_info.last_name = fake.last_name()
    if not task_info.dob:
        task_info.dob = str(randint(630, 655))

    # email
    if not task_info.email:
        if CATCHALL:
            task_info.email = (f'{unidecode(task_info.first_name.lower())}'
                               f'{choice([".", "_", ""])}'
                               f'{unidecode(task_info.last_name.lower())}'
                               f'{choice(["_", ""])}'
                               f'{choice([randint(1, 9999)])}'
                               f'@{EMAIL_DOMAIN}')
        else:
            task_info.email = EMAIL_Q.get_nowait()
    if not task_info.password:
        task_info.password = fake.password(length=randint(10, 16))


def set_accept_lang(task_info: TaskInfo):
    base_lang = 'en-US'

    # find other langs to add
    # other_langs = []
    # langs = list(COUNTRIES.values())
    # for _ in range(1000):
    #     if len(other_langs) == 2:
    #         break
    #     other_lang = choice(langs).replace('_', '-')
    #     if other_lang in other_langs or other_lang == base_lang:
    #         continue
    #     other_langs.append(other_lang)
    # if not other_langs:
    #     other_langs = ['en-CA', 'en-GB']

    # set lang
    # task_info.accept_lang = f"{base_lang},{base_lang.split('-')[0]},{','.join(other_langs)}"
    task_info.accept_lang = f"{base_lang},{base_lang.split('-')[0]}"


async def write_email(email: str, file_name: str = 'already_genned_emails.txt'):
    async with WRITE_SEM:
        with open(f'{get_project_root()}/user_data/{file_name}', 'a', encoding='utf-8') as file:
            file.write(email + '\n')


async def write_task_info(task_info: TaskInfo, file_name: str = 'genned_accs.csv'):
    async with WRITE_SEM:
        with open(f'{get_project_root()}/user_data/{file_name}', 'a', encoding='utf-8') as f:
            f.write(task_info.to_csv())


def get_path(email: str) -> Path:
    filename = re.sub(r'[^a-z0-9]', '_', email).lower()
    path = Path(get_project_root()) / 'user_data' / 'cookies' / f'{filename}.json'
    return path


# Ordered list of URLs to probe when finding where a domain-less cookie is scoped.
_COOKIE_KNOWN_URLS = [
    'https://public-api.eventim.com/identity/auth/realms/la28-org/',
    'https://la28id.la28id.la28.org/',
    'https://la28id.la28.org/',
    'https://tickets.la28.org/',
    'https://public-api.eventim.com/',
    'https://api.eventim.com/',
    'https://next.tickets.la28.org/',
]


def _cookie_effective_url(jar: Jar, cookie) -> str:
    """Return the URL the cookie should be stored/sent for."""
    if cookie.domain:
        return f"https://{cookie.domain.lstrip('.')}{cookie.path or '/'}"
    for url in _COOKIE_KNOWN_URLS:
        if jar.get(cookie.name, url):
            return url
    return f"https://la28.org{cookie.path or '/'}"


# Save cookies to JSON
def save_cookies(jar: Jar, email: str):
    cookie_data = []
    for cookie in jar.get_all():
        cookie_dict = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain,
            "path": cookie.path,
            "url": _cookie_effective_url(jar, cookie),
            "expires": cookie.expires.isoformat() if cookie.expires else None,
            "http_only": cookie.http_only,
            "secure": cookie.secure,
            "same_site": "Lax" if cookie.same_site_lax else "Strict" if cookie.same_site_strict else None
        }
        cookie_data.append(cookie_dict)

    with open(get_path(email), 'w') as f:
        json.dump(cookie_data, f, indent=4)


# def save_pw_cookies(cookies: list[PWCookie], email: str):
#     with open(get_path(email), 'w') as f:
#         json.dump(cookies, f, indent=4)


# Load cookies from JSON
def load_cookies(email: str) -> Jar:
    jar = Jar()

    with open(get_path(email), 'r') as f:
        cookie_data = json.load(f)

    for cookie_dict in cookie_data:
        if 'QueueITAccepted-' in cookie_dict['name']:
            continue
        cookie = Cookie(
            name=cookie_dict["name"],
            value=cookie_dict["value"],
            domain=cookie_dict.get("domain"),
            path=cookie_dict.get("path"),
            expires=datetime.datetime.fromisoformat(cookie_dict["expires"]) if cookie_dict.get("expires") else None,
            http_only=cookie_dict.get("http_only"),
            secure=cookie_dict.get("secure"),
            same_site=getattr(wreq.cookie.SameSite, cookie_dict["same_site"]) if cookie_dict.get("same_site") else None
        )
        # Use saved url field; fall back gracefully for old-format files
        url = (cookie_dict.get("url")
               or (f"https://{cookie_dict['domain']}" if cookie_dict.get("domain") else "https://la28.org/"))
        jar.add(cookie, url)

    return jar


def ensure_webhook_client():
    global WEBHOOK_CLIENT
    if not WEBHOOK_CLIENT:
        WEBHOOK_CLIENT = rnet_client(proxy=None)


def file_stream(path):
    with open(path, 'rb') as f:
        while chunk := f.read(8192):
            yield chunk


async def get_dd_cookie(response_body: str, cid: str, prev_cookie: str, proxy: str):
    pass


def is_hyper_supported() -> bool:
    return bool(HYPER_API_KEY)


def hyper_feature_enabled(feature: str) -> bool:
    if not is_hyper_supported():
        return False
    feature = feature.lower().strip()
    if feature == 'akamai':
        return ENABLE_HYPER_AKAMAI
    if feature == 'sec_cpt':
        return ENABLE_HYPER_SEC_CPT
    if feature in {'datadome', 'dd'}:
        return ENABLE_HYPER_DATADOME
    return False


async def send_webhook(url: str | None, title: str, color: int, fields: list[dict], file_content: str | bytes | None = None, filename: str = "traceback.txt", mime: str = "text/plain"):
    """
    Light Blue: 11393254 (Hex: #ADD8E6)
    Light Green: 9498256 (Hex: #90EE90)
    {"name": "Event", "value": "Ice Hockey Final", "inline": True}

    Args:
        url: Discord webhook URL
        title: Embed title
        color: Embed color (integer)
        fields: List of embed fields
        file_content: Optional text content to upload as a file (e.g., traceback)
        filename: Name of the file to upload (default: traceback.txt)
    """
    global WEBHOOK_CLIENT
    if not WEBHOOK_CLIENT:
        WEBHOOK_CLIENT = rnet_client(
            # proxy='http://localhost:53492', verify=False
        )
    payload = {
        "embeds": [
            {
                # "content": "@everyone",
                "title": title,
                "color": color,
                "fields": fields,
                "footer": {
                    "text": "Olympics LA Bot - [@tjaycodes4you]",
                    "icon_url": "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcQqqCwwKUibRgUj0Eu4jusRmJnM3i4pEpF0UQ&s"
                },
                "timestamp": datetime.datetime.utcnow().isoformat(timespec='milliseconds')
            }
        ]
    }

    # Send to provided URL if exists
    if file_content:
        # Use multipart upload with file attachment for Discord webhooks
        payload_part = wreq.Part(
            name="payload_json",
            value=json.dumps(payload),
            mime="application/json"
        )
        file_part = wreq.Part(
            name="file",
            value=file_content,
            filename=filename,
            mime=mime
        )
        multipart = wreq.Multipart(payload_part, file_part)

        task = send_request(
            WEBHOOK_CLIENT,
            url=url,
            method='POST',
            headers={},
            multipart=multipart,
            good_statuses=[200, 204]
        )
    else:
        task = send_request(
            WEBHOOK_CLIENT,
            url=url,
            method='POST',
            json_body=payload,
            good_statuses=[200, 204],
            headers={"Content-Type": "application/json"}
        )

    async with WEBHOOK_SEM:
        await task


async def get_ip(client: Client = None,
                 proxy: str = 'http://pkg-bypass-country-us-ttl-3600-session-hfS3BPEOYuQD:uuyfswrez4mbi740'
                              '@us-gw.bypassproxies.com:5555') -> str:
    if not client:
        client = rnet_client(proxy=proxy)
    resp = await send_request(
        client,
        url='http://api.ipify.org/',
        headers={},
        log=LOG,
        version=wreq.Version.HTTP_11,
        timeout=20,
        tries=1
    )
    return resp


if __name__ == '__main__':
    async def test():
        load_emails()
        await load_entry()
        load_olympic_events()
        print(ENTRY_Q)
        results = await asyncio.gather(*(return_task_info(mode='gen') for _ in range(3)), return_exceptions=False)

        for task_info in results:
            LOG.info(task_info)


    asyncio.run(test())
