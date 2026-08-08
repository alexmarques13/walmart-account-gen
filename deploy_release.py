"""Push the freshly-built WalmartAccountGen.exe to updates.godlycode.store.

Usage:
    .venv\\Scripts\\python.exe deploy_release.py 0.1.21
    .venv\\Scripts\\python.exe deploy_release.py 0.1.21 --notes "Fix OTP edge case"

What it does:
    1. Verifies dist/WalmartAccountGen.exe exists (build it first via build.py).
    2. SFTPs the exe to /var/www/updates.godlycode.store/walmart/.
    3. Writes a new version.json on the server with the supplied version.
    4. Curls back the version.json to verify it's live.

Credentials come from .env: UPDATES_SSH_{HOST,USER,PASSWORD}.

Called automatically by release.py; can also be run standalone if you just
want to re-push a build without bumping the version (pass the same version).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx
import paramiko
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
DIST_EXE = ROOT / 'dist' / 'WalmartAccountGen.exe'
PROJECT_SLUG = 'walmart'
REMOTE_DIR = f'/var/www/updates.godlycode.store/{PROJECT_SLUG}'
ASSET_FILENAME = 'WalmartAccountGen.exe'
PUBLIC_BASE = f'https://updates.godlycode.store/{PROJECT_SLUG}'


def _client() -> paramiko.SSHClient:
    load_dotenv(ROOT / '.env')
    host = os.getenv('UPDATES_SSH_HOST', '').strip()
    user = os.getenv('UPDATES_SSH_USER', '').strip()
    password = os.getenv('UPDATES_SSH_PASSWORD', '').strip()
    if not (host and user and password):
        sys.exit('UPDATES_SSH_{HOST,USER,PASSWORD} missing from .env')
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(
        host, username=user, password=password,
        timeout=30, look_for_keys=False, allow_agent=False,
    )
    return c


def _upload_exe(client: paramiko.SSHClient) -> None:
    if not DIST_EXE.exists():
        sys.exit(f'no exe to upload at {DIST_EXE} — run build.py first')
    size_mb = DIST_EXE.stat().st_size / (1024 * 1024)
    remote = f'{REMOTE_DIR}/{ASSET_FILENAME}'
    print(f'[deploy] uploading {DIST_EXE.name} ({size_mb:.1f} MB) -> {remote}')

    # Upload to a temp filename first, then rename atomically — avoids serving
    # a half-uploaded exe if a client polls mid-upload.
    sftp = client.open_sftp()
    try:
        tmp_remote = f'{remote}.tmp'
        sftp.put(str(DIST_EXE), tmp_remote)
        # SFTP rename refuses if target exists on some servers — fall back to
        # shell mv.
        try:
            sftp.posix_rename(tmp_remote, remote)
        except (IOError, AttributeError):
            _exec(client, f'mv -f {tmp_remote} {remote}')
        _exec(client, f'chown www-data:www-data {remote}')
        _exec(client, f'chmod 644 {remote}')
    finally:
        sftp.close()


def _write_version_json(client: paramiko.SSHClient, version: str, notes: str) -> None:
    payload = {
        'project': PROJECT_SLUG,
        'version': version,
        'url': f'{PUBLIC_BASE}/{ASSET_FILENAME}',
    }
    if notes:
        payload['notes'] = notes
    body = json.dumps(payload, separators=(',', ':'))
    # Write to a temp file then mv into place so clients never see a torn read.
    remote = f'{REMOTE_DIR}/version.json'
    print(f'[deploy] writing version.json: {body}')
    # heredoc with the exact body — body is JSON and contains no single quotes.
    _exec(client, f"cat > {remote}.tmp <<'EOF'\n{body}\nEOF")
    _exec(client, f'mv -f {remote}.tmp {remote}')
    _exec(client, f'chown www-data:www-data {remote}')


def _exec(client: paramiko.SSHClient, cmd: str) -> str:
    _, stdout, stderr = client.exec_command(cmd, timeout=60)
    out = stdout.read().decode(errors='replace')
    err = stderr.read().decode(errors='replace')
    rc = stdout.channel.recv_exit_status()
    if rc != 0:
        sys.exit(f'[deploy] remote cmd failed (rc={rc}): {cmd}\nSTDERR: {err}')
    return out


def _verify_public(version: str) -> None:
    url = f'{PUBLIC_BASE}/version.json'
    print(f'[deploy] verifying {url}')
    try:
        r = httpx.get(url, headers={'Cache-Control': 'no-cache'}, timeout=15)
    except Exception as e:
        sys.exit(f'[deploy] verify failed: {e!r}')
    if r.status_code != 200:
        sys.exit(f'[deploy] verify GET returned {r.status_code}')
    data = r.json()
    if data.get('version') != version:
        sys.exit(f'[deploy] verify mismatch: served version={data.get("version")!r} expected={version!r}')
    print(f'[deploy] OK: served {data!r}')


def main() -> None:
    ap = argparse.ArgumentParser(description='deploy WalmartAccountGen.exe to update server')
    ap.add_argument('version', help='version to advertise, e.g. "0.1.21" (no leading v)')
    ap.add_argument('--notes', default='', help='optional release notes')
    args = ap.parse_args()

    if not args.version.replace('.', '').replace('-', '').replace('rc', '').isalnum():
        sys.exit(f'version {args.version!r} doesnt look like a semver string')

    client = _client()
    try:
        _upload_exe(client)
        _write_version_json(client, args.version, args.notes)
    finally:
        client.close()
    _verify_public(args.version)
    print(f'[deploy] DONE — clients on older versions will pick up {args.version} on next poll')


if __name__ == '__main__':
    main()
