"""Join successful_accounts.txt with outlooks.csv into one enriched CSV.

`successful_accounts.txt` lines are `email:password` — the Walmart account email
and the *generated Walmart password* (not the mailbox password). This tool
left-joins each successful account against `user_data/outlooks.csv` on the
`Username` column, so the output carries the mailbox info (OAuth refresh token,
client id, mailbox password, recovery, etc.) alongside the Walmart credential.
Successful emails that aren't in the pool keep the outlooks columns blank
(unless --matched-only is passed).

Output columns: Email, Walmart Password, <all outlooks.csv columns except Username>.

Usage:
    python -m tools.export_successful [output.csv] [--matched-only]

Default output: user_data/successful_accounts_full.csv
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

from utils.root import get_project_root

USER_DATA = Path(get_project_root()) / 'user_data'
SUCCESSFUL_FILE = USER_DATA / 'successful_accounts.txt'
OUTLOOKS_FILE = USER_DATA / 'outlooks.csv'
DEFAULT_OUTPUT = USER_DATA / 'successful_accounts_full.csv'

EMAIL_COL = 'Username'


def read_successful() -> dict[str, str]:
    """email(lower) -> Walmart password. Splits on the FIRST ':' since passwords
    contain ':'. Last occurrence wins so a re-genned account reflects the newest
    password."""
    out: dict[str, str] = {}
    if not SUCCESSFUL_FILE.exists():
        return out
    with SUCCESSFUL_FILE.open(encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or ':' not in line:
                continue
            email, pwd = line.split(':', 1)
            email = email.strip().lower()
            if email:
                out[email] = pwd
    return out


def read_outlooks() -> tuple[list[str], dict[str, dict]]:
    """(fieldnames, email(lower) -> row) from the tab-separated outlooks.csv."""
    if not OUTLOOKS_FILE.exists():
        return [], {}
    with OUTLOOKS_FILE.open(newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f, delimiter='\t')
        fields = list(reader.fieldnames or [])
        by_email: dict[str, dict] = {}
        for row in reader:
            em = (row.get(EMAIL_COL) or '').strip().lower()
            if em:
                by_email[em] = row
    return fields, by_email


def export(out_path: Path = DEFAULT_OUTPUT, matched_only: bool = False) -> dict:
    successful = read_successful()
    fields, outlooks = read_outlooks()
    # Drop the pool's Username column from the tail — Email already carries it.
    tail_cols = [c for c in fields if c != EMAIL_COL]
    header = ['Email', 'Walmart Password'] + tail_cols

    matched = 0
    written = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for email, pwd in successful.items():
            orow = outlooks.get(email)
            if orow is not None:
                matched += 1
            elif matched_only:
                continue
            tail = [(orow.get(c, '') if orow else '') for c in tail_cols]
            writer.writerow([email, pwd] + tail)
            written += 1

    return {
        'successful': len(successful),
        'in_pool': matched,
        'not_in_pool': len(successful) - matched,
        'written': written,
        'output': str(out_path),
    }


def main() -> None:
    argv = sys.argv[1:]
    matched_only = '--matched-only' in argv
    positional = [a for a in argv if not a.startswith('--')]
    out_path = Path(positional[0]) if positional else DEFAULT_OUTPUT

    stats = export(out_path, matched_only=matched_only)
    print(f"successful accounts : {stats['successful']}")
    print(f"matched in pool     : {stats['in_pool']}")
    print(f"not in pool         : {stats['not_in_pool']}"
          + ('  (excluded)' if matched_only else '  (blank outlooks cols)'))
    print(f"rows written        : {stats['written']}")
    print(f"output              : {stats['output']}")


if __name__ == '__main__':
    main()
