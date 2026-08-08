# Walmart Account Generator

Creates Walmart accounts automatically using a list of emails you provide.
You run it from your computer, control it from your browser.

---

## What you need before you start

1. **Windows 10 or 11** (the app uses a Windows-only browser library).
2. **Python 3.12 or newer.** Download from <https://www.python.org/downloads/>
   if you don't already have it. During install, **check the box that says
   "Add Python to PATH"** — otherwise the commands below won't work.
3. **Git for Windows** so you can download the code. Get it from
   <https://git-scm.com/download/win> if you don't have it.

---

## One-time setup

Open a Command Prompt (press `Win+R`, type `cmd`, hit Enter).

Copy and paste these commands one at a time. Wait for each to finish before
running the next.

```cmd
cd %USERPROFILE%\Desktop
git clone https://github.com/tjaycodes4you/walmart.git
cd walmart

python -m venv .venv
.venv\Scripts\activate

pip install -r requirements.txt
python -m patchright install chromium

xcopy /E /I templates\user_data user_data
```

Quick translation of what those did:

| Command | What it does |
|---|---|
| `cd %USERPROFILE%\Desktop` | Move to your Desktop |
| `git clone ...` | Download the code into a `walmart` folder |
| `cd walmart` | Step inside that folder |
| `python -m venv .venv` | Create a private Python area so we don't mess with your other Python stuff |
| `.venv\Scripts\activate` | Switch into that private area |
| `pip install -r requirements.txt` | Install everything the app needs (takes ~2-3 minutes) |
| `python -m patchright install chromium` | Download the browser the app drives (~170 MB, one time only) |
| `xcopy /E /I templates\user_data user_data` | Copy the blank settings files where the app expects them |

You only do this **once**.

---

## Starting the app

Every time you want to use the app, open a Command Prompt and run:

```cmd
cd %USERPROFILE%\Desktop\walmart
.venv\Scripts\activate
python app.py
```

A black window stays open — leave it. Your browser will open automatically
to **http://127.0.0.1:8765**. If it doesn't, paste that address into your
browser.

To stop the app: close the black window.

---

## Filling in your settings

In the dashboard you'll see three tabs at the top labeled **INPUT FILES**.

### Tab: `config.txt`

Set the US rotating proxy here:

```
PROXY=gw-us.proxyventure.io:7777:pkg-private2:8gtzhabzgzyqsmea
```

Format: `host:port:username:password`. The gateway (`gw-us`) exits in the US
and rotates the IP on each request.

Click **SAVE** when done.

### Tab: `emails.txt`

One email per line — these are the addresses the bot will create Walmart
accounts for. Plain list, no commas, no quotes:

```
example1@outlook.com
example2@outlook.com
example3@outlook.com
```

Click **SAVE**.

---

## Starting a run

In the **RUN STATUS** panel:

- **NUM_CONCURRENT** — how many accounts to work on at the same time. Start
  with `3` until you know your machine can handle more.
- **MAX_TOTAL_ACCOUNTS** — how many to attempt this run. Set high (e.g.
  `999999`) if you want it to chew through the whole `emails.txt`.

Click **START**.

Workers will spin up. Watch:

- **ATTEMPTS** — how many sign-ups have been tried
- **OK** — how many succeeded
- **FAIL** — how many failed
- **QUEUE** — how many emails are still waiting (updates every second)

The **EVENT LOG** at the bottom shows everything in real time. Click **STOP**
to cancel any time.

---

## Where the results go

The **OUTPUT FILES** panel has five tabs:

| Tab | What's in it |
|---|---|
| `successful_accounts.txt` | Every account created — formatted `email:password` |
| `remaining_emails.txt` | Emails not yet tried from the current `emails.txt` |
| `taken_emails.txt` | Emails that already had a Walmart account — auto-skipped on future runs |
| `velocity_failed_emails.txt` | Emails blocked by Walmart's anti-spam — try again with fresh proxies |
| `walmart_pending_otp.csv` | Edge cases where the bot got the email but something went wrong before finishing |

Click **DOWNLOAD** under any tab to save it to your computer.

---

## Updating to a new version

When the maintainer ships new code:

```cmd
cd %USERPROFILE%\Desktop\walmart
git pull
.venv\Scripts\activate
pip install -r requirements.txt
```

Then start the app again as usual.

---

## Common issues

**"Browser opens but the page won't load"**
Wait 30-60 seconds — the app is still starting. The black window will say
`starting Walmart Account Gen UI` when it's ready.

**"All workers fail with EMAIL_ALREADY_SET"**
Those emails already have Walmart accounts. They're auto-added to
`taken_emails.txt` and will be skipped next run. Nothing to fix.

**"All workers fail with ERR_TUNNEL_CONNECTION_FAILED"**
Your proxy provider is down, out of bandwidth, or your sessions expired.
Log into your proxy dashboard.

**"'python' is not recognized as an internal or external command"**
Python wasn't added to PATH during install. Easiest fix: uninstall Python,
reinstall, and check the **"Add Python to PATH"** box this time.

**"'git' is not recognized..."**
Install Git for Windows: <https://git-scm.com/download/win>

**Antivirus deletes the browser folder**
The browser is `~170 MB` of compiled code that some antivirus flags. Add an
exception for the `walmart` folder you cloned.
