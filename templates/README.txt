Walmart Account Generator — Quick Start
========================================

1. Put `WalmartAccountGen.exe` in any folder you like and double-click it.
   On first launch it auto-creates a `user_data/` folder next to itself with
   the template files described below.

2. Open `user_data/config.txt` and set the US rotating proxy:
   PROXY=gw-us.proxyventure.io:7777:user:pass

3. Open `user_data/emails.txt` and add the emails for the accounts you
   want to generate, one per line.

4. Double-click `WalmartAccountGen.exe`. A black console window appears,
   then your default browser opens at http://127.0.0.1:8765.

5. In the UI, set NUM_CONCURRENT and MAX_TOTAL_ACCOUNTS, click START.
   Watch the live event log. When done, the OUTPUT FILES panel will
   show the successful accounts (one `email:password` per line).

To stop the app: close the browser tab, then close the console window.
