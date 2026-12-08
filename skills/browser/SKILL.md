---
name: browser
description: Autonomous background browser automation via agent-browser (isolated profiles, ephemeral sessions, Bitwarden plugin login, automatic secret masking). Use for any web UI task, form filling, scraping, or authenticated browsing without touching the user's personal Chrome.
---

# Browser (`agent-browser` + `bwv`)

Zero Disturbance: never attach to or restart the user's personal Chrome; run isolated headless Chromium instances.
Output of `open`/`snapshot`/`read`/`get`/`eval`/`console`/`network` is automatically masked for secrets (`AB_RAW=1` bypasses for `0600` file capture).

## Profiles & sessions
- **Persistent profile** (auto-created on first use, keeps cookies/2FA):
  `agent-browser --profile ~/.agent-browser/profiles/<name> --session <name> open <url>`
- **First-time manual 2FA/captcha in a profile**: add `--headed`, wait for login, then reuse headless.
- **Ephemeral session** (clean, discarded on `close`):
  `agent-browser --session tmp-<id> open <url>` → `agent-browser --session tmp-<id> close`
- **Parallel clones of a logged-in profile**: `state save /tmp/s.json` (`umask 077`) → `--session job-N --state /tmp/s.json` → `close` + `rm`.

## Auth & secret capture (never put secrets in `argv` or chat)
1. Discover exact UUID (metadata only): `bwv match <url>` (fallback: `bwv search <q>`). If >1 match, ask user.
2. Login via `bwv` plugin:
   `agent-browser --profile ... --session ... auth login <label> --credential-provider bwv --item <uuid> --no-navigate`
3. 2FA: `bwv totp --id <uuid> -r` (free local RFC 6238 TOTP) or `bwv sms -r` (macOS Messages DB).
4. Extracting a token directly to disk (never stdout):
   `umask 077; AB_RAW=1 agent-browser --session ... eval '...' > /tmp/token.txt` (print only `wc -c`).

Full CLI reference: `agent-browser skills get core --ref commands`.
