---
name: browser
description: Autonomous background browser via agent-browser (isolated profiles, ephemeral sessions, Bitwarden login, auto secret masking). Use for any web UI task without touching the user's Chrome.
---

# Browser (`agent-browser` + `bwv`)

Never touch the user's personal Chrome. Output is automatically masked for secrets.

- **Persistent profile** (auto-created): `agent-browser --profile ~/.agent-browser/profiles/<name> --session <name> open <url>` (add `--headed` for one-time manual 2FA/captcha)
- **Ephemeral session**: `agent-browser --session tmp-<id> open <url>` → `close`
- **Login via Bitwarden**: `bwv match <url>` → `agent-browser ... auth login <label> --credential-provider bwv --item <uuid> --no-navigate`
- **2FA**: `bwv totp --id <uuid> -r` or `bwv sms -r`
- **Save token to disk (never stdout)**: `umask 077; AB_RAW=1 agent-browser --session ... eval '...' > /tmp/token.txt`

Full CLI reference: `agent-browser skills get core --ref commands`.
