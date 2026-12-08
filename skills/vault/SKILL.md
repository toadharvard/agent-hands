---
name: vault
description: Bitwarden discovery, free local TOTP, and macOS SMS OTP via bwv. Use for logins, 2FA codes, and cards.
---

# Vault (`bwv`)

JSON on stdout, errors on stderr. Discovery returns metadata only (no secrets).

- `bwv status` / `bwv unlock` / `bwv lock` / `bwv sync`
- `bwv match <url>` / `bwv search <query>` / `bwv cards [--all]` — metadata only (`id`, `name`, `username`, `uris`, `has_totp`, `last4`, `expired`)
- `bwv totp --id <uuid> [-r]` — local 6-digit TOTP (free, no Premium)
- `bwv otp [seconds] [-r]` — recent OTP codes from macOS Messages + Notification Center (incl. mirrored iPhone pushes); `bwv sms` for SMS only
- `bwv add-uri --id <uuid> <url>` — safely append site URI

Always use exact `--id <uuid>` for secrets; never print passwords/CVV; confirm with user before card payments.
