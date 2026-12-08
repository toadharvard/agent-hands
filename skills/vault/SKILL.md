---
name: vault
description: Bitwarden metadata discovery, free local RFC 6238 TOTP, macOS SMS OTP, and safe URI hygiene via bwv. Use for logins, 2FA codes, card lookup, or cleaning up Bitwarden entries.
---

# Vault & 2FA (`bwv`)

`bwv <cmd>` — JSON on stdout, errors on stderr. Discovery returns metadata only (no secrets).

- `bwv status` → `{"bw_status", "user", "session_in_keychain", "sms_db_readable"}`
- `bwv unlock` / `bwv lock` / `bwv sync` — manage `BW_SESSION` in macOS Keychain (user runs `unlock` in terminal)
- `bwv match <url>` / `bwv search <query>` → `[{"id", "type", "name", "username", "uris", "has_totp", ...}]`
- `bwv cards [--all]` → `[{"id", "name", "brand", "last4", "exp_month", "exp_year", "expired"}]`
- `bwv totp --id <uuid> [-r]` → `{"id", "code", "ttl"}` (local RFC 6238, no Premium needed)
- `bwv sms [seconds] [-r]` → recent OTP codes from `~/Library/Messages/chat.db`
- `bwv iph-pin --id <uuid> [--field pin]` — tap numeric in-app PIN on iPhone via `iph` without exposing digits
- `bwv add-uri --id <uuid> <url>` — safely append Host URI (saves `0600` backup, blocks shared SSO domains)

Rules: always address secrets by exact `--id <uuid>`; never print passwords/CVV; confirm with user (`brand`, `last4`, domain, amount) before any card payment.
