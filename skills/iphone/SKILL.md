---
name: iphone
description: Fast direct control of a real iPhone over USB or Wi-Fi via iph (HyunSeob/iphone-cli) using native iOS accessibility tree and HID. Use when a task requires an iPhone app or push confirmation.
---

# iPhone (`iph` + `ipk`)

Direct iOS accessibility tree + HID over USB/Wi-Fi (no iPhone Mirroring, no OCR, no Xcode).

- **Always start keep-alive first:** `ipk start` before interacting with the phone (1px corner swipe every 25s — won't hide on-screen keyboard or trigger status-bar scroll), and `ipk stop` when done.
- `iph setup` — one-time USB pairing (tap Trust on iPhone)
- `iph connect --ip <IP>` — bind Wi-Fi IP when mDNS is blocked across VLANs
- `iph read --human` — inspect current screen elements (compact JSON without `--human`)
- `iph tap "<label>"` — tap element by label/role/id (returns updated screen)
- **Batch/Script (preferred for multi-step flows — 1 call instead of tap/read loops):**
  `iph script -` (JS from stdin with `read()`, `tap()`, `swipe()`, `scroll()`, `type()`) or `iph batch -` (JSON steps)
- **In-app numeric PINs (via `ipk` + `bwv` provider, zero secrets in chat/argv, serialized against keep-alive):**
  `bwv search <app>` (or `bwv search "App PIN"` for length-based PINs like `App PIN (4-digit)`) → `ipk pin --provider bwv --id <uuid> [--field pin]`
- `iph --help` — full subcommands (`type`, `swipe`, `run`, `scripts`, etc.)

Biometric prompts (FaceID/PIN/Passkey) cannot be bypassed; pause and ask the user.
