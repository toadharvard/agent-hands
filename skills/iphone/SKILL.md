---
name: iphone
description: Direct control of a real iPhone via iph and ipk (keep-alive + PIN entry). Use when a task needs an iPhone app or confirmation.
---

# iPhone (`iph` + `ipk`)

- Start `ipk start` before working with the phone, `ipk stop` when done.
- `iph read --human` — inspect screen (JSON without `--human`)
- `iph tap --no-wait "<label>"` — fast tap (omit `--no-wait` only when you need settle detection)
- `iph script -` — run multi-step JS (`read()`, `tap()`, `swipe()`, `scroll()`, `type()`) in one call
- `ipk pin --provider bwv --id <uuid>` — enter numeric in-app PIN from Bitwarden (find UUID via `bwv search "App PIN"` or `bwv search <app>`)
- `ipk otp [--sms] [--match <str>] [-r]` — read SMS/push OTP codes from screen (or `--sms` to open Messages)
- FaceID / Lock Screen cannot be bypassed; ask the user.
