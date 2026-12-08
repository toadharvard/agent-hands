---
name: macos-app
description: Background control of native and Electron macOS apps via axcli without stealing focus or moving the mouse.
---

# macOS Apps (`axcli`)

Background-only: never steal focus or move the user's mouse.

- `axcli --app "<App>" snapshot` / `click "<sel>"` / `fill "<sel>" "<text>"` / `press "<key>"` / `screenshot <path>`
- If an app (e.g. Qt/Canvas) exposes no usable AX tree:
  1. Bypass GUI: check URL schemes (`Info.plist` → `open -g "<scheme>://..."`), `osascript`, CLI, or web version.
  2. If Linux GUI build exists, run isolated in a Linux container/microVM + `Xvfb`.
  3. Otherwise stop and ask the user.
