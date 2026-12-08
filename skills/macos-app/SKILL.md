---
name: macos-app
description: Background-safe control of native and Electron macOS desktop apps via axcli (AXUIElement + CGEventPostToPid + ScreenCaptureKit). Use when automating non-browser macOS apps without stealing focus or moving the user's mouse.
---

# macOS Apps (`axcli`)

Zero Disturbance: drives native AppKit and Electron windows **in the background** without stealing focus or moving the user's cursor.

- `axcli --app "<App>" snapshot` — read accessibility tree
- `axcli --app "<App>" click "<selector>"` / `fill "<selector>" "<text>"` / `press "<key>"` / `scroll`
- `axcli --app "<App>" screenshot <path>` — occlusion-proof capture via ScreenCaptureKit
- `axcli --help` for full subcommands and CSS/AX selector syntax.

Never use mouse-hijacking computer-use. If an app (e.g. Qt/Canvas) exposes no usable AX tree:
1. Bypass GUI first: check URL schemes (`plutil -p "/Applications/<App>.app/Contents/Info.plist" | grep -A5 CFBundleURLSchemes` → `open -g "<scheme>://..."`), `osascript`, underlying CLI, or web version in `agent-browser`.
2. If GUI is unavoidable and a Linux build exists, run it isolated in a local Linux container/microVM + `Xvfb`.
3. Otherwise stop and report — never steal user focus or cursor.
