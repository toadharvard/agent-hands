# agent-hands

Minimal, bash-first macOS kit for autonomous AI agents — zero focus stealing, zero mouse hijacking, zero passwords in LLM context.

## What's inside

| Layer | Tools | Purpose |
|---|---|---|
| **Browser** | [`agent-browser`](https://agent-browser.dev) + wrapper | Isolated headless profiles & ephemeral sessions + automatic secret masking |
| **Vault & 2FA** | `bwv` (Go) | Metadata-only Bitwarden search, plugin for `agent-browser` & `ipk`, free local TOTP, macOS SMS & Push OTP |
| **macOS Apps** | [`axcli`](https://github.com/andelf/axcli) | Background UI control via Accessibility API |
| **iPhone** | [`iph`](https://github.com/HyunSeob/iphone-cli) + `ipk` (Go) | Direct iPhone control over USB/Wi-Fi + screen keep-alive, in-app PIN & OTP |
| **Masking** | `secret-mask` (Go) | Redacts tokens/keys from browser output (swappable via `~/.config/agent-hands/mask-bin`) |

## Install

Prerequisites: Go 1.24+, [`agent-browser`](https://agent-browser.dev), `bw` (`brew install bitwarden-cli`), [`axcli`](https://github.com/andelf/axcli), [`iph`](https://github.com/HyunSeob/iphone-cli).

```bash
git clone https://github.com/toadharvard/agent-hands ~/agent-hands
cd ~/agent-hands
./install.sh
bwv unlock
```

`install.sh` builds `bwv`, `ipk`, `secret-mask` into `~/.local/bin`, installs the `agent-browser` wrapper, registers `bwv` in `~/.agent-browser/config.json`, and symlinks the 4 skills into `~/.agents/skills`, `~/.claude/skills`, and `~/.codex/skills`.

## License

MIT
