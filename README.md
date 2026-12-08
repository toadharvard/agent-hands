# agent-hands

**Zero-Disturbance macOS Agent Kit** — a minimal, bash-first set of native Go binaries and short (~20-line) agent skills inspired by *Freehand* ("give the model bash and clean UNIX primitives, not a bloated MCP zoo").

Your agents never steal your mouse, never switch your windows, never touch your personal Chrome, and never print passwords into LLM context.

## Stack

| Layer | Tool | What it solves |
|---|---|---|
| **Browser** | [`agent-browser`](https://agent-browser.dev) + `bin/agent-browser` wrapper | Isolated headless Chromium profiles & ephemeral sessions + automatic secret masking on stdout |
| **Vault & 2FA** | `cmd/bwv` (Go stdlib) | Metadata-only Bitwarden discovery (`match`/`search`/`cards`), UUID-only stdio provider (`credential.read` for `agent-browser`, `pin.resolve` for `ipk`), **free local RFC 6238 TOTP** (no Bitwarden Premium), macOS Messages SMS OTP |
| **macOS Apps** | [`axcli`](https://github.com/andelf/axcli) | Background-safe `AXUIElement` + `CGEventPostToPid` + `ScreenCaptureKit` (no focus stealing) |
| **iPhone** | [`iph`](https://github.com/HyunSeob/iphone-cli) + `cmd/ipk` (Go stdlib) | Direct iOS accessibility tree + HID over USB/Wi-Fi + unified `ipk` coordinator (non-keyboard 1px corner keep-alive + zero-leak `ipk pin --provider bwv`) |
| **Secret Masking** | `cmd/secret-mask` (Go stdlib) | Redacts common tokens/keys (`ghp_`, `sk-`, `AKIA`, JWT, PEM, Bearer, URL tokens) from browser output; pluggable via `AB_MASK_BIN` or `~/.config/agent-hands/mask-bin` |

## Prerequisites

- macOS (Apple Silicon recommended) with Go 1.24+
- [`agent-browser`](https://agent-browser.dev): `npm i -g agent-browser && agent-browser install`
- [Bitwarden CLI](https://bitwarden.com/help/cli/): `brew install bitwarden-cli && bw login`
- [`axcli`](https://github.com/andelf/axcli): `cargo install axcli`
- [`iph`](https://github.com/HyunSeob/iphone-cli): `curl -fsSL https://raw.githubusercontent.com/HyunSeob/iphone-cli/main/install.sh | sh`

## Install

```bash
git clone <repo-url> ~/agent-hands
cd ~/agent-hands
./install.sh
```

`install.sh` compiles `bwv`, `ipk`, and `secret-mask` into `~/.local/bin/`, installs the `agent-browser` secret-masking wrapper, registers the `bwv` plugin in `~/.agent-browser/config.json`, and symlinks `skills/{browser,vault,macos-app,iphone}` into `~/.agents/skills/` (plus `~/.claude/skills/` and `~/.codex/skills/` if present).

Then unlock Bitwarden once in your terminal (stores only `BW_SESSION` in macOS Keychain, never your master password):

```bash
bwv unlock
```

## Custom secret masker

To plug in an external masker binary (e.g. a corporate or custom scanner reading stdin → stdout):

```bash
echo "/path/to/your-masker" > ~/.config/agent-hands/mask-bin
```

To bypass masking for direct `0600` file capture (never print to stdout):

```bash
umask 077
AB_RAW=1 agent-browser --session s eval '...' > /tmp/token.txt
```

## License

MIT
