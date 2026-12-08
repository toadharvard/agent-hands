#!/bin/bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$BIN_DIR" "$HOME/.agent-browser/profiles" "$HOME/.config/agent-hands"

echo "==> Building Go binaries (bwv, ipk, secret-mask) into $BIN_DIR"
rm -f "$BIN_DIR/bwv" "$BIN_DIR/ipk" "$BIN_DIR/secret-mask"
(
    cd "$REPO_DIR"
    go build -o "$BIN_DIR/bwv" ./cmd/bwv
    go build -o "$BIN_DIR/ipk" ./cmd/ipk
    go build -o "$BIN_DIR/secret-mask" ./cmd/secret-mask
)

echo "==> Installing agent-browser secret-masking wrapper"
cp "$REPO_DIR/bin/agent-browser" "$BIN_DIR/agent-browser"
chmod +x "$BIN_DIR/agent-browser"

echo "==> Registering bwv plugin in ~/.agent-browser/config.json"
AB_CFG="$HOME/.agent-browser/config.json"
if [ ! -f "$AB_CFG" ]; then
    cat > "$AB_CFG" <<EOF
{
  "plugins": [
    {
      "name": "bwv",
      "command": "$BIN_DIR/bwv",
      "args": ["plugin"],
      "capabilities": ["credential.read"]
    }
  ]
}
EOF
elif ! grep -q '"name": *"bwv"' "$AB_CFG"; then
    if command -v jq >/dev/null 2>&1; then
        tmp="$(mktemp)"
        jq --arg cmd "$BIN_DIR/bwv" '.plugins = ((.plugins // []) + [{"name":"bwv","command":$cmd,"args":["plugin"],"capabilities":["credential.read"]}])' "$AB_CFG" > "$tmp"
        mv "$tmp" "$AB_CFG"
    else
        echo "  ! jq not found; add bwv plugin manually to $AB_CFG"
    fi
fi

echo "==> Symlinking skills into ~/.agents/skills (and Claude/Codex if present)"
mkdir -p "$HOME/.agents/skills"
for s in browser vault macos-app iphone; do
    ln -sfn "$REPO_DIR/skills/$s" "$HOME/.agents/skills/$s"
    [ -d "$HOME/.claude/skills" ] && ln -sfn "$REPO_DIR/skills/$s" "$HOME/.claude/skills/$s"
    [ -d "$HOME/.codex/skills" ] && ln -sfn "$REPO_DIR/skills/$s" "$HOME/.codex/skills/$s"
done

echo "==> Checking external CLI dependencies"
for tool in agent-browser bw iph axcli; do
    if command -v "$tool" >/dev/null 2>&1; then
        printf "  [ok] %s -> %s\n" "$tool" "$(command -v "$tool")"
    else
        printf "  [missing] %s\n" "$tool"
    fi
done

echo ""
echo "Done. Next steps:"
echo "  1. Ensure $BIN_DIR is before /opt/homebrew/bin in PATH."
echo "  2. Run 'bwv unlock' in terminal to store BW_SESSION in macOS Keychain."
echo "  3. Plug iPhone via USB and run 'iph setup' (optional)."
