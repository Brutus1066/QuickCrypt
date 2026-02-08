#!/usr/bin/env bash
# QuickCrypt Install Script — Linux
# Run: bash scripts/install-linux.sh
# LAZYFROG-kindware.dev | MIT License

set -euo pipefail

APP="QuickCrypt"
CLI="qc"
GUI="qc-gui"
DEST="$HOME/.local/bin"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

echo ""
echo -e "${CYAN}╔══════════════════════════════════════╗${NC}"
echo -e "${CYAN}║   QuickCrypt Installer — Linux       ║${NC}"
echo -e "${CYAN}║   LAZYFROG-kindware.dev               ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════╝${NC}"
echo ""

# ── Check Rust ──
if ! command -v cargo &>/dev/null; then
    echo -e "${YELLOW}[!] Rust toolchain not found.${NC}"
    echo "    Install from: https://rustup.rs"
    echo ""
    read -rp "Install via rustup now? (y/N) " answer
    if [[ "$answer" =~ ^[Yy]$ ]]; then
        echo -e "${CYAN}[*] Installing Rust...${NC}"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        source "$HOME/.cargo/env"
    else
        echo -e "${RED}[!] Aborting. Rust is required.${NC}"
        exit 1
    fi
fi

# ── Check Linux GUI dependencies ──
echo -e "${CYAN}[*] Checking GUI build dependencies...${NC}"
MISSING=""
for pkg in libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev; do
    if ! dpkg -s "$pkg" &>/dev/null 2>&1; then
        MISSING="$MISSING $pkg"
    fi
done

if [ -n "$MISSING" ]; then
    echo -e "${YELLOW}[!] Missing packages:${MISSING}${NC}"
    echo "    Installing with apt..."
    sudo apt-get update -qq
    sudo apt-get install -y $MISSING
fi

# ── Build ──
echo -e "${CYAN}[*] Building CLI...${NC}"
cargo build --release
echo -e "${GREEN}[+] CLI built.${NC}"

echo -e "${CYAN}[*] Building GUI...${NC}"
cargo build --release --features gui
echo -e "${GREEN}[+] GUI built.${NC}"

# ── Install ──
echo -e "${CYAN}[*] Installing to $DEST ...${NC}"
mkdir -p "$DEST"
cp "target/release/$CLI" "$DEST/$CLI"
cp "target/release/$GUI" "$DEST/$GUI"
chmod +x "$DEST/$CLI" "$DEST/$GUI"

# ── PATH check ──
if [[ ":$PATH:" != *":$DEST:"* ]]; then
    echo -e "${CYAN}[*] Adding $DEST to PATH...${NC}"
    SHELL_RC="$HOME/.bashrc"
    if [ -f "$HOME/.zshrc" ]; then
        SHELL_RC="$HOME/.zshrc"
    fi
    echo "" >> "$SHELL_RC"
    echo "# QuickCrypt" >> "$SHELL_RC"
    echo "export PATH=\"\$PATH:$DEST\"" >> "$SHELL_RC"
    echo -e "${GREEN}[+] Added to $SHELL_RC — restart terminal or run: source $SHELL_RC${NC}"
else
    echo -e "${GREEN}[=] Already in PATH.${NC}"
fi

# ── Desktop entry (optional) ──
read -rp "Create desktop entry for GUI? (y/N) " answer
if [[ "$answer" =~ ^[Yy]$ ]]; then
    ENTRY="$HOME/.local/share/applications/quickcrypt.desktop"
    mkdir -p "$(dirname "$ENTRY")"
    cat > "$ENTRY" <<EOF
[Desktop Entry]
Name=QuickCrypt
Comment=Military-Grade Crypto Toolkit
Exec=$DEST/$GUI
Terminal=false
Type=Application
Categories=Utility;Security;
EOF
    echo -e "${GREEN}[+] Desktop entry created.${NC}"
fi

# ── Summary ──
CLI_SIZE=$(du -h "$DEST/$CLI" | cut -f1)
GUI_SIZE=$(du -h "$DEST/$GUI" | cut -f1)

echo ""
echo -e "${GREEN}╔══════════════════════════════════════╗${NC}"
echo -e "${GREEN}║   Installation Complete!              ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════╝${NC}"
echo ""
echo -e "  CLI: $DEST/$CLI ($CLI_SIZE)"
echo -e "  GUI: $DEST/$GUI ($GUI_SIZE)"
echo ""
echo -e "  Usage:"
echo -e "    qc --help          (CLI)"
echo -e "    qc-gui             (GUI)"
echo ""
