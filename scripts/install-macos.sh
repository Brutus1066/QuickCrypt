#!/usr/bin/env bash
# QuickCrypt Install Script — macOS
# Run: bash scripts/install-macos.sh
# LAZYFROG-kindware.dev | MIT License

set -euo pipefail

CLI="qc"
GUI="qc-gui"
DEST="/usr/local/bin"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

echo ""
echo -e "${CYAN}╔══════════════════════════════════════╗${NC}"
echo -e "${CYAN}║   QuickCrypt Installer — macOS       ║${NC}"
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

# ── Build ──
echo -e "${CYAN}[*] Building CLI...${NC}"
cargo build --release
echo -e "${GREEN}[+] CLI built.${NC}"

echo -e "${CYAN}[*] Building GUI...${NC}"
cargo build --release --features gui
echo -e "${GREEN}[+] GUI built.${NC}"

# ── Install ──
echo -e "${CYAN}[*] Installing to $DEST ...${NC}"

if [ ! -w "$DEST" ]; then
    echo -e "${YELLOW}[!] Requires sudo for $DEST${NC}"
    sudo cp "target/release/$CLI" "$DEST/$CLI"
    sudo cp "target/release/$GUI" "$DEST/$GUI"
    sudo chmod +x "$DEST/$CLI" "$DEST/$GUI"
else
    cp "target/release/$CLI" "$DEST/$CLI"
    cp "target/release/$GUI" "$DEST/$GUI"
    chmod +x "$DEST/$CLI" "$DEST/$GUI"
fi

# ── macOS app bundle (optional) ──
read -rp "Create app bundle (QuickCrypt.app)? (y/N) " answer
if [[ "$answer" =~ ^[Yy]$ ]]; then
    APPDIR="$HOME/Applications/QuickCrypt.app"
    mkdir -p "$APPDIR/Contents/MacOS"
    cp "target/release/$GUI" "$APPDIR/Contents/MacOS/$GUI"
    chmod +x "$APPDIR/Contents/MacOS/$GUI"

    cat > "$APPDIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
 "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>QuickCrypt</string>
    <key>CFBundleIdentifier</key>
    <string>dev.kindware.quickcrypt</string>
    <key>CFBundleVersion</key>
    <string>1.0.0</string>
    <key>CFBundleExecutable</key>
    <string>$GUI</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF
    echo -e "${GREEN}[+] App bundle created at $APPDIR${NC}"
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
