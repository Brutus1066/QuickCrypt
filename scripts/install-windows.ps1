# QuickCrypt Install Script — Windows
# Run: powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1
# LAZYFROG-kindware.dev | MIT License

$ErrorActionPreference = "Stop"

$APP    = "QuickCrypt"
$CLI    = "qc.exe"
$GUI    = "qc-gui.exe"
$REPO   = "Brutus1066/QuickCrypt"
$DEST   = "$env:LOCALAPPDATA\QuickCrypt"

Write-Host ""
Write-Host "  ╔══════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║   QuickCrypt Installer — Windows     ║" -ForegroundColor Cyan
Write-Host "  ║   LAZYFROG-kindware.dev               ║" -ForegroundColor Cyan
Write-Host "  ╚══════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

# ── Check for Rust toolchain ──
$hasCargo = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $hasCargo) {
    Write-Host "[!] Rust toolchain not found." -ForegroundColor Yellow
    Write-Host "    Install from: https://rustup.rs" -ForegroundColor Yellow
    Write-Host ""
    $answer = Read-Host "Install via rustup now? (y/N)"
    if ($answer -eq 'y' -or $answer -eq 'Y') {
        Write-Host "[*] Downloading rustup..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://win.rustup.rs/x86_64" -OutFile "$env:TEMP\rustup-init.exe"
        & "$env:TEMP\rustup-init.exe" -y
        $env:PATH += ";$env:USERPROFILE\.cargo\bin"
    } else {
        Write-Host "[!] Aborting. Rust is required to build QuickCrypt." -ForegroundColor Red
        exit 1
    }
}

# ── Build ──
Write-Host "[*] Building CLI..." -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] CLI build failed." -ForegroundColor Red
    exit 1
}
Write-Host "[+] CLI built successfully." -ForegroundColor Green

Write-Host "[*] Building GUI..." -ForegroundColor Cyan
cargo build --release --features gui
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] GUI build failed." -ForegroundColor Red
    exit 1
}
Write-Host "[+] GUI built successfully." -ForegroundColor Green

# ── Install ──
Write-Host "[*] Installing to $DEST ..." -ForegroundColor Cyan

if (-not (Test-Path $DEST)) {
    New-Item -ItemType Directory -Path $DEST -Force | Out-Null
}

Copy-Item "target\release\$CLI" "$DEST\$CLI" -Force
Copy-Item "target\release\$GUI" "$DEST\$GUI" -Force

# ── Add to PATH ──
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ($userPath -notlike "*$DEST*") {
    Write-Host "[*] Adding $DEST to user PATH..." -ForegroundColor Cyan
    [Environment]::SetEnvironmentVariable("PATH", "$userPath;$DEST", "User")
    $env:PATH += ";$DEST"
    Write-Host "[+] Added to PATH. Restart terminal for effect." -ForegroundColor Green
} else {
    Write-Host "[=] Already in PATH." -ForegroundColor Gray
}

# ── Desktop shortcut (optional) ──
$answer = Read-Host "Create desktop shortcut for GUI? (y/N)"
if ($answer -eq 'y' -or $answer -eq 'Y') {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut("$desktop\QuickCrypt.lnk")
    $shortcut.TargetPath = "$DEST\$GUI"
    $shortcut.WorkingDirectory = $DEST
    $shortcut.Description = "QuickCrypt — Military-Grade Crypto Toolkit"
    $shortcut.Save()
    Write-Host "[+] Shortcut created on Desktop." -ForegroundColor Green
}

# ── Summary ──
$cliSize = [math]::Round((Get-Item "$DEST\$CLI").Length / 1MB, 2)
$guiSize = [math]::Round((Get-Item "$DEST\$GUI").Length / 1MB, 2)

Write-Host ""
Write-Host "  ╔══════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║   Installation Complete!              ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  CLI: $DEST\$CLI ($cliSize MB)" -ForegroundColor White
Write-Host "  GUI: $DEST\$GUI ($guiSize MB)" -ForegroundColor White
Write-Host ""
Write-Host "  Usage:" -ForegroundColor White
Write-Host "    qc --help          (CLI)" -ForegroundColor Gray
Write-Host "    qc-gui             (GUI)" -ForegroundColor Gray
Write-Host ""
