//! QuickCrypt GUI — Cybersecurity-grade interface
//! LAZYFROG-kindware.dev | MIT License
//!
//! Architecture:
//!   main() → eframe::run_native → App::update → draw_sidebar + draw_panel
//!   9 panels, shared free-function widgets, zero per-frame allocations on outputs.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, FontId, Margin, RichText, Rounding, Stroke, Vec2};
use quickcrypt::crypto::{
    asymmetric, cert, hmac_auth, jwt, keys, password, secure_wipe, symmetric, totp,
};
use quickcrypt::{APP_TITLE, BRAND, VERSION};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::sync::{Arc, Mutex};

/// Shared channel for background task results.
type BgResult = Arc<Mutex<Option<Result<String, String>>>>;

fn spawn_bg(result: &BgResult, ctx: &egui::Context, f: impl FnOnce() -> Result<String, String> + Send + 'static) {
    *result.lock().unwrap() = None; // clear previous
    let result = Arc::clone(result);
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let r = f();
        *result.lock().unwrap() = Some(r);
        ctx.request_repaint();
    });
}

fn poll_bg(result: &BgResult, output: &mut String, status: &mut Option<(String, bool)>) -> bool {
    if let Some(r) = result.lock().unwrap().take() {
        apply_result(output, status, r);
        true
    } else {
        false
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// THEME
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Default, Clone, Copy, PartialEq)]
enum Theme {
    #[default]
    Dark,
    Light,
}

struct C; // Color palette — short name since it's referenced hundreds of times
impl C {
    const ACCENT: Color32 = Color32::from_rgb(0, 212, 255);
    const ACCENT_DIM: Color32 = Color32::from_rgb(0, 160, 200);
    const GREEN: Color32 = Color32::from_rgb(16, 185, 129);
    const PURPLE: Color32 = Color32::from_rgb(168, 85, 247);
    const BLUE: Color32 = Color32::from_rgb(59, 130, 246);
    const AMBER: Color32 = Color32::from_rgb(245, 158, 11);
    const RED: Color32 = Color32::from_rgb(239, 68, 68);
    const TEAL: Color32 = Color32::from_rgb(20, 184, 166);

    fn bg(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(10, 12, 18), Theme::Light => Color32::from_rgb(248, 250, 252) }
    }
    fn surface(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(16, 20, 28), Theme::Light => Color32::from_rgb(255, 255, 255) }
    }
    fn card(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(22, 28, 38), Theme::Light => Color32::from_rgb(241, 245, 249) }
    }
    fn input(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(12, 15, 22), Theme::Light => Color32::from_rgb(248, 250, 252) }
    }
    fn sidebar(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(13, 16, 23), Theme::Light => Color32::from_rgb(241, 245, 249) }
    }
    fn hover(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(30, 38, 52), Theme::Light => Color32::from_rgb(226, 232, 240) }
    }
    fn text(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(241, 245, 249), Theme::Light => Color32::from_rgb(15, 23, 42) }
    }
    fn dim(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(148, 163, 184), Theme::Light => Color32::from_rgb(71, 85, 105) }
    }
    fn faint(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(100, 116, 139), Theme::Light => Color32::from_rgb(148, 163, 184) }
    }
    fn border(t: Theme) -> Color32 {
        match t { Theme::Dark => Color32::from_rgb(40, 50, 70), Theme::Light => Color32::from_rgb(203, 213, 225) }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ═══════════════════════════════════════════════════════════════════════════

fn main() -> eframe::Result {
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([900.0, 720.0])
        .with_min_inner_size([720.0, 560.0])
        .with_title(APP_TITLE);

    eframe::run_native(
        APP_TITLE,
        eframe::NativeOptions { viewport, ..Default::default() },
        Box::new(|cc| {
            apply_theme(&cc.egui_ctx, Theme::Dark);
            Ok(Box::new(App::new()))
        }),
    )
}

fn apply_theme(ctx: &egui::Context, t: Theme) {
    let mut s = (*ctx.style()).clone();
    s.spacing.item_spacing = Vec2::new(10.0, 8.0);
    s.spacing.button_padding = Vec2::new(14.0, 7.0);
    s.spacing.window_margin = Margin::same(16.0);

    let v = &mut s.visuals;
    v.dark_mode = t == Theme::Dark;
    v.panel_fill = C::bg(t);
    v.window_fill = C::surface(t);
    v.extreme_bg_color = C::input(t);
    v.faint_bg_color = C::card(t);

    let r8 = Rounding::same(8.0);
    v.widgets.noninteractive.bg_fill = C::card(t);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, C::dim(t));
    v.widgets.noninteractive.rounding = r8;
    v.widgets.inactive.bg_fill = C::card(t);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, C::text(t));
    v.widgets.inactive.rounding = r8;
    v.widgets.hovered.bg_fill = C::hover(t);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, C::text(t));
    v.widgets.hovered.rounding = r8;
    v.widgets.active.bg_fill = C::ACCENT_DIM;
    v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    v.widgets.active.rounding = r8;

    v.selection.bg_fill = C::ACCENT.gamma_multiply(0.25);
    v.selection.stroke = Stroke::new(1.0, C::ACCENT);
    v.window_rounding = Rounding::same(12.0);
    v.window_stroke = Stroke::new(1.0, C::border(t));
    ctx.set_style(s);
}

// ═══════════════════════════════════════════════════════════════════════════
// ENUMS — all derive Default + Copy + PartialEq
// ═══════════════════════════════════════════════════════════════════════════

macro_rules! mode_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Default, Clone, Copy, PartialEq)]
        enum $name { #[default] $($variant),+ }
    };
}

mode_enum!(Tab       { Encrypt, Sign, Keys, Jwt, Hmac, Passwords, Totp, Certs, Tools });
mode_enum!(Cipher    { Aes, ChaCha });
mode_enum!(CryptoDir { Encrypt, Decrypt });
mode_enum!(SignAlgo  { Ed25519, Rsa });
mode_enum!(SignDir   { Sign, Verify });
mode_enum!(KeyKind   { Aes256, Aes128, Rsa, Ed25519, Random, Password });
mode_enum!(JwtDir    { Decode, Verify });
mode_enum!(HmacAlgo  { Sha256, Sha512 });
mode_enum!(HmacDir   { Sign, Verify });
mode_enum!(PassAlgo  { Bcrypt, Argon2 });
mode_enum!(PassDir   { Hash, Verify });
mode_enum!(CertDir   { Inspect, Expiry });
mode_enum!(ToolKind  { Strength, Fingerprint, Wipe });
mode_enum!(TotpAlgo  { Sha1, Sha256 });

// ═══════════════════════════════════════════════════════════════════════════
// APP STATE
// ═══════════════════════════════════════════════════════════════════════════

struct App {
    tab: Tab,
    theme: Theme,
    show_help: bool,
    help_section: usize,

    // Encrypt
    enc_input: String, enc_output: String, enc_pass: String,
    enc_show_pass: bool, enc_cipher: Cipher, enc_dir: CryptoDir,

    // Sign
    sign_data: String, sign_out: String, sign_key: String,
    sign_pubkey: String, sign_sig: String,
    sign_algo: SignAlgo, sign_dir: SignDir,

    // Keys
    key_kind: KeyKind, key_out: String, key_rsa_bits: String, key_len: String,

    // JWT
    jwt_token: String, jwt_secret: String, jwt_out: String, jwt_dir: JwtDir,

    // HMAC
    hmac_msg: String, hmac_key: String, hmac_out: String, hmac_mac: String,
    hmac_algo: HmacAlgo, hmac_dir: HmacDir,

    // Password
    pass_input: String, pass_out: String, pass_hash: String, pass_cost: String,
    pass_algo: PassAlgo, pass_dir: PassDir,

    // TOTP
    totp_secret: String, totp_digits: usize, totp_period: u64, totp_out: String,
    totp_algo: TotpAlgo,

    // Cert
    cert_path: String, cert_out: String, cert_dir: CertDir,

    // Tools
    tool_kind: ToolKind, tool_input: String, tool_out: String, tool_file: String,
    wipe_confirm: bool,

    status: Option<(String, bool)>,

    // Keyboard shortcuts (one-shot flags)
    shortcut_execute: bool,
    shortcut_clear: bool,
    shortcut_save: bool,

    // Background threading
    bg_keygen: BgResult,
    bg_password: BgResult,

    // Audit log
    action_log: Vec<String>,
    show_log: bool,
}

impl App {
    fn new() -> Self {
        Self {
            tab: Tab::default(), theme: Theme::Dark, show_help: false, help_section: 0,
            enc_input: String::new(), enc_output: String::new(), enc_pass: String::new(),
            enc_show_pass: false, enc_cipher: Cipher::Aes, enc_dir: CryptoDir::Encrypt,
            sign_data: String::new(), sign_out: String::new(), sign_key: String::new(),
            sign_pubkey: String::new(), sign_sig: String::new(),
            sign_algo: SignAlgo::Ed25519, sign_dir: SignDir::Sign,
            key_kind: KeyKind::Aes256, key_out: String::new(),
            key_rsa_bits: "2048".into(), key_len: "32".into(),
            jwt_token: String::new(), jwt_secret: String::new(),
            jwt_out: String::new(), jwt_dir: JwtDir::Decode,
            hmac_msg: String::new(), hmac_key: String::new(),
            hmac_out: String::new(), hmac_mac: String::new(),
            hmac_algo: HmacAlgo::Sha256, hmac_dir: HmacDir::Sign,
            pass_input: String::new(), pass_out: String::new(),
            pass_hash: String::new(), pass_cost: "12".into(),
            pass_algo: PassAlgo::Bcrypt, pass_dir: PassDir::Hash,
            totp_secret: String::new(), totp_digits: 6, totp_period: 30,
            totp_out: String::new(), totp_algo: TotpAlgo::Sha1,
            cert_path: String::new(), cert_out: String::new(), cert_dir: CertDir::Inspect,
            tool_kind: ToolKind::Strength, tool_input: String::new(),
            tool_out: String::new(), tool_file: String::new(), wipe_confirm: false,
            status: None,
            shortcut_execute: false, shortcut_clear: false, shortcut_save: false,
            bg_keygen: Arc::new(Mutex::new(None)),
            bg_password: Arc::new(Mutex::new(None)),
            action_log: Vec::new(),
            show_log: false,
        }
    }

    /// Append a timestamped entry to the recent-actions audit log.
    fn log_action(&mut self, msg: impl Into<String>) {
        use std::time::SystemTime;
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        self.action_log.push(format!("[{h:02}:{m:02}:{s:02}] {}", msg.into()));
        if self.action_log.len() > 200 { self.action_log.remove(0); }
    }

    /// apply_result + audit-log on success.
    fn apply_logged(
        &mut self,
        output: &str,   // field selector — we can't borrow &mut self twice
        label: &str,
        res: Result<String, String>,
    ) {
        match res {
            Ok(val) => {
                self.log_action(format!("{label} — OK"));
                self.status = Some(("Done".into(), false));
                match output {
                    "enc"  => self.enc_output = val,
                    "sign" => self.sign_out = val,
                    "key"  => self.key_out = val,
                    "jwt"  => self.jwt_out = val,
                    "hmac" => self.hmac_out = val,
                    "pass" => self.pass_out = val,
                    "totp" => self.totp_out = val,
                    "cert" => self.cert_out = val,
                    "tool" => self.tool_out = val,
                    _ => {}
                }
            }
            Err(e) => {
                self.log_action(format!("{label} — FAILED: {e}"));
                self.status = Some((e, true));
                match output {
                    "enc"  => self.enc_output.clear(),
                    "sign" => self.sign_out.clear(),
                    "key"  => self.key_out.clear(),
                    "jwt"  => self.jwt_out.clear(),
                    "hmac" => self.hmac_out.clear(),
                    "pass" => self.pass_out.clear(),
                    "totp" => self.totp_out.clear(),
                    "cert" => self.cert_out.clear(),
                    "tool" => self.tool_out.clear(),
                    _ => {}
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// MAIN UPDATE LOOP
// ═══════════════════════════════════════════════════════════════════════════

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let t = self.theme;

        // ── Keyboard shortcuts ──────────────────────────────────────────
        ctx.input(|i| {
            if i.modifiers.command {
                if i.key_pressed(egui::Key::Enter) { self.shortcut_execute = true; }
                if i.key_pressed(egui::Key::L)     { self.shortcut_clear = true; }
                if i.key_pressed(egui::Key::S)     { self.shortcut_save = true; }
            }
        });
        if std::mem::take(&mut self.shortcut_execute) { self.execute_current(ctx); }
        if std::mem::take(&mut self.shortcut_clear)   { self.clear_current(); }
        // shortcut_save is checked inside panel save_btn calls

        egui::SidePanel::left("nav")
            .default_width(155.0)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(C::sidebar(t))
                    .inner_margin(Margin::symmetric(12.0, 16.0))
                    .stroke(Stroke::new(1.0, C::border(t))),
            )
            .show(ctx, |ui| self.draw_sidebar(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(C::bg(t)).inner_margin(24.0))
            .show(ctx, |ui| {
                self.draw_header(ui, ctx);
                ui.add_space(14.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.show_help { self.draw_help(ui); }
                    else { self.draw_panel(ui); }

                    // ── Recent Actions audit log ─────────────────────────
                    if !self.action_log.is_empty() {
                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(4.0);
                        let header = format!("\u{1f4cb} Recent Actions ({})", self.action_log.len());
                        let mut clear_log = false;
                        egui::CollapsingHeader::new(
                            RichText::new(header).size(12.0).color(C::dim(t)),
                        )
                        .default_open(self.show_log)
                        .show(ui, |ui| {
                            self.show_log = true;
                            let max_show = 50;
                            let start = self.action_log.len().saturating_sub(max_show);
                            for entry in &self.action_log[start..] {
                                let color = if entry.contains("FAILED") { C::RED }
                                    else { C::dim(t) };
                                ui.label(RichText::new(entry).size(11.0).color(color).monospace());
                            }
                            ui.add_space(4.0);
                            if ui.small_button("Clear log").clicked() { clear_log = true; }
                        });
                        if clear_log { self.action_log.clear(); self.show_log = false; }
                    }
                });
                self.draw_footer(ui);
            });
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// KEYBOARD SHORTCUTS
// ═══════════════════════════════════════════════════════════════════════════

impl App {
    /// Ctrl+Enter — execute primary action for current tab
    fn execute_current(&mut self, ctx: &egui::Context) {
        match self.tab {
            Tab::Encrypt   => self.do_encrypt(),
            Tab::Sign      => self.do_sign(),
            Tab::Keys      => self.do_keygen(ctx),
            Tab::Jwt       => self.do_jwt(),
            Tab::Hmac      => self.do_hmac(),
            Tab::Passwords => self.do_password(ctx),
            Tab::Totp      => self.do_totp(),
            Tab::Certs     => self.do_cert(),
            Tab::Tools     => {} // tools panel has multiple actions
        }
    }

    /// Ctrl+L — clear output for current tab
    fn clear_current(&mut self) {
        self.status = None;
        match self.tab {
            Tab::Encrypt   => self.enc_output.clear(),
            Tab::Sign      => self.sign_out.clear(),
            Tab::Keys      => self.key_out.clear(),
            Tab::Jwt       => self.jwt_out.clear(),
            Tab::Hmac      => self.hmac_out.clear(),
            Tab::Passwords => self.pass_out.clear(),
            Tab::Totp      => self.totp_out.clear(),
            Tab::Certs     => self.cert_out.clear(),
            Tab::Tools     => self.tool_out.clear(),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SIDEBAR + HEADER + FOOTER
// ═══════════════════════════════════════════════════════════════════════════

impl App {
    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            ui.label(RichText::new("QC").size(26.0).color(C::ACCENT).strong());
            ui.label(RichText::new(format!("v{VERSION}")).size(10.0).color(C::faint(t)));
        });
        ui.add_space(2.0);
        ui.label(RichText::new("Crypto Toolkit").size(11.0).color(C::faint(t)));
        ui.add_space(14.0);
        let r = ui.allocate_space(Vec2::new(ui.available_width(), 1.0)).1;
        ui.painter().rect_filled(r, Rounding::ZERO, C::border(t));
        ui.add_space(10.0);

        let items: &[(Tab, &str, Color32)] = &[
            (Tab::Encrypt, "Encrypt", C::ACCENT), (Tab::Sign, "Sign", C::GREEN),
            (Tab::Keys, "Keys", C::PURPLE),       (Tab::Jwt, "JWT", C::BLUE),
            (Tab::Hmac, "HMAC", C::TEAL),         (Tab::Passwords, "Passwords", C::AMBER),
            (Tab::Totp, "TOTP", C::GREEN),        (Tab::Certs, "Certs", C::BLUE),
            (Tab::Tools, "Tools", C::PURPLE),
        ];
        for &(tab, label, color) in items {
            if self.nav_btn(ui, label, self.tab == tab, color) {
                if self.tab != tab { self.status = None; } // clear status on tab change
                self.tab = tab;
            }
        }
    }

    fn nav_btn(&self, ui: &mut egui::Ui, label: &str, active: bool, color: Color32) -> bool {
        let t = self.theme;
        let (bg, fg, stroke) = if active {
            (color.gamma_multiply(0.15), color, Stroke::new(1.5, color.gamma_multiply(0.5)))
        } else {
            (Color32::TRANSPARENT, C::dim(t), Stroke::NONE)
        };
        ui.add(
            egui::Button::new(RichText::new(label).size(13.0).color(fg))
                .fill(bg).stroke(stroke).rounding(Rounding::same(6.0))
                .min_size(Vec2::new(ui.available_width(), 32.0)),
        ).clicked()
    }

    fn chip(&self, ui: &mut egui::Ui, label: &str, active: bool, color: Color32) -> bool {
        let t = self.theme;
        let (bg, fg, stroke) = if active {
            (color.gamma_multiply(0.2), color, Stroke::new(1.0, color.gamma_multiply(0.5)))
        } else {
            (C::card(t), C::dim(t), Stroke::NONE)
        };
        ui.add(
            egui::Button::new(RichText::new(label).size(12.0).color(fg))
                .fill(bg).stroke(stroke).rounding(Rounding::same(14.0))
                .min_size(Vec2::new(0.0, 28.0)),
        ).clicked()
    }

    fn draw_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        ui.horizontal(|ui| {
            ui.label(RichText::new("QuickCrypt").size(22.0).color(C::ACCENT).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let htxt = if self.show_help { "Close" } else { "? Help" };
                if small_chrome(ui, htxt, t) { self.show_help = !self.show_help; }
                ui.add_space(6.0);
                let ttxt = if t == Theme::Dark { "Light" } else { "Dark" };
                if small_chrome(ui, ttxt, t) {
                    self.theme = if t == Theme::Dark { Theme::Light } else { Theme::Dark };
                    apply_theme(ctx, self.theme);
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Encrypt \u{2022} Sign \u{2022} Hash \u{2022} Verify")
                .size(11.0).color(C::dim(t)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(BRAND).size(10.0).color(C::ACCENT_DIM));
            });
        });
    }

    fn draw_footer(&self, ui: &mut egui::Ui) {
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            ui.add_space(6.0);
            ui.label(RichText::new(format!(
                "Ctrl+Enter \u{2022} Execute  \u{2502}  Ctrl+L \u{2022} Clear  \u{2502}  MIT \u{2022} {BRAND} \u{2022} 100% Offline \u{2022} v{VERSION}"))
                .size(10.0).color(C::faint(self.theme)));
        });
    }

    fn draw_panel(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        egui::Frame::none()
            .fill(C::surface(t))
            .rounding(Rounding::same(12.0))
            .stroke(Stroke::new(1.0, C::border(t)))
            .inner_margin(20.0)
            .show(ui, |ui| match self.tab {
                Tab::Encrypt   => self.panel_encrypt(ui),
                Tab::Sign      => self.panel_sign(ui),
                Tab::Keys      => self.panel_keys(ui),
                Tab::Jwt       => self.panel_jwt(ui),
                Tab::Hmac      => self.panel_hmac(ui),
                Tab::Passwords => self.panel_passwords(ui),
                Tab::Totp      => self.panel_totp(ui),
                Tab::Certs     => self.panel_certs(ui),
                Tab::Tools     => self.panel_tools(ui),
            });
    }

    // ═══════════════════════════════════════════════════════════════════════
    // ENCRYPT / DECRYPT
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_encrypt(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Encrypt", self.enc_dir == CryptoDir::Encrypt, C::ACCENT) { self.enc_dir = CryptoDir::Encrypt; }
            if self.chip(ui, "Decrypt", self.enc_dir == CryptoDir::Decrypt, C::AMBER)  { self.enc_dir = CryptoDir::Decrypt; }
            ui.add_space(16.0);
            lbl(ui, t, "Cipher");
            if self.chip(ui, "AES-256-GCM", self.enc_cipher == Cipher::Aes, C::GREEN)    { self.enc_cipher = Cipher::Aes; }
            if self.chip(ui, "ChaCha20",    self.enc_cipher == Cipher::ChaCha, C::PURPLE) { self.enc_cipher = Cipher::ChaCha; }
        });
        ui.add_space(8.0);

        // Passphrase row
        ui.horizontal(|ui| {
            lbl(ui, t, "Passphrase");
            ui.add(
                egui::TextEdit::singleline(&mut self.enc_pass)
                    .password(!self.enc_show_pass).desired_width(280.0)
                    .font(FontId::monospace(13.0)).hint_text("Enter passphrase..."),
            );
            if ui.add(egui::Button::new(
                RichText::new(if self.enc_show_pass { "Hide" } else { "Show" }).size(11.0)
            ).rounding(Rounding::same(4.0))).clicked() {
                self.enc_show_pass = !self.enc_show_pass;
            }
        });

        // Strength indicator
        if !self.enc_pass.is_empty() {
            let rating = symmetric::passphrase_strength(&self.enc_pass);
            ui.horizontal(|ui| {
                ui.add_space(90.0);
                ui.label(RichText::new(rating).size(11.0).color(strength_color(rating)).strong());
            });
        }
        ui.add_space(8.0);

        // Input
        let hint = match self.enc_dir {
            CryptoDir::Encrypt => "Enter plaintext...",
            CryptoDir::Decrypt => "Paste base64 ciphertext...",
        };
        area(ui, t, "Input", &mut self.enc_input, 4, hint);
        ui.add_space(8.0);

        // Actions
        ui.horizontal(|ui| {
            let label = match self.enc_dir { CryptoDir::Encrypt => "Encrypt", CryptoDir::Decrypt => "Decrypt" };
            if accent_btn(ui, label, C::ACCENT) { self.do_encrypt(); }
            if clear_btn(ui, t) {
                self.enc_input.clear(); self.enc_output.clear(); self.status = None;
            }
            copy_btn(ui, &self.enc_output, t);
            if let Some(msg) = save_btn(ui, &self.enc_output, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Output");
        ro(ui, &mut self.enc_output, 3);
    }

    fn do_encrypt(&mut self) {
        if self.enc_pass.is_empty() {
            self.status = Some(("Passphrase required".into(), true)); return;
        }
        if self.enc_input.is_empty() {
            self.status = Some(("Input required".into(), true)); return;
        }
        let res: Result<String, String> = match self.enc_dir {
            CryptoDir::Encrypt => {
                let f = match self.enc_cipher { Cipher::Aes => symmetric::encrypt, Cipher::ChaCha => symmetric::encrypt_chacha };
                f(self.enc_input.as_bytes(), &self.enc_pass).map(|ct| B64.encode(&ct))
            }
            CryptoDir::Decrypt => {
                B64.decode(self.enc_input.trim())
                    .map_err(|e| format!("Invalid base64: {e}"))
                    .and_then(|ct| symmetric::decrypt(&ct, &self.enc_pass)
                        .map(|pt| String::from_utf8_lossy(&pt).into_owned()))
            }
        };
        let lbl = match self.enc_dir { CryptoDir::Encrypt => "Encrypt", CryptoDir::Decrypt => "Decrypt" };
        let cipher = match self.enc_cipher { Cipher::Aes => "AES-256-GCM", Cipher::ChaCha => "ChaCha20" };
        self.apply_logged("enc", &format!("{lbl} ({cipher})"), res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SIGN / VERIFY
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_sign(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Sign", self.sign_dir == SignDir::Sign, C::GREEN)     { self.sign_dir = SignDir::Sign; }
            if self.chip(ui, "Verify", self.sign_dir == SignDir::Verify, C::AMBER) { self.sign_dir = SignDir::Verify; }
            ui.add_space(16.0);
            lbl(ui, t, "Algo");
            if self.chip(ui, "Ed25519", self.sign_algo == SignAlgo::Ed25519, C::ACCENT) { self.sign_algo = SignAlgo::Ed25519; }
            if self.chip(ui, "RSA", self.sign_algo == SignAlgo::Rsa, C::PURPLE)         { self.sign_algo = SignAlgo::Rsa; }
        });
        ui.add_space(8.0);

        match self.sign_dir {
            SignDir::Sign   => file_row(ui, "Private Key", &mut self.sign_key, t),
            SignDir::Verify => file_row(ui, "Public Key",  &mut self.sign_pubkey, t),
        }
        ui.add_space(6.0);
        area(ui, t, "Data", &mut self.sign_data, 3, "Data to sign / verify...");

        if self.sign_dir == SignDir::Verify {
            ui.add_space(6.0);
            field(ui, t, "Signature (hex)", &mut self.sign_sig, f32::INFINITY, "Hex signature...");
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let label = if self.sign_dir == SignDir::Sign { "Sign" } else { "Verify" };
            if accent_btn(ui, label, C::GREEN) { self.do_sign(); }
            if clear_btn(ui, t) { self.sign_data.clear(); self.sign_out.clear(); self.status = None; }
            copy_btn(ui, &self.sign_out, t);
            if let Some(msg) = save_btn(ui, &self.sign_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Result");
        ro(ui, &mut self.sign_out, 2);
    }

    fn do_sign(&mut self) {
        if self.sign_data.is_empty() {
            self.status = Some(("Data required".into(), true)); return;
        }
        let res: Result<String, String> = match self.sign_dir {
            SignDir::Sign => {
                let key_path = &self.sign_key;
                if key_path.is_empty() { return self.status = Some(("Key file required".into(), true)); }
                std::fs::read_to_string(key_path)
                    .map_err(|e| format!("Read key: {e}"))
                    .and_then(|pem| {
                        let d = self.sign_data.as_bytes();
                        match self.sign_algo {
                            SignAlgo::Ed25519 => asymmetric::ed25519_sign(d, &pem),
                            SignAlgo::Rsa     => asymmetric::rsa_sign(d, &pem),
                        }.map(|s| quickcrypt::hex_encode(&s))
                    })
            }
            SignDir::Verify => {
                if self.sign_pubkey.is_empty() { return self.status = Some(("Key file required".into(), true)); }
                if self.sign_sig.is_empty() { return self.status = Some(("Signature required".into(), true)); }
                let pem = std::fs::read_to_string(&self.sign_pubkey).map_err(|e| format!("Read key: {e}"));
                let sig = quickcrypt::hex_decode(&self.sign_sig);
                match (pem, sig) {
                    (Ok(pem), Ok(sig)) => {
                        let d = self.sign_data.as_bytes();
                        match self.sign_algo {
                            SignAlgo::Ed25519 => asymmetric::ed25519_verify(d, &sig, &pem),
                            SignAlgo::Rsa     => asymmetric::rsa_verify(d, &sig, &pem),
                        }.map(|v| if v { "\u{2705} VALID \u{2014} Signature verified".into() }
                               else { "\u{274c} INVALID \u{2014} Signature mismatch".into() })
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            }
        };
        let algo = match self.sign_algo { SignAlgo::Ed25519 => "Ed25519", SignAlgo::Rsa => "RSA" };
        let dir = match self.sign_dir { SignDir::Sign => "Sign", SignDir::Verify => "Verify" };
        self.apply_logged("sign", &format!("{dir} ({algo})"), res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // KEY GENERATION
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_keys(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;

        // Poll background keygen result
        if poll_bg(&self.bg_keygen, &mut self.key_out, &mut self.status) {
            self.log_action("Keygen (RSA) — OK");
        }

        // Show spinner when generating
        let busy = self.bg_keygen.lock().unwrap().is_none()
            && self.status.as_ref().is_some_and(|(s, _)| s == "Generating...");

        lbl(ui, t, "Key Type");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            if self.chip(ui, "AES-256",    self.key_kind == KeyKind::Aes256,   C::ACCENT) { self.key_kind = KeyKind::Aes256; }
            if self.chip(ui, "AES-128",    self.key_kind == KeyKind::Aes128,   C::ACCENT) { self.key_kind = KeyKind::Aes128; }
            if self.chip(ui, "RSA",        self.key_kind == KeyKind::Rsa,      C::PURPLE) { self.key_kind = KeyKind::Rsa; }
            if self.chip(ui, "Ed25519",    self.key_kind == KeyKind::Ed25519,  C::GREEN)  { self.key_kind = KeyKind::Ed25519; }
            if self.chip(ui, "Random Hex", self.key_kind == KeyKind::Random,   C::BLUE)   { self.key_kind = KeyKind::Random; }
            if self.chip(ui, "Password",   self.key_kind == KeyKind::Password, C::AMBER)  { self.key_kind = KeyKind::Password; }
        });
        ui.add_space(8.0);

        match self.key_kind {
            KeyKind::Rsa => {
                field(ui, t, "Bits", &mut self.key_rsa_bits, 80.0, "2048");
                ui.horizontal(|ui| { ui.add_space(50.0); lbl(ui, t, "(2048\u{2013}8192)"); });
            }
            KeyKind::Random | KeyKind::Password => {
                let l = if self.key_kind == KeyKind::Password { "Length" } else { "Bytes" };
                field(ui, t, l, &mut self.key_len, 80.0, "32");
            }
            _ => {}
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let gen_enabled = !busy;
            ui.add_enabled_ui(gen_enabled, |ui| {
                if accent_btn(ui, "Generate", C::PURPLE) { self.do_keygen(ui.ctx()); }
            });
            if busy {
                ui.spinner();
                ui.label(RichText::new("Generating...").size(12.0).color(C::dim(t)));
            }
            copy_btn(ui, &self.key_out, t);
            if let Some(msg) = save_btn(ui, &self.key_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Output");
        ro(ui, &mut self.key_out, 6);
    }

    fn do_keygen(&mut self, ctx: &egui::Context) {
        match self.key_kind {
            KeyKind::Rsa => {
                let bits: usize = self.key_rsa_bits.parse().unwrap_or(2048);
                self.status = Some(("Generating...".into(), false));
                spawn_bg(&self.bg_keygen, ctx, move || {
                    asymmetric::generate_rsa(bits).map(|kp|
                        format!("=== PRIVATE KEY ===\n{}\n\n=== PUBLIC KEY ===\n{}", &*kp.private_pem, kp.public_pem))
                });
                return;
            }
            KeyKind::Ed25519 => {
                let res = asymmetric::generate_ed25519().map(|kp|
                    format!("=== PRIVATE KEY ===\n{}\n\n=== PUBLIC KEY ===\n{}", &*kp.private_pem, kp.public_pem));
                self.apply_logged("key", "Keygen (Ed25519)", res);
                return;
            }
            _ => {}
        }
        let res: Result<String, String> = match self.key_kind {
            KeyKind::Aes256  => Ok(keys::generate_aes256()),
            KeyKind::Aes128  => Ok(keys::generate_aes128()),
            KeyKind::Random  => {
                let n: usize = self.key_len.parse().unwrap_or(32);
                Ok(keys::generate_random_hex(n))
            }
            KeyKind::Password => {
                let n: usize = self.key_len.parse().unwrap_or(24);
                keys::generate_password(n)
            }
            _ => unreachable!(),
        };
        let kind = match self.key_kind {
            KeyKind::Aes256 => "AES-256", KeyKind::Aes128 => "AES-128",
            KeyKind::Random => "Random Hex", KeyKind::Password => "Password", _ => "Key",
        };
        self.apply_logged("key", &format!("Keygen ({kind})"), res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // JWT
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_jwt(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Decode", self.jwt_dir == JwtDir::Decode, C::BLUE)  { self.jwt_dir = JwtDir::Decode; }
            if self.chip(ui, "Verify", self.jwt_dir == JwtDir::Verify, C::GREEN) { self.jwt_dir = JwtDir::Verify; }
        });
        ui.add_space(8.0);

        area(ui, t, "Token", &mut self.jwt_token, 3, "Paste JWT token...");

        if self.jwt_dir == JwtDir::Verify {
            ui.add_space(6.0);
            field(ui, t, "Secret", &mut self.jwt_secret, 300.0, "HMAC secret...");
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let label = if self.jwt_dir == JwtDir::Decode { "Decode" } else { "Verify" };
            if accent_btn(ui, label, C::BLUE) { self.do_jwt(); }
            if clear_btn(ui, t) { self.jwt_token.clear(); self.jwt_out.clear(); self.status = None; }
            copy_btn(ui, &self.jwt_out, t);
            if let Some(msg) = save_btn(ui, &self.jwt_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Decoded");
        ro(ui, &mut self.jwt_out, 6);
    }

    fn do_jwt(&mut self) {
        if self.jwt_token.is_empty() {
            self.status = Some(("Token required".into(), true)); return;
        }
        let res: Result<String, String> = match self.jwt_dir {
            JwtDir::Decode => jwt::decode(&self.jwt_token).map(|d| jwt::format_decoded(&d, true)),
            JwtDir::Verify => {
                if self.jwt_secret.is_empty() { return self.status = Some(("Secret required".into(), true)); }
                jwt::verify(&self.jwt_token, &self.jwt_secret).map(|d|
                    format!("\u{2705} Signature VALID\n\n{}", jwt::format_decoded(&d, true)))
            }
        };
        let dir = match self.jwt_dir { JwtDir::Decode => "JWT Decode", JwtDir::Verify => "JWT Verify" };
        self.apply_logged("jwt", dir, res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // HMAC
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_hmac(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Sign",   self.hmac_dir == HmacDir::Sign, C::TEAL)    { self.hmac_dir = HmacDir::Sign; }
            if self.chip(ui, "Verify", self.hmac_dir == HmacDir::Verify, C::AMBER)  { self.hmac_dir = HmacDir::Verify; }
            ui.add_space(16.0);
            lbl(ui, t, "Algo");
            if self.chip(ui, "SHA-256", self.hmac_algo == HmacAlgo::Sha256, C::GREEN) { self.hmac_algo = HmacAlgo::Sha256; }
            if self.chip(ui, "SHA-512", self.hmac_algo == HmacAlgo::Sha512, C::BLUE)  { self.hmac_algo = HmacAlgo::Sha512; }
        });
        ui.add_space(8.0);

        area(ui, t, "Message", &mut self.hmac_msg, 3, "Enter message...");
        ui.add_space(6.0);
        field(ui, t, "Key", &mut self.hmac_key, 400.0, "HMAC key...");

        if self.hmac_dir == HmacDir::Verify {
            ui.add_space(6.0);
            field(ui, t, "MAC (hex)", &mut self.hmac_mac, 400.0, "Expected MAC hex...");
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let label = if self.hmac_dir == HmacDir::Sign { "Compute" } else { "Verify" };
            if accent_btn(ui, label, C::TEAL) { self.do_hmac(); }
            if clear_btn(ui, t) { self.hmac_msg.clear(); self.hmac_out.clear(); self.status = None; }
            copy_btn(ui, &self.hmac_out, t);
            if let Some(msg) = save_btn(ui, &self.hmac_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Result");
        ro(ui, &mut self.hmac_out, 2);
    }

    fn do_hmac(&mut self) {
        if self.hmac_msg.is_empty() {
            self.status = Some(("Message required".into(), true)); return;
        }
        if self.hmac_key.is_empty() {
            self.status = Some(("Key required".into(), true)); return;
        }
        let alg = match self.hmac_algo {
            HmacAlgo::Sha256 => hmac_auth::HmacAlgorithm::Sha256,
            HmacAlgo::Sha512 => hmac_auth::HmacAlgorithm::Sha512,
        };
        let res: Result<String, String> = match self.hmac_dir {
            HmacDir::Sign => hmac_auth::sign(&alg, self.hmac_msg.as_bytes(), self.hmac_key.as_bytes()),
            HmacDir::Verify => {
                if self.hmac_mac.is_empty() { return self.status = Some(("MAC required".into(), true)); }
                hmac_auth::verify(&alg, self.hmac_msg.as_bytes(), self.hmac_key.as_bytes(), &self.hmac_mac)
                    .map(|v| if v { "\u{2705} VALID \u{2014} HMAC matches".into() }
                            else { "\u{274c} INVALID \u{2014} HMAC mismatch".into() })
            }
        };
        let algo = match self.hmac_algo { HmacAlgo::Sha256 => "SHA-256", HmacAlgo::Sha512 => "SHA-512" };
        let dir = match self.hmac_dir { HmacDir::Sign => "Sign", HmacDir::Verify => "Verify" };
        self.apply_logged("hmac", &format!("HMAC {dir} ({algo})"), res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // PASSWORDS
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_passwords(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;

        // poll background password result
        if poll_bg(&self.bg_password, &mut self.pass_out, &mut self.status) {
            let algo = match self.pass_algo { PassAlgo::Bcrypt => "bcrypt", PassAlgo::Argon2 => "Argon2id" };
            let dir = match self.pass_dir { PassDir::Hash => "Hash", PassDir::Verify => "Verify" };
            self.log_action(format!("Password {dir} ({algo}) — OK"));
        }
        let busy = self.bg_password.lock().unwrap().is_some();

        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Hash",   self.pass_dir == PassDir::Hash, C::AMBER)   { self.pass_dir = PassDir::Hash; }
            if self.chip(ui, "Verify", self.pass_dir == PassDir::Verify, C::GREEN)  { self.pass_dir = PassDir::Verify; }
            ui.add_space(16.0);
            lbl(ui, t, "Algo");
            if self.chip(ui, "bcrypt",   self.pass_algo == PassAlgo::Bcrypt, C::AMBER)  { self.pass_algo = PassAlgo::Bcrypt; }
            if self.chip(ui, "Argon2id", self.pass_algo == PassAlgo::Argon2, C::PURPLE) { self.pass_algo = PassAlgo::Argon2; }
        });
        ui.add_space(8.0);

        field(ui, t, "Password", &mut self.pass_input, 350.0, "Enter password...");

        if self.pass_algo == PassAlgo::Bcrypt && self.pass_dir == PassDir::Hash {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                lbl(ui, t, "Cost");
                ui.add_space(18.0);
                ui.add(egui::TextEdit::singleline(&mut self.pass_cost)
                    .desired_width(60.0).font(FontId::monospace(13.0)));
                lbl(ui, t, "(4\u{2013}31, default 12)");
            });
        }

        if self.pass_dir == PassDir::Verify {
            ui.add_space(4.0);
            field(ui, t, "Hash", &mut self.pass_hash, f32::INFINITY, "Paste hash to verify...");
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let label = if self.pass_dir == PassDir::Hash { "Hash" } else { "Verify" };
            ui.add_enabled_ui(!busy, |ui| {
                if accent_btn(ui, label, C::AMBER) { self.do_password(ui.ctx()); }
            });
            if busy { ui.spinner(); }
            copy_btn(ui, &self.pass_out, t);
            if let Some(msg) = save_btn(ui, &self.pass_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Result");
        ro(ui, &mut self.pass_out, 2);
    }

    fn do_password(&mut self, ctx: &egui::Context) {
        if self.pass_input.is_empty() {
            self.status = Some(("Password required".into(), true)); return;
        }
        let input = self.pass_input.clone();
        let algo  = self.pass_algo;
        let dir   = self.pass_dir;
        let cost_s = self.pass_cost.clone();
        let hash_s = self.pass_hash.clone();

        match dir {
            PassDir::Hash => {
                spawn_bg(&self.bg_password, ctx, move || match algo {
                    PassAlgo::Bcrypt => {
                        let cost: u32 = cost_s.parse().unwrap_or(12);
                        password::bcrypt_hash(&input, Some(cost))
                    }
                    PassAlgo::Argon2 => password::argon2_hash(&input),
                });
                self.status = Some(("Hashing\u{2026}".into(), false));
            }
            PassDir::Verify => {
                if hash_s.is_empty() { return self.status = Some(("Hash required".into(), true)); }
                spawn_bg(&self.bg_password, ctx, move || {
                    let f = match algo { PassAlgo::Bcrypt => password::bcrypt_verify, PassAlgo::Argon2 => password::argon2_verify };
                    f(&input, &hash_s).map(|v|
                        if v { "\u{2705} MATCH \u{2014} Password verified".into() }
                        else { "\u{274c} NO MATCH".into() })
                });
                self.status = Some(("Verifying\u{2026}".into(), false));
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // TOTP
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_totp(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        field(ui, t, "Secret (Base32)", &mut self.totp_secret, 350.0, "JBSWY3DPEHPK3PXP...");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            lbl(ui, t, "Digits");
            if self.chip(ui, "6", self.totp_digits == 6, C::GREEN) { self.totp_digits = 6; }
            if self.chip(ui, "8", self.totp_digits == 8, C::BLUE)  { self.totp_digits = 8; }
            ui.add_space(16.0);
            lbl(ui, t, "Period");
            if self.chip(ui, "30s", self.totp_period == 30, C::GREEN) { self.totp_period = 30; }
            if self.chip(ui, "60s", self.totp_period == 60, C::BLUE)  { self.totp_period = 60; }
            ui.add_space(16.0);
            lbl(ui, t, "Hash");
            if self.chip(ui, "SHA-1",   self.totp_algo == TotpAlgo::Sha1,   C::GREEN)  { self.totp_algo = TotpAlgo::Sha1; }
            if self.chip(ui, "SHA-256", self.totp_algo == TotpAlgo::Sha256, C::PURPLE) { self.totp_algo = TotpAlgo::Sha256; }
        });
        ui.add_space(12.0);

        if accent_btn(ui, "Generate Code", C::GREEN) { self.do_totp(); }
        ui.add_space(14.0);

        if !self.totp_out.is_empty() {
            egui::Frame::none()
                .fill(C::card(t)).rounding(Rounding::same(12.0)).inner_margin(24.0)
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(&self.totp_out).size(42.0).color(C::ACCENT).strong().monospace());
                        ui.add_space(8.0);
                        if let Ok(rem) = totp::seconds_remaining(self.totp_period) {
                            let c = if rem <= 5 { C::RED } else { C::dim(t) };
                            ui.label(RichText::new(format!("Expires in {rem}s")).size(13.0).color(c));
                        }
                    });
                });
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
        }
        status_label(ui, &self.status);
    }

    fn do_totp(&mut self) {
        if self.totp_secret.is_empty() {
            self.status = Some(("Secret required".into(), true)); return;
        }
        let algo = match self.totp_algo {
            TotpAlgo::Sha1   => totp::TotpAlgorithm::Sha1,
            TotpAlgo::Sha256 => totp::TotpAlgorithm::Sha256,
        };
        let res = totp::generate(&self.totp_secret, self.totp_digits, self.totp_period, algo);
        let algo = match self.totp_algo { TotpAlgo::Sha1 => "SHA-1", TotpAlgo::Sha256 => "SHA-256" };
        self.apply_logged("totp", &format!("TOTP ({algo})"), res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // CERTIFICATES
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_certs(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.horizontal(|ui| {
            lbl(ui, t, "Mode");
            if self.chip(ui, "Full Info",   self.cert_dir == CertDir::Inspect, C::BLUE)  { self.cert_dir = CertDir::Inspect; }
            if self.chip(ui, "Expiry Only", self.cert_dir == CertDir::Expiry,  C::AMBER) { self.cert_dir = CertDir::Expiry; }
        });
        ui.add_space(8.0);
        file_row(ui, "Certificate", &mut self.cert_path, t);
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if accent_btn(ui, "Inspect", C::BLUE) { self.do_cert(); }
            copy_btn(ui, &self.cert_out, t);
            if let Some(msg) = save_btn(ui, &self.cert_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });
        ui.add_space(8.0);

        lbl(ui, t, "Certificate Info");
        ro(ui, &mut self.cert_out, 8);
    }

    fn do_cert(&mut self) {
        if self.cert_path.is_empty() {
            self.status = Some(("Certificate file required".into(), true)); return;
        }
        let res = cert::inspect_file(&self.cert_path).map(|info| match self.cert_dir {
            CertDir::Inspect => cert::format_cert(&info),
            CertDir::Expiry  => cert::format_expiry(&info),
        });
        let dir = match self.cert_dir { CertDir::Inspect => "Cert Inspect", CertDir::Expiry => "Cert Expiry" };
        self.apply_logged("cert", dir, res);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // TOOLS
    // ═══════════════════════════════════════════════════════════════════════

    fn panel_tools(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.chip(ui, "Strength",    self.tool_kind == ToolKind::Strength,    C::GREEN)  { self.tool_kind = ToolKind::Strength; }
            if self.chip(ui, "Fingerprint", self.tool_kind == ToolKind::Fingerprint, C::PURPLE) { self.tool_kind = ToolKind::Fingerprint; }
            if self.chip(ui, "Secure Wipe", self.tool_kind == ToolKind::Wipe,        C::RED)    { self.tool_kind = ToolKind::Wipe; }
        });
        ui.add_space(12.0);

        match self.tool_kind {
            ToolKind::Strength    => self.tool_strength(ui),
            ToolKind::Fingerprint => self.tool_fingerprint(ui),
            ToolKind::Wipe        => self.tool_wipe(ui),
        }
    }

    fn tool_strength(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        field(ui, t, "Passphrase", &mut self.tool_input, 350.0, "Enter passphrase to evaluate...");
        ui.add_space(12.0);

        if !self.tool_input.is_empty() {
            let rating = symmetric::passphrase_strength(&self.tool_input);
            let color = strength_color(rating);
            egui::Frame::none().fill(C::card(t)).rounding(Rounding::same(12.0)).inner_margin(20.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(rating).size(24.0).color(color).strong());
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("Length: {} characters", self.tool_input.len()))
                        .size(13.0).color(C::dim(t)));
                    ui.add_space(6.0);
                    let (hu, hl, hd, hs) = quickcrypt::char_categories(&self.tool_input);
                    let checks = [
                        ("Uppercase", hu), ("Lowercase", hl),
                        ("Digits", hd), ("Symbols", hs),
                    ];
                    ui.horizontal(|ui| {
                        for (label, ok) in &checks {
                            let (c, m) = if *ok { (C::GREEN, "\u{2713}") } else { (C::RED, "\u{2717}") };
                            ui.label(RichText::new(format!("{m} {label}")).size(12.0).color(c));
                            ui.add_space(4.0);
                        }
                    });
                });
        }
    }

    fn tool_fingerprint(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        area(ui, t, "Data or file path", &mut self.tool_input, 3, "Enter data or file path...");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if accent_btn(ui, "Compute", C::PURPLE) {
                if self.tool_input.is_empty() {
                    self.status = Some(("Input required".into(), true));
                } else {
                    let data = if std::path::Path::new(self.tool_input.trim()).is_file() {
                        std::fs::read(self.tool_input.trim()).unwrap_or_else(|_| self.tool_input.as_bytes().to_vec())
                    } else {
                        self.tool_input.as_bytes().to_vec()
                    };
                    self.tool_out = format!("SHA-256: {}", keys::fingerprint(&data));
                    self.status = Some(("Done".into(), false));
                    self.log_action("Fingerprint — OK");
                }
            }
            copy_btn(ui, &self.tool_out, t);
            if let Some(msg) = save_btn(ui, &self.tool_out, t) {
                self.status = Some((msg, false));
            }
            status_label(ui, &self.status);
        });

        if !self.tool_out.is_empty() {
            ui.add_space(8.0);
            egui::Frame::none().fill(C::card(t)).rounding(Rounding::same(8.0)).inner_margin(14.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(&self.tool_out).size(13.0).color(C::ACCENT).monospace());
                });
        }
    }

    fn tool_wipe(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.label(RichText::new("\u{26a0} WARNING: 3-pass overwrite + delete \u{2014} PERMANENT AND IRRECOVERABLE")
            .size(12.0).color(C::RED));
        ui.add_space(8.0);

        file_row(ui, "File", &mut self.tool_file, t);
        ui.add_space(8.0);

        // Confirmation checkbox — must be checked before wipe
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.wipe_confirm, "");
            ui.label(RichText::new("I understand this permanently destroys the file").size(12.0).color(C::dim(t)));
        });
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.add_enabled_ui(self.wipe_confirm && !self.tool_file.is_empty(), |ui| {
                if accent_btn(ui, "Secure Wipe", C::RED) {
                    match secure_wipe::secure_wipe(&self.tool_file) {
                        Ok(()) => {
                            self.tool_out = format!("Wiped '{}' ({} passes + delete)",
                                self.tool_file, secure_wipe::wipe_passes());
                            self.status = Some(("File wiped".into(), false));
                            self.log_action(format!("Secure Wipe '{}' — OK", self.tool_file));
                            self.wipe_confirm = false;
                        }
                        Err(e) => {
                            self.log_action(format!("Secure Wipe — FAILED: {e}"));
                            self.tool_out.clear();
                            self.status = Some((e, true));
                        }
                    }
                }
            });
            status_label(ui, &self.status);
        });

        if !self.tool_out.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(&self.tool_out).size(13.0).color(C::GREEN));
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // HELP
    // ═══════════════════════════════════════════════════════════════════════

    fn draw_help(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        let sections = [
            ("\u{1f680}", "Start"),     // 0
            ("\u{1f512}", "Encrypt"),   // 1
            ("\u{270d}",  "Sign"),      // 2
            ("\u{1f511}", "Keys"),      // 3
            ("\u{1f4e6}", "JWT"),       // 4
            ("\u{1f6e1}", "HMAC"),      // 5
            ("\u{1f510}", "Passwords"), // 6
            ("\u{23f0}", "TOTP"),       // 7
            ("\u{1f4dc}", "Certs"),     // 8
            ("\u{1f527}", "Tools"),     // 9
            ("\u{2139}", "About"),      // 10
        ];
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::Vec2::new(4.0, 4.0);
            for (i, (icon, name)) in sections.iter().enumerate() {
                let active = self.help_section == i;
                let c = if active { C::ACCENT } else { C::dim(t) };
                let label = format!("{icon} {name}");
                if ui.add(
                    egui::Button::new(RichText::new(label).size(12.0).color(c))
                        .fill(if active { C::card(t) } else { Color32::TRANSPARENT })
                        .rounding(Rounding::same(6.0)),
                ).clicked() {
                    self.help_section = i;
                }
            }
        });
        ui.add_space(12.0);

        egui::Frame::none()
            .fill(C::surface(t)).rounding(Rounding::same(12.0))
            .stroke(Stroke::new(1.0, C::border(t))).inner_margin(20.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(500.0).show(ui, |ui| match self.help_section {
                    0  => help_quickstart(ui, t),
                    1  => help_encryption(ui, t),
                    2  => help_signing(ui, t),
                    3  => help_keys(ui, t),
                    4  => help_jwt(ui, t),
                    5  => help_hmac(ui, t),
                    6  => help_passwords(ui, t),
                    7  => help_totp(ui, t),
                    8  => help_certs(ui, t),
                    9  => help_tools(ui, t),
                    _  => help_about(ui, t),
                });
            });
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SHARED WIDGETS — free functions, no self needed
// ═══════════════════════════════════════════════════════════════════════════

/// Section label — 12pt, dimmed theme color.
fn lbl(ui: &mut egui::Ui, t: Theme, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(C::faint(t)));
}

/// Read-only monospace text area. Takes &mut but interactive(false) prevents mutation.
/// Eliminates the per-frame .clone() pattern from v1.
fn ro(ui: &mut egui::Ui, text: &mut String, rows: usize) {
    ui.add(
        egui::TextEdit::multiline(text)
            .desired_width(f32::INFINITY).desired_rows(rows)
            .font(FontId::monospace(12.0)).interactive(false),
    );
}

/// Labeled single-line monospace input field.
fn field(ui: &mut egui::Ui, t: Theme, label: &str, val: &mut String, w: f32, hint: &str) {
    ui.horizontal(|ui| {
        lbl(ui, t, label);
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::singleline(val)
                .desired_width(w).font(FontId::monospace(13.0)).hint_text(hint),
        );
    });
}

/// Labeled multi-line monospace text area.
fn area(ui: &mut egui::Ui, t: Theme, label: &str, val: &mut String, rows: usize, hint: &str) {
    lbl(ui, t, label);
    ui.add(
        egui::TextEdit::multiline(val)
            .desired_width(f32::INFINITY).desired_rows(rows)
            .font(FontId::monospace(13.0)).hint_text(hint),
    );
}

/// File-row: label + text field + native browse button.
fn file_row(ui: &mut egui::Ui, label: &str, path: &mut String, t: Theme) {
    ui.horizontal(|ui| {
        lbl(ui, t, label);
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::singleline(path)
                .desired_width(320.0).font(FontId::monospace(12.0)).hint_text("Path..."),
        );
        if ui.add(egui::Button::new(RichText::new("Browse").size(11.0)).rounding(Rounding::same(4.0))).clicked() {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                *path = p.to_string_lossy().into_owned();
            }
        }
    });
}

/// Colored action button.
fn accent_btn(ui: &mut egui::Ui, label: &str, color: Color32) -> bool {
    ui.add(
        egui::Button::new(RichText::new(label).size(14.0).color(Color32::WHITE).strong())
            .fill(color).rounding(Rounding::same(8.0)).min_size(Vec2::new(120.0, 36.0)),
    ).clicked()
}

/// Small "Clear" button.
fn clear_btn(ui: &mut egui::Ui, t: Theme) -> bool {
    ui.add(
        egui::Button::new(RichText::new("Clear").size(12.0).color(C::dim(t)))
            .fill(C::card(t)).stroke(Stroke::new(1.0, C::border(t)))
            .rounding(Rounding::same(6.0)).min_size(Vec2::new(65.0, 32.0)),
    ).clicked()
}

/// Copy-to-clipboard button (hidden when text is empty).
fn copy_btn(ui: &mut egui::Ui, text: &str, t: Theme) {
    if !text.is_empty()
        && ui.add(
            egui::Button::new(RichText::new("Copy").size(12.0).color(C::text(t)))
                .fill(C::card(t)).stroke(Stroke::new(1.0, C::border(t)))
                .rounding(Rounding::same(6.0)).min_size(Vec2::new(65.0, 32.0)),
        ).clicked()
    {
        ui.output_mut(|o| o.copied_text = text.to_string());
    }
}

/// Save-to-file button (hidden when text is empty). Returns save error if any.
fn save_btn(ui: &mut egui::Ui, text: &str, t: Theme) -> Option<String> {
    if !text.is_empty()
        && ui.add(
            egui::Button::new(RichText::new("Save").size(12.0).color(C::text(t)))
                .fill(C::card(t)).stroke(Stroke::new(1.0, C::border(t)))
                .rounding(Rounding::same(6.0)).min_size(Vec2::new(65.0, 32.0)),
        ).clicked()
    {
        if let Some(path) = rfd::FileDialog::new().save_file() {
            if let Err(e) = std::fs::write(&path, text) {
                return Some(format!("Save failed: {e}"));
            }
            return Some(format!("Saved to {}", path.display()));
        }
    }
    None
}

/// Small chrome button for header (help/theme).
fn small_chrome(ui: &mut egui::Ui, label: &str, t: Theme) -> bool {
    ui.add(
        egui::Button::new(RichText::new(label).size(12.0).color(C::dim(t)))
            .fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0, C::border(t)))
            .rounding(Rounding::same(6.0)),
    ).clicked()
}

/// Inline status message.
fn status_label(ui: &mut egui::Ui, status: &Option<(String, bool)>) {
    if let Some((msg, is_err)) = status {
        ui.add_space(6.0);
        let c = if *is_err { C::RED } else { C::GREEN };
        ui.label(RichText::new(msg).size(12.0).color(c));
    }
}

/// Apply a Result to output + status fields.
fn apply_result(output: &mut String, status: &mut Option<(String, bool)>, res: Result<String, String>) {
    match res {
        Ok(s)  => { *output = s; *status = Some(("Done".into(), false)); }
        Err(e) => { output.clear(); *status = Some((e, true)); }
    }
}

fn strength_color(r: &str) -> Color32 {
    match r {
        "MILITARY-GRADE" => C::ACCENT,
        "STRONG" | "GOOD" => C::GREEN,
        "MODERATE" | "WEAK" => C::AMBER,
        _ => C::RED,
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HELP CONTENT — Comprehensive, modern, emoji-rich
// ═══════════════════════════════════════════════════════════════════════════

fn h1(ui: &mut egui::Ui, t: Theme, text: &str) {
    ui.label(RichText::new(text).size(20.0).color(C::text(t)).strong());
    ui.add_space(4.0);
}
fn h2(ui: &mut egui::Ui, text: &str) {
    ui.add_space(10.0);
    ui.label(RichText::new(text).size(14.0).color(C::ACCENT).strong());
    ui.add_space(3.0);
}
fn h3(ui: &mut egui::Ui, t: Theme, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).size(13.0).color(C::text(t)).strong());
    ui.add_space(2.0);
}
fn p(ui: &mut egui::Ui, t: Theme, text: &str) {
    ui.label(RichText::new(text).size(12.5).color(C::dim(t)));
}
fn bullet(ui: &mut egui::Ui, t: Theme, icon: &str, text: &str) {
    ui.label(RichText::new(format!("  {icon}  {text}")).size(12.5).color(C::dim(t)));
}
fn kbd(ui: &mut egui::Ui, t: Theme, key: &str, desc: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("  [{key}]")).size(12.0).color(C::ACCENT).strong().monospace());
        ui.label(RichText::new(format!("\u{2014} {desc}")).size(12.0).color(C::dim(t)));
    });
}
fn divider(ui: &mut egui::Ui, t: Theme) {
    ui.add_space(8.0);
    let r = ui.allocate_space(Vec2::new(ui.available_width(), 1.0)).1;
    ui.painter().rect_filled(r, Rounding::ZERO, C::border(t));
    ui.add_space(8.0);
}

// ───────────────────────────────────────────────────────────────
// 0 — QUICK START
// ───────────────────────────────────────────────────────────────
fn help_quickstart(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f680} Quick Start Guide");
    p(ui, t, "QuickCrypt is your offline Swiss Army knife for modern cryptography.");
    p(ui, t, "Everything runs 100% locally \u{2014} your keys and data never leave your machine.");

    h2(ui, "Getting Started");
    bullet(ui, t, "1\u{fe0f}\u{20e3}", "Pick a tool from the sidebar (Encrypt, Sign, Keys, etc.)");
    bullet(ui, t, "2\u{fe0f}\u{20e3}", "Choose your algorithm and mode using the colored chips");
    bullet(ui, t, "3\u{fe0f}\u{20e3}", "Enter your data in the input fields");
    bullet(ui, t, "4\u{fe0f}\u{20e3}", "Click the action button (Encrypt, Generate, etc.)");
    bullet(ui, t, "5\u{fe0f}\u{20e3}", "Copy to clipboard or Save to file");

    h2(ui, "Keyboard Shortcuts");
    kbd(ui, t, "Ctrl+Enter", "Execute the current action");
    kbd(ui, t, "Ctrl+L", "Clear the output panel");

    h2(ui, "Design Principles");
    bullet(ui, t, "\u{1f512}", "Zero-trust: nothing is sent over the network, ever");
    bullet(ui, t, "\u{1f9f9}", "All key material is zeroized from memory after use");
    bullet(ui, t, "\u{26a1}", "Background threading for slow operations (RSA, Argon2)");
    bullet(ui, t, "\u{1f3a8}", "Dark & Light themes \u{2014} toggle with the button top-right");
    bullet(ui, t, "\u{1f4e6}", "Single binary, no installer, no config files needed");

    divider(ui, t);
    h2(ui, "Quick Reference");
    bullet(ui, t, "\u{1f512}", "Encrypt \u{2014} AES-256-GCM or ChaCha20-Poly1305");
    bullet(ui, t, "\u{270d}\u{fe0f}", "Sign \u{2014} Ed25519 or RSA-PSS digital signatures");
    bullet(ui, t, "\u{1f511}", "Keys \u{2014} Generate AES, RSA, Ed25519, passwords");
    bullet(ui, t, "\u{1f4e6}", "JWT \u{2014} Decode & verify JSON Web Tokens");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "HMAC \u{2014} SHA-256/512 message authentication");
    bullet(ui, t, "\u{1f510}", "Passwords \u{2014} bcrypt & Argon2id hashing");
    bullet(ui, t, "\u{23f0}", "TOTP \u{2014} 2FA code generation (SHA-1/SHA-256)");
    bullet(ui, t, "\u{1f4dc}", "Certs \u{2014} X.509 certificate inspection");
    bullet(ui, t, "\u{1f527}", "Tools \u{2014} Strength checker, fingerprint, hex, wipe");
}

// ───────────────────────────────────────────────────────────────
// 1 — ENCRYPTION
// ───────────────────────────────────────────────────────────────
fn help_encryption(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f512} Encryption & Decryption");
    p(ui, t, "Symmetric authenticated encryption with passphrase-based key derivation.");

    h2(ui, "AES-256-GCM");
    bullet(ui, t, "\u{2705}", "NIST approved \u{2014} US government standard");
    bullet(ui, t, "\u{1f4cf}", "256-bit key + 96-bit nonce + authentication tag");
    bullet(ui, t, "\u{26a1}", "Hardware-accelerated AES-NI on modern CPUs");
    p(ui, t, "Best for: general purpose encryption, file protection, maximum interop.");

    h2(ui, "ChaCha20-Poly1305");
    bullet(ui, t, "\u{2705}", "Designed by Daniel Bernstein \u{2014} no timing side-channels");
    bullet(ui, t, "\u{1f4cf}", "256-bit key + 96-bit nonce + Poly1305 MAC");
    bullet(ui, t, "\u{1f4f1}", "Faster in software when AES-NI is unavailable");
    p(ui, t, "Best for: mobile, embedded, ARM, or non-Intel platforms.");

    h2(ui, "Key Derivation (Argon2id)");
    bullet(ui, t, "\u{1f9e0}", "Memory-hard: 64 MiB RAM, 3 iterations, 4 parallel lanes");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "Makes brute-force / GPU attacks extremely expensive");
    bullet(ui, t, "\u{1f9c2}", "Random salt stored alongside ciphertext (safe)");

    h2(ui, "How It Works");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Encrypt: passphrase \u{2192} Argon2id \u{2192} 256-bit key \u{2192} cipher \u{2192} Base64");
    bullet(ui, t, "\u{2b05}\u{fe0f}", "Decrypt: Base64 \u{2192} extract salt + nonce \u{2192} Argon2id \u{2192} plaintext");

    h2(ui, "Passphrase Requirements");
    bullet(ui, t, "\u{1f4cf}", "Minimum 8 characters");
    bullet(ui, t, "\u{1f524}", "At least 2 of: uppercase, lowercase, digits, symbols");
    p(ui, t, "Tip: use the Strength tool to evaluate passphrases before encrypting.");
}

// ───────────────────────────────────────────────────────────────
// 2 — SIGNING
// ───────────────────────────────────────────────────────────────
fn help_signing(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{270d}\u{fe0f} Digital Signatures");
    p(ui, t, "Prove authorship and detect tampering without sharing secrets.");

    h2(ui, "Ed25519 (Recommended)");
    bullet(ui, t, "\u{26a1}", "Blazing fast: sign + verify in microseconds");
    bullet(ui, t, "\u{1f4cf}", "Fixed 256-bit keys, 64-byte signatures");
    bullet(ui, t, "\u{1f512}", "Deterministic \u{2014} same input always produces same signature");
    p(ui, t, "Best for: general signing, SSH keys, software releases, APIs.");

    h2(ui, "RSA-PSS with SHA-256");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "IND-CCA2 secure \u{2014} upgraded from legacy PKCS#1 v1.5");
    bullet(ui, t, "\u{1f4cf}", "2048\u{2013}8192 bit keys, variable signature size");
    bullet(ui, t, "\u{1f504}", "Randomized padding for extra security");
    p(ui, t, "Best for: legacy-system interop, enterprise requirements.");

    h2(ui, "Workflow");
    bullet(ui, t, "1\u{fe0f}\u{20e3}", "Generate a key pair in the Keys tab");
    bullet(ui, t, "2\u{fe0f}\u{20e3}", "Paste the private key + your data \u{2192} Sign");
    bullet(ui, t, "3\u{fe0f}\u{20e3}", "Share: data + signature + public key");
    bullet(ui, t, "4\u{fe0f}\u{20e3}", "Recipient: paste all three \u{2192} Verify");

    h2(ui, "\u{26a0}\u{fe0f} RSA Advisory (RUSTSEC-2023-0071)");
    p(ui, t, "The rsa crate has a known timing side-channel (Marvin Attack).");
    p(ui, t, "Affects: RSA PKCS#1 v1.5 decryption only.");
    p(ui, t, "We mitigate by using PSS for signing and OAEP for encryption.");
    p(ui, t, "Tracking: github.com/RustCrypto/RSA/issues/19");
}

// ───────────────────────────────────────────────────────────────
// 3 — KEYS
// ───────────────────────────────────────────────────────────────
fn help_keys(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f511} Key Generation");
    p(ui, t, "All keys are generated using OS-level CSPRNG (cryptographically secure).");

    h2(ui, "AES-128 / AES-256");
    bullet(ui, t, "\u{1f4cf}", "128-bit (32 hex) or 256-bit (64 hex) symmetric keys");
    bullet(ui, t, "\u{1f504}", "Fresh random key each time \u{2014} no two are ever the same");
    p(ui, t, "Use for: encrypting data with AES-GCM in other tools or APIs.");

    h2(ui, "RSA Key Pair");
    bullet(ui, t, "\u{1f4cf}", "2048, 3072, 4096, or 8192 bits");
    bullet(ui, t, "\u{1f4c4}", "PEM-encoded: PKCS#8 (private) + SPKI (public)");
    bullet(ui, t, "\u{23f3}", "Generation runs in background thread (RSA is slow)");
    p(ui, t, "Use for: asymmetric encryption, digital signatures.");

    h2(ui, "Ed25519 Key Pair");
    bullet(ui, t, "\u{26a1}", "Instant generation \u{2014} always 256-bit");
    bullet(ui, t, "\u{1f4c4}", "PEM-encoded: PKCS#8 (private) + SPKI (public)");
    p(ui, t, "Use for: signing, SSH keys, lightweight authentication.");

    h2(ui, "Random Hex");
    bullet(ui, t, "\u{1f522}", "Any length from 1\u{2013}128 bytes (2\u{2013}256 hex chars)");
    p(ui, t, "Use for: API keys, tokens, nonces, session IDs.");

    h2(ui, "Password Generator");
    bullet(ui, t, "\u{1f3b2}", "Crypto-random with guaranteed character diversity");
    bullet(ui, t, "\u{1f524}", "Always includes: uppercase + lowercase + digit + symbol");
    bullet(ui, t, "\u{1f4cf}", "Configurable length (8\u{2013}128 characters)");
    p(ui, t, "Use for: account passwords, database credentials, secrets.");

    h2(ui, "Security");
    bullet(ui, t, "\u{1f9f9}", "Private keys are wrapped in Zeroizing<String>");
    bullet(ui, t, "\u{1f512}", "Key buffers zeroized from memory immediately after use");
}

// ───────────────────────────────────────────────────────────────
// 4 — JWT
// ───────────────────────────────────────────────────────────────
fn help_jwt(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f4e6} JSON Web Tokens (JWT)");
    p(ui, t, "Inspect, decode, and verify JWTs used in APIs and authentication.");

    h2(ui, "Decode (No Verification)");
    bullet(ui, t, "\u{1f50d}", "Splits token into header.payload.signature");
    bullet(ui, t, "\u{1f4cb}", "Pretty-prints JSON with indentation");
    bullet(ui, t, "\u{26a0}\u{fe0f}", "Does NOT check signature validity");
    p(ui, t, "Use for: debugging tokens, inspecting claims and expiry.");

    h2(ui, "Verify (HMAC-SHA256)");
    bullet(ui, t, "\u{2705}", "Decodes AND validates the signature");
    bullet(ui, t, "\u{1f511}", "Enter the shared secret used to sign the token");
    bullet(ui, t, "\u{2705}\u{274c}", "Shows VALID or INVALID with decoded content");
    p(ui, t, "Use for: validating tokens before trusting claims.");

    h2(ui, "What's in a JWT?");
    bullet(ui, t, "\u{1f4e6}", "Header: algorithm + token type (e.g., HS256)");
    bullet(ui, t, "\u{1f4cb}", "Payload: claims (sub, iat, exp, custom data)");
    bullet(ui, t, "\u{270d}\u{fe0f}", "Signature: HMAC or RSA proof of integrity");
}

// ───────────────────────────────────────────────────────────────
// 5 — HMAC
// ───────────────────────────────────────────────────────────────
fn help_hmac(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f6e1}\u{fe0f} HMAC Authentication");
    p(ui, t, "Hash-based Message Authentication Code \u{2014} prove a message is genuine.");

    h2(ui, "Algorithms");
    bullet(ui, t, "\u{1f535}", "SHA-256 \u{2014} 256-bit MAC (64 hex chars)");
    bullet(ui, t, "\u{1f7e3}", "SHA-512 \u{2014} 512-bit MAC (128 hex chars)");

    h2(ui, "Sign (Compute)");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Enter message + secret key \u{2192} get hex MAC");
    p(ui, t, "Share the MAC alongside your message for the recipient to verify.");

    h2(ui, "Verify");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Enter message + key + expected MAC hex");
    bullet(ui, t, "\u{2705}", "VALID = MAC matches (message is authentic)");
    bullet(ui, t, "\u{274c}", "INVALID = message was tampered or wrong key");

    h2(ui, "Security");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "Comparison uses raw-byte constant-time equality (subtle crate)");
    bullet(ui, t, "\u{23f1}\u{fe0f}", "Prevents timing attacks \u{2014} no information leaks from comparison speed");
    p(ui, t, "Note: HMAC requires both parties to share the same secret key.");
}

// ───────────────────────────────────────────────────────────────
// 6 — PASSWORDS
// ───────────────────────────────────────────────────────────────
fn help_passwords(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f510} Password Hashing");
    p(ui, t, "One-way hashing for storing passwords securely. Cannot be reversed.");

    h2(ui, "bcrypt");
    bullet(ui, t, "\u{1f4cf}", "Cost factor 4\u{2013}31 (default 12 = ~250ms)");
    bullet(ui, t, "\u{1f9c2}", "Built-in salt \u{2014} same password gives different hash each time");
    bullet(ui, t, "\u{1f3e2}", "Industry standard for web applications");
    p(ui, t, "Best for: user login systems, web APIs.");

    h2(ui, "Argon2id");
    bullet(ui, t, "\u{1f9e0}", "Memory-hard: 19 MiB RAM, 2 iterations by default");
    bullet(ui, t, "\u{1f3c6}", "Winner of the Password Hashing Competition (2015)");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "Resists GPU/ASIC brute-force attacks");
    p(ui, t, "Best for: new projects, high-security applications.");

    h2(ui, "Hash (Mode)");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Enter password \u{2192} get hashed output");
    bullet(ui, t, "\u{23f3}", "Runs in background thread (won't freeze the UI)");

    h2(ui, "Verify (Mode)");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Enter password + stored hash \u{2192} MATCH or NO MATCH");
    p(ui, t, "Tip: store the full hash output (including $2b$ or $argon2id$ prefix).");
}

// ───────────────────────────────────────────────────────────────
// 7 — TOTP
// ───────────────────────────────────────────────────────────────
fn help_totp(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{23f0} TOTP 2FA Codes");
    p(ui, t, "Time-based One-Time Passwords for two-factor authentication.");

    h2(ui, "What is TOTP?");
    bullet(ui, t, "\u{1f4f1}", "The 6/8 digit codes used by Google Authenticator, Authy, etc.");
    bullet(ui, t, "\u{23f1}\u{fe0f}", "Code changes every 30 or 60 seconds");
    bullet(ui, t, "\u{1f511}", "Based on a shared Base32 secret + current time");

    h2(ui, "Configuration");
    bullet(ui, t, "\u{1f522}", "Digits: 6 (standard) or 8 (extra security)");
    bullet(ui, t, "\u{23f0}", "Period: 30s (standard) or 60s");
    bullet(ui, t, "\u{1f9ee}", "Hash: SHA-1 (most compatible) or SHA-256 (stronger)");

    h2(ui, "Usage");
    bullet(ui, t, "1\u{fe0f}\u{20e3}", "Enter your Base32 secret (from authenticator setup QR)");
    bullet(ui, t, "2\u{fe0f}\u{20e3}", "Choose digits, period, and hash algorithm");
    bullet(ui, t, "3\u{fe0f}\u{20e3}", "Click Generate Code \u{2192} see current code + countdown");

    h2(ui, "SHA-1 vs SHA-256");
    bullet(ui, t, "\u{1f7e2}", "SHA-1: maximum compatibility (Google, GitHub, etc.)");
    bullet(ui, t, "\u{1f7e3}", "SHA-256: stronger hash, but not all services support it");
    p(ui, t, "Tip: short secrets are automatically padded to meet the algorithm's minimum.");
}

// ───────────────────────────────────────────────────────────────
// 8 — CERTS
// ───────────────────────────────────────────────────────────────
fn help_certs(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f4dc} X.509 Certificate Inspector");
    p(ui, t, "Inspect TLS/SSL certificates without leaving the app.");

    h2(ui, "Inspect (PEM Text)");
    bullet(ui, t, "\u{1f4cb}", "Paste a PEM certificate (-----BEGIN CERTIFICATE-----)");
    bullet(ui, t, "\u{1f50d}", "Shows: subject, issuer, serial, validity dates");
    bullet(ui, t, "\u{1f4c5}", "Checks if expired and shows days remaining");

    h2(ui, "Inspect (File)");
    bullet(ui, t, "\u{1f4c2}", "Browse to a .pem or .crt file");
    bullet(ui, t, "\u{1f4cb}", "Same output as PEM text mode");

    h2(ui, "What You'll See");
    bullet(ui, t, "\u{1f464}", "Subject: who the cert is issued to (CN, O)");
    bullet(ui, t, "\u{1f3e2}", "Issuer: the Certificate Authority");
    bullet(ui, t, "\u{1f4c5}", "Not Before / Not After: validity window");
    bullet(ui, t, "\u{1f522}", "Serial number: unique cert identifier");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "CA flag: whether it can sign other certificates");
}

// ───────────────────────────────────────────────────────────────
// 9 — TOOLS
// ───────────────────────────────────────────────────────────────
fn help_tools(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{1f527} Utility Tools");
    p(ui, t, "Additional crypto utilities for everyday development work.");

    h2(ui, "Passphrase Strength Checker");
    bullet(ui, t, "\u{1f4ca}", "Real-time analysis as you type");
    bullet(ui, t, "\u{1f3af}", "Ratings: CRITICALLY WEAK \u{2192} WEAK \u{2192} FAIR \u{2192} GOOD \u{2192} STRONG \u{2192} MILITARY-GRADE");
    bullet(ui, t, "\u{2705}\u{274c}", "Shows checkmarks for: uppercase, lowercase, digits, symbols");
    p(ui, t, "Based on length + character variety (same algorithm as the encryption guard).");

    h2(ui, "Key Fingerprint");
    bullet(ui, t, "\u{1f91e}", "SHA-256 hash of any data \u{2014} use to identify keys or files");
    bullet(ui, t, "\u{1f4cb}", "Colon-separated hex format (AA:BB:CC:...)");
    p(ui, t, "Use for: verifying public key identity, comparing file integrity.");

    h2(ui, "Hex Encode / Decode");
    bullet(ui, t, "\u{27a1}\u{fe0f}", "Encode: text \u{2192} hex string (e.g., 48656c6c6f)");
    bullet(ui, t, "\u{2b05}\u{fe0f}", "Decode: hex string \u{2192} text");
    p(ui, t, "Useful for inspecting binary data or preparing inputs for other tools.");

    h2(ui, "Secure File Wipe");
    bullet(ui, t, "\u{26a0}\u{fe0f}", "IRREVERSIBLE \u{2014} overwrites file with 3 passes of random data");
    bullet(ui, t, "\u{1f5d1}\u{fe0f}", "Then deletes the file from disk");
    bullet(ui, t, "\u{2705}", "Requires confirmation checkbox before execution");
    p(ui, t, "Use for: destroying sensitive files (keys, certs, secrets).");
}

// ───────────────────────────────────────────────────────────────
// 10 — ABOUT
// ───────────────────────────────────────────────────────────────
fn help_about(ui: &mut egui::Ui, t: Theme) {
    h1(ui, t, "\u{2139}\u{fe0f} About QuickCrypt");
    ui.label(RichText::new(format!("v{VERSION}")).size(14.0).color(C::dim(t)));
    ui.add_space(4.0);
    ui.label(RichText::new(BRAND).size(16.0).color(C::ACCENT).strong());

    h2(ui, "What is QuickCrypt?");
    p(ui, t, "A military-grade cryptographic toolkit that runs entirely offline.");
    p(ui, t, "Built in pure Rust — no C dependencies, no network calls, no telemetry.");

    h2(ui, "Feature Summary");
    bullet(ui, t, "\u{1f512}", "AES-256-GCM & ChaCha20-Poly1305 encryption");
    bullet(ui, t, "\u{270d}\u{fe0f}", "Ed25519 & RSA-PSS (IND-CCA2) digital signatures");
    bullet(ui, t, "\u{1f511}", "CSPRNG key generation (AES, RSA, Ed25519, passwords)");
    bullet(ui, t, "\u{1f4e6}", "JWT decode & HMAC-SHA256 verify");
    bullet(ui, t, "\u{1f6e1}\u{fe0f}", "HMAC-SHA256/512 with constant-time comparison");
    bullet(ui, t, "\u{1f510}", "bcrypt & Argon2id password hashing");
    bullet(ui, t, "\u{23f0}", "TOTP 2FA (SHA-1 & SHA-256)");
    bullet(ui, t, "\u{1f4dc}", "X.509 certificate inspection");
    bullet(ui, t, "\u{1f527}", "Passphrase strength, fingerprint, hex, secure wipe");

    h2(ui, "Security Architecture");
    bullet(ui, t, "\u{1f9f9}", "Private keys wrapped in Zeroizing<String>");
    bullet(ui, t, "\u{23f1}\u{fe0f}", "HMAC uses raw-byte constant-time comparison");
    bullet(ui, t, "\u{26a1}", "Background threading for RSA keygen & password hashing");
    bullet(ui, t, "\u{26a0}\u{fe0f}", "rsa 0.9 RUSTSEC-2023-0071 \u{2014} see Signing help for details");

    divider(ui, t);
    h3(ui, t, "Command Line Interface");
    p(ui, t, "Full CLI available: qc --help (same engine, terminal interface).");

    h2(ui, "Keyboard Shortcuts");
    kbd(ui, t, "Ctrl+Enter", "Execute current action");
    kbd(ui, t, "Ctrl+L", "Clear output");

    h2(ui, "License & Credits");
    p(ui, t, "MIT License \u{2014} Free & Open Source Software");
    p(ui, t, "Built with: Rust, eframe/egui, ring, rsa, ed25519-dalek");

    h2(ui, "Sister Project");
    bullet(ui, t, "\u{1f504}", "QuickTransform (qt) \u{2014} Encode, Decode, Hash");
}
