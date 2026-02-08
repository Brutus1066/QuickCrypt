//! # QuickCrypt
//!
//! Military-grade offline encryption & key management library.
//!
//! ## LAZYFROG-kindware.dev
//! Free and open source under MIT license.
//!
//! ## Features
//! - AES-256-GCM & ChaCha20-Poly1305 symmetric encryption
//! - RSA (OAEP-SHA256) & Ed25519 asymmetric encryption/signing
//! - JWT decode & verify, HMAC-SHA256/SHA512
//! - TOTP 2FA, certificate inspection, password hashing
//! - Secure file wipe, key generation, passphrase strength analysis

pub mod crypto;

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Application name
pub const APP_NAME: &str = "QuickCrypt";

/// Application title for the GUI window
pub const APP_TITLE: &str = "QuickCrypt — Military-Grade Crypto Toolkit";

/// Branding label
pub const BRAND: &str = "LAZYFROG-kindware.dev";

/// Encode bytes as lowercase hex string.
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a hex string to bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("Hex must have even length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("Bad hex: {e}")))
        .collect()
}

/// Classify a passphrase into character categories.
/// Returns (has_upper, has_lower, has_digit, has_special).
pub fn char_categories(s: &str) -> (bool, bool, bool, bool) {
    let has_upper = s.chars().any(|c| c.is_uppercase());
    let has_lower = s.chars().any(|c| c.is_lowercase());
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_special = s.chars().any(|c| !c.is_alphanumeric());
    (has_upper, has_lower, has_digit, has_special)
}
