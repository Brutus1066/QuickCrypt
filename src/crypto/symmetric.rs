use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use argon2::{Argon2, Params};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use zeroize::Zeroize;

/// Format version 1: AES-256-GCM
const VERSION_AES: u8 = 1;
/// Format version 2: ChaCha20-Poly1305 (hardened alternative)
const VERSION_CHACHA: u8 = 2;
const SALT_LEN: usize = 32; // Upgraded from 16 to 32 bytes for stronger KDF
const NONCE_LEN_AES: usize = 12;
const NONCE_LEN_CHACHA: usize = 12;

/// Hardened Argon2id parameters (OWASP recommendations for high-security):
/// - 64 MiB memory cost (m=65536)
/// - 3 iterations (t=3)
/// - 4 parallel lanes (p=4)
/// - 32-byte output
fn hardened_argon2() -> Argon2<'static> {
    let params = Params::new(65536, 3, 4, Some(32))
        .expect("valid Argon2 params");
    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
}

/// Derive a 256-bit key from a passphrase using Argon2id with hardened params.
fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    hardened_argon2()
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    Ok(key)
}

/// Minimum passphrase length for encryption operations.
const MIN_PASSPHRASE_LEN: usize = 8;

/// Validate passphrase strength. Returns Ok(()) or descriptive error.
pub fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(format!(
            "Passphrase too short ({} chars). Minimum is {} characters.",
            passphrase.len(),
            MIN_PASSPHRASE_LEN
        ));
    }
    let (has_upper, has_lower, has_digit, has_special) = crate::char_categories(passphrase);

    let strength = [has_upper, has_lower, has_digit, has_special]
        .iter()
        .filter(|&&v| v)
        .count();

    if strength < 2 {
        return Err(
            "Weak passphrase. Use a mix of uppercase, lowercase, digits, and special characters."
                .into(),
        );
    }
    Ok(())
}

/// Return a passphrase strength rating string (for display).
pub fn passphrase_strength(passphrase: &str) -> &'static str {
    let len = passphrase.len();
    let (has_upper, has_lower, has_digit, has_special) = crate::char_categories(passphrase);
    let variety = [has_upper, has_lower, has_digit, has_special]
        .iter()
        .filter(|&&v| v)
        .count();

    match (len, variety) {
        (0..=7, _) => "CRITICALLY WEAK",
        (8..=11, 0..=1) => "WEAK",
        (8..=11, 2) => "FAIR",
        (8..=11, _) => "GOOD",
        (12..=15, 0..=2) => "GOOD",
        (12..=15, _) => "STRONG",
        (16.., 0..=2) => "STRONG",
        (16.., _) => "MILITARY-GRADE",
    }
}

// ── Generic Encrypt / Decrypt (shared core logic) ───────────────────

/// Cipher abstraction for encrypt_with / decrypt_with.
enum CipherKind { Aes, ChaCha }

impl CipherKind {
    fn version(&self) -> u8 {
        match self { CipherKind::Aes => VERSION_AES, CipherKind::ChaCha => VERSION_CHACHA }
    }
    fn nonce_len(&self) -> usize {
        match self { CipherKind::Aes => NONCE_LEN_AES, CipherKind::ChaCha => NONCE_LEN_CHACHA }
    }
}

fn encrypt_with(cipher: CipherKind, plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    validate_passphrase(passphrase)?;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut key = derive_key(passphrase.as_bytes(), &salt)?;

    let nonce_len = cipher.nonce_len();
    let mut nonce_bytes = vec![0u8; nonce_len];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = match cipher {
        CipherKind::Aes => {
            let c = Aes256Gcm::new_from_slice(&key)
                .map_err(|e| format!("Cipher init failed: {e}"))?;
            c.encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
                .map_err(|e| format!("Encryption failed: {e}"))?
        }
        CipherKind::ChaCha => {
            let c = ChaCha20Poly1305::new_from_slice(&key)
                .map_err(|e| format!("ChaCha20 cipher init failed: {e}"))?;
            c.encrypt(chacha20poly1305::Nonce::from_slice(&nonce_bytes), plaintext)
                .map_err(|e| format!("ChaCha20 encryption failed: {e}"))?
        }
    };

    key.zeroize();

    let mut output = Vec::with_capacity(1 + SALT_LEN + nonce_len + ciphertext.len());
    output.push(cipher.version());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn decrypt_with(cipher: CipherKind, data: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let nonce_len = cipher.nonce_len();
    let header_len = 1 + SALT_LEN + nonce_len;
    if data.len() < header_len + 16 {
        return Err(format!("Data too short to be valid {} ciphertext",
            match cipher { CipherKind::Aes => "AES-256-GCM", CipherKind::ChaCha => "ChaCha20-Poly1305" }));
    }

    let salt = &data[1..1 + SALT_LEN];
    let nonce_bytes = &data[1 + SALT_LEN..header_len];
    let ciphertext = &data[header_len..];

    let mut key = derive_key(passphrase.as_bytes(), salt)?;

    let result = match cipher {
        CipherKind::Aes => {
            let c = Aes256Gcm::new_from_slice(&key)
                .map_err(|e| format!("Cipher init failed: {e}"))?;
            c.decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
                .map_err(|_| "Decryption failed — wrong passphrase or corrupted data".to_string())
        }
        CipherKind::ChaCha => {
            let c = ChaCha20Poly1305::new_from_slice(&key)
                .map_err(|e| format!("ChaCha20 cipher init failed: {e}"))?;
            c.decrypt(chacha20poly1305::Nonce::from_slice(nonce_bytes), ciphertext)
                .map_err(|_| "Decryption failed — wrong passphrase or corrupted data".to_string())
        }
    };

    key.zeroize();
    result
}

// ── AES-256-GCM Encrypt / Decrypt ───────────────────────────────────

/// Encrypt plaintext bytes with a passphrase using AES-256-GCM.
///
/// Output format: `[1B version=0x01][32B salt][12B nonce][ciphertext+16B tag]`
pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    encrypt_with(CipherKind::Aes, plaintext, passphrase)
}

/// Decrypt ciphertext that was produced by [`encrypt`] (AES-256-GCM).
pub fn decrypt(data: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Err("Empty ciphertext".into());
    }

    let version = data[0];
    match version {
        VERSION_AES => decrypt_with(CipherKind::Aes, data, passphrase),
        VERSION_CHACHA => decrypt_with(CipherKind::ChaCha, data, passphrase),
        other => Err(format!(
            "Unsupported format version: {other}. This ciphertext may require a newer version of QuickCrypt."
        )),
    }
}

// ── ChaCha20-Poly1305 Encrypt / Decrypt (alternative cipher) ────────

/// Encrypt plaintext bytes using ChaCha20-Poly1305 (XSalsa-family).
/// Useful when AES-NI hardware acceleration is unavailable.
///
/// Output format: `[1B version=0x02][32B salt][12B nonce][ciphertext+16B tag]`
pub fn encrypt_chacha(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    encrypt_with(CipherKind::ChaCha, plaintext, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRONG_PASS: &str = "Test-Passphrase-42!";

    #[test]
    fn roundtrip_string() {
        let plaintext = b"hello, QuickCrypt!";
        let encrypted = encrypt(plaintext, STRONG_PASS).unwrap();
        let decrypted = decrypt(&encrypted, STRONG_PASS).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let encrypted = encrypt(b"secret", STRONG_PASS).unwrap();
        assert!(decrypt(&encrypted, "Wrong-Pass-99!").is_err());
    }

    #[test]
    fn empty_plaintext() {
        let encrypted = encrypt(b"", STRONG_PASS).unwrap();
        let decrypted = decrypt(&encrypted, STRONG_PASS).unwrap();
        assert_eq!(decrypted, b"");
    }

    #[test]
    fn truncated_data_fails() {
        assert!(decrypt(&[1u8; 10], STRONG_PASS).is_err());
    }

    #[test]
    fn different_encryptions_produce_different_output() {
        let a = encrypt(b"same", STRONG_PASS).unwrap();
        let b = encrypt(b"same", STRONG_PASS).unwrap();
        assert_ne!(a, b); // different salt + nonce each time
    }

    #[test]
    fn rejects_weak_passphrase() {
        assert!(encrypt(b"test", "short").is_err());
        assert!(encrypt(b"test", "abcdefgh").is_err()); // only lowercase
    }

    #[test]
    fn version_byte_is_correct() {
        let enc = encrypt(b"test", STRONG_PASS).unwrap();
        assert_eq!(enc[0], VERSION_AES);
    }

    #[test]
    fn chacha20_roundtrip() {
        let plaintext = b"hello ChaCha20!";
        let encrypted = encrypt_chacha(plaintext, STRONG_PASS).unwrap();
        assert_eq!(encrypted[0], VERSION_CHACHA);
        let decrypted = decrypt(&encrypted, STRONG_PASS).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn chacha20_wrong_passphrase_fails() {
        let encrypted = encrypt_chacha(b"secret", STRONG_PASS).unwrap();
        assert!(decrypt(&encrypted, "Wrong-Pass-99!").is_err());
    }

    #[test]
    fn chacha20_different_from_aes() {
        let aes = encrypt(b"test", STRONG_PASS).unwrap();
        let chacha = encrypt_chacha(b"test", STRONG_PASS).unwrap();
        assert_ne!(aes[0], chacha[0]); // different version bytes
    }

    #[test]
    fn large_payload_roundtrip() {
        let data = vec![0xABu8; 1_000_000]; // 1 MB
        let encrypted = encrypt(&data, STRONG_PASS).unwrap();
        let decrypted = decrypt(&encrypted, STRONG_PASS).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn empty_ciphertext_error() {
        assert!(decrypt(&[], STRONG_PASS).is_err());
    }

    #[test]
    fn unknown_version_error() {
        let mut data = encrypt(b"test", STRONG_PASS).unwrap();
        data[0] = 255; // unknown version
        assert!(decrypt(&data, STRONG_PASS).is_err());
    }

    #[test]
    fn passphrase_strength_ratings() {
        assert_eq!(passphrase_strength("short"), "CRITICALLY WEAK");
        assert_eq!(passphrase_strength("abcdefgh"), "WEAK");
        assert_eq!(passphrase_strength("Abcdefgh"), "FAIR");
        assert_eq!(passphrase_strength("Abcdefg1!"), "GOOD");
        assert_eq!(passphrase_strength("MyStr0ngP@ss!"), "STRONG");
        assert_eq!(passphrase_strength("Super$ecure_P@55w0rd!!"), "MILITARY-GRADE");
    }
}
