use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Sha256, Digest};
use zeroize::Zeroize;

/// Generate random bytes and return them as a hex string.
pub fn generate_random_hex(num_bytes: usize) -> String {
    if num_bytes == 0 {
        return String::new();
    }
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    let hex = crate::hex_encode(&buf);
    buf.zeroize();
    hex
}

/// Generate a 128-bit (16 byte) AES key as hex.
pub fn generate_aes128() -> String {
    generate_random_hex(16)
}

/// Generate a 256-bit (32 byte) AES key as hex.
pub fn generate_aes256() -> String {
    generate_random_hex(32)
}

/// Character sets for password generation.
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

/// Generate a cryptographically secure random password.
///
/// Guarantees at least one character from each category
/// (uppercase, lowercase, digit, symbol) when length >= 4.
pub fn generate_password(length: usize) -> Result<String, String> {
    if length < 8 {
        return Err("Password length must be at least 8 characters".into());
    }

    let all_chars: Vec<u8> = [UPPER, LOWER, DIGITS, SYMBOLS].concat();
    let mut password = Vec::with_capacity(length);

    // Guarantee at least one from each category
    password.push(random_from(UPPER));
    password.push(random_from(LOWER));
    password.push(random_from(DIGITS));
    password.push(random_from(SYMBOLS));

    // Fill the rest
    for _ in 4..length {
        password.push(random_from(&all_chars));
    }

    // Shuffle using Fisher-Yates
    for i in (1..password.len()).rev() {
        let j = random_index(i + 1);
        password.swap(i, j);
    }

    String::from_utf8(password).map_err(|_| "Password generation failed".into())
}

fn random_from(chars: &[u8]) -> u8 {
    chars[random_index(chars.len())]
}

fn random_index(bound: usize) -> usize {
    let mut buf = [0u8; 8];
    OsRng.fill_bytes(&mut buf);
    usize::from_le_bytes(buf) % bound
}

/// Compute a SHA-256 fingerprint of key material (hex-encoded).
/// Useful for comparing keys without exposing the key itself.
pub fn fingerprint(key_data: &[u8]) -> String {
    let hash = Sha256::digest(key_data);
    let hex = crate::hex_encode(&hash);
    // Format as colon-separated pairs for readability: "ab:cd:ef:..."
    hex.as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or("??"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_correct_length() {
        let key = generate_aes128();
        assert_eq!(key.len(), 32); // 16 bytes = 32 hex chars
    }

    #[test]
    fn aes256_correct_length() {
        let key = generate_aes256();
        assert_eq!(key.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn random_hex_correct_length() {
        let hex = generate_random_hex(8);
        assert_eq!(hex.len(), 16); // 8 bytes = 16 hex chars
    }

    #[test]
    fn random_hex_zero_bytes() {
        let hex = generate_random_hex(0);
        assert_eq!(hex.len(), 0);
    }

    #[test]
    fn keys_are_unique() {
        let a = generate_aes256();
        let b = generate_aes256();
        assert_ne!(a, b);
    }

    #[test]
    fn hex_is_valid() {
        let hex = generate_random_hex(32);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn password_minimum_length() {
        assert!(generate_password(7).is_err());
        assert!(generate_password(8).is_ok());
    }

    #[test]
    fn password_correct_length() {
        let pw = generate_password(16).unwrap();
        assert_eq!(pw.len(), 16);
    }

    #[test]
    fn password_has_all_categories() {
        let pw = generate_password(32).unwrap();
        assert!(pw.chars().any(|c| c.is_uppercase()), "missing uppercase");
        assert!(pw.chars().any(|c| c.is_lowercase()), "missing lowercase");
        assert!(pw.chars().any(|c| c.is_ascii_digit()), "missing digit");
        assert!(
            pw.chars().any(|c| !c.is_alphanumeric()),
            "missing symbol"
        );
    }

    #[test]
    fn passwords_are_unique() {
        let a = generate_password(16).unwrap();
        let b = generate_password(16).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_is_consistent() {
        let data = b"test key material";
        let fp1 = fingerprint(data);
        let fp2 = fingerprint(data);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_format() {
        let fp = fingerprint(b"test");
        assert!(fp.contains(":"));
        assert_eq!(fp.len(), 32 * 2 + 31); // 64 hex chars + 31 colons
    }

    #[test]
    fn different_data_different_fingerprints() {
        let fp1 = fingerprint(b"key1");
        let fp2 = fingerprint(b"key2");
        assert_ne!(fp1, fp2);
    }
}
