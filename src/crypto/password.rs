//! Password hashing and verification using bcrypt and Argon2id.
//!
//! These are for *storing* password hashes (e.g., user authentication),
//! not for encryption key derivation (that's handled by symmetric.rs).

use argon2::{Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::SaltString;
use rand::rngs::OsRng;
use zeroize::Zeroize;

// ── Bcrypt ───────────────────────────────────────────────────────────

/// Hash a password using bcrypt with the specified cost factor.
/// Default cost: 12 (OWASP recommendation). Range: 4–31.
pub fn bcrypt_hash(password: &str, cost: Option<u32>) -> Result<String, String> {
    let cost = cost.unwrap_or(12);
    if !(4..=31).contains(&cost) {
        return Err(format!("Bcrypt cost must be between 4 and 31 (got {cost})"));
    }
    bcrypt::hash(password, cost).map_err(|e| format!("Bcrypt hash failed: {e}"))
}

/// Verify a password against a bcrypt hash.
pub fn bcrypt_verify(password: &str, hash: &str) -> Result<bool, String> {
    bcrypt::verify(password, hash).map_err(|e| format!("Bcrypt verify failed: {e}"))
}

// ── Argon2id ─────────────────────────────────────────────────────────

/// Hash a password using Argon2id with hardened parameters.
/// Returns a PHC-format string that includes salt and params.
pub fn argon2_hash(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|e| format!("Argon2 params: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut password_bytes = password.as_bytes().to_vec();
    let hash = argon2
        .hash_password(&password_bytes, &salt)
        .map_err(|e| format!("Argon2 hash failed: {e}"))?
        .to_string();

    password_bytes.zeroize();
    Ok(hash)
}

/// Verify a password against an Argon2id PHC hash string.
pub fn argon2_verify(password: &str, hash: &str) -> Result<bool, String> {
    let parsed_hash =
        PasswordHash::new(hash).map_err(|e| format!("Invalid Argon2 hash format: {e}"))?;

    let argon2 = Argon2::default();
    Ok(argon2.verify_password(password.as_bytes(), &parsed_hash).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_hash_and_verify() {
        let hash = bcrypt_hash("MyP@ssw0rd!", None).unwrap();
        assert!(bcrypt_verify("MyP@ssw0rd!", &hash).unwrap());
    }

    #[test]
    fn bcrypt_wrong_password() {
        let hash = bcrypt_hash("correct", None).unwrap();
        assert!(!bcrypt_verify("wrong", &hash).unwrap());
    }

    #[test]
    fn bcrypt_custom_cost() {
        let hash = bcrypt_hash("test", Some(4)).unwrap();
        assert!(bcrypt_verify("test", &hash).unwrap());
    }

    #[test]
    fn bcrypt_invalid_cost() {
        assert!(bcrypt_hash("test", Some(32)).is_err());
        assert!(bcrypt_hash("test", Some(3)).is_err());
    }

    #[test]
    fn argon2_hash_and_verify() {
        let hash = argon2_hash("SecureP@ss123").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(argon2_verify("SecureP@ss123", &hash).unwrap());
    }

    #[test]
    fn argon2_wrong_password() {
        let hash = argon2_hash("correct").unwrap();
        assert!(!argon2_verify("wrong", &hash).unwrap());
    }

    #[test]
    fn argon2_different_hashes_for_same_password() {
        let h1 = argon2_hash("same").unwrap();
        let h2 = argon2_hash("same").unwrap();
        assert_ne!(h1, h2); // random salt
    }
}
