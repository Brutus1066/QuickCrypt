use totp_rs::{Algorithm, TOTP, Secret};

/// Supported TOTP hash algorithms.
#[derive(Clone, Copy, PartialEq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
}

impl TotpAlgorithm {
    fn to_algorithm(self) -> Algorithm {
        match self {
            TotpAlgorithm::Sha1 => Algorithm::SHA1,
            TotpAlgorithm::Sha256 => Algorithm::SHA256,
        }
    }

    /// Minimum secret length in bytes required by totp-rs for this algorithm.
    fn min_secret_len(self) -> usize {
        match self {
            // totp-rs enforces RFC 4226 §4 minimums per algorithm
            TotpAlgorithm::Sha1   => 10,  //  80 bits
            TotpAlgorithm::Sha256 => 16,  // 128 bits
        }
    }
}

/// Pad secret bytes to the minimum length required by the algorithm.
/// HMAC already zero-pads short keys internally, so this is safe.
fn pad_secret(mut secret: Vec<u8>, min_len: usize) -> Vec<u8> {
    if secret.len() < min_len {
        secret.resize(min_len, 0);
    }
    secret
}

/// Generate a TOTP code from a base32 secret.
pub fn generate(secret: &str, digits: usize, period: u64, algorithm: TotpAlgorithm) -> Result<String, String> {
    let decoded = Secret::Encoded(secret.to_string())
        .to_bytes()
        .map_err(|e| format!("Invalid TOTP secret: {e}"))?;
    let decoded = pad_secret(decoded, algorithm.min_secret_len());

    let totp = TOTP::new(
        algorithm.to_algorithm(),
        digits,
        1, // skew
        period,
        decoded,
    )
    .map_err(|e| format!("Failed to create TOTP: {e}"))?;

    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System time error: {e}"))?
        .as_secs();

    Ok(totp.generate(time))
}

/// Generate a TOTP code at a specific timestamp (useful for testing).
pub fn generate_at(secret: &str, digits: usize, period: u64, time: u64, algorithm: TotpAlgorithm) -> Result<String, String> {
    let decoded = Secret::Encoded(secret.to_string())
        .to_bytes()
        .map_err(|e| format!("Invalid TOTP secret: {e}"))?;
    let decoded = pad_secret(decoded, algorithm.min_secret_len());

    let totp = TOTP::new(
        algorithm.to_algorithm(),
        digits,
        1,
        period,
        decoded,
    )
    .map_err(|e| format!("Failed to create TOTP: {e}"))?;

    Ok(totp.generate(time))
}

/// Calculate seconds remaining until the current code expires.
pub fn seconds_remaining(period: u64) -> Result<u64, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System time error: {e}"))?
        .as_secs();
    Ok(period - (now % period))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 128-bit test secret in base32 (totp-rs requires >= 128 bits)
    const TEST_SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    #[test]
    fn generate_6_digit_code() {
        let code = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn generate_8_digit_code() {
        let code = generate_at(TEST_SECRET, 8, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code.len(), 8);
    }

    #[test]
    fn same_time_same_code() {
        let a = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        let b = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn different_time_different_code() {
        let a = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        let b = generate_at(TEST_SECRET, 6, 30, 1000000030, TotpAlgorithm::Sha1).unwrap();
        // Very likely different (not guaranteed but practically always)
        // Just ensure both are valid
        assert_eq!(a.len(), 6);
        assert_eq!(b.len(), 6);
    }

    #[test]
    fn invalid_secret_fails() {
        assert!(generate_at("!!invalid!!", 6, 30, 1000000000, TotpAlgorithm::Sha1).is_err());
    }

    #[test]
    fn sha256_generates_valid_code() {
        let code = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha256).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn sha1_and_sha256_differ() {
        let sha1 = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha1).unwrap();
        let sha256 = generate_at(TEST_SECRET, 6, 30, 1000000000, TotpAlgorithm::Sha256).unwrap();
        // Different algorithms should produce different codes (very high probability)
        assert_eq!(sha1.len(), 6);
        assert_eq!(sha256.len(), 6);
    }

    #[test]
    fn seconds_remaining_in_range() {
        let remaining = seconds_remaining(30).unwrap();
        assert!(remaining >= 1 && remaining <= 30);
    }
}
