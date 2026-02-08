use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

pub enum HmacAlgorithm {
    Sha256,
    Sha512,
}

impl std::str::FromStr for HmacAlgorithm {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(format!(
                "Unsupported HMAC algorithm: {other}. Use sha256 or sha512."
            )),
        }
    }
}

impl HmacAlgorithm {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }
}

/// Compute an HMAC and return the result as a hex string.
pub fn sign(algorithm: &HmacAlgorithm, message: &[u8], key: &[u8]) -> Result<String, String> {
    if key.is_empty() {
        return Err("HMAC key cannot be empty".into());
    }
    match algorithm {
        HmacAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).map_err(|e| format!("HMAC init failed: {e}"))?;
            mac.update(message);
            Ok(crate::hex_encode(&mac.finalize().into_bytes()))
        }
        HmacAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(key).map_err(|e| format!("HMAC init failed: {e}"))?;
            mac.update(message);
            Ok(crate::hex_encode(&mac.finalize().into_bytes()))
        }
    }
}

/// Verify an HMAC against an expected hex-encoded MAC.
/// Uses the `subtle` crate for constant-time comparison (timing-attack resistant).
/// Compares raw bytes (not hex strings) to prevent timing leaks from hex encoding.
pub fn verify(
    algorithm: &HmacAlgorithm,
    message: &[u8],
    key: &[u8],
    expected_hex: &str,
) -> Result<bool, String> {
    // Decode expected hex to raw bytes first
    let expected_bytes = crate::hex_decode(expected_hex)
        .map_err(|e| format!("Invalid hex MAC: {e}"))?;

    // Compute raw HMAC bytes (not hex)
    if key.is_empty() {
        return Err("HMAC key cannot be empty".into());
    }
    let computed_bytes: Vec<u8> = match algorithm {
        HmacAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).map_err(|e| format!("HMAC init failed: {e}"))?;
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        HmacAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(key).map_err(|e| format!("HMAC init failed: {e}"))?;
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    };

    if computed_bytes.len() != expected_bytes.len() {
        return Ok(false);
    }
    Ok(computed_bytes.ct_eq(&expected_bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_sign_and_verify() {
        let mac = sign(&HmacAlgorithm::Sha256, b"hello", b"secret").unwrap();
        assert!(verify(&HmacAlgorithm::Sha256, b"hello", b"secret", &mac).unwrap());
    }

    #[test]
    fn sha512_sign_and_verify() {
        let mac = sign(&HmacAlgorithm::Sha512, b"hello", b"secret").unwrap();
        assert!(verify(&HmacAlgorithm::Sha512, b"hello", b"secret", &mac).unwrap());
    }

    #[test]
    fn wrong_key_fails_verify() {
        let mac = sign(&HmacAlgorithm::Sha256, b"hello", b"correct").unwrap();
        assert!(!verify(&HmacAlgorithm::Sha256, b"hello", b"wrong", &mac).unwrap());
    }

    #[test]
    fn wrong_message_fails_verify() {
        let mac = sign(&HmacAlgorithm::Sha256, b"original", b"key").unwrap();
        assert!(!verify(&HmacAlgorithm::Sha256, b"tampered", b"key", &mac).unwrap());
    }

    #[test]
    fn sha256_known_length() {
        let mac = sign(&HmacAlgorithm::Sha256, b"test", b"key").unwrap();
        assert_eq!(mac.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn sha512_known_length() {
        let mac = sign(&HmacAlgorithm::Sha512, b"test", b"key").unwrap();
        assert_eq!(mac.len(), 128); // 64 bytes = 128 hex chars
    }

    #[test]
    fn empty_key_rejected() {
        assert!(sign(&HmacAlgorithm::Sha256, b"msg", b"").is_err());
    }

    #[test]
    fn case_insensitive_verify() {
        let mac = sign(&HmacAlgorithm::Sha256, b"hello", b"secret").unwrap();
        let upper = mac.to_uppercase();
        assert!(verify(&HmacAlgorithm::Sha256, b"hello", b"secret", &upper).unwrap());
    }
}
