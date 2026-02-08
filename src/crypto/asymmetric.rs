use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::pkcs8::spki::EncodePublicKey;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pss::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey, Signature as PssSignature};
use rsa::signature::SignatureEncoding;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use zeroize::Zeroizing;

// ── RSA Key Generation ───────────────────────────────────────────────

pub struct RsaKeyPair {
    pub private_pem: Zeroizing<String>,
    pub public_pem: String,
}

/// Minimum RSA key size — anything below 2048 is considered insecure (NIST SP 800-57).
const MIN_RSA_BITS: usize = 2048;
/// Maximum RSA key size — 8192 is the practical upper bound.
const MAX_RSA_BITS: usize = 8192;

pub fn generate_rsa(bits: usize) -> Result<RsaKeyPair, String> {
    if bits < MIN_RSA_BITS {
        return Err(format!(
            "RSA key size {bits} is insecure. Minimum is {MIN_RSA_BITS} bits (NIST SP 800-57)."
        ));
    }
    if bits > MAX_RSA_BITS {
        return Err(format!(
            "RSA key size {bits} exceeds maximum of {MAX_RSA_BITS} bits."
        ));
    }
    if !bits.is_multiple_of(1024) {
        return Err("RSA key size must be a multiple of 1024.".into());
    }

    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| format!("RSA key generation failed: {e}"))?;
    let public_key = RsaPublicKey::from(&private_key);

    let private_pem = private_key
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .map_err(|e| format!("Failed to encode private key: {e}"))?
        .to_string();
    let public_pem = public_key
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .map_err(|e| format!("Failed to encode public key: {e}"))?;

    Ok(RsaKeyPair {
        private_pem: Zeroizing::new(private_pem),
        public_pem,
    })
}

// ── RSA Encrypt / Decrypt (OAEP-SHA256 — IND-CCA2 secure) ───────────

pub fn rsa_encrypt(plaintext: &[u8], public_pem: &str) -> Result<Vec<u8>, String> {
    let public_key = RsaPublicKey::from_pkcs1_pem(public_pem)
        .map_err(|e| format!("Invalid RSA public key: {e}"))?;
    let mut rng = OsRng;
    let padding = Oaep::new::<Sha256>();
    public_key
        .encrypt(&mut rng, padding, plaintext)
        .map_err(|e| format!("RSA encryption failed: {e}"))
}

pub fn rsa_decrypt(ciphertext: &[u8], private_pem: &str) -> Result<Vec<u8>, String> {
    let private_key = RsaPrivateKey::from_pkcs1_pem(private_pem)
        .map_err(|e| format!("Invalid RSA private key: {e}"))?;
    let padding = Oaep::new::<Sha256>();
    private_key
        .decrypt(padding, ciphertext)
        .map_err(|e| format!("RSA decryption failed: {e}"))
}

// ── RSA Sign / Verify (PSS with SHA-256 — IND-CCA2 secure) ──────────

pub fn rsa_sign(data: &[u8], private_pem: &str) -> Result<Vec<u8>, String> {
    use rsa::signature::RandomizedSigner;
    let private_key = RsaPrivateKey::from_pkcs1_pem(private_pem)
        .map_err(|e| format!("Invalid RSA private key: {e}"))?;
    let signing_key = RsaSigningKey::<Sha256>::new(private_key);
    let mut rng = OsRng;
    let signature = signing_key.sign_with_rng(&mut rng, data);
    Ok(signature.to_vec())
}

pub fn rsa_verify(data: &[u8], signature: &[u8], public_pem: &str) -> Result<bool, String> {
    use rsa::signature::Verifier;
    let public_key = RsaPublicKey::from_pkcs1_pem(public_pem)
        .map_err(|e| format!("Invalid RSA public key: {e}"))?;
    let verifying_key = RsaVerifyingKey::<Sha256>::new(public_key);
    let sig = PssSignature::try_from(signature)
        .map_err(|e| format!("Invalid signature format: {e}"))?;
    Ok(verifying_key.verify(data, &sig).is_ok())
}

// ── Ed25519 Key Generation ───────────────────────────────────────────

pub struct Ed25519KeyPair {
    pub private_pem: Zeroizing<String>,
    pub public_pem: String,
}

pub fn generate_ed25519() -> Result<Ed25519KeyPair, String> {
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();

    let private_pem = signing_key
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| format!("Failed to encode Ed25519 private key: {e}"))?
        .to_string();

    let public_pem = verifying_key
        .to_public_key_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| format!("Failed to encode Ed25519 public key: {e}"))?;

    Ok(Ed25519KeyPair {
        private_pem: Zeroizing::new(private_pem),
        public_pem,
    })
}

// ── Ed25519 Sign / Verify ────────────────────────────────────────────

pub fn ed25519_sign(data: &[u8], private_pem: &str) -> Result<Vec<u8>, String> {
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let signing_key = SigningKey::from_pkcs8_pem(private_pem)
        .map_err(|e| format!("Invalid Ed25519 private key: {e}"))?;
    let signature = signing_key.sign(data);
    Ok(signature.to_vec())
}

pub fn ed25519_verify(data: &[u8], signature: &[u8], public_pem: &str) -> Result<bool, String> {
    use ed25519_dalek::pkcs8::spki::DecodePublicKey;
    let verifying_key = VerifyingKey::from_public_key_pem(public_pem)
        .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;
    let sig = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|e| format!("Invalid signature: {e}"))?;
    Ok(verifying_key.verify(data, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_keygen_2048() {
        let kp = generate_rsa(2048).unwrap();
        assert!(kp.private_pem.contains("BEGIN RSA PRIVATE KEY"));
        assert!(kp.public_pem.contains("BEGIN RSA PUBLIC KEY"));
    }

    #[test]
    fn rsa_rejects_weak_key_size() {
        assert!(generate_rsa(1024).is_err());
        assert!(generate_rsa(512).is_err());
    }

    #[test]
    fn rsa_rejects_invalid_key_size() {
        assert!(generate_rsa(3000).is_err()); // not multiple of 1024
        assert!(generate_rsa(16384).is_err()); // too large
    }

    #[test]
    fn rsa_encrypt_decrypt_roundtrip() {
        let kp = generate_rsa(2048).unwrap();
        let plaintext = b"hello RSA with OAEP";
        let ct = rsa_encrypt(plaintext, &kp.public_pem).unwrap();
        let pt = rsa_decrypt(&ct, &kp.private_pem).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn rsa_encrypt_different_each_time() {
        let kp = generate_rsa(2048).unwrap();
        let ct1 = rsa_encrypt(b"test", &kp.public_pem).unwrap();
        let ct2 = rsa_encrypt(b"test", &kp.public_pem).unwrap();
        assert_ne!(ct1, ct2); // OAEP is randomized
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        let kp = generate_rsa(2048).unwrap();
        let data = b"sign this document";
        let sig = rsa_sign(data, &kp.private_pem).unwrap();
        assert!(rsa_verify(data, &sig, &kp.public_pem).unwrap());
    }

    #[test]
    fn rsa_verify_tampered_data() {
        let kp = generate_rsa(2048).unwrap();
        let sig = rsa_sign(b"original", &kp.private_pem).unwrap();
        assert!(!rsa_verify(b"tampered", &sig, &kp.public_pem).unwrap());
    }

    #[test]
    fn ed25519_keygen() {
        let kp = generate_ed25519().unwrap();
        assert!(kp.private_pem.contains("BEGIN PRIVATE KEY"));
        assert!(kp.public_pem.contains("BEGIN PUBLIC KEY"));
    }

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        let kp = generate_ed25519().unwrap();
        let data = b"sign this with ed25519";
        let sig = ed25519_sign(data, &kp.private_pem).unwrap();
        assert!(ed25519_verify(data, &sig, &kp.public_pem).unwrap());
    }

    #[test]
    fn ed25519_verify_tampered_data() {
        let kp = generate_ed25519().unwrap();
        let sig = ed25519_sign(b"original", &kp.private_pem).unwrap();
        assert!(!ed25519_verify(b"tampered", &sig, &kp.public_pem).unwrap());
    }
}
