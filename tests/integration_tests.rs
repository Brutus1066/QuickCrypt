//! Integration tests for QuickCrypt (qc) CLI.
//!
//! These test the full encrypt/decrypt pipeline, key generation,
//! and end-to-end workflows.

use quickcrypt::crypto::{asymmetric, hmac_auth, jwt, keys, password, symmetric};

// ═══════════════════════════════════════════════════════════════════════
// Symmetric encryption round-trip
// ═══════════════════════════════════════════════════════════════════════

const STRONG_PASS: &str = "Integration-Test-42!";

#[test]
fn symmetric_aes_full_roundtrip() {
    let msg = b"The quick brown fox jumps over the lazy dog";
    let encrypted = symmetric::encrypt(msg, STRONG_PASS).unwrap();
    let decrypted = symmetric::decrypt(&encrypted, STRONG_PASS).unwrap();
    assert_eq!(decrypted, msg);
}

#[test]
fn symmetric_chacha_full_roundtrip() {
    let msg = b"ChaCha20-Poly1305 integration test";
    let encrypted = symmetric::encrypt_chacha(msg, STRONG_PASS).unwrap();
    let decrypted = symmetric::decrypt(&encrypted, STRONG_PASS).unwrap();
    assert_eq!(decrypted, msg);
}

#[test]
fn symmetric_aes_and_chacha_are_interchangeable_via_decrypt() {
    let msg = b"both ciphers decrypt transparently";
    let aes_ct = symmetric::encrypt(msg, STRONG_PASS).unwrap();
    let chacha_ct = symmetric::encrypt_chacha(msg, STRONG_PASS).unwrap();

    // decrypt() auto-detects version byte
    assert_eq!(symmetric::decrypt(&aes_ct, STRONG_PASS).unwrap(), msg);
    assert_eq!(symmetric::decrypt(&chacha_ct, STRONG_PASS).unwrap(), msg);
}

#[test]
fn symmetric_binary_data_roundtrip() {
    // Test with raw binary (non-UTF8) data
    let binary: Vec<u8> = (0..=255).collect();
    let encrypted = symmetric::encrypt(&binary, STRONG_PASS).unwrap();
    let decrypted = symmetric::decrypt(&encrypted, STRONG_PASS).unwrap();
    assert_eq!(decrypted, binary);
}

#[test]
fn symmetric_cross_cipher_wrong_passphrase() {
    let encrypted = symmetric::encrypt(b"secret", STRONG_PASS).unwrap();
    assert!(symmetric::decrypt(&encrypted, "Wrong-Passphrase-99!").is_err());

    let encrypted2 = symmetric::encrypt_chacha(b"secret", STRONG_PASS).unwrap();
    assert!(symmetric::decrypt(&encrypted2, "Wrong-Passphrase-99!").is_err());
}

// ═══════════════════════════════════════════════════════════════════════
// RSA asymmetric encryption round-trip
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn rsa_encrypt_decrypt_full_pipeline() {
    let kp = asymmetric::generate_rsa(2048).unwrap();
    let messages = vec![
        b"short".to_vec(),
        b"medium length message for RSA test".to_vec(),
        vec![0xAA; 100], // binary data
    ];

    for msg in &messages {
        let ct = asymmetric::rsa_encrypt(msg, &kp.public_pem).unwrap();
        let pt = asymmetric::rsa_decrypt(&ct, &kp.private_pem).unwrap();
        assert_eq!(&pt, msg);
    }
}

#[test]
fn rsa_sign_verify_full_pipeline() {
    let kp = asymmetric::generate_rsa(2048).unwrap();
    let data = b"Release artifact v1.0.0";
    let sig = asymmetric::rsa_sign(data, &kp.private_pem).unwrap();
    assert!(asymmetric::rsa_verify(data, &sig, &kp.public_pem).unwrap());

    // Tampered data fails
    assert!(!asymmetric::rsa_verify(b"tampered", &sig, &kp.public_pem).unwrap());
}

// ═══════════════════════════════════════════════════════════════════════
// Ed25519 signing round-trip
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn ed25519_sign_verify_full_pipeline() {
    let kp = asymmetric::generate_ed25519().unwrap();
    let data = b"Sign this release";
    let sig = asymmetric::ed25519_sign(data, &kp.private_pem).unwrap();
    assert!(asymmetric::ed25519_verify(data, &sig, &kp.public_pem).unwrap());

    // Wrong data
    assert!(!asymmetric::ed25519_verify(b"wrong data", &sig, &kp.public_pem).unwrap());
}

#[test]
fn ed25519_different_keys_different_signatures() {
    let kp1 = asymmetric::generate_ed25519().unwrap();
    let kp2 = asymmetric::generate_ed25519().unwrap();
    let data = b"same data";

    let sig1 = asymmetric::ed25519_sign(data, &kp1.private_pem).unwrap();
    let sig2 = asymmetric::ed25519_sign(data, &kp2.private_pem).unwrap();
    assert_ne!(sig1, sig2);

    // Cross-verify fails
    assert!(!asymmetric::ed25519_verify(data, &sig1, &kp2.public_pem).unwrap());
}

// ═══════════════════════════════════════════════════════════════════════
// HMAC sign/verify
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn hmac_sha256_full_pipeline() {
    let key = b"webhook-secret-key";
    let message = b"{\"event\":\"push\",\"ref\":\"refs/heads/main\"}";

    let mac = hmac_auth::sign(&hmac_auth::HmacAlgorithm::Sha256, message, key).unwrap();
    assert!(hmac_auth::verify(&hmac_auth::HmacAlgorithm::Sha256, message, key, &mac).unwrap());

    // Tampered message
    assert!(!hmac_auth::verify(
        &hmac_auth::HmacAlgorithm::Sha256,
        b"tampered",
        key,
        &mac
    )
    .unwrap());
}

// ═══════════════════════════════════════════════════════════════════════
// JWT decode/verify
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn jwt_create_and_verify_roundtrip() {
    let secret = "test-secret-key-for-jwt";
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    let claims = serde_json::json!({"sub": "user123", "role": "admin", "iat": 1700000000});
    let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes());
    let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();

    // Decode without verification
    let decoded = jwt::decode(&token).unwrap();
    assert_eq!(decoded.payload["sub"], "user123");
    assert_eq!(decoded.payload["role"], "admin");

    // Verify with correct secret
    let verified = jwt::verify(&token, secret).unwrap();
    assert_eq!(verified.payload["sub"], "user123");

    // Verify with wrong secret fails
    assert!(jwt::verify(&token, "wrong-secret").is_err());
}

// ═══════════════════════════════════════════════════════════════════════
// Key generation
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn keygen_all_types_produce_valid_output() {
    let aes128 = keys::generate_aes128();
    assert_eq!(aes128.len(), 32);
    assert!(aes128.chars().all(|c| c.is_ascii_hexdigit()));

    let aes256 = keys::generate_aes256();
    assert_eq!(aes256.len(), 64);
    assert!(aes256.chars().all(|c| c.is_ascii_hexdigit()));

    let random = keys::generate_random_hex(64);
    assert_eq!(random.len(), 128);

    let pw = keys::generate_password(24).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_uppercase()));
    assert!(pw.chars().any(|c| c.is_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_alphanumeric()));
}

// ═══════════════════════════════════════════════════════════════════════
// Password hashing
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn password_bcrypt_full_pipeline() {
    let pw = "MySecureP@ssword!";
    let hash = password::bcrypt_hash(pw, None).unwrap();
    assert!(hash.starts_with("$2b$"));
    assert!(password::bcrypt_verify(pw, &hash).unwrap());
    assert!(!password::bcrypt_verify("wrong", &hash).unwrap());
}

#[test]
fn password_argon2_full_pipeline() {
    let pw = "MySecureP@ssword!";
    let hash = password::argon2_hash(pw).unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(password::argon2_verify(pw, &hash).unwrap());
    assert!(!password::argon2_verify("wrong", &hash).unwrap());
}

// ═══════════════════════════════════════════════════════════════════════
// Passphrase strength
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn passphrase_validation_and_strength() {
    assert!(symmetric::validate_passphrase("short").is_err());
    assert!(symmetric::validate_passphrase("onlylowercase").is_err());
    assert!(symmetric::validate_passphrase("GoodPass1!").is_ok());

    assert_eq!(symmetric::passphrase_strength("ab"), "CRITICALLY WEAK");
    assert_eq!(
        symmetric::passphrase_strength("My$uper$ecureP@55w0rd"),
        "MILITARY-GRADE"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Fingerprinting
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn fingerprint_deterministic_and_unique() {
    let fp1 = keys::fingerprint(b"key-data-1");
    let fp2 = keys::fingerprint(b"key-data-1");
    let fp3 = keys::fingerprint(b"key-data-2");

    assert_eq!(fp1, fp2); // deterministic
    assert_ne!(fp1, fp3); // unique per input
    assert!(fp1.contains(":")); // formatted
}
