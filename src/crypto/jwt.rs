use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;

/// Decoded JWT with its parts.
pub struct DecodedJwt {
    pub header: Value,
    pub payload: Value,
    pub signature_bytes: Vec<u8>,
}

/// Decode a JWT without verification — just inspect the contents.
pub fn decode(token: &str) -> Result<DecodedJwt, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("Invalid JWT: expected 3 dot-separated parts".into());
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("Invalid JWT header encoding: {e}"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("Invalid JWT payload encoding: {e}"))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| format!("Invalid JWT signature encoding: {e}"))?;

    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("Invalid JWT header JSON: {e}"))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid JWT payload JSON: {e}"))?;

    Ok(DecodedJwt {
        header,
        payload,
        signature_bytes,
    })
}

/// Verify a JWT with an HMAC secret (HS256/HS384/HS512).
pub fn verify(token: &str, secret: &str) -> Result<DecodedJwt, String> {
    let decoded = decode(token)?;

    let alg = decoded
        .header
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let validation_alg = match alg {
        "HS256" => jsonwebtoken::Algorithm::HS256,
        "HS384" => jsonwebtoken::Algorithm::HS384,
        "HS512" => jsonwebtoken::Algorithm::HS512,
        other => return Err(format!("Unsupported algorithm for secret verification: {other}")),
    };

    let key = jsonwebtoken::DecodingKey::from_secret(secret.as_bytes());
    let mut validation = jsonwebtoken::Validation::new(validation_alg);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();

    jsonwebtoken::decode::<Value>(token.trim(), &key, &validation)
        .map_err(|e| format!("JWT verification failed: {e}"))?;

    Ok(decoded)
}

/// Format a decoded JWT for display.
pub fn format_decoded(jwt: &DecodedJwt, verbose: bool) -> String {
    let mut output = String::new();

    output.push_str("Header:\n");
    output.push_str(&serde_json::to_string_pretty(&jwt.header).unwrap_or_default());
    output.push('\n');

    output.push_str("\nPayload:\n");
    output.push_str(&serde_json::to_string_pretty(&jwt.payload).unwrap_or_default());
    output.push('\n');

    // Show human-readable timestamps
    if let Some(exp) = jwt.payload.get("exp").and_then(|v| v.as_i64()) {
        output.push_str(&format!("\nExpires: {}\n", format_timestamp(exp)));
    }
    if let Some(iat) = jwt.payload.get("iat").and_then(|v| v.as_i64()) {
        output.push_str(&format!("Issued:  {}\n", format_timestamp(iat)));
    }

    if verbose {
        output.push_str(&format!(
            "\nSignature ({} bytes): {}\n",
            jwt.signature_bytes.len(),
            crate::hex_encode(&jwt.signature_bytes)
        ));
    }

    output
}

fn format_timestamp(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("{ts} (invalid timestamp)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_token(secret: &str) -> String {
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        let claims = serde_json::json!({
            "sub": "1234567890",
            "name": "Test",
            "iat": 1516239022
        });
        let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes());
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    #[test]
    fn decode_valid_jwt() {
        let token = make_test_token("secret");
        let decoded = decode(&token).unwrap();
        assert_eq!(decoded.header["alg"], "HS256");
        assert_eq!(decoded.payload["sub"], "1234567890");
        assert_eq!(decoded.payload["name"], "Test");
    }

    #[test]
    fn decode_invalid_jwt() {
        assert!(decode("not.a.valid-jwt!").is_err());
        assert!(decode("onlytwoparts.here").is_err());
    }

    #[test]
    fn verify_valid_token() {
        let token = make_test_token("my-secret");
        let decoded = verify(&token, "my-secret").unwrap();
        assert_eq!(decoded.payload["name"], "Test");
    }

    #[test]
    fn verify_wrong_secret() {
        let token = make_test_token("correct-secret");
        assert!(verify(&token, "wrong-secret").is_err());
    }

    #[test]
    fn format_output_contains_header_and_payload() {
        let token = make_test_token("test");
        let decoded = decode(&token).unwrap();
        let output = format_decoded(&decoded, false);
        assert!(output.contains("HS256"));
        assert!(output.contains("1234567890"));
    }

    #[test]
    fn verify_detects_tampered_payload() {
        let token = make_test_token("secret");
        // Tamper with the token by replacing a character in the payload section
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!("{}.{}x.{}", parts[0], parts[1], parts[2]);
        assert!(verify(&tampered, "secret").is_err());
    }
}
