use std::fs;
use x509_parser::prelude::*;

pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub is_ca: bool,
    pub san: Vec<String>,
}

/// Parse and inspect a DER or PEM certificate from a file path.
pub fn inspect_file(path: &str) -> Result<CertInfo, String> {
    let data = fs::read(path).map_err(|e| format!("Failed to read certificate '{}': {e}", path))?;
    inspect_bytes(&data)
}

/// Parse and inspect a certificate from raw bytes (PEM or DER).
pub fn inspect_bytes(data: &[u8]) -> Result<CertInfo, String> {
    let der_bytes = if data.starts_with(b"-----BEGIN") {
        // PEM format
        let (_, pem) = parse_x509_pem(data)
            .map_err(|e| format!("Failed to parse PEM certificate: {e}"))?;
        pem.contents.clone()
    } else {
        data.to_vec()
    };

    let (_, cert) = X509Certificate::from_der(&der_bytes)
        .map_err(|e| format!("Failed to parse certificate: {e}"))?;

    let san = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .map(|n| format!("{n}"))
                .collect()
        })
        .unwrap_or_default();

    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|ext| ext.value.ca)
        .unwrap_or(false);

    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.tbs_certificate.raw_serial_as_string(),
        not_before: cert.validity().not_before.to_rfc2822().unwrap_or_else(|_| "unknown".into()),
        not_after: cert.validity().not_after.to_rfc2822().unwrap_or_else(|_| "unknown".into()),
        signature_algorithm: cert.signature_algorithm.algorithm.to_id_string(),
        public_key_algorithm: cert.public_key().algorithm.algorithm.to_id_string(),
        is_ca,
        san,
    })
}

/// Format certificate info for display.
pub fn format_cert(info: &CertInfo) -> String {
    let mut out = String::new();
    out.push_str(&format!("Subject:    {}\n", info.subject));
    out.push_str(&format!("Issuer:     {}\n", info.issuer));
    out.push_str(&format!("Serial:     {}\n", info.serial));
    out.push_str(&format!("Not Before: {}\n", info.not_before));
    out.push_str(&format!("Not After:  {}\n", info.not_after));
    out.push_str(&format!("Sig Algo:   {}\n", info.signature_algorithm));
    out.push_str(&format!("Key Algo:   {}\n", info.public_key_algorithm));
    out.push_str(&format!("Is CA:      {}\n", info.is_ca));
    if !info.san.is_empty() {
        out.push_str(&format!("SANs:       {}\n", info.san.join(", ")));
    }
    out
}

/// Get expiry info for display.
pub fn format_expiry(info: &CertInfo) -> String {
    format!(
        "Not Before: {}\nNot After:  {}\n",
        info.not_before, info.not_after
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Self-signed test certificate generated with:
    // openssl req -x509 -newkey rsa:2048 -keyout NUL -out cert.pem \
    //   -days 3650 -nodes -subj "/CN=QuickCrypt Test/O=LAZYFROG" \
    //   -addext "basicConstraints=critical,CA:TRUE"
    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDOzCCAiOgAwIBAgIUd7BTGuWr9HdCuqaSezMOQAeRGTwwDQYJKoZIhvcNAQEL
BQAwLTEYMBYGA1UEAwwPUXVpY2tDcnlwdCBUZXN0MREwDwYDVQQKDAhMQVpZRlJP
RzAeFw0yNjAyMDcyMjA4MDhaFw0zNjAyMDUyMjA4MDhaMC0xGDAWBgNVBAMMD1F1
aWNrQ3J5cHQgVGVzdDERMA8GA1UECgwITEFaWUZST0cwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQDWPkxrh4nYqyFHZI17VmGk/MvwDaPxOam57fpJMAP5
z/VbWO7TAf5XkqBnl21qoUh0XAi0idplLX67fnTqmIcPkw9cP1CGR5hnEWNtbp0v
u3DFOwW1lFgs5zWgQbvh1MWDFtjr8C/VO65KUIHPE4hwZ/1f1gsqTMRSO8/b0/1y
xXIgrLbZXKoX+oo23Vb0ywfPLVD1j/cF/PMChR78hLlYIzBMdsr8k2bU7roNKoS5
6CxkyxRukjTaBRfb5VeobO6cGyOvLHz03xOWxQrgO6OsEstbwR/LpmA8kQUQm7Iq
2rc+Lc8xP2q74KNDkUVvxh1U8pD48yUvqMCr0bLUUwivAgMBAAGjUzBRMB0GA1Ud
DgQWBBRQ9sq/M6x0gaAsk0r2EXtI74w0vTAfBgNVHSMEGDAWgBRQ9sq/M6x0gaAs
k0r2EXtI74w0vTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQDG
omNih6jv4M4jIwNcBOsh3kCRdXkPbs3HRblGVzJGtXCNXAjZ4bxgFy0qpzGhHpfd
QhxMXd+mfZoNNFzLW+hbT+YrXTgAZcipFaXMDmOO/55QE3qZI60y+tLcJyW3l+vB
gJz+ac/gvjgTfCStDn89P9p5ffKPBfvYQaVe9t09QTGfCFFfAhO99WAzhVz4f/U+
DSQuVRHBE/HxRqc4YTx3MSBkixSEeAWGx0wlmGPJULGQvPSFCXeyHIO2UDKUPu6l
O0vfXiXsthY5FrP93aoJLJAYByxVY+H7BfigX6MjAw0cdKPjhLaBD6Fm/kdH1eva
onRcdFDPMAiNTs669MvP
-----END CERTIFICATE-----";

    #[test]
    fn inspect_pem_cert() {
        let info = inspect_bytes(TEST_CERT_PEM.as_bytes()).unwrap();
        assert!(!info.subject.is_empty(), "subject should not be empty");
        assert!(!info.issuer.is_empty(), "issuer should not be empty");
        assert!(!info.serial.is_empty(), "serial should not be empty");
        assert!(!info.not_before.is_empty());
        assert!(!info.not_after.is_empty());
        assert!(!info.signature_algorithm.is_empty());
        assert!(!info.public_key_algorithm.is_empty());
    }

    #[test]
    fn self_signed_is_ca() {
        let info = inspect_bytes(TEST_CERT_PEM.as_bytes()).unwrap();
        // Self-signed with basicConstraints CA:TRUE
        assert!(info.is_ca);
    }

    #[test]
    fn format_cert_output() {
        let info = inspect_bytes(TEST_CERT_PEM.as_bytes()).unwrap();
        let output = format_cert(&info);
        assert!(output.contains("Subject:"), "should contain Subject");
        assert!(output.contains("Issuer:"), "should contain Issuer");
        assert!(output.contains("Serial:"), "should contain Serial");
        assert!(output.contains("Not Before:"), "should contain Not Before");
        assert!(output.contains("Not After:"), "should contain Not After");
        assert!(output.contains("Sig Algo:"), "should contain Sig Algo");
        assert!(output.contains("Key Algo:"), "should contain Key Algo");
        assert!(output.contains("Is CA:"), "should contain Is CA");
    }

    #[test]
    fn format_expiry_output() {
        let info = inspect_bytes(TEST_CERT_PEM.as_bytes()).unwrap();
        let output = format_expiry(&info);
        assert!(output.contains("Not Before:"));
        assert!(output.contains("Not After:"));
    }

    #[test]
    fn invalid_cert_fails() {
        assert!(inspect_bytes(b"not a certificate").is_err());
    }
}
