use std::fs;
use std::io::{self, Read};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use colored::Colorize;
use serde_json::json;

use quickcrypt::crypto::{asymmetric, cert, hmac_auth, jwt, keys, password, secure_wipe, symmetric, totp};

#[derive(Parser)]
#[command(
    name = "qc",
    version,
    about = "Encrypt. Decrypt. Sign. Verify. — Military-grade offline crypto toolkit.",
    long_about = "QuickCrypt (qc) — Fast, offline encryption & key management.\n\
                  No cloud. No complexity. Keys never leave your machine.\n\
                  Sibling to QuickTransform (qt) — https://crates.io/crates/quicktransform"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output results as JSON (for scripting and automation)
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a string or file with a passphrase (or public key)
    Encrypt {
        /// The plaintext string to encrypt (omit to read from stdin)
        input: Option<String>,
        /// Passphrase for symmetric encryption
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Path to RSA public key PEM for asymmetric encryption
        #[arg(long)]
        pubkey: Option<String>,
        /// Use ChaCha20-Poly1305 instead of AES-256-GCM
        #[arg(long)]
        chacha: bool,
        /// Output file path (omit to print base64 to stdout)
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Decrypt a string or file with a passphrase (or private key)
    Decrypt {
        /// Base64 ciphertext or file path to decrypt (omit to read from stdin)
        input: Option<String>,
        /// Passphrase for symmetric decryption
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Path to RSA private key PEM for asymmetric decryption
        #[arg(long)]
        privkey: Option<String>,
        /// Output file path (omit to print to stdout)
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Generate cryptographic keys, passwords, and random bytes
    Keygen {
        #[command(subcommand)]
        kind: KeygenKind,
    },

    /// Decode and inspect JWTs
    Jwt {
        #[command(subcommand)]
        action: JwtAction,
    },

    /// HMAC sign and verify messages
    Hmac {
        #[command(subcommand)]
        action: HmacAction,
    },

    /// Sign a file or data with a private key
    Sign {
        /// File or string to sign
        input: String,
        /// Path to private key PEM (RSA or Ed25519)
        #[arg(long)]
        privkey: String,
        /// Key type
        #[arg(long, default_value = "ed25519")]
        key_type: String,
        /// Output file for signature (omit to print hex)
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Verify a signature against data and a public key
    Verify {
        /// File or string that was signed
        input: String,
        /// Path to signature file
        #[arg(long)]
        sig: String,
        /// Path to public key PEM
        #[arg(long)]
        pubkey: String,
        /// Key type
        #[arg(long, default_value = "ed25519")]
        key_type: String,
    },

    /// Inspect X.509 certificates
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },

    /// Generate TOTP 2FA codes
    Totp {
        /// Base32-encoded TOTP secret
        secret: String,
        /// Number of digits (default: 6)
        #[arg(long, default_value = "6")]
        digits: usize,
        /// Time period in seconds (default: 30)
        #[arg(long, default_value = "30")]
        period: u64,
        /// Hash algorithm: sha1 or sha256 (default: sha1)
        #[arg(long, default_value = "sha1")]
        algo: String,
    },

    /// Hash or verify passwords (bcrypt / Argon2id)
    Password {
        #[command(subcommand)]
        action: PasswordAction,
    },

    /// Securely wipe a file (multi-pass overwrite + delete)
    Wipe {
        /// File to securely wipe
        path: String,
        /// Skip confirmation prompt
        #[arg(long)]
        force: bool,
    },

    /// Show passphrase strength rating
    Strength {
        /// The passphrase to evaluate
        passphrase: String,
    },

    /// Compute a SHA-256 fingerprint of a key or file
    Fingerprint {
        /// Path to key file or raw data
        input: String,
    },
}

#[derive(Subcommand)]
enum KeygenKind {
    /// Generate a 128-bit AES key (hex)
    Aes128,
    /// Generate a 256-bit AES key (hex)
    Aes256,
    /// Generate an RSA key pair
    Rsa {
        /// Key size in bits (default: 2048, min: 2048, max: 8192)
        #[arg(default_value = "2048")]
        bits: usize,
        /// Output file base name (creates <name>.pem and <name>.pub.pem)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Generate an Ed25519 key pair
    Ed25519 {
        /// Output file base name (creates <name>.pem and <name>.pub.pem)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Generate random bytes (hex)
    Random {
        /// Number of bytes to generate
        #[arg(default_value = "32")]
        count: usize,
    },
    /// Generate a cryptographically secure random password
    Password {
        /// Password length (minimum 8)
        #[arg(default_value = "24")]
        length: usize,
    },
}

#[derive(Subcommand)]
enum JwtAction {
    /// Decode a JWT without verification
    Decode {
        /// The JWT token
        token: String,
        /// Show signature details
        #[arg(long)]
        verbose: bool,
    },
    /// Decode and verify a JWT with a secret
    Verify {
        /// The JWT token
        token: String,
        /// The HMAC secret
        #[arg(short, long)]
        secret: String,
        /// Show signature details
        #[arg(long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
enum HmacAction {
    /// Compute an HMAC
    #[command(name = "sha256")]
    Sha256 {
        /// Message to sign
        message: String,
        /// HMAC key
        #[arg(short, long)]
        key: String,
    },
    /// Compute an HMAC with SHA-512
    #[command(name = "sha512")]
    Sha512 {
        /// Message to sign
        message: String,
        /// HMAC key
        #[arg(short, long)]
        key: String,
    },
    /// Verify an HMAC
    #[command(name = "verify")]
    Verify {
        /// Algorithm (sha256 or sha512)
        algorithm: String,
        /// Message that was signed
        message: String,
        /// HMAC key
        #[arg(short, long)]
        key: String,
        /// Expected MAC (hex)
        #[arg(short, long)]
        mac: String,
    },
}

#[derive(Subcommand)]
enum CertAction {
    /// Inspect a certificate file
    Inspect {
        /// Path to certificate file (PEM or DER)
        path: String,
    },
    /// Show certificate expiry dates
    Expiry {
        /// Path to certificate file
        path: String,
    },
}

#[derive(Subcommand)]
enum PasswordAction {
    /// Hash a password with bcrypt
    Bcrypt {
        /// The password to hash
        password: String,
        /// Cost factor (4–31, default: 12)
        #[arg(long)]
        cost: Option<u32>,
    },
    /// Hash a password with Argon2id
    Argon2 {
        /// The password to hash
        password: String,
    },
    /// Verify a password against a bcrypt hash
    VerifyBcrypt {
        /// The password to verify
        password: String,
        /// The bcrypt hash to verify against
        hash: String,
    },
    /// Verify a password against an Argon2id hash
    VerifyArgon2 {
        /// The password to verify
        password: String,
        /// The Argon2id hash to verify against
        hash: String,
    },
}

// ── Input helpers ────────────────────────────────────────────────────

fn read_stdin() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read stdin: {e}"))?;
    Ok(buf)
}

fn resolve_input(input: Option<String>) -> Result<Vec<u8>, String> {
    match input {
        Some(val) => {
            if std::path::Path::new(&val).is_file() {
                fs::read(&val).map_err(|e| format!("Failed to read file '{}': {e}", val))
            } else {
                Ok(val.into_bytes())
            }
        }
        None => read_stdin(),
    }
}

fn resolve_decrypt_input(input: Option<String>) -> Result<Vec<u8>, String> {
    match input {
        Some(val) => {
            if std::path::Path::new(&val).is_file() {
                fs::read(&val).map_err(|e| format!("Failed to read file '{}': {e}", val))
            } else {
                B64.decode(&val)
                    .map_err(|e| format!("Invalid base64 input: {e}"))
            }
        }
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("Failed to read stdin: {e}"))?;
            B64.decode(buf.trim())
                .map_err(|e| format!("Invalid base64 from stdin: {e}"))
        }
    }
}

// ── Main ─────────────────────────────────────────────────────────────

fn main() {
    if let Err(e) = run() {
        eprintln!("{} {}", "Error:".red().bold(), e);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let j = cli.json;

    match cli.command {
        // ── Encrypt ──────────────────────────────────────────────
        Commands::Encrypt {
            input,
            passphrase,
            pubkey,
            chacha,
            output,
        } => {
            if passphrase.is_none() && pubkey.is_none() {
                Err("Provide either --passphrase or --pubkey".into())
            } else if let Some(pubkey_path) = pubkey {
                let plaintext = resolve_input(input)?;
                let pem = fs::read_to_string(&pubkey_path)
                    .map_err(|e| format!("Failed to read pubkey '{}': {e}", pubkey_path))?;
                let encrypted = asymmetric::rsa_encrypt(&plaintext, &pem)?;
                if j {
                    println!("{}", json!({"action": "encrypt", "cipher": "RSA-OAEP", "ciphertext": B64.encode(&encrypted)}));
                    Ok(())
                } else {
                    write_encrypted(&encrypted, output)
                }
            } else {
                let plaintext = resolve_input(input)?;
                let pass = passphrase.as_deref().unwrap();
                let strength = symmetric::passphrase_strength(pass);
                let cipher_name = if chacha { "ChaCha20-Poly1305" } else { "AES-256-GCM" };
                if !j {
                    eprintln!("Passphrase strength: {}", match strength {
                        "MILITARY-GRADE" => strength.green().bold().to_string(),
                        "STRONG" => strength.green().to_string(),
                        "GOOD" => strength.yellow().to_string(),
                        _ => strength.red().bold().to_string(),
                    });
                    eprintln!("Cipher: {}", cipher_name.cyan());
                }
                let encrypted = if chacha {
                    symmetric::encrypt_chacha(&plaintext, pass)?
                } else {
                    symmetric::encrypt(&plaintext, pass)?
                };
                if j {
                    println!("{}", json!({"action": "encrypt", "cipher": cipher_name, "strength": strength, "ciphertext": B64.encode(&encrypted)}));
                    Ok(())
                } else {
                    write_encrypted(&encrypted, output)
                }
            }
        }

        // ── Decrypt ──────────────────────────────────────────────
        Commands::Decrypt {
            input,
            passphrase,
            privkey,
            output,
        } => {
            if passphrase.is_none() && privkey.is_none() {
                Err("Provide either --passphrase or --privkey".into())
            } else if let Some(privkey_path) = privkey {
                let ciphertext = resolve_decrypt_input(input)?;
                let pem = fs::read_to_string(&privkey_path)
                    .map_err(|e| format!("Failed to read privkey '{}': {e}", privkey_path))?;
                let decrypted = asymmetric::rsa_decrypt(&ciphertext, &pem)?;
                if j {
                    println!("{}", json!({"action": "decrypt", "cipher": "RSA-OAEP", "plaintext": String::from_utf8_lossy(&decrypted)}));
                    Ok(())
                } else {
                    write_decrypted(&decrypted, output)
                }
            } else {
                let ciphertext = resolve_decrypt_input(input)?;
                let decrypted = symmetric::decrypt(&ciphertext, passphrase.as_deref().unwrap())?;
                if j {
                    println!("{}", json!({"action": "decrypt", "plaintext": String::from_utf8_lossy(&decrypted)}));
                    Ok(())
                } else {
                    write_decrypted(&decrypted, output)
                }
            }
        }

        // ── Keygen ───────────────────────────────────────────────
        Commands::Keygen { kind } => match kind {
            KeygenKind::Aes128 => {
                let key = keys::generate_aes128();
                if j { println!("{}", json!({"action": "keygen", "type": "aes128", "key": key})); }
                else { println!("{key}"); }
                Ok(())
            }
            KeygenKind::Aes256 => {
                let key = keys::generate_aes256();
                if j { println!("{}", json!({"action": "keygen", "type": "aes256", "key": key})); }
                else { println!("{key}"); }
                Ok(())
            }
            KeygenKind::Rsa { bits, output } => {
                if !j { eprintln!("Generating RSA-{bits} key pair..."); }
                let kp = asymmetric::generate_rsa(bits)?;
                if j {
                    println!("{}", json!({"action": "keygen", "type": "rsa", "bits": bits, "private_pem": &*kp.private_pem, "public_pem": kp.public_pem}));
                    Ok(())
                } else {
                    write_keypair(&kp.private_pem, &kp.public_pem, output, "RSA")
                }
            }
            KeygenKind::Ed25519 { output } => {
                let kp = asymmetric::generate_ed25519()?;
                if j {
                    println!("{}", json!({"action": "keygen", "type": "ed25519", "private_pem": &*kp.private_pem, "public_pem": kp.public_pem}));
                    Ok(())
                } else {
                    write_keypair(&kp.private_pem, &kp.public_pem, output, "Ed25519")
                }
            }
            KeygenKind::Random { count } => {
                let hex = keys::generate_random_hex(count);
                if j { println!("{}", json!({"action": "keygen", "type": "random", "bytes": count, "hex": hex})); }
                else { println!("{hex}"); }
                Ok(())
            }
            KeygenKind::Password { length } => {
                match keys::generate_password(length) {
                    Ok(pw) => {
                        let strength = symmetric::passphrase_strength(&pw);
                        if j {
                            println!("{}", json!({"action": "keygen", "type": "password", "length": length, "password": pw, "strength": strength}));
                        } else {
                            println!("{pw}");
                            eprintln!("Strength: {strength} ({length} chars)");
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        },

        // ── JWT ──────────────────────────────────────────────────
        Commands::Jwt { action } => match action {
            JwtAction::Decode { token, verbose } => {
                let decoded = jwt::decode(&token)?;
                if j {
                    println!("{}", json!({"action": "jwt_decode", "header": decoded.header, "payload": decoded.payload}));
                } else {
                    print!("{}", jwt::format_decoded(&decoded, verbose));
                }
                Ok(())
            }
            JwtAction::Verify {
                token,
                secret,
                verbose,
            } => {
                let decoded = jwt::verify(&token, &secret)?;
                if j {
                    println!("{}", json!({"action": "jwt_verify", "valid": true, "header": decoded.header, "payload": decoded.payload}));
                } else {
                    eprintln!("{} Signature verified", "✓".green());
                    print!("{}", jwt::format_decoded(&decoded, verbose));
                }
                Ok(())
            }
        },

        // ── HMAC ─────────────────────────────────────────────────
        Commands::Hmac { action } => match action {
            HmacAction::Sha256 { message, key } => {
                let mac = hmac_auth::sign(
                    &hmac_auth::HmacAlgorithm::Sha256,
                    message.as_bytes(),
                    key.as_bytes(),
                )?;
                if j { println!("{}", json!({"action": "hmac_sign", "algorithm": "sha256", "mac": mac})); }
                else { println!("{mac}"); }
                Ok(())
            }
            HmacAction::Sha512 { message, key } => {
                let mac = hmac_auth::sign(
                    &hmac_auth::HmacAlgorithm::Sha512,
                    message.as_bytes(),
                    key.as_bytes(),
                )?;
                if j { println!("{}", json!({"action": "hmac_sign", "algorithm": "sha512", "mac": mac})); }
                else { println!("{mac}"); }
                Ok(())
            }
            HmacAction::Verify {
                algorithm,
                message,
                key,
                mac,
            } => {
                let alg = algorithm.parse::<hmac_auth::HmacAlgorithm>()?;
                let valid = hmac_auth::verify(&alg, message.as_bytes(), key.as_bytes(), &mac)?;
                if j {
                    println!("{}", json!({"action": "hmac_verify", "algorithm": alg.name(), "valid": valid}));
                } else if valid {
                    eprintln!("{} HMAC verified ({})", "✓".green(), alg.name());
                } else {
                    eprintln!("{} HMAC verification failed", "✗".red());
                    std::process::exit(1);
                }
                Ok(())
            }
        },

        // ── Sign ─────────────────────────────────────────────────
        Commands::Sign {
            input,
            privkey,
            key_type,
            output,
        } => {
            let data = resolve_input(Some(input))?;
            let pem = fs::read_to_string(&privkey)
                .map_err(|e| format!("Failed to read privkey '{}': {e}", privkey))?;

            let signature = match key_type.to_lowercase().as_str() {
                "ed25519" => asymmetric::ed25519_sign(&data, &pem)?,
                "rsa" => asymmetric::rsa_sign(&data, &pem)?,
                other => return Err(format!("Unsupported key type: {other}. Use ed25519 or rsa.")),
            };

            let hex = quickcrypt::hex_encode(&signature);
            if j {
                println!("{}", json!({"action": "sign", "key_type": key_type.to_lowercase(), "signature": hex}));
            } else {
                match output {
                    Some(path) => {
                        fs::write(&path, &signature)
                            .map_err(|e| format!("Failed to write signature: {e}"))?;
                        eprintln!("{} Signature written to {}", "✓".green(), path);
                    }
                    None => println!("{hex}"),
                }
            }
            Ok(())
        }

        // ── Verify ───────────────────────────────────────────────
        Commands::Verify {
            input,
            sig,
            pubkey,
            key_type,
        } => {
            let data = resolve_input(Some(input))?;
            let sig_bytes = fs::read(&sig)
                .map_err(|e| format!("Failed to read signature '{}': {e}", sig))?;
            let pem = fs::read_to_string(&pubkey)
                .map_err(|e| format!("Failed to read pubkey '{}': {e}", pubkey))?;

            let valid = match key_type.to_lowercase().as_str() {
                "ed25519" => asymmetric::ed25519_verify(&data, &sig_bytes, &pem)?,
                "rsa" => asymmetric::rsa_verify(&data, &sig_bytes, &pem)?,
                other => return Err(format!("Unsupported key type: {other}. Use ed25519 or rsa.")),
            };

            if j {
                println!("{}", json!({"action": "verify", "key_type": key_type.to_lowercase(), "valid": valid}));
            } else if valid {
                eprintln!("{} Signature is valid", "✓".green());
            } else {
                eprintln!("{} Signature verification failed", "✗".red());
                std::process::exit(1);
            }
            Ok(())
        }

        // ── Cert ─────────────────────────────────────────────────
        Commands::Cert { action } => match action {
            CertAction::Inspect { path } => {
                let info = cert::inspect_file(&path)?;
                if j {
                    println!("{}", json!({
                        "action": "cert_inspect",
                        "subject": info.subject,
                        "issuer": info.issuer,
                        "serial": info.serial,
                        "not_before": info.not_before,
                        "not_after": info.not_after,
                        "is_ca": info.is_ca,
                    }));
                } else {
                    print!("{}", cert::format_cert(&info));
                }
                Ok(())
            }
            CertAction::Expiry { path } => {
                let info = cert::inspect_file(&path)?;
                if j {
                    println!("{}", json!({
                        "action": "cert_expiry",
                        "not_before": info.not_before,
                        "not_after": info.not_after,
                    }));
                } else {
                    print!("{}", cert::format_expiry(&info));
                }
                Ok(())
            }
        },

        // ── TOTP ─────────────────────────────────────────────────
        Commands::Totp {
            secret,
            digits,
            period,
            algo,
        } => {
            let algorithm = match algo.to_lowercase().as_str() {
                "sha1" => totp::TotpAlgorithm::Sha1,
                "sha256" => totp::TotpAlgorithm::Sha256,
                other => return Err(format!("Unsupported TOTP algorithm: {other}. Use sha1 or sha256.")),
            };
            let code = totp::generate(&secret, digits, period, algorithm)?;
            let remaining = totp::seconds_remaining(period)?;
            if j {
                println!("{}", json!({"action": "totp", "code": code, "remaining_seconds": remaining, "digits": digits, "period": period, "algorithm": algo.to_lowercase()}));
            } else {
                println!("{}", code.bold());
                eprintln!("Expires in {remaining}s");
            }
            Ok(())
        }

        // ── Password Hashing ─────────────────────────────────────
        Commands::Password { action } => match action {
            PasswordAction::Bcrypt { password: pw, cost } => {
                let hash = password::bcrypt_hash(&pw, cost)?;
                if j { println!("{}", json!({"action": "password_hash", "algorithm": "bcrypt", "hash": hash})); }
                else { println!("{hash}"); }
                Ok(())
            }
            PasswordAction::Argon2 { password: pw } => {
                let hash = password::argon2_hash(&pw)?;
                if j { println!("{}", json!({"action": "password_hash", "algorithm": "argon2id", "hash": hash})); }
                else { println!("{hash}"); }
                Ok(())
            }
            PasswordAction::VerifyBcrypt {
                password: pw,
                hash,
            } => {
                let valid = password::bcrypt_verify(&pw, &hash)?;
                if j {
                    println!("{}", json!({"action": "password_verify", "algorithm": "bcrypt", "valid": valid}));
                } else if valid {
                    eprintln!("{} Password matches (bcrypt)", "✓".green());
                } else {
                    eprintln!("{} Password does not match", "✗".red());
                    std::process::exit(1);
                }
                Ok(())
            }
            PasswordAction::VerifyArgon2 {
                password: pw,
                hash,
            } => {
                let valid = password::argon2_verify(&pw, &hash)?;
                if j {
                    println!("{}", json!({"action": "password_verify", "algorithm": "argon2id", "valid": valid}));
                } else if valid {
                    eprintln!("{} Password matches (Argon2id)", "✓".green());
                } else {
                    eprintln!("{} Password does not match", "✗".red());
                    std::process::exit(1);
                }
                Ok(())
            }
        },

        // ── Secure Wipe ──────────────────────────────────────────
        Commands::Wipe { path, force } => {
            if !force && !j {
                eprintln!(
                    "{} This will PERMANENTLY destroy '{}' with {} overwrite passes.",
                    "WARNING:".red().bold(),
                    path,
                    secure_wipe::wipe_passes()
                );
                eprintln!("Use --force to skip this warning.");
                eprint!("Continue? [y/N] ");
                let mut response = String::new();
                io::stdin()
                    .read_line(&mut response)
                    .map_err(|e| format!("Failed to read response: {e}"))?;
                if !response.trim().eq_ignore_ascii_case("y") {
                    eprintln!("Aborted.");
                    return Ok(());
                }
            }
            secure_wipe::secure_wipe(&path)?;
            if j {
                println!("{}", json!({"action": "wipe", "path": path, "passes": secure_wipe::wipe_passes(), "status": "destroyed"}));
            } else {
                eprintln!(
                    "{} '{}' securely wiped ({} passes + delete)",
                    "✓".green(),
                    path,
                    secure_wipe::wipe_passes()
                );
            }
            Ok(())
        }

        // ── Passphrase Strength ──────────────────────────────────
        Commands::Strength { passphrase } => {
            let rating = symmetric::passphrase_strength(&passphrase);
            let (has_upper, has_lower, has_digit, has_special) = quickcrypt::char_categories(&passphrase);

            if j {
                println!("{}", json!({
                    "action": "strength",
                    "rating": rating,
                    "length": passphrase.len(),
                    "uppercase": has_upper,
                    "lowercase": has_lower,
                    "digits": has_digit,
                    "symbols": has_special,
                }));
            } else {
                let colored_rating = match rating {
                    "MILITARY-GRADE" => rating.green().bold().to_string(),
                    "STRONG" => rating.green().to_string(),
                    "GOOD" => rating.yellow().to_string(),
                    "FAIR" => rating.yellow().to_string(),
                    _ => rating.red().bold().to_string(),
                };
                println!("Rating: {colored_rating}");
                println!("Length: {} characters", passphrase.len());
                println!(
                    "Uppercase: {}  Lowercase: {}  Digits: {}  Symbols: {}",
                    if has_upper { "✓".green() } else { "✗".red() },
                    if has_lower { "✓".green() } else { "✗".red() },
                    if has_digit { "✓".green() } else { "✗".red() },
                    if has_special { "✓".green() } else { "✗".red() },
                );
                if let Err(e) = symmetric::validate_passphrase(&passphrase) {
                    eprintln!("{} {}", "Note:".yellow(), e);
                }
            }
            Ok(())
        }

        // ── Fingerprint ──────────────────────────────────────────
        Commands::Fingerprint { input } => {
            let data = resolve_input(Some(input))?;
            let fp = keys::fingerprint(&data);
            if j { println!("{}", json!({"action": "fingerprint", "sha256": fp})); }
            else { println!("SHA-256: {fp}"); }
            Ok(())
        }
    }
}

// ── Output helpers ───────────────────────────────────────────────────

fn write_encrypted(data: &[u8], output: Option<String>) -> Result<(), String> {
    match output {
        Some(path) => {
            fs::write(&path, data).map_err(|e| format!("Failed to write '{}': {e}", path))?;
            eprintln!("{} Encrypted to {}", "✓".green(), path);
            Ok(())
        }
        None => {
            println!("{}", B64.encode(data));
            Ok(())
        }
    }
}

fn write_decrypted(data: &[u8], output: Option<String>) -> Result<(), String> {
    match output {
        Some(path) => {
            fs::write(&path, data).map_err(|e| format!("Failed to write '{}': {e}", path))?;
            eprintln!("{} Decrypted to {}", "✓".green(), path);
            Ok(())
        }
        None => {
            print!("{}", String::from_utf8_lossy(data));
            Ok(())
        }
    }
}

fn write_keypair(
    private_pem: &str,
    public_pem: &str,
    output: Option<String>,
    label: &str,
) -> Result<(), String> {
    match output {
        Some(base) => {
            let priv_path = format!("{base}.pem");
            let pub_path = format!("{base}.pub.pem");
            fs::write(&priv_path, private_pem)
                .map_err(|e| format!("Failed to write '{}': {e}", priv_path))?;
            fs::write(&pub_path, public_pem)
                .map_err(|e| format!("Failed to write '{}': {e}", pub_path))?;
            eprintln!("{} {label} key pair written to:", "✓".green());
            eprintln!("  Private: {priv_path}");
            eprintln!("  Public:  {pub_path}");
            Ok(())
        }
        None => {
            println!("{private_pem}");
            println!("{public_pem}");
            Ok(())
        }
    }
}

