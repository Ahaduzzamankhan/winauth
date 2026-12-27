//! WinAuth core: OTP generation (RFC 4226 / RFC 6238), Base32, the account
//! model, `otpauth://` provisioning URIs and Google Authenticator migration
//! payloads. This crate contains no I/O and no UI concerns, so it is fully
//! testable headlessly (RFC test vectors run in CI).

pub mod base32;
pub mod migration;
pub mod otpauth;

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use uuid::Uuid;

pub use migration::parse_migration_uri;
pub use otpauth::{build_otpauth_uri, parse_otpauth_uri};

/// Errors returned by the core crate. Messages are safe to show to the user;
/// they never contain secret material.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid Base32 secret: {0}")]
    InvalidBase32(String),
    #[error("invalid provisioning URI: {0}")]
    InvalidUri(String),
    #[error("unsupported authenticator type: {0}")]
    Unsupported(String),
    #[error("{0}")]
    Validation(String),
}

pub type CoreResult<T> = Result<T, CoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountKind {
    Totp,
    Hotp,
}

impl AccountKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountKind::Totp => "totp",
            AccountKind::Hotp => "hotp",
        }
    }

    pub fn parse(s: &str) -> CoreResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "totp" => Ok(AccountKind::Totp),
            "hotp" => Ok(AccountKind::Hotp),
            other => Err(CoreError::Unsupported(format!(
                "expected \"totp\" or \"hotp\", got \"{other}\""
            ))),
        }
    }
}

impl fmt::Display for AccountKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            OtpAlgorithm::Sha1 => "SHA1",
            OtpAlgorithm::Sha256 => "SHA256",
            OtpAlgorithm::Sha512 => "SHA512",
        }
    }

    pub fn parse(s: &str) -> CoreResult<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" => Ok(OtpAlgorithm::Sha1),
            "SHA256" => Ok(OtpAlgorithm::Sha256),
            "SHA512" => Ok(OtpAlgorithm::Sha512),
            other => Err(CoreError::Unsupported(format!(
                "unsupported hash algorithm \"{other}\" (supported: SHA1, SHA256, SHA512)"
            ))),
        }
    }
}

impl Default for OtpAlgorithm {
    fn default() -> Self {
        OtpAlgorithm::Sha1
    }
}

impl fmt::Display for OtpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A stored authenticator account. `secret` holds raw key bytes; callers must
/// treat it as sensitive (never log it, encrypt at rest — see
/// `winauth-crypto` / `winauth-storage`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Account {
    pub id: Uuid,
    pub issuer: String,
    pub account_name: String,
    pub secret: Vec<u8>,
    pub kind: AccountKind,
    pub digits: u8,
    pub algorithm: OtpAlgorithm,
    pub period_secs: u64,
    pub counter: u64,
    pub favorite: bool,
    pub sort_order: i64,
    pub icon_label: Option<String>,
    pub icon_color: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// User-supplied account data before it becomes a stored [`Account`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountDraft {
    pub issuer: String,
    pub account_name: String,
    pub secret: Vec<u8>,
    pub kind: AccountKind,
    pub digits: u8,
    pub algorithm: OtpAlgorithm,
    pub period_secs: u64,
    pub counter: u64,
    pub favorite: bool,
    pub icon_label: Option<String>,
    pub icon_color: Option<String>,
}

impl Default for AccountDraft {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            account_name: String::new(),
            secret: Vec::new(),
            kind: AccountKind::Totp,
            digits: 6,
            algorithm: OtpAlgorithm::Sha1,
            period_secs: 30,
            counter: 0,
            favorite: false,
            icon_label: None,
            icon_color: None,
        }
    }
}

pub const MIN_DIGITS: u8 = 6;
pub const MAX_DIGITS: u8 = 8;
pub const DEFAULT_PERIOD_SECS: u64 = 30;
pub const MIN_SECRET_BYTES: usize = 8;

impl AccountDraft {
    pub fn validate(&self) -> CoreResult<()> {
        if self.account_name.trim().is_empty() {
            return Err(CoreError::Validation(
                "Account name must not be empty.".into(),
            ));
        }
        if self.secret.len() < MIN_SECRET_BYTES {
            return Err(CoreError::Validation(format!(
                "Secret is too short ({} bytes). A typical authenticator secret decodes to at least {} bytes.",
                self.secret.len(),
                MIN_SECRET_BYTES
            )));
        }
        if !(MIN_DIGITS..=MAX_DIGITS).contains(&self.digits) {
            return Err(CoreError::Validation(format!(
                "Code length must be between {MIN_DIGITS} and {MAX_DIGITS} digits."
            )));
        }
        if self.kind == AccountKind::Totp && self.period_secs == 0 {
            return Err(CoreError::Validation(
                "Time-step period must be greater than zero.".into(),
            ));
        }
        Ok(())
    }

    pub fn into_account(self, sort_order: i64, now_unix: i64) -> Account {
        Account {
            id: Uuid::new_v4(),
            issuer: self.issuer.trim().to_string(),
            account_name: self.account_name.trim().to_string(),
            secret: self.secret,
            kind: self.kind,
            digits: self.digits,
            algorithm: self.algorithm,
            period_secs: self.period_secs,
            counter: self.counter,
            favorite: self.favorite,
            sort_order,
            icon_label: self.icon_label,
            icon_color: self.icon_color,
            created_at: now_unix,
            updated_at: now_unix,
        }
    }
}

/// Which kind of duplicate an import candidate is relative to existing data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateMatch {
    /// Same issuer + account name + type already exists (possibly with a new secret).
    SameAccount,
    /// A different account already uses the exact same secret bytes.
    SameSecret,
}

fn normalize_identity_part(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Find the first existing account that a draft duplicates, if any.
pub fn find_duplicate<'a>(
    draft: &AccountDraft,
    existing: &'a [Account],
) -> Option<(&'a Account, DuplicateMatch)> {
    let issuer = normalize_identity_part(&draft.issuer);
    let name = normalize_identity_part(&draft.account_name);
    for account in existing {
        if account.kind == draft.kind
            && normalize_identity_part(&account.issuer) == issuer
            && normalize_identity_part(&account.account_name) == name
        {
            return Some((account, DuplicateMatch::SameAccount));
        }
    }
    for account in existing {
        if account.secret == draft.secret {
            return Some((account, DuplicateMatch::SameSecret));
        }
    }
    None
}

fn truncate_dynamic(mac: &[u8]) -> u32 {
    debug_assert!(mac.len() >= 20);
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32)
}

/// RFC 4226 HOTP: HMAC-based one-time password for `counter`.
pub fn hotp_code(secret: &[u8], counter: u64, digits: u8, algorithm: OtpAlgorithm) -> String {
    let code = {
        let msg = counter.to_be_bytes();
        let truncated = match algorithm {
            OtpAlgorithm::Sha1 => {
                let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret)
                    .expect("HMAC accepts keys of any length");
                mac.update(&msg);
                truncate_dynamic(&mac.finalize().into_bytes())
            }
            OtpAlgorithm::Sha256 => {
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret)
                    .expect("HMAC accepts keys of any length");
                mac.update(&msg);
                truncate_dynamic(&mac.finalize().into_bytes())
            }
            OtpAlgorithm::Sha512 => {
                let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(secret)
                    .expect("HMAC accepts keys of any length");
                mac.update(&msg);
                truncate_dynamic(&mac.finalize().into_bytes())
            }
        };
        truncated
    };
    let modulus = 10u32.checked_pow(digits as u32).unwrap_or(1_000_000);
    format!("{:0width$}", code % modulus, width = digits as usize)
}

/// RFC 6238 TOTP at `timestamp_secs` (seconds since the Unix epoch).
pub fn totp_code(
    secret: &[u8],
    timestamp_secs: u64,
    period_secs: u64,
    digits: u8,
    algorithm: OtpAlgorithm,
) -> String {
    let period = if period_secs == 0 { 30 } else { period_secs };
    hotp_code(secret, timestamp_secs / period, digits, algorithm)
}

/// Seconds until the current TOTP window rolls over, and elapsed fraction of
/// the current window in `0.0..1.0`.
pub fn totp_window(timestamp_secs: u64, period_secs: u64) -> (u64, f32) {
    let period = if period_secs == 0 { 30 } else { period_secs };
    let elapsed_in_window = timestamp_secs % period;
    let remaining = period - elapsed_in_window;
    let fraction = elapsed_in_window as f32 / period as f32;
    (remaining, fraction)
}

/// Format a code for display, grouping digits in fours (e.g. `1234 5678`).
pub fn format_code_for_display(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4226 Appendix D.
    #[test]
    fn rfc4226_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(
                hotp_code(secret, counter as u64, 6, OtpAlgorithm::Sha1),
                *want,
                "counter {counter}"
            );
        }
    }

    // RFC 6238 Appendix B (8-digit codes).
    #[test]
    fn rfc6238_sha1_vectors() {
        let secret = b"12345678901234567890";
        let cases = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (ts, want) in cases {
            assert_eq!(
                totp_code(secret, ts, 30, 8, OtpAlgorithm::Sha1),
                want,
                "t={ts}"
            );
        }
    }

    #[test]
    fn rfc6238_sha256_vectors() {
        let secret = b"12345678901234567890123456789012";
        let cases = [
            (59u64, "46119246"),
            (1_111_111_109, "68084774"),
            (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"),
            (2_000_000_000, "90698825"),
            (20_000_000_000, "77737706"),
        ];
        for (ts, want) in cases {
            assert_eq!(
                totp_code(secret, ts, 30, 8, OtpAlgorithm::Sha256),
                want,
                "t={ts}"
            );
        }
    }

    #[test]
    fn rfc6238_sha512_vectors() {
        let secret = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases = [
            (59u64, "90693936"),
            (1_111_111_109, "25091201"),
            (1_111_111_111, "99943326"),
            (1_234_567_890, "93441116"),
            (2_000_000_000, "38618901"),
            (20_000_000_000, "47863826"),
        ];
        for (ts, want) in cases {
            assert_eq!(
                totp_code(secret, ts, 30, 8, OtpAlgorithm::Sha512),
                want,
                "t={ts}"
            );
        }
    }

    #[test]
    fn totp_refresh_boundaries() {
        let secret = b"12345678901234567890";
        // Same window => same code; next window => different step.
        assert_eq!(
            totp_code(secret, 59, 30, 6, OtpAlgorithm::Sha1),
            totp_code(secret, 30, 30, 6, OtpAlgorithm::Sha1)
        );
        assert_eq!(totp_code(secret, 0, 30, 6, OtpAlgorithm::Sha1), "755224");
        let (remaining, fraction) = totp_window(59, 30);
        assert_eq!(remaining, 1);
        assert!((fraction - 29.0 / 30.0).abs() < 1e-6);
        let (remaining, fraction) = totp_window(60, 30);
        assert_eq!(remaining, 30);
        assert!(fraction.abs() < 1e-6);
    }

    #[test]
    fn duplicate_detection() {
        let mut draft = AccountDraft {
            issuer: "Example".into(),
            account_name: "alice@example.com".into(),
            secret: b"12345678901234567890".to_vec(),
            kind: AccountKind::Totp,
            digits: 6,
            algorithm: OtpAlgorithm::Sha1,
            period_secs: 30,
            counter: 0,
            favorite: false,
            icon_label: None,
            icon_color: None,
        };
        let existing = vec![draft.clone().into_account(0, 0)];
        // Exact same identity (case-insensitive).
        draft.issuer = "example".into();
        let (_, kind) = find_duplicate(&draft, &existing).expect("identity duplicate");
        assert_eq!(kind, DuplicateMatch::SameAccount);
        // Same secret, different identity.
        draft.account_name = "bob@example.com".into();
        let (_, kind) = find_duplicate(&draft, &existing).expect("secret duplicate");
        assert_eq!(kind, DuplicateMatch::SameSecret);
        // Unrelated.
        draft.secret = b"09876543210987654321".to_vec();
        assert!(find_duplicate(&draft, &existing).is_none());
    }
}
