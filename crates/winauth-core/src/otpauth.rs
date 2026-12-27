//! Parsing and generation of `otpauth://` provisioning URIs
//! (the Key URI Format used by QR codes and manual entry).

use crate::base32;
use crate::{
    Account, AccountDraft, AccountKind, CoreError, CoreResult, OtpAlgorithm, DEFAULT_PERIOD_SECS,
};

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::InvalidUri(message.into())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a URI component (UTF-8 aware). `+` is kept literal: in
/// otpauth labels it is data, not a space.
pub fn percent_decode(input: &str) -> CoreResult<String> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(invalid("truncated percent-encoding in URI"));
            }
            let hi = hex_value(bytes[i + 1])
                .ok_or_else(|| invalid("invalid percent-encoding in URI"))?;
            let lo = hex_value(bytes[i + 2])
                .ok_or_else(|| invalid("invalid percent-encoding in URI"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| invalid("URI component is not valid UTF-8"))
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode a URI label component, preserving `@` (ubiquitous in
/// account names such as `alice@example.com`).
pub fn percent_encode_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if is_unreserved(byte) || byte == b'@' {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Percent-encode a query value (strict unreserved set).
pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if is_unreserved(byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Parse an `otpauth://totp/…` or `otpauth://hotp/…` provisioning URI into an
/// [`AccountDraft`]. The secret is returned as raw decoded bytes.
pub fn parse_otpauth_uri(uri: &str) -> CoreResult<AccountDraft> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("otpauth://")
        .ok_or_else(|| invalid("URI must start with \"otpauth://\""))?;

    let (type_part, after_type) = rest
        .split_once('/')
        .ok_or_else(|| invalid("missing label after the authenticator type"))?;
    let kind = AccountKind::parse(type_part)
        .map_err(|_| invalid("authenticator type must be \"totp\" or \"hotp\""))?;

    let (raw_label, raw_query) = match after_type.split_once('?') {
        Some((label, query)) => (label, query),
        None => (after_type, ""),
    };
    if raw_label.is_empty() {
        return Err(invalid("missing account label"));
    }

    // Split the raw (still encoded) label on the first literal ':' so an
    // encoded %3A inside a name is preserved as data.
    let (label_issuer, label_account) = match raw_label.split_once(':') {
        Some((issuer, account)) => (percent_decode(issuer)?, percent_decode(account)?),
        None => (String::new(), percent_decode(raw_label)?),
    };

    let mut secret_b32: Option<String> = None;
    let mut issuer_param: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period_secs: u64 = DEFAULT_PERIOD_SECS;
    let mut counter: u64 = 0;

    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value)?;
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret_b32 = Some(value),
            "issuer" => issuer_param = Some(value),
            "algorithm" => {
                algorithm = OtpAlgorithm::parse(&value).map_err(|e| invalid(e.to_string()))?
            }
            "digits" => {
                digits = value
                    .parse::<u8>()
                    .map_err(|_| invalid("digits must be a number (6, 7 or 8)"))?;
            }
            "period" => {
                period_secs = value
                    .parse::<u64>()
                    .map_err(|_| invalid("period must be a number of seconds"))?;
            }
            "counter" => {
                counter = value
                    .parse::<u64>()
                    .map_err(|_| invalid("counter must be a number"))?;
            }
            _ => {} // Unknown parameters are ignored for forward compatibility.
        }
    }

    let secret_text = secret_b32.ok_or_else(|| invalid("missing \"secret\" parameter"))?;
    let secret =
        base32::decode(&secret_text).map_err(|e| invalid(format!("invalid secret: {e}")))?;

    let issuer = issuer_param
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(label_issuer);
    let account_name = label_account.trim().to_string();
    if account_name.is_empty() {
        return Err(invalid("missing account name in label"));
    }

    let draft = AccountDraft {
        issuer: issuer.trim().to_string(),
        account_name,
        secret,
        kind,
        digits,
        algorithm,
        period_secs,
        counter,
        favorite: false,
        icon_label: None,
        icon_color: None,
    };
    draft.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(draft)
}

/// Build the canonical provisioning URI for an account (used for QR display
/// and for copying the setup link). The URI contains the secret, so callers
/// must only surface it on an explicit user action.
pub fn build_otpauth_uri(account: &Account) -> String {
    let mut label = String::new();
    if !account.issuer.trim().is_empty() {
        label.push_str(&percent_encode_label(account.issuer.trim()));
        label.push(':');
    }
    label.push_str(&percent_encode_label(account.account_name.trim()));

    let mut params: Vec<String> = vec![format!(
        "secret={}",
        percent_encode_query(&base32::encode(&account.secret))
    )];
    if !account.issuer.trim().is_empty() {
        params.push(format!(
            "issuer={}",
            percent_encode_query(account.issuer.trim())
        ));
    }
    if account.algorithm != OtpAlgorithm::Sha1 {
        params.push(format!("algorithm={}", account.algorithm.as_str()));
    }
    if account.digits != 6 {
        params.push(format!("digits={}", account.digits));
    }
    match account.kind {
        AccountKind::Totp => {
            if account.period_secs != DEFAULT_PERIOD_SECS {
                params.push(format!("period={}", account.period_secs));
            }
        }
        AccountKind::Hotp => params.push(format!("counter={}", account.counter)),
    }

    format!(
        "otpauth://{}/{label}?{}",
        account.kind.as_str(),
        params.join("&")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OtpAlgorithm;

    #[test]
    fn parses_google_style_uri() {
        let d = parse_otpauth_uri(
            "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        )
        .unwrap();
        assert_eq!(d.kind, AccountKind::Totp);
        assert_eq!(d.issuer, "Example");
        assert_eq!(d.account_name, "alice@google.com");
        assert_eq!(d.secret, b"Hello!\xde\xad\xbe\xef".to_vec());
        assert_eq!(d.digits, 6);
        assert_eq!(d.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(d.period_secs, 30);
    }

    #[test]
    fn parses_hotp_with_all_parameters() {
        let d = parse_otpauth_uri(
            "otpauth://hotp/Issuer%20Inc:bob?secret=JBSWY3DPEHPK3PXP&issuer=Issuer%20Inc&algorithm=SHA256&digits=8&counter=42",
        )
        .unwrap();
        assert_eq!(d.kind, AccountKind::Hotp);
        assert_eq!(d.issuer, "Issuer Inc");
        assert_eq!(d.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(d.digits, 8);
        assert_eq!(d.counter, 42);
    }

    #[test]
    fn label_without_issuer_prefix() {
        let d = parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(d.issuer, "");
        assert_eq!(d.account_name, "alice");
    }

    #[test]
    fn rejects_invalid_uris() {
        assert!(parse_otpauth_uri("https://example.com").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/alice").is_err()); // no secret
        assert!(parse_otpauth_uri("otpauth://steam/alice?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/alice?secret=!!!").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/?secret=JBSWY3DPEHPK3PXP").is_err());
    }

    #[test]
    fn uri_round_trip() {
        let draft = AccountDraft {
            issuer: "My Service".into(),
            account_name: "carol@sample.org".into(),
            secret: b"12345678901234567890".to_vec(),
            kind: AccountKind::Totp,
            digits: 7,
            algorithm: OtpAlgorithm::Sha512,
            period_secs: 60,
            counter: 0,
            favorite: false,
            icon_label: None,
            icon_color: None,
        };
        let account = draft.into_account(0, 0);
        let uri = build_otpauth_uri(&account);
        let back = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(back.issuer, "My Service");
        assert_eq!(back.account_name, "carol@sample.org");
        assert_eq!(back.secret, account.secret);
        assert_eq!(back.digits, 7);
        assert_eq!(back.algorithm, OtpAlgorithm::Sha512);
        assert_eq!(back.period_secs, 60);
    }
}
