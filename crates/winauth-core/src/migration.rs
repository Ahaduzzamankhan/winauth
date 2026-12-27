//! Decoding of Google Authenticator `otpauth-migration://offline?data=…`
//! export payloads. The payload is a small protobuf message; this module
//! implements just enough of the wire format (varints + length-delimited
//! fields) to read it without depending on a protobuf runtime.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::{AccountDraft, AccountKind, CoreError, CoreResult, OtpAlgorithm};

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::InvalidUri(message.into())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn varint(&mut self) -> CoreResult<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err(invalid("truncated protobuf varint"));
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err(invalid("protobuf varint is too long"));
            }
        }
    }

    fn tag(&mut self) -> CoreResult<(u64, u64)> {
        let value = self.varint()?;
        Ok((value >> 3, value & 0b111))
    }

    fn bytes(&mut self) -> CoreResult<&'a [u8]> {
        let len = self.varint()? as usize;
        if len > self.remaining() {
            return Err(invalid("truncated protobuf byte field"));
        }
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    fn skip(&mut self, wire_type: u64) -> CoreResult<()> {
        match wire_type {
            0 => {
                self.varint()?;
            }
            1 => {
                if self.remaining() < 8 {
                    return Err(invalid("truncated protobuf fixed64 field"));
                }
                self.pos += 8;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                if self.remaining() < 4 {
                    return Err(invalid("truncated protobuf fixed32 field"));
                }
                self.pos += 4;
            }
            other => return Err(invalid(format!("unsupported protobuf wire type {other}"))),
        }
        Ok(())
    }
}

fn parse_otp_parameters(buf: &[u8]) -> CoreResult<AccountDraft> {
    let mut reader = Reader::new(buf);
    let mut secret: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut otp_type: u64 = 0;
    let mut algorithm: u64 = 0;
    let mut digits: u64 = 0;
    let mut counter: u64 = 0;

    while reader.remaining() > 0 {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => secret = reader.bytes()?.to_vec(),
            (2, 2) => {
                name = String::from_utf8_lossy(reader.bytes()?).into_owned();
            }
            (3, 2) => {
                issuer = String::from_utf8_lossy(reader.bytes()?).into_owned();
            }
            (4, 0) => otp_type = reader.varint()?,
            (5, 0) => algorithm = reader.varint()?,
            (6, 0) => digits = reader.varint()?,
            (7, 0) => counter = reader.varint()?,
            _ => reader.skip(wire)?,
        }
    }

    if secret.is_empty() {
        return Err(invalid("migration payload entry has an empty secret"));
    }

    // Some exporters put "issuer:account" combined into the name field.
    if issuer.is_empty() {
        if let Some((maybe_issuer, rest)) = name.split_once(':') {
            if !maybe_issuer.is_empty() && !rest.is_empty() {
                issuer = maybe_issuer.to_string();
                name = rest.to_string();
            }
        }
    }
    if name.trim().is_empty() {
        return Err(invalid("migration payload entry has an empty account name"));
    }

    let kind = match otp_type {
        1 => AccountKind::Hotp,
        // 0 = unspecified and 2 = TOTP both default to time-based codes.
        _ => AccountKind::Totp,
    };
    let algorithm = match algorithm {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        4 => {
            return Err(invalid(
                "migration payload uses MD5, which WinAuth does not support",
            ))
        }
        other => {
            return Err(invalid(format!(
                "unknown migration hash algorithm value {other}"
            )))
        }
    };
    let digits = match digits {
        0 | 1 => 6,
        2 => 8,
        other => {
            return Err(invalid(format!(
                "unknown migration digit count value {other}"
            )))
        }
    };

    let draft = AccountDraft {
        issuer: issuer.trim().to_string(),
        account_name: name.trim().to_string(),
        secret,
        kind,
        digits,
        algorithm,
        period_secs: 30,
        counter,
        favorite: false,
        icon_label: None,
        icon_color: None,
    };
    draft.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(draft)
}

fn parse_migration_payload(buf: &[u8]) -> CoreResult<Vec<AccountDraft>> {
    let mut reader = Reader::new(buf);
    let mut drafts = Vec::new();
    while reader.remaining() > 0 {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => {
                let entry = reader.bytes()?;
                drafts.push(parse_otp_parameters(entry)?);
            }
            _ => reader.skip(wire)?,
        }
    }
    if drafts.is_empty() {
        return Err(invalid("migration payload contained no accounts"));
    }
    Ok(drafts)
}

/// Decode a Google Authenticator migration URI into account drafts.
pub fn parse_migration_uri(uri: &str) -> CoreResult<Vec<AccountDraft>> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("otpauth-migration://offline")
        .ok_or_else(|| invalid("expected an \"otpauth-migration://offline\" URI"))?;
    let query = rest
        .strip_prefix('?')
        .ok_or_else(|| invalid("migration URI has no data parameter"))?;
    let mut data: Option<String> = None;
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "data" {
                data = Some(
                    crate::otpauth::percent_decode(value)
                        .map_err(|_| invalid("migration data is not valid percent-encoding"))?,
                );
            }
        }
    }
    let data = data.ok_or_else(|| invalid("migration URI has no data parameter"))?;

    // Exporters usually use unpadded base64url but sometimes standard base64.
    let normalized: String = data
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| {
            if c == '+' {
                '-'
            } else if c == '/' {
                '_'
            } else {
                c
            }
        })
        .collect();
    let decoded = URL_SAFE_NO_PAD
        .decode(normalized.trim_end_matches('='))
        .map_err(|_| invalid("migration data is not valid Base64"))?;

    parse_migration_payload(&decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn field_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
        varint((field << 3) | 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn field_varint(field: u64, value: u64, out: &mut Vec<u8>) {
        varint((field << 3) | 0, out);
        varint(value, out);
    }

    fn build_migration_payload() -> Vec<u8> {
        // One TOTP entry: secret "Hello!\xde\xad\xbe\xef", name "alice", issuer "Example".
        let mut entry = Vec::new();
        field_bytes(1, b"Hello!\xde\xad\xbe\xef", &mut entry);
        field_bytes(2, b"alice@google.com", &mut entry);
        field_bytes(3, b"Example", &mut entry);
        field_varint(4, 2, &mut entry); // TOTP
        field_varint(5, 1, &mut entry); // SHA1
        field_varint(6, 1, &mut entry); // six digits
        let mut payload = Vec::new();
        field_bytes(1, &entry, &mut payload);
        payload
    }

    #[test]
    fn decodes_migration_uri() {
        let payload = build_migration_payload();
        let encoded = URL_SAFE_NO_PAD.encode(&payload);
        let uri = format!("otpauth-migration://offline?data={encoded}");
        let drafts = parse_migration_uri(&uri).unwrap();
        assert_eq!(drafts.len(), 1);
        let draft = &drafts[0];
        assert_eq!(draft.issuer, "Example");
        assert_eq!(draft.account_name, "alice@google.com");
        assert_eq!(draft.secret, b"Hello!\xde\xad\xbe\xef".to_vec());
        assert_eq!(draft.kind, AccountKind::Totp);
        assert_eq!(draft.digits, 6);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_migration_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_migration_uri("otpauth-migration://offline?data=!!!").is_err());
        assert!(parse_migration_uri("otpauth-migration://offline").is_err());
    }
}
