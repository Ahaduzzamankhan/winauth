//! RFC 4648 Base32 (alphabet `A-Z2-7`), tolerant of the variations found in
//! real authenticator secrets: lower case, embedded spaces/dashes and
//! optional `=` padding.

use crate::{CoreError, CoreResult};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn value_of(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as u32),
        b'a'..=b'z' => Some((byte - b'a') as u32),
        b'2'..=b'7' => Some((byte - b'2' + 26) as u32),
        _ => None,
    }
}

/// Decode a Base32 secret. Whitespace, `-` and `=` padding are ignored.
pub fn decode(input: &str) -> CoreResult<Vec<u8>> {
    let mut values: Vec<u8> = Vec::with_capacity(input.len());
    for (idx, ch) in input.chars().enumerate() {
        let byte = ch as u32;
        if byte > 127 {
            return Err(CoreError::InvalidBase32(format!(
                "non-ASCII character at position {idx}"
            )));
        }
        let byte = byte as u8;
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' | b'-' | b'=' => {}
            _ => match value_of(byte) {
                Some(v) => values.push(v as u8),
                None => {
                    return Err(CoreError::InvalidBase32(format!(
                        "invalid character '{}' at position {}",
                        ch, idx
                    )))
                }
            },
        }
    }
    // Valid unpadded lengths mod 8 are 0, 2, 4, 5 and 7.
    match values.len() % 8 {
        0 | 2 | 4 | 5 | 7 => {}
        _rem => {
            return Err(CoreError::InvalidBase32(format!(
                "invalid length: {} data characters is not a valid Base32 length",
                values.len()
            )))
        }
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    for chunk in values.chunks(8) {
        let mut buffer: u64 = 0;
        for &v in chunk {
            buffer = (buffer << 5) | v as u64;
        }
        let bits = chunk.len() * 5;
        let bytes = bits / 8;
        // Keep the most-significant `bytes` bytes of the chunk.
        let shift = bits - bytes * 8;
        let value = if bytes == 0 { 0 } else { buffer >> shift };
        for i in (0..bytes).rev() {
            out.push(((value >> (8 * i)) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Encode bytes as unpadded upper-case Base32 (the form used in otpauth URIs).
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(8).div_ceil(5));
    for chunk in data.chunks(5) {
        let mut buffer: u64 = 0;
        for &b in chunk {
            buffer = (buffer << 8) | b as u64;
        }
        let bits = chunk.len() * 8;
        let symbols = bits.div_ceil(5);
        let total_bits = symbols * 5;
        let padded = buffer << (total_bits - bits);
        for i in (0..symbols).rev() {
            let idx = ((padded >> (5 * i)) & 31) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "MY======"),
            (b"fo", "MZXQ===="),
            (b"foo", "MZXW6==="),
            (b"foob", "MZXW6YQ="),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI======"),
        ];
        for (raw, encoded) in cases {
            assert_eq!(decode(encoded).unwrap(), raw.to_vec());
            assert_eq!(encode(raw), encoded.trim_end_matches('='));
        }
    }

    #[test]
    fn tolerant_decoding() {
        let want = b"12345678901234567890".to_vec();
        assert_eq!(decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(), want);
        assert_eq!(decode("gezdgnbv gy3tqojq-gezdgnbvgy3tqojq").unwrap(), want);
        assert!(decode("GEZDGNBV!").is_err());
        assert!(decode("A").is_err());
    }

    #[test]
    fn round_trip_random_lengths() {
        for len in 1..=33usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data, "len {len}");
        }
    }
}
