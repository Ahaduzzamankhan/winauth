//! QR code support: decode provisioning payloads from image files and render
//! provisioning URIs back into QR images for display/export.
//!
//! Decoding uses `rqrr` (pure Rust QR detection over a luma buffer);
//! generation uses the `qrcode` crate rendered through `image`. Images are
//! decoded fully in-process; nothing leaves the machine.

use std::io::Cursor;
use std::path::Path;

use image::{DynamicImage, ImageFormat};
use winauth_core::{parse_migration_uri, parse_otpauth_uri, AccountDraft};

#[derive(Debug, thiserror::Error)]
pub enum QrError {
    #[error("could not read image file: {0}")]
    ReadImage(String),
    #[error("could not decode image: {0}")]
    DecodeImage(String),
    #[error("no QR code found in the image")]
    NoQrFound,
    #[error("the QR code content is too large to encode")]
    TooLarge,
}

pub type QrResult<T> = Result<T, QrError>;

/// Decode every QR code in an image file (PNG/JPEG/GIF/BMP). Returns the
/// decoded payload strings in detection order.
pub fn decode_qr_image_file(path: &Path) -> QrResult<Vec<String>> {
    let bytes = std::fs::read(path).map_err(|e| QrError::ReadImage(e.to_string()))?;
    decode_qr_image_bytes(&bytes)
}

/// Decode every QR code in an encoded image held in memory.
pub fn decode_qr_image_bytes(bytes: &[u8]) -> QrResult<Vec<String>> {
    let image = image::load_from_memory(bytes).map_err(|e| QrError::DecodeImage(e.to_string()))?;
    decode_qr_dynamic_image(&image)
}

fn decode_qr_dynamic_image(image: &DynamicImage) -> QrResult<Vec<String>> {
    let luma = image.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err(QrError::NoQrFound);
    }
    let mut payloads = Vec::new();
    for grid in &grids {
        if let Ok((_meta, content)) = grid.decode() {
            payloads.push(content);
        }
    }
    if payloads.is_empty() {
        return Err(QrError::NoQrFound);
    }
    Ok(payloads)
}

/// Render `text` as a QR code PNG with the given pixel dimensions
/// (minimum size, quiet zone included).
pub fn render_qr_png(text: &str, size_px: u32) -> QrResult<Vec<u8>> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| QrError::TooLarge)?;
    let image = code
        .render::<image::Luma<u8>>()
        .min_dimensions(size_px, size_px)
        .build();
    let mut cursor = Cursor::new(Vec::new());
    DynamicImage::ImageLuma8(image)
        .write_to(&mut cursor, ImageFormat::Png)
        .map_err(|e| QrError::DecodeImage(e.to_string()))?;
    Ok(cursor.into_inner())
}

/// Turn decoded QR payloads into account drafts. Each payload may be a
/// single `otpauth://` URI or a Google Authenticator migration URI (which can
/// carry several accounts). Returns `(drafts, errors)` — valid entries are
/// kept even when siblings fail, with a human-readable message per failure.
pub fn payloads_to_drafts(payloads: &[String]) -> (Vec<AccountDraft>, Vec<String>) {
    let mut drafts = Vec::new();
    let mut errors = Vec::new();
    for payload in payloads {
        let trimmed = payload.trim();
        if trimmed.starts_with("otpauth-migration://") {
            match parse_migration_uri(trimmed) {
                Ok(mut entries) => drafts.append(&mut entries),
                Err(e) => errors.push(e.to_string()),
            }
        } else if trimmed.starts_with("otpauth://") {
            match parse_otpauth_uri(trimmed) {
                Ok(draft) => drafts.push(draft),
                Err(e) => errors.push(e.to_string()),
            }
        } else {
            errors.push("QR code does not contain an otpauth provisioning URI.".to_string());
        }
    }
    (drafts, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_decode_round_trip() {
        let uri = "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let png = render_qr_png(uri, 256).unwrap();
        let payloads = decode_qr_image_bytes(&png).unwrap();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0], uri);
        let (drafts, errors) = payloads_to_drafts(&payloads);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].issuer, "Example");
        assert_eq!(drafts[0].account_name, "alice@google.com");
    }

    #[test]
    fn non_qr_image_bytes_fail_cleanly() {
        assert!(decode_qr_image_bytes(b"not an image").is_err());
        let blank = render_qr_png("x", 64).unwrap();
        // A valid image with a QR inside decodes; garbage bytes do not panic.
        assert!(decode_qr_image_bytes(&blank).is_ok());
    }

    #[test]
    fn payloads_classification() {
        let (drafts, errors) = payloads_to_drafts(&[
            "https://example.com".to_string(),
            "otpauth://totp/Bob:bob?secret=JBSWY3DPEHPK3PXP".to_string(),
        ]);
        assert_eq!(drafts.len(), 1);
        assert_eq!(errors.len(), 1);
    }
}
