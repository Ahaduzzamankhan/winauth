# Changelog

All notable changes to WinAuth are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-27

First complete release of WinAuth: a secure, minimalist, native Windows
authenticator built with Rust and [GPUI](https://gpui.rs).

### Added

- TOTP (RFC 6238) with SHA-1/SHA-256/SHA-512, 6–8 digits, configurable period
  and a smooth countdown driven by an efficient 250 ms tick.
- HOTP (RFC 4226) with persistent counters.
- Encrypted vault: random vault key wrapped by an Argon2id-derived key,
  XChaCha20-Poly1305 per-secret encryption, master-password setup/unlock,
  manual and automatic locking.
- Windows secure storage integration: optional DPAPI + Credential Manager
  unlock on the current device.
- Account management: manual creation, editing, search, favorites, custom
  tile icon colour/label, reordering, duplicate detection.
- QR code import from images (PNG/JPEG/GIF/BMP), `otpauth://` URI pasting,
  and Google Authenticator migration payloads; QR generation for account
  setup links.
- Clipboard copy with optional auto-clear that only fires when the clipboard
  still contains the copied code. OTP values are never logged.
- Password-protected encrypted backups (`.winauth-backup`) with Argon2id +
  XChaCha20-Poly1305, SHA-256 integrity checksum, atomic writes, and a
  preview-based restore that never silently overwrites accounts.
- Dark, light and system themes with instant switching and persisted
  preference; dark is the default.
- Custom frameless window chrome, bundled Inter and JetBrains Mono fonts,
  and an original SVG brand identity rendered to a Windows ICO at build
  time.
- Full test suite (RFC vectors, crypto, storage, QR, migration parsing) and
  GitHub Actions CI/security/release pipelines on Windows runners.

### Known limitations

- Windows 10/11 x64 only; no mobile companion app.
- No cloud sync — backups are manual encrypted files by design.
- QR import is image-based (no camera capture) by design for desktop use.

[1.0.0]: https://github.com/Ahaduzzamankhan/winauth/releases/tag/v1.0.0
