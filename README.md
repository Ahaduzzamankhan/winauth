<div align="center">

# WinAuth

**A secure, minimalist native Windows authenticator — built with Rust and GPUI.**

TOTP · HOTP · encrypted vault · QR imports · encrypted backups · fully offline

[![CI](https://github.com/Ahaduzzamankhan/winauth/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahaduzzamankhan/winauth/actions/workflows/ci.yml)
[![Tests](https://github.com/Ahaduzzamankhan/winauth/actions/workflows/test.yml/badge.svg)](https://github.com/Ahaduzzamankhan/winauth/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

WinAuth keeps your one-time codes on your PC — never in the cloud. Every secret
is encrypted at rest with XChaCha20-Poly1305 under a random vault key that is
itself wrapped by a key derived from your master password with Argon2id.
There is no account, no telemetry and no network code: everything runs locally.

![WinAuth](assets/icon/winauth.svg)

## Features

- **TOTP (RFC 6238)** — SHA-1/SHA-256/SHA-512, 6–8 digits, custom periods,
  smooth countdowns generated from an efficient 250 ms tick.
- **HOTP (RFC 4226)** — persistent counters, one-click next-code generation.
- **Encrypted vault** — master-password setup/unlock, manual & automatic
  locking, integrity verification.
- **Windows secure unlock (optional)** — remember the vault key with DPAPI +
  Credential Manager on your own device.
- **Account management** — manual entry, editing, search, favorites, custom
  tile colours/labels, reordering, and duplicate detection.
- **QR codes** — import from images (PNG/JPEG/GIF/BMP), paste `otpauth://`
  links, decode Google Authenticator migration payloads, and display setup
  QR codes for other apps.
- **Encrypted backups** — password-protected `.winauth-backup` files with
  Argon2id + XChaCha20-Poly1305 and SHA-256 integrity checks. Restore with a
  preview; existing accounts are never silently overwritten.
- **Clipboard hygiene** — one-click copy with optional auto-clear that only
  fires if the clipboard still holds the copied code.
- **Themes** — dark (default), light and follow-Windows, switched instantly
  across every screen.
- **Premium minimal UI** — custom frameless chrome, bundled Inter +
  JetBrains Mono, restrained animations that respect Windows motion settings.

## Installation

**Requirements:** Windows 10 or Windows 11 (64-bit).

1. Download `winauth-<version>-windows-x64-portable.zip` (or the single
   `winauth.exe`) from the
   [latest release](https://github.com/Ahaduzzamankhan/winauth/releases/latest),
   together with `SHA256SUMS.txt`, and verify the checksum:

   ```powershell
   Get-FileHash .\winauth.exe -Algorithm SHA256
   ```

2. Extract the zip anywhere and run `winauth.exe`. No installer is required;
   the app is fully portable. Windows SmartScreen may warn because the binary
   is not code-signed — choose **More info → Run anyway** only if you trust
   the source and verified the checksum.

3. On first launch, create a master password. Your vault is stored in a
   single SQLite file (WAL mode) under your local app-data directory — the
   exact path is shown in **Settings → Storage**.

> **Back up before you need to.** Create an encrypted backup regularly and
> store it somewhere safe. If you forget your master password, only a backup
> can restore your accounts — there is no recovery by design.

## Keyboard shortcuts

| Shortcut | Action |
| -------- | ------ |
| `Ctrl+K` | Focus account search |
| `Ctrl+L` | Lock vault |
| `Ctrl+A/X/C/V` | Text editing in fields |
| `Enter` | Submit the focused field (unlock, parse, export…) |
| `Esc` | Close dialog / menu |

## Security model (short version)

- A random 256-bit **vault key** encrypts each account secret with
  **XChaCha20-Poly1305** (fresh 24-byte nonce per secret, account id as AAD).
- The vault key is wrapped by a key-encryption key derived from your master
  password with **Argon2id** (64 MiB, 3 passes, 4 lanes, fresh 128-bit salt).
- Backups use an independent password → Argon2id → XChaCha20-Poly1305
  envelope with an explicit SHA-256 integrity checksum.
- Optional Windows unlock stores the vault key via **DPAPI** in
  **Credential Manager**.
- Secrets are held in zeroizing buffers, never logged, and wiped on lock.

Full details: [docs/SECURITY.md](docs/SECURITY.md) ·
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

WinAuth is developed in a single phase per release and **built exclusively on
GitHub-hosted Windows runners** — pushes and pull requests run formatting,
Clippy, the full test suite and a Windows x64 release build; tagged releases
(`v1.0.0`, …) publish the portable zip, the bare executable and checksums.

```text
app/                  GPUI application (screens, dialogs, components)
crates/
  winauth-core/       RFC 4226/6238 OTP engine, otpauth URIs, migration payloads
  winauth-crypto/     Argon2id + XChaCha20-Poly1305 vault & backups
  winauth-storage/    Encrypted SQLite storage (rusqlite, bundled)
  winauth-qr/         QR image decoding (rqrr) and generation (qrcode)
  winauth-windows/    DPAPI, Credential Manager, system theme/motion
assets/icon/          winauth.svg (master logo; ICO rendered at build time)
docs/                 Architecture, security, threat model, development
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for build instructions.

## Screenshots

Screenshots will be added to this section once a graphical session is used to
capture the release build. The UI structure is: sidebar (Overview, All
Accounts, Favorites, Security, Backup & Restore, Settings, About), OTP cards
with countdown bars, and modal flows for adding/importing accounts.

## License

MIT — see [LICENSE](LICENSE). Bundled fonts: Inter (SIL OFL 1.1) and
JetBrains Mono (SIL OFL 1.1), licences included in `app/assets/fonts/`.

## Acknowledgements

WinAuth is an independent open-source project, not affiliated with Microsoft
or Google. Built with [GPUI](https://gpui.rs) (Zed Industries),
[RustCrypto](https://rustcrypto.org), [rusqlite](https://github.com/rusqlite/rusqlite),
[rqrr](https://github.com/WanzenBug/rqrr) and
[qrcode](https://github.com/kennytm/qrcode-rust).
