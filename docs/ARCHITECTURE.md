# WinAuth Architecture

WinAuth is a Rust workspace. UI, cryptography, storage and platform concerns
live in separate crates so the security-critical logic is testable without a
display and cannot be accidentally bypassed by UI code.

## Workspace layout

```text
app/                      GPUI binary ("winauth")
  build.rs                SVG → PNG/ICO rendering (resvg/usvg), Win32 icon resource
  assets/icons/*.svg      Stroke icon set served via GPUI AssetSource
  assets/fonts/           Bundled Inter + JetBrains Mono (OFL)
  src/
    main.rs               Entry point: fonts, assets, keybindings, window
    app.rs                Root view: vault lifecycle, settings, tick loop, titlebar
    screens.rs            Welcome/setup/unlock + sidebar pages + account cards
    dialogs.rs            Add-account, QR import preview, account details
    components.rs         Buttons, toggles, cards, dropdowns, avatar, logo
    text_field.rs         Single-line input entity (masking, IME, word editing)
    theme.rs              ThemeMode/Theme + GPUI global
    actions.rs            GPUI action types (editing + app shortcuts)
crates/
  winauth-core/           OTP engine, otpauth URIs, migration payloads, Base32
  winauth-crypto/         Argon2id KDF, XChaCha20-Poly1305, vault & backup formats
  winauth-storage/        SQLite schema + encrypted account rows (rusqlite)
  winauth-qr/             QR decode (rqrr over image luma) & generation (qrcode)
  winauth-windows/        DPAPI, Credential Manager, registry theme, motion pref
assets/icon/winauth.svg   Master brand mark (single source of truth)
.github/workflows/        CI, tests, security audit, release (Windows runners)
```

## Dependency rules

- `winauth-core` depends on nothing internal.
- `winauth-crypto` depends on nothing internal.
- `winauth-storage` depends on core + crypto.
- `winauth-qr` depends on core.
- `winauth-windows` depends on nothing internal (platform only).
- `app` depends on all crates plus GPUI.

UI code never performs cryptography directly: it calls crypto/storage APIs
(`setup_vault`, `unlock_vault`, `VaultStore::*`, backup helpers). Password
derivation and backup encryption always run on GPUI's background executor so
the UI stays responsive.

## Runtime model (GPUI)

- One root entity (`WinAuthApp`) owns all state: phase (Welcome → Setup →
  Unlock → Vault), current page, accounts, settings, dialog state.
- Text fields are separate entities emitting `Changed`/`Submitted` events;
  the root subscribes only where behaviour is needed (live search, Enter).
- A single background tick (250 ms) drives OTP countdown repaint, the
  auto-lock check, clipboard auto-clear, copy-feedback expiry, and
  follow-system theme polling.
- The resolved theme is stored in a GPUI global (`ThemeGlobal`) so text
  fields and components repaint coherently on theme switches.
- Window close (`on_window_should_close`) locks the vault and zeroizes keys
  before allowing close.

## Data model

SQLite tables (`winauth-storage`):

| Table | Contents |
| ----- | -------- |
| `meta` | `schema_version`, `vault_meta` (JSON: KDF params, salt, wrapped key, verifier) |
| `settings` | `theme`, `auto_lock_secs`, `clipboard_clear_secs`, `reduce_motion` |
| `accounts` | Public account fields + `secret_nonce`/`secret_ciphertext` blobs |

Accounts are always full rows in memory after unlock and re-encrypted on
write (fresh nonce per write). Display order is `sort_order`, then creation
time; reordering rewrites order values for changed rows.

## Backup format

`.winauth-backup` is a JSON envelope (`magic`, `version`, `created_at`,
KDF parameters, Base64 salt/nonce/ciphertext, SHA-256 of ciphertext). The
ciphertext decrypts (with the backup password) to a JSON array of exported
accounts including Base32 secrets — that plaintext exists only in memory.
Restore decrypts to a preview list; only user-selected, non-overwritten
entries are inserted.

## Key choices

| Concern | Choice | Why |
| ------- | ------ | --- |
| UI | GPUI 0.3 (`gpui` + `gpui_platform`) | Native, GPU-accelerated, Rust-only |
| KDF | Argon2id (RustCrypto `argon2`) | Memory-hard, OWASP-recommended |
| AEAD | XChaCha20-Poly1305 (`chacha20poly1305`) | 24-byte random nonces, audited RustCrypto |
| DB | SQLite via `rusqlite` (bundled) | Single file, no server, WAL |
| QR decode | `rqrr` over `image` luma | Pure Rust, no camera needed |
| QR encode | `qrcode` + `image` PNG | Simple, reliable |
| Files | `rfd` native dialogs | Platform file pickers |
| Windows APIs | `windows-sys` 0.61 direct FFI | DPAPI/Credential Manager without heavy wrappers |

All major dependency versions are pinned in the root workspace manifest and
resolved through `Cargo.lock` in CI.
