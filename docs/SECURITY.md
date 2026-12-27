# WinAuth Security Design

This document describes how WinAuth protects account secrets. It is a design
description, not an audit report: WinAuth has **not** undergone an independent
security audit and makes no certification claims.

## Principles

1. **Offline-first.** No network code paths exist for vault data. Secrets
   never leave the device except inside a backup file the user explicitly
   creates (password-encrypted) or a QR/link the user explicitly copies.
2. **Standard primitives only.** Argon2id (RFC 9106) and XChaCha20-Poly1305
   from RustCrypto. No home-grown cryptography.
3. **Encryption at rest by default.** The SQLite file contains no plaintext
   secrets. Losing the file alone reveals only account metadata (issuer,
   names, counters) and non-secret settings.
4. **Fail closed.** Wrong passwords, tampered rows and tampered backups all
   produce authentication failures — never partial decryption.
5. **No secret logging.** OTPs, passwords, keys and Base32 secrets are never
   written to logs. `SecretBytes` redacts its `Debug` output and zeroizes on
   drop.

## Key hierarchy

```text
Master password
   └─ Argon2id(password, salt[16], 64 MiB / t=3 / p=4) ──► KEK (32 B)
                                                            │ wraps (XChaCha20-Poly1305)
Random vault key (32 B) ◄───────────────────────────────────┘
   ├─ encrypts every account secret (fresh 24 B nonce, AAD = account UUID)
   └─ encrypts a constant-rate verifier message (detects wrong keys)

Backup password (independent)
   └─ Argon2id(password, salt[16], same cost) ──► backup key (32 B)
        └─ encrypts the exported accounts JSON (AAD = "WINAUTH_BACKUP")
           + SHA-256(ciphertext) integrity field checked before decryption
```

- The vault key is generated once at setup and persists across master-password
  changes (changing the password only re-wraps it with a fresh salt/nonces),
  so stored secrets never need re-encryption.
- Because the vault key is random and unrelated to the password, wrong-password
  detection relies on AEAD authentication of the wrapped key plus the verifier
  message; both fail identically for wrong passwords and corrupted metadata.

## Storage

- Database: SQLite (WAL). `meta.vault_meta` holds JSON with KDF parameters,
  Base64 salt, wrapped key and verifier — all useless without the password.
- `accounts.secret_ciphertext` is XChaCha20-Poly1305 output (ciphertext‖tag)
  with a stored 24-byte nonce. AAD binds each ciphertext to its account UUID,
  so rows cannot be swapped between accounts undetected.
- `settings` holds only theme/timeouts — never secrets or keys.
- `PRAGMA integrity_check` plus a decrypt-every-row pass backs the
  “Verify vault integrity” action.

## Windows secure unlock (optional, off by default)

When enabled, the vault key is protected with **DPAPI**
(`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`, app entropy
`WinAuth/vault-key/v1`) and the resulting blob is stored as a generic
credential in **Credential Manager** (`CRED_PERSIST_LOCAL_MACHINE`). Unlocking
reverses DPAPI and then verifies the key against the vault verifier before
trusting it.

Consequences, stated plainly:

- Anyone who can run code **as your Windows user** on this machine can unlock
  the vault while this feature is on.
- The blob cannot be decrypted by other users or on other machines.
- Disabling the feature deletes the credential immediately.

## Locking & memory hygiene

- Manual lock (`Ctrl+L`, titlebar/sidebar buttons), window close, and
  inactivity auto-lock all: zeroize the vault key, zeroize every in-memory
  secret, clear accounts/dialogs, and clear password fields.
- Derived keys are zeroized after use (`zeroize` crate).
- Account secrets live as plain `Vec<u8>` only while unlocked, inside the
  root view state. They are not written to swap files by the app; OS-level
  protections are out of scope (see threat model).

## Clipboard

Copying writes the current code and schedules auto-clear (default 30 s,
configurable, can be disabled). On expiry the clipboard is cleared **only if
its text still equals the copied code**, so we never destroy a later copy of
something else. Clipboard contents are visible to other local apps — that is
inherent to clipboards; keep the timeout short if that concerns you.

## Backups & imports

- Backups are never plaintext: the payload exists only in memory and on disk
  only as Argon2id-sealed ciphertext. Writes are atomic (temp file + fsync +
  rename).
- Restore shows a preview with duplicate detection (same issuer+name, or same
  secret) before importing. Duplicates are deselected by default; selecting
  one explicitly creates a *new* account — existing rows are never modified
  or overwritten by import.
- QR/migration/URI imports follow the same preview rule. Invalid payloads
  produce specific errors and import nothing silently.

## Password guidance

Minimum 8 characters enforced; a strength meter encourages long passphrases.
There is intentionally **no recovery** for a forgotten master password —
the vault key is cryptographically unreachable without it. Keep an encrypted
backup and its password somewhere safe (a password manager is ideal).

## Known limitations

- Metadata (issuers, account names, favorite flags, counters, creation
  times) is visible to anyone with the database file. This matches other
  offline authenticators but is worth knowing.
- While unlocked, secrets exist in process memory. Malware running as the
  same user, forced memory dumps, or a compromised OS can extract them.
- No code signing: SmartScreen prompts are expected on first run; verify
  SHA-256 checksums from the release page.
- Argon2id parameters (64 MiB / 3 / 4) trade a ~0.5–1 s unlock for brute-force
  resistance on typical hardware.
