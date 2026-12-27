# WinAuth Threat Model

## Scope

WinAuth is a single-user, offline Windows desktop authenticator. This model
covers confidentiality/integrity of stored TOTP/HOTP secrets on one PC.

## Assets

- Account secrets (Base32-decoded key bytes).
- The vault key and keys derived from the master password.
- Integrity of stored accounts (no silent modification/duplication).
- Backup files and their passwords.

## Adversaries considered

| Adversary | Capabilities | WinAuth response |
| --------- | ------------ | ---------------- |
| **Lost/stolen machine or copied vault file** | Offline attacker with `vault.db` and unlimited time | Secrets are AEAD-encrypted under a random vault key wrapped by Argon2id (64 MiB/3/4). Attacker must brute-force the master password offline; tampering is detected. Metadata remains visible. |
| **Lost backup file** | Attacker with `.winauth-backup` | Same envelope strength; independent backup password; SHA-256 + AEAD integrity. |
| **Casual local snooper** | Brief access to the unlocked desktop | Auto-lock on inactivity/window close; clipboard auto-clear; manual `Ctrl+L` lock instantly wipes keys. |
| **Malicious import file/QR** | Crafted backup, QR image, migration payload, URI | Strict parsing (core crate), length/type validation, preview with duplicate flags; nothing imports silently; AEAD + checksum verification before backup contents are trusted. |
| **Other local user/process (different Windows user)** | Read files owned by victim (if OS permissions allow) | DPAPI blob is bound to the victim's user profile; Credential Manager entries are per-user; the vault still needs the master password. |
| **Code running as the same signed-in user** | Full control of the session | **Out of scope** (see below). If enabled, Windows secure unlock can be exercised by such code. |

## Out of scope / accepted risks

- **Compromised unlocked session.** Malware or a person with access to the
  unlocked app can read codes and secrets in memory. No desktop authenticator
  can fully prevent this; lock promptly when away.
- **OS-level compromise** (kernel malware, debugger attached to the process,
  memory forensics while unlocked, pagefile/hibernation inspection).
- **Weak master passwords.** Argon2id slows brute force but a weak password
  (`password123`) remains crackable offline. Mitigated by guidance + meter,
  not enforceable fully.
- **Shoulder surfing / screenshots** while codes are displayed.
- **Metadata disclosure** to anyone holding the database file (issuer/name
  pairs). Secrets themselves are not exposed.
- **Availability attacks** (deleting/corrupting the vault file). Integrity
  failures are detected and reported; recovery requires a backup.
- **Phishing / malicious provisioning links** that convince the user to add
  or export an attacker-controlled account. The UI shows issuer/account
  before import, but social engineering remains possible.
- **Side channels** beyond constant-time primitives provided by RustCrypto
  (e.g. timing of TOTP display is intentionally uniform).

## Security assumptions

1. The Windows user account is itself protected (strong Windows password /
   Hello, disk encryption recommended — BitLocker is complementary, not a
   substitute for the vault password).
2. The user keeps backup passwords in a password manager or equally safe
   place, separate from the backup files.
3. Release binaries are obtained from GitHub Releases and SHA-256 verified;
   binaries are unsigned, so provenance relies on the release checksum.

## Abuse cases checked in design

- Row swapping between accounts → defeated by UUID AAD.
- Backup ciphertext tampering → SHA-256 check then AEAD tag.
- Wrong-password oracle differences → single generic error path.
- Clipboard clobbering unrelated copies → clear only on exact match.
- Duplicate-account confusion on import → preview + identity/secret flags,
  deselected by default, never overwrite.
- Secret leakage via logs → no logging of secrets anywhere; debug output
  redacted; CI secret-pattern sweep on tracked files.
