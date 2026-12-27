//! Cryptographic core of WinAuth.
//!
//! Design (see `docs/SECURITY.md` for the full write-up):
//!
//! * A random 256-bit **vault key** encrypts every account secret with
//!   XChaCha20-Poly1305 (24-byte random nonce per message, account id as
//!   additional authenticated data).
//! * The vault key is wrapped by a key-encryption key derived from the
//!   master password with **Argon2id** (fresh 128-bit salt per wrap).
//! * Backups use an independent password → Argon2id → XChaCha20-Poly1305
//!   envelope with an explicit SHA-256 integrity checksum.
//!
//! Only well-known, audited RustCrypto primitives are used; no algorithm is
//! invented here. Secrets are held in [`SecretBytes`], which zeroizes on
//! drop and never prints its contents.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const BACKUP_MAGIC: &str = "WINAUTH_BACKUP";
pub const BACKUP_VERSION: u32 = 1;

const VERIFIER_MESSAGE: &[u8] = b"WINAUTH_VAULT_OK_V1";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("incorrect master password or corrupted vault data")]
    WrongPasswordOrCorrupt,
    #[error("decryption failed: data is corrupted or was tampered with")]
    DecryptionFailed,
    #[error("invalid backup file: {0}")]
    InvalidBackup(String),
    #[error("operating system random source failed: {0}")]
    Random(String),
    #[error("invalid key material: {0}")]
    InvalidKey(String),
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// Byte buffer that zeroizes its contents on drop. Use for vault keys and
/// derived keys; never `Debug`-print it.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn from_vec(data: Vec<u8>) -> Self {
        Self(data)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume the buffer, zeroizing the owned copy we hand out by moving it
    /// (the bytes themselves are returned to the caller).
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes([REDACTED])")
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(data: &[u8]) -> Self {
        Self(data.to_vec())
    }
}

/// Fill `dest` from the operating system CSPRNG.
pub fn random_bytes(dest: &mut [u8]) -> CryptoResult<()> {
    getrandom::fill(dest).map_err(|e| CryptoError::Random(e.to_string()))
}

pub fn random_vec(len: usize) -> CryptoResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    random_bytes(&mut buf)?;
    Ok(buf)
}

/// Argon2id parameters persisted alongside the wrapped vault key / backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Interactive-grade parameters (OWASP-recommended ballpark, hardened for
    /// a desktop unlock action): 64 MiB, 3 passes, 4 lanes, ≈0.5–1 s.
    pub fn standard() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// Cheap parameters used only by tests.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 256,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::standard()
    }
}

/// Derive a 32-byte key from a password with Argon2id.
pub fn derive_key(password: &[u8], salt: &[u8], params: KdfParams) -> CryptoResult<[u8; KEY_LEN]> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

fn cipher_for(key: &[u8]) -> CryptoResult<XChaCha20Poly1305> {
    if key.len() != KEY_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "expected a {KEY_LEN}-byte key, got {} bytes",
            key.len()
        )));
    }
    let mut key_array = chacha20poly1305::Key::default();
    key_array.copy_from_slice(key);
    Ok(XChaCha20Poly1305::new(&key_array))
}

fn nonce_from(bytes: &[u8]) -> CryptoResult<chacha20poly1305::XNonce> {
    if bytes.len() != NONCE_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "expected a {NONCE_LEN}-byte nonce, got {} bytes",
            bytes.len()
        )));
    }
    let mut nonce = chacha20poly1305::XNonce::default();
    nonce.copy_from_slice(bytes);
    Ok(nonce)
}

/// Encrypt `plaintext` with a fresh random nonce. Returns `(nonce, ciphertext)`
/// where the ciphertext includes the Poly1305 tag suffix.
pub fn encrypt(key: &[u8], plaintext: &[u8], aad: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let cipher = cipher_for(key)?;
    let nonce_bytes = random_vec(NONCE_LEN)?;
    let nonce = nonce_from(&nonce_bytes)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok((nonce_bytes, ciphertext))
}

/// Decrypt data produced by [`encrypt`]. Any authentication failure (wrong
/// key, tampered bytes, wrong AAD) maps to [`CryptoError::DecryptionFailed`].
pub fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
    let cipher = cipher_for(key)?;
    let nonce = nonce_from(nonce)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn b64_encode(data: &[u8]) -> String {
    BASE64.encode(data)
}

fn b64_decode(text: &str, what: &str) -> CryptoResult<Vec<u8>> {
    BASE64
        .decode(text.as_bytes())
        .map_err(|_| CryptoError::InvalidBackup(format!("{what} is not valid Base64")))
}

/// Persisted vault wrapping metadata (stored in the SQLite `meta` table).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VaultMeta {
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub wrapped_key_b64: String,
    pub wrap_nonce_b64: String,
    pub verifier_nonce_b64: String,
    pub verifier_b64: String,
    pub created_at: i64,
}

/// Output of [`setup_vault`].
pub struct VaultSecrets {
    pub vault_key: SecretBytes,
    pub meta: VaultMeta,
}

fn wrap_vault_key(
    vault_key: &[u8],
    kek: &[u8; KEY_LEN],
) -> CryptoResult<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (wrap_nonce, wrapped) = encrypt(kek, vault_key, b"WINAUTH_VAULT_KEY_V1")?;
    let (verifier_nonce, verifier) = encrypt(vault_key, VERIFIER_MESSAGE, b"WINAUTH_VERIFIER_V1")?;
    Ok((wrap_nonce, wrapped, verifier_nonce, verifier))
}

/// Create a new vault: fresh random vault key wrapped by a key derived from
/// `password` with Argon2id under the given parameters.
pub fn setup_vault(
    password: &[u8],
    params: KdfParams,
    now_unix: i64,
) -> CryptoResult<VaultSecrets> {
    let salt = random_vec(SALT_LEN)?;
    let mut kek = derive_key(password, &salt, params)?;
    let vault_key = random_vec(KEY_LEN)?;
    let result = (|| -> CryptoResult<VaultMeta> {
        let (wrap_nonce, wrapped, verifier_nonce, verifier) = wrap_vault_key(&vault_key, &kek)?;
        Ok(VaultMeta {
            kdf: params,
            salt_b64: b64_encode(&salt),
            wrapped_key_b64: b64_encode(&wrapped),
            wrap_nonce_b64: b64_encode(&wrap_nonce),
            verifier_nonce_b64: b64_encode(&verifier_nonce),
            verifier_b64: b64_encode(&verifier),
            created_at: now_unix,
        })
    })();
    kek.zeroize();
    let meta = result?;
    Ok(VaultSecrets {
        vault_key: SecretBytes::from_vec(vault_key),
        meta,
    })
}

/// Try to unlock a vault from its metadata. Returns the vault key on success;
/// a wrong password and corrupted metadata are indistinguishable by design.
pub fn unlock_vault(password: &[u8], meta: &VaultMeta) -> CryptoResult<SecretBytes> {
    let decode = |text: &str| -> CryptoResult<Vec<u8>> {
        BASE64
            .decode(text.as_bytes())
            .map_err(|_| CryptoError::WrongPasswordOrCorrupt)
    };
    let salt = decode(&meta.salt_b64)?;
    let wrapped = decode(&meta.wrapped_key_b64)?;
    let wrap_nonce = decode(&meta.wrap_nonce_b64)?;
    let verifier_nonce = decode(&meta.verifier_nonce_b64)?;
    let verifier = decode(&meta.verifier_b64)?;

    let mut kek = derive_key(password, &salt, meta.kdf)?;
    let vault_key =
        decrypt(&kek, &wrap_nonce, &wrapped, b"WINAUTH_VAULT_KEY_V1").map_err(|_| {
            kek.zeroize();
            CryptoError::WrongPasswordOrCorrupt
        })?;
    kek.zeroize();

    let check = decrypt(
        &vault_key,
        &verifier_nonce,
        &verifier,
        b"WINAUTH_VERIFIER_V1",
    )
    .map_err(|_| CryptoError::WrongPasswordOrCorrupt)?;
    if check != VERIFIER_MESSAGE {
        return Err(CryptoError::WrongPasswordOrCorrupt);
    }
    Ok(SecretBytes::from_vec(vault_key))
}

/// Check a candidate vault key (e.g. recovered via DPAPI) against the
/// verifier stored in the metadata, without needing the master password.
pub fn verify_vault_key(vault_key: &[u8], meta: &VaultMeta) -> CryptoResult<bool> {
    let decode = |text: &str| -> CryptoResult<Vec<u8>> {
        BASE64
            .decode(text.as_bytes())
            .map_err(|_| CryptoError::WrongPasswordOrCorrupt)
    };
    let verifier_nonce = decode(&meta.verifier_nonce_b64)?;
    let verifier = decode(&meta.verifier_b64)?;
    match decrypt(
        vault_key,
        &verifier_nonce,
        &verifier,
        b"WINAUTH_VERIFIER_V1",
    ) {
        Ok(plaintext) => Ok(plaintext == VERIFIER_MESSAGE),
        Err(_) => Ok(false),
    }
}

/// Re-wrap an existing vault key under a new password (fresh salt + nonces).
/// The vault key itself — and therefore every stored secret — is unchanged.
pub fn rewrap_vault(
    vault_key: &[u8],
    new_password: &[u8],
    params: KdfParams,
    created_at: i64,
) -> CryptoResult<VaultMeta> {
    let salt = random_vec(SALT_LEN)?;
    let mut kek = derive_key(new_password, &salt, params)?;
    let wrapped_parts = wrap_vault_key(vault_key, &kek);
    kek.zeroize();
    let (wrap_nonce, wrapped, verifier_nonce, verifier) = wrapped_parts?;
    Ok(VaultMeta {
        kdf: params,
        salt_b64: b64_encode(&salt),
        wrapped_key_b64: b64_encode(&wrapped),
        wrap_nonce_b64: b64_encode(&wrap_nonce),
        verifier_nonce_b64: b64_encode(&verifier_nonce),
        verifier_b64: b64_encode(&verifier),
        created_at,
    })
}

/// On-disk encrypted backup envelope (JSON). The plaintext payload is a
/// `serde_json` array of exported accounts; it never touches disk.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BackupEnvelope {
    pub magic: String,
    pub version: u32,
    pub created_at: i64,
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub data_b64: String,
    /// SHA-256 (hex) of the raw ciphertext bytes — integrity check performed
    /// before AEAD decryption.
    pub sha256_hex: String,
}

/// Create backup file bytes encrypting `plaintext` under `password`.
pub fn create_backup(
    password: &[u8],
    plaintext: &[u8],
    params: KdfParams,
    now_unix: i64,
) -> CryptoResult<Vec<u8>> {
    let salt = random_vec(SALT_LEN)?;
    let mut key = derive_key(password, &salt, params)?;
    let encrypted = encrypt(&key, plaintext, BACKUP_MAGIC.as_bytes());
    key.zeroize();
    let (nonce, ciphertext) = encrypted?;
    let envelope = BackupEnvelope {
        magic: BACKUP_MAGIC.to_string(),
        version: BACKUP_VERSION,
        created_at: now_unix,
        kdf: params,
        salt_b64: b64_encode(&salt),
        nonce_b64: b64_encode(&nonce),
        data_b64: b64_encode(&ciphertext),
        sha256_hex: sha256_hex(&ciphertext),
    };
    serde_json::to_vec_pretty(&envelope)
        .map_err(|e| CryptoError::InvalidBackup(format!("serialization failed: {e}")))
}

/// Parse backup file bytes into an envelope (no decryption yet).
pub fn parse_backup(bytes: &[u8]) -> CryptoResult<BackupEnvelope> {
    let envelope: BackupEnvelope = serde_json::from_slice(bytes)
        .map_err(|_| CryptoError::InvalidBackup("not a WinAuth backup file".into()))?;
    if envelope.magic != BACKUP_MAGIC {
        return Err(CryptoError::InvalidBackup(
            "unrecognized backup magic (not a WinAuth backup)".into(),
        ));
    }
    if envelope.version != BACKUP_VERSION {
        return Err(CryptoError::InvalidBackup(format!(
            "unsupported backup format version {} (this build supports version {BACKUP_VERSION})",
            envelope.version
        )));
    }
    Ok(envelope)
}

/// Decrypt a backup. Verifies the SHA-256 integrity checksum first, then the
/// AEAD tag; a wrong password surfaces as [`CryptoError::WrongPasswordOrCorrupt`].
pub fn decrypt_backup(password: &[u8], envelope: &BackupEnvelope) -> CryptoResult<Vec<u8>> {
    let salt = b64_decode(&envelope.salt_b64, "backup salt")?;
    let nonce = b64_decode(&envelope.nonce_b64, "backup nonce")?;
    let ciphertext = b64_decode(&envelope.data_b64, "backup data")?;

    if sha256_hex(&ciphertext) != envelope.sha256_hex.to_ascii_lowercase() {
        return Err(CryptoError::InvalidBackup(
            "backup integrity check failed (SHA-256 mismatch): the file is corrupted or was modified"
                .into(),
        ));
    }

    let mut key = derive_key(password, &salt, envelope.kdf)?;
    let plaintext = decrypt(&key, &nonce, &ciphertext, BACKUP_MAGIC.as_bytes());
    key.zeroize();
    plaintext.map_err(|_| CryptoError::WrongPasswordOrCorrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip_and_tamper_detection() {
        let key = random_vec(KEY_LEN).unwrap();
        let (nonce, ciphertext) = encrypt(&key, b"top secret", b"account-1").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"account-1").unwrap(),
            b"top secret"
        );
        // Wrong AAD, wrong key and tampered ciphertext all fail.
        assert!(decrypt(&key, &nonce, &ciphertext, b"account-2").is_err());
        let other_key = random_vec(KEY_LEN).unwrap();
        assert!(decrypt(&other_key, &nonce, &ciphertext, b"account-1").is_err());
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt(&key, &nonce, &tampered, b"account-1").is_err());
        // Nonces are unique per message.
        let (nonce2, _) = encrypt(&key, b"top secret", b"account-1").unwrap();
        assert_ne!(nonce, nonce2);
    }

    #[test]
    fn vault_setup_unlock_and_wrong_password() {
        let secrets = setup_vault(b"correct horse", KdfParams::fast_for_tests(), 42).unwrap();
        let unlocked = unlock_vault(b"correct horse", &secrets.meta).unwrap();
        assert_eq!(unlocked.as_slice(), secrets.vault_key.as_slice());
        assert!(unlock_vault(b"wrong password", &secrets.meta).is_err());

        // Password rotation keeps the same vault key.
        let new_meta = rewrap_vault(
            secrets.vault_key.as_slice(),
            b"new password",
            KdfParams::fast_for_tests(),
            42,
        )
        .unwrap();
        let unlocked2 = unlock_vault(b"new password", &new_meta).unwrap();
        assert_eq!(unlocked2.as_slice(), secrets.vault_key.as_slice());
        assert!(unlock_vault(b"correct horse", &new_meta).is_err());
    }

    #[test]
    fn backup_round_trip_integrity_and_wrong_password() {
        let plaintext = br#"[{"issuer":"Example"}]"#;
        let bytes =
            create_backup(b"backup pw", plaintext, KdfParams::fast_for_tests(), 100).unwrap();
        let envelope = parse_backup(&bytes).unwrap();
        assert_eq!(envelope.magic, BACKUP_MAGIC);
        assert_eq!(envelope.created_at, 100);
        assert_eq!(
            decrypt_backup(b"backup pw", &envelope).unwrap(),
            plaintext.to_vec()
        );
        assert!(decrypt_backup(b"nope", &envelope).is_err());

        // Tamper with the stored checksum: integrity check must trigger.
        let mut bad = envelope.clone();
        bad.sha256_hex = "00".repeat(32);
        let err = decrypt_backup(b"backup pw", &bad).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidBackup(_)), "{err:?}");

        // Not a backup at all.
        assert!(parse_backup(b"hello").is_err());
    }

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let secret = SecretBytes::from_vec(b"hunter2".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
    }
}
