//! SQLite storage for WinAuth.
//!
//! Only two things are stored in plaintext: the vault wrapping metadata
//! (KDF parameters + wrapped key, useless without the master password) and
//! non-secret settings (theme, timeouts). Every account secret is encrypted
//! with the vault key (XChaCha20-Poly1305, account id as AAD) and stored as
//! opaque blobs — the database file alone reveals nothing about secrets.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;
use winauth_core::{Account, AccountKind, CoreResult, OtpAlgorithm};
use winauth_crypto::{self, CryptoError, VaultMeta};

pub const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(String),
    #[error("cryptography error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("vault is locked or not initialized")]
    Locked,
    #[error("account not found")]
    NotFound,
    #[error(
        "unsupported database schema version {0} (this build supports version {SCHEMA_VERSION})"
    )]
    UnsupportedSchema(i64),
}

pub type StorageResult<T> = Result<T, StorageError>;

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        StorageError::Database(err.to_string())
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(err: serde_json::Error) -> Self {
        StorageError::Database(format!("serialization failed: {err}"))
    }
}

pub struct VaultStore {
    conn: Connection,
}

const ACCOUNT_COLUMNS: &str = "id, issuer, account_name, kind, digits, algorithm, \
    period_secs, counter, favorite, sort_order, icon_label, icon_color, \
    created_at, updated_at, secret_nonce, secret_ciphertext";

impl VaultStore {
    /// Open (creating if needed) the vault database at `path`, creating parent
    /// directories and the schema if this is a fresh install.
    pub fn open(path: &Path) -> StorageResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| StorageError::Database(format!("creating data directory: {e}")))?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;",
        )?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an in-memory store (tests).
    pub fn open_in_memory() -> StorageResult<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> StorageResult<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS settings (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS accounts (
                 id                TEXT PRIMARY KEY,
                 issuer            TEXT NOT NULL,
                 account_name      TEXT NOT NULL,
                 kind              TEXT NOT NULL,
                 digits            INTEGER NOT NULL,
                 algorithm         TEXT NOT NULL,
                 period_secs       INTEGER NOT NULL,
                 counter           INTEGER NOT NULL,
                 favorite          INTEGER NOT NULL DEFAULT 0,
                 sort_order        INTEGER NOT NULL DEFAULT 0,
                 icon_label        TEXT,
                 icon_color        TEXT,
                 created_at        INTEGER NOT NULL,
                 updated_at        INTEGER NOT NULL,
                 secret_nonce      BLOB NOT NULL,
                 secret_ciphertext BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_accounts_order
                 ON accounts(sort_order, created_at);",
        )?;

        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            None => {
                self.set_meta_str("schema_version", &SCHEMA_VERSION.to_string())?;
            }
            Some(text) => {
                let version: i64 = text
                    .parse()
                    .map_err(|_| StorageError::Database("corrupt schema_version".into()))?;
                if version > SCHEMA_VERSION {
                    return Err(StorageError::UnsupportedSchema(version));
                }
            }
        }
        Ok(())
    }

    // ---- meta / settings -------------------------------------------------

    fn set_meta_str(&self, key: &str, value: &str) -> StorageResult<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn get_meta_str(&self, key: &str) -> StorageResult<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn get_setting(&self, key: &str) -> StorageResult<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> StorageResult<()> {
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    // ---- vault metadata --------------------------------------------------

    pub fn is_initialized(&self) -> StorageResult<bool> {
        Ok(self.get_meta_str("vault_meta")?.is_some())
    }

    pub fn get_vault_meta(&self) -> StorageResult<Option<VaultMeta>> {
        match self.get_meta_str("vault_meta")? {
            None => Ok(None),
            Some(text) => {
                let meta: VaultMeta = serde_json::from_str(&text)
                    .map_err(|_| StorageError::Database("corrupt vault metadata".into()))?;
                Ok(Some(meta))
            }
        }
    }

    pub fn set_vault_meta(&self, meta: &VaultMeta) -> StorageResult<()> {
        let text = serde_json::to_string(meta)?;
        self.set_meta_str("vault_meta", &text)
    }

    // ---- accounts ----------------------------------------------------------

    /// Load and decrypt every account, in display order.
    pub fn load_accounts(&self, vault_key: &[u8]) -> StorageResult<Vec<Account>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ACCOUNT_COLUMNS} FROM accounts ORDER BY sort_order ASC, created_at ASC, id ASC"
        ))?;
        let rows = stmt.query_map([], |row| {
            let stored = StoredAccount {
                id: row.get::<_, String>(0)?,
                issuer: row.get(1)?,
                account_name: row.get(2)?,
                kind: row.get::<_, String>(3)?,
                digits: row.get(4)?,
                algorithm: row.get::<_, String>(5)?,
                period_secs: row.get(6)?,
                counter: row.get(7)?,
                favorite: row.get::<_, i64>(8)? != 0,
                sort_order: row.get(9)?,
                icon_label: row.get(10)?,
                icon_color: row.get(11)?,
                created_at: row.get(12)?,
                updated_at: row.get(13)?,
                secret_nonce: row.get(14)?,
                secret_ciphertext: row.get(15)?,
            };
            Ok(stored)
        })?;

        let mut accounts = Vec::new();
        for row in rows {
            let row = row?;
            accounts.push(row.decrypt(vault_key)?);
        }
        Ok(accounts)
    }

    pub fn insert_account(&self, vault_key: &[u8], account: &Account) -> StorageResult<()> {
        let stored = StoredAccount::encrypt(vault_key, account)?;
        stored.insert(&self.conn)
    }

    pub fn update_account(&self, vault_key: &[u8], account: &Account) -> StorageResult<()> {
        let stored = StoredAccount::encrypt(vault_key, account)?;
        let changed = self.conn.execute(
            &format!(
                "UPDATE accounts SET issuer=?2, account_name=?3, kind=?4, digits=?5, \
                 algorithm=?6, period_secs=?7, counter=?8, favorite=?9, sort_order=?10, \
                 icon_label=?11, icon_color=?12, updated_at=?13, secret_nonce=?14, \
                 secret_ciphertext=?15 WHERE id=?1"
            ),
            params![
                stored.id,
                stored.issuer,
                stored.account_name,
                stored.kind,
                stored.digits,
                stored.algorithm,
                stored.period_secs,
                stored.counter,
                if stored.favorite { 1 } else { 0 },
                stored.sort_order,
                stored.icon_label,
                stored.icon_color,
                stored.updated_at,
                stored.secret_nonce,
                stored.secret_ciphertext,
            ],
        )?;
        if changed == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn delete_account(&self, id: Uuid) -> StorageResult<()> {
        let changed = self.conn.execute(
            "DELETE FROM accounts WHERE id = ?1",
            params![id.to_string()],
        )?;
        if changed == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    /// Persist a new HOTP counter without touching the encrypted secret.
    pub fn set_hotp_counter(&self, id: Uuid, counter: u64, now_unix: i64) -> StorageResult<()> {
        let changed = self.conn.execute(
            "UPDATE accounts SET counter = ?2, updated_at = ?3 WHERE id = ?1",
            params![id.to_string(), counter as i64, now_unix],
        )?;
        if changed == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn account_count(&self) -> StorageResult<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))?)
    }

    /// `PRAGMA integrity_check` plus a full decrypt pass over every secret.
    /// Returns the number of accounts verified.
    pub fn verify_integrity(&self, vault_key: &[u8]) -> StorageResult<usize> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result != "ok" {
            return Err(StorageError::Database(format!(
                "integrity check failed: {result}"
            )));
        }
        Ok(self.load_accounts(vault_key)?.len())
    }
}

struct StoredAccount {
    id: String,
    issuer: String,
    account_name: String,
    kind: String,
    digits: i64,
    algorithm: String,
    period_secs: i64,
    counter: i64,
    favorite: bool,
    sort_order: i64,
    icon_label: Option<String>,
    icon_color: Option<String>,
    created_at: i64,
    updated_at: i64,
    secret_nonce: Vec<u8>,
    secret_ciphertext: Vec<u8>,
}

impl StoredAccount {
    fn aad_for(id: Uuid) -> Vec<u8> {
        id.as_bytes().to_vec()
    }

    fn encrypt(vault_key: &[u8], account: &Account) -> StorageResult<Self> {
        let (nonce, ciphertext) =
            winauth_crypto::encrypt(vault_key, &account.secret, &Self::aad_for(account.id))?;
        Ok(Self {
            id: account.id.to_string(),
            issuer: account.issuer.clone(),
            account_name: account.account_name.clone(),
            kind: account.kind.as_str().to_string(),
            digits: account.digits as i64,
            algorithm: account.algorithm.as_str().to_string(),
            period_secs: account.period_secs as i64,
            counter: account.counter as i64,
            favorite: account.favorite,
            sort_order: account.sort_order,
            icon_label: account.icon_label.clone(),
            icon_color: account.icon_color.clone(),
            created_at: account.created_at,
            updated_at: account.updated_at,
            secret_nonce: nonce,
            secret_ciphertext: ciphertext,
        })
    }

    fn insert(&self, conn: &Connection) -> StorageResult<()> {
        conn.execute(
            &format!(
                "INSERT INTO accounts({ACCOUNT_COLUMNS}) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
            ),
            params![
                self.id,
                self.issuer,
                self.account_name,
                self.kind,
                self.digits,
                self.algorithm,
                self.period_secs,
                self.counter,
                if self.favorite { 1 } else { 0 },
                self.sort_order,
                self.icon_label,
                self.icon_color,
                self.created_at,
                self.updated_at,
                self.secret_nonce,
                self.secret_ciphertext,
            ],
        )?;
        Ok(())
    }

    fn decrypt(&self, vault_key: &[u8]) -> StorageResult<Account> {
        let id = Uuid::parse_str(&self.id)
            .map_err(|_| StorageError::Database("corrupt account id".into()))?;
        let secret = winauth_crypto::decrypt(
            vault_key,
            &self.secret_nonce,
            &self.secret_ciphertext,
            &Self::aad_for(id),
        )?;
        let kind =
            AccountKind::parse(&self.kind).map_err(|e| StorageError::Database(e.to_string()))?;
        let algorithm = OtpAlgorithm::parse(&self.algorithm)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(Account {
            id,
            issuer: self.issuer.clone(),
            account_name: self.account_name.clone(),
            secret,
            kind,
            digits: self.digits as u8,
            algorithm,
            period_secs: self.period_secs as u64,
            counter: self.counter as u64,
            favorite: self.favorite,
            sort_order: self.sort_order,
            icon_label: self.icon_label.clone(),
            icon_color: self.icon_color.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Convenience so core-level errors can bubble through the storage API.
pub type StorageCoreResult<T> = CoreResult<T>;

#[cfg(test)]
mod tests {
    use super::*;
    use winauth_core::AccountDraft;
    use winauth_crypto::{setup_vault, unlock_vault, KdfParams};

    fn make_account(sort_order: i64) -> Account {
        AccountDraft {
            issuer: "Example".into(),
            account_name: "alice@example.com".into(),
            secret: b"12345678901234567890".to_vec(),
            kind: AccountKind::Totp,
            digits: 6,
            algorithm: OtpAlgorithm::Sha1,
            period_secs: 30,
            counter: 0,
            favorite: true,
            icon_label: None,
            icon_color: None,
        }
        .into_account(sort_order, 1_700_000_000)
    }

    #[test]
    fn encrypted_storage_round_trip() {
        let store = VaultStore::open_in_memory().unwrap();
        assert!(!store.is_initialized().unwrap());

        let secrets = setup_vault(b"pw", KdfParams::fast_for_tests(), 0).unwrap();
        store.set_vault_meta(&secrets.meta).unwrap();
        assert!(store.is_initialized().unwrap());

        let key = unlock_vault(b"pw", &store.get_vault_meta().unwrap().unwrap()).unwrap();
        let mut account = make_account(0);
        store.insert_account(key.as_slice(), &account).unwrap();
        assert_eq!(store.account_count().unwrap(), 1);

        let loaded = store.load_accounts(key.as_slice()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].secret, account.secret);
        assert_eq!(loaded[0].issuer, "Example");
        assert!(loaded[0].favorite);

        // Wrong key cannot decrypt.
        let wrong = setup_vault(b"other", KdfParams::fast_for_tests(), 0).unwrap();
        assert!(store.load_accounts(wrong.vault_key.as_slice()).is_err());

        // Update + counter + delete.
        account.counter = 9;
        account.favorite = false;
        store.update_account(key.as_slice(), &account).unwrap();
        store
            .set_hotp_counter(account.id, 10, 1_700_000_100)
            .unwrap();
        let loaded = store.load_accounts(key.as_slice()).unwrap();
        assert_eq!(loaded[0].counter, 10);
        assert!(!loaded[0].favorite);
        assert_eq!(store.verify_integrity(key.as_slice()).unwrap(), 1);

        store.delete_account(account.id).unwrap();
        assert_eq!(store.account_count().unwrap(), 0);
        assert!(store.delete_account(account.id).is_err());
    }

    #[test]
    fn settings_persist() {
        let store = VaultStore::open_in_memory().unwrap();
        assert!(store.get_setting("theme").unwrap().is_none());
        store.set_setting("theme", "light").unwrap();
        assert_eq!(
            store.get_setting("theme").unwrap().as_deref(),
            Some("light")
        );
        store.set_setting("theme", "dark").unwrap();
        assert_eq!(store.get_setting("theme").unwrap().as_deref(), Some("dark"));
    }
}
