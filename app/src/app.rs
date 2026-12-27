//! Root view: application state, vault lifecycle (setup / unlock / lock),
//! settings, background ticking (OTP refresh, auto-lock, clipboard clearing)
//! and the top-level layout (custom titlebar + sidebar + page content).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{
    div, img, prelude::*, px, AppContext as _, BorrowAppContext as _, ClipboardItem, Context,
    Entity, EventEmitter, FocusHandle, Focusable, Image, InteractiveElement as _, MouseButton,
    MouseDownEvent, ParentElement as _, Render, SharedString, Styled as _, Window,
    WindowAppearance, WindowHandle,
};
use uuid::Uuid;
use winauth_core::{
    build_otpauth_uri, find_duplicate, hotp_code, totp_code, totp_window, Account, AccountDraft,
    AccountKind, DuplicateMatch, OtpAlgorithm,
};
use winauth_crypto::{KdfParams, SecretBytes};
use winauth_storage::VaultStore;
use zeroize::Zeroize as _;

use crate::actions::{CloseOverlay, FocusSearch, LockVault};
use crate::components;
use crate::dialogs::{AccountDetailsState, AddAccountState, Dialog};
use crate::screens::Page;
use crate::text_field::{TextField, TextFieldConfig, TextFieldEvent};
use crate::theme::{Theme, ThemeGlobal, ThemeMode, FONT_UI};

pub const APP_VERSION: &str = "1.0.0";
pub const REPO_URL: &str = "https://github.com/Ahaduzzamankhan/winauth";

const WINDOWS_UNLOCK_TARGET: &str = "WinAuth Vault Key";
const WINDOWS_UNLOCK_USER: &str = "WinAuth";
const WINDOWS_UNLOCK_ENTROPY: &[u8] = b"WinAuth/vault-key/v1";

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_date(ts: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = ts.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let month_name = MONTHS.get((month.max(1) - 1) as usize).unwrap_or(&"Jan");
    format!("{day} {month_name} {year}")
}

pub fn format_datetime(ts: i64) -> String {
    let secs_of_day = ts.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02}",
        format_date(ts),
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Welcome,
    Setup,
    Unlock,
    Vault,
}

#[derive(Debug, Clone)]
pub struct UiSettings {
    pub auto_lock_secs: Option<u64>,
    pub clipboard_clear_secs: Option<u64>,
    pub reduce_motion: bool,
}

#[derive(Debug, Clone)]
pub struct ImportCandidate {
    pub draft: AccountDraft,
    pub selected: bool,
    pub duplicate_label: Option<String>,
    pub duplicate_is_identity: bool,
}

pub struct SecurityState {
    pub current_field: Entity<TextField>,
    pub new_field: Entity<TextField>,
    pub confirm_field: Entity<TextField>,
    pub error: Option<String>,
    pub success: Option<String>,
    pub integrity_status: Option<String>,
}

pub struct BackupState {
    pub export_pw_field: Entity<TextField>,
    pub export_confirm_field: Entity<TextField>,
    pub import_pw_field: Entity<TextField>,
    pub export_selected: HashSet<Uuid>,
    pub export_error: Option<String>,
    pub export_status: Option<String>,
    pub import_path: Option<PathBuf>,
    pub import_created_at: Option<i64>,
    pub import_error: Option<String>,
    pub import_status: Option<String>,
    pub import_candidates: Vec<ImportCandidate>,
}

pub struct InitialConfig {
    pub store: Option<VaultStore>,
    pub db_error: Option<String>,
    pub data_path: PathBuf,
    pub theme_mode: ThemeMode,
    pub system_dark: bool,
    pub system_animations: bool,
    pub settings: UiSettings,
    pub windows_unlock_available: bool,
}

#[derive(Clone, Copy)]
enum WindowCmd {
    Minimize,
    Zoom,
    Close,
}

pub struct WinAuthApp {
    focus_handle: FocusHandle,
    store: Option<VaultStore>,
    db_error: Option<String>,
    pub(crate) data_path: PathBuf,
    pub phase: Phase,
    pub page: Page,
    pub theme_mode: ThemeMode,
    pub system_dark: bool,
    pub theme: Theme,
    system_animations: bool,
    pub settings: UiSettings,
    pub(crate) busy: bool,

    pub(crate) unlock_field: Entity<TextField>,
    pub(crate) setup_password_field: Entity<TextField>,
    pub(crate) setup_confirm_field: Entity<TextField>,
    pub setup_show_password: bool,
    pub setup_show_confirm: bool,
    pub setup_windows_unlock: bool,
    pub unlock_show_password: bool,
    unlock_error: Option<String>,
    setup_error: Option<String>,
    pub windows_unlock_available: bool,

    vault_key: Option<SecretBytes>,
    pub accounts: Vec<Account>,
    pub(crate) last_activity: Instant,
    last_tick_second: i64,
    copied: Option<(Uuid, String, Instant)>,
    pending_clipboard_clear: Option<(String, Instant)>,

    pub(crate) search_field: Entity<TextField>,
    pub search_query: String,
    pub account_menu_open: Option<Uuid>,
    pub open_select: Option<&'static str>,
    pub dialog: Option<Dialog>,
    clear_sensitive_on_render: bool,
    close_hook_installed: bool,
    initial_focus_done: bool,

    pub security: SecurityState,
    pub backup: BackupState,
}

fn make_field(cx: &mut Context<WinAuthApp>, config: TextFieldConfig) -> Entity<TextField> {
    cx.new(|cx| TextField::new(cx, config))
}

impl WinAuthApp {
    pub fn new(cx: &mut Context<Self>, config: InitialConfig) -> Self {
        let initialized = config
            .store
            .as_ref()
            .and_then(|store| store.is_initialized().ok())
            .unwrap_or(false);
        let phase = if initialized {
            Phase::Unlock
        } else {
            Phase::Welcome
        };
        let theme = config.theme_mode.resolve(config.system_dark);
        cx.set_global(ThemeGlobal(theme));

        let unlock_field = make_field(
            cx,
            TextFieldConfig {
                placeholder: "Master password".into(),
                masked: true,
                mono: false,
                ..TextFieldConfig::password("Master password")
            },
        );
        let setup_password_field =
            make_field(cx, TextFieldConfig::password("Create a master password"));
        let setup_confirm_field =
            make_field(cx, TextFieldConfig::password("Repeat master password"));

        let search_field = make_field(cx, {
            let mut cfg = TextFieldConfig::text("Search accounts…");
            cfg.plain = true;
            cfg
        });

        let security = SecurityState {
            current_field: make_field(cx, TextFieldConfig::password("Current password")),
            new_field: make_field(cx, TextFieldConfig::password("New password")),
            confirm_field: make_field(cx, TextFieldConfig::password("Confirm new password")),
            error: None,
            success: None,
            integrity_status: None,
        };
        let backup = BackupState {
            export_pw_field: make_field(cx, TextFieldConfig::password("Backup password")),
            export_confirm_field: make_field(
                cx,
                TextFieldConfig::password("Repeat backup password"),
            ),
            import_pw_field: make_field(cx, TextFieldConfig::password("Backup password")),
            export_selected: HashSet::new(),
            export_error: None,
            export_status: None,
            import_path: None,
            import_created_at: None,
            import_error: None,
            import_status: None,
            import_candidates: Vec::new(),
        };

        let app = Self {
            focus_handle: cx.focus_handle(),
            store: config.store,
            db_error: config.db_error,
            data_path: config.data_path,
            phase,
            page: Page::Overview,
            theme_mode: config.theme_mode,
            system_dark: config.system_dark,
            theme,
            system_animations: config.system_animations,
            settings: config.settings,
            busy: false,
            unlock_field,
            setup_password_field,
            setup_confirm_field,
            setup_show_password: false,
            setup_show_confirm: false,
            setup_windows_unlock: false,
            unlock_show_password: false,
            unlock_error: None,
            setup_error: None,
            windows_unlock_available: config.windows_unlock_available,
            vault_key: None,
            accounts: Vec::new(),
            last_activity: Instant::now(),
            last_tick_second: -1,
            copied: None,
            pending_clipboard_clear: None,
            search_field,
            search_query: String::new(),
            account_menu_open: None,
            open_select: None,
            dialog: None,
            clear_sensitive_on_render: false,
            close_hook_installed: false,
            initial_focus_done: false,
            security,
            backup,
        };

        // Live search filtering.
        let search = app.search_field.clone();
        cx.subscribe(&search, |this, _, event, cx| {
            if let TextFieldEvent::Changed(text) = event {
                this.search_query = text.clone();
                cx.notify();
            }
        })
        .detach();

        // Enter-to-submit on the primary auth fields.
        let unlock = app.unlock_field.clone();
        cx.subscribe(&unlock, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.attempt_unlock(cx);
            }
        })
        .detach();
        let setup_confirm = app.setup_confirm_field.clone();
        cx.subscribe(&setup_confirm, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.attempt_setup(cx);
            }
        })
        .detach();
        let export_confirm = app.backup.export_confirm_field.clone();
        cx.subscribe(&export_confirm, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.begin_export(cx);
            }
        })
        .detach();
        let import_pw = app.backup.import_pw_field.clone();
        cx.subscribe(&import_pw, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.start_backup_decrypt(cx);
            }
        })
        .detach();

        // Activity tracking for auto-lock.
        cx.observe_keystrokes(|this, _event, _window, _cx| {
            this.last_activity = Instant::now();
        })
        .detach();

        // Periodic tick: OTP countdown, auto-lock, clipboard clearing,
        // system-theme following.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;
            if this.update(cx, |app, cx| app.on_tick(cx)).is_err() {
                break;
            }
        })
        .detach();

        app
    }

    // ---- derived helpers ---------------------------------------------------

    pub fn anim_ms(&self, ms: u64) -> Duration {
        if self.effective_reduce_motion() {
            Duration::from_millis(1)
        } else {
            Duration::from_millis(ms)
        }
    }

    pub fn effective_reduce_motion(&self) -> bool {
        self.settings.reduce_motion || !self.system_animations
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    pub fn unlock_error(&self) -> Option<&str> {
        self.unlock_error.as_deref()
    }

    pub fn setup_error(&self) -> Option<&str> {
        self.setup_error.as_deref()
    }

    pub fn db_error(&self) -> Option<&str> {
        self.db_error.as_deref()
    }

    pub fn vault_created_at(&self) -> Option<i64> {
        self.store
            .as_ref()
            .and_then(|s| s.get_vault_meta().ok())
            .flatten()
            .map(|m| m.created_at)
    }

    pub fn account_by_id(&self, id: Uuid) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    pub fn current_code(&self, account: &Account) -> String {
        match account.kind {
            AccountKind::Totp => totp_code(
                &account.secret,
                unix_now().max(0) as u64,
                account.period_secs,
                account.digits,
                account.algorithm,
            ),
            AccountKind::Hotp => hotp_code(
                &account.secret,
                account.counter,
                account.digits,
                account.algorithm,
            ),
        }
    }

    fn account_with_code(&self, id: Uuid) -> Option<(Account, String)> {
        let account = self.account_by_id(id)?.clone();
        let code = self.current_code(&account);
        Some((account, code))
    }

    // ---- theme / settings ----------------------------------------------------

    pub fn set_theme_mode(&mut self, mode: ThemeMode, cx: &mut Context<Self>) {
        self.theme_mode = mode;
        if let Some(store) = &self.store {
            let _ = store.set_setting("theme", mode.as_str());
        }
        self.apply_theme(cx);
        cx.notify();
    }

    fn apply_theme(&mut self, cx: &mut Context<Self>) {
        self.theme = self.theme_mode.resolve(self.system_dark);
        cx.set_global(ThemeGlobal(self.theme));
    }

    fn save_settings(&self) {
        let Some(store) = &self.store else { return };
        let _ = store.set_setting(
            "auto_lock_secs",
            &self
                .settings
                .auto_lock_secs
                .map(|s| s.to_string())
                .unwrap_or_else(|| "never".into()),
        );
        let _ = store.set_setting(
            "clipboard_clear_secs",
            &self
                .settings
                .clipboard_clear_secs
                .map(|s| s.to_string())
                .unwrap_or_else(|| "never".into()),
        );
        let _ = store.set_setting(
            "reduce_motion",
            if self.settings.reduce_motion {
                "true"
            } else {
                "false"
            },
        );
    }

    pub fn set_auto_lock(&mut self, secs: Option<u64>, cx: &mut Context<Self>) {
        self.settings.auto_lock_secs = secs;
        self.save_settings();
        self.last_activity = Instant::now();
        cx.notify();
    }

    pub fn set_clipboard_clear(&mut self, secs: Option<u64>, cx: &mut Context<Self>) {
        self.settings.clipboard_clear_secs = secs;
        self.save_settings();
        cx.notify();
    }

    pub fn set_reduce_motion(&mut self, value: bool, cx: &mut Context<Self>) {
        self.settings.reduce_motion = value;
        self.save_settings();
        cx.notify();
    }

    // ---- vault lifecycle -------------------------------------------------------

    pub fn is_initialized(&self) -> bool {
        self.store
            .as_ref()
            .and_then(|s| s.is_initialized().ok())
            .unwrap_or(false)
    }

    pub fn attempt_setup(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.store.is_none() {
            self.setup_error = Some("The vault database could not be opened.".into());
            return;
        }
        let password = self.setup_password_field.read(cx).text();
        let confirm = self.setup_confirm_field.read(cx).text();
        if password.chars().count() < 8 {
            self.setup_error =
                Some("Use at least 8 characters. A longer passphrase is much stronger.".into());
            cx.notify();
            return;
        }
        if password != confirm {
            self.setup_error = Some("Passwords do not match.".into());
            cx.notify();
            return;
        }
        let windows_unlock = self.setup_windows_unlock;
        self.busy = true;
        self.setup_error = None;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    winauth_crypto::setup_vault(
                        password.as_bytes(),
                        KdfParams::standard(),
                        unix_now(),
                    )
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                match result {
                    Ok(secrets) => {
                        let meta = secrets.meta;
                        let key = secrets.vault_key;
                        if let Some(store) = &app.store {
                            if let Err(e) = store.set_vault_meta(&meta) {
                                app.setup_error = Some(format!("Could not save the vault: {e}"));
                                cx.notify();
                                return;
                            }
                        }
                        if windows_unlock {
                            app.windows_unlock_available =
                                enroll_windows_unlock(key.as_slice()).is_ok();
                        }
                        app.vault_key = Some(key);
                        app.accounts = Vec::new();
                        app.phase = Phase::Vault;
                        app.page = Page::Overview;
                        app.last_activity = Instant::now();
                        app.clear_sensitive_on_render = true;
                        app.refresh_export_selection();
                    }
                    Err(e) => {
                        app.setup_error = Some(format!("Could not create the vault: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub fn attempt_unlock(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(meta) = self
            .store
            .as_ref()
            .and_then(|s| s.get_vault_meta().ok())
            .flatten()
        else {
            self.unlock_error = Some("The vault database could not be opened.".into());
            cx.notify();
            return;
        };
        let password = self.unlock_field.read(cx).text();
        if password.is_empty() {
            self.unlock_error = Some("Enter your master password.".into());
            cx.notify();
            return;
        }
        self.busy = true;
        self.unlock_error = None;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    winauth_crypto::unlock_vault(password.as_bytes(), &meta)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                match result {
                    Ok(key) => app.complete_unlock(key, cx),
                    Err(_) => {
                        app.unlock_error = Some(
                            "Incorrect master password. Check Caps Lock and try again.".into(),
                        );
                        cx.notify();
                    }
                }
            });
        })
        .detach();
        cx.notify();
    }

    pub fn attempt_windows_unlock(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(meta) = self
            .store
            .as_ref()
            .and_then(|s| s.get_vault_meta().ok())
            .flatten()
        else {
            self.unlock_error = Some("The vault database could not be opened.".into());
            cx.notify();
            return;
        };
        let result = (|| -> Result<SecretBytes, String> {
            let blob = winauth_windows::credential_get(WINDOWS_UNLOCK_TARGET)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Windows secure unlock is not enrolled.".to_string())?;
            let key = winauth_windows::dpapi_unprotect(&blob, WINDOWS_UNLOCK_ENTROPY)
                .map_err(|_| "Windows could not decrypt the vault key.".to_string())?;
            if !winauth_crypto::verify_vault_key(&key, &meta).map_err(|e| e.to_string())? {
                return Err("The stored Windows key does not match this vault.".to_string());
            }
            Ok(SecretBytes::from_vec(key))
        })();
        match result {
            Ok(key) => self.complete_unlock(key, cx),
            Err(message) => {
                self.windows_unlock_available = false;
                self.unlock_error = Some(message);
                cx.notify();
            }
        }
    }

    fn complete_unlock(&mut self, vault_key: SecretBytes, cx: &mut Context<Self>) {
        let loaded = self
            .store
            .as_ref()
            .ok_or(())
            .and_then(|store| store.load_accounts(vault_key.as_slice()).map_err(|_| ()));
        match loaded {
            Ok(accounts) => {
                self.vault_key = Some(vault_key);
                self.accounts = accounts;
                self.phase = Phase::Vault;
                self.page = Page::Overview;
                self.unlock_error = None;
                self.last_activity = Instant::now();
                self.clear_sensitive_on_render = true;
                self.refresh_export_selection();
            }
            Err(()) => {
                self.unlock_error =
                    Some("Vault data could not be read. The database may be corrupted.".into());
            }
        }
        cx.notify();
    }

    pub fn lock_vault(&mut self, cx: &mut Context<Self>) {
        if self.phase != Phase::Vault {
            return;
        }
        self.clear_clipboard_if_matches(cx);
        for account in self.accounts.iter_mut() {
            account.secret.as_mut_slice().zeroize();
        }
        self.accounts.clear();
        self.vault_key = None; // SecretBytes zeroizes on drop.
        self.copied = None;
        self.pending_clipboard_clear = None;
        self.dialog = None;
        self.account_menu_open = None;
        self.open_select = None;
        self.page = Page::Overview;
        self.phase = if self.is_initialized() {
            Phase::Unlock
        } else {
            Phase::Welcome
        };
        self.clear_sensitive_on_render = true;
        cx.notify();
    }

    pub fn set_windows_unlock_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let Some(key) = &self.vault_key else { return };
        if enabled {
            match enroll_windows_unlock(key.as_slice()) {
                Ok(()) => self.windows_unlock_available = true,
                Err(_) => self.windows_unlock_available = false,
            }
        } else {
            let _ = winauth_windows::credential_delete(WINDOWS_UNLOCK_TARGET);
            self.windows_unlock_available = false;
        }
        cx.notify();
    }

    fn refresh_export_selection(&mut self) {
        self.backup
            .export_selected
            .retain(|id| self.accounts.iter().any(|a| a.id == *id));
        for account in &self.accounts {
            self.backup.export_selected.insert(account.id);
        }
    }

    // ---- account actions ---------------------------------------------------------

    pub(crate) fn persist_account(&self, account: &Account) -> Result<(), String> {
        let (Some(store), Some(key)) = (&self.store, &self.vault_key) else {
            return Err("Vault is locked.".into());
        };
        store
            .update_account(key.as_slice(), account)
            .map_err(|e| e.to_string())
    }

    pub fn copy_account(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let Some((_account, code)) = self.account_with_code(id) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(code.clone()));
        self.copied = Some((id, code.clone(), Instant::now()));
        if let Some(secs) = self.settings.clipboard_clear_secs {
            self.pending_clipboard_clear = Some((code, Instant::now() + Duration::from_secs(secs)));
        }
        cx.notify();
    }

    pub fn copied_code_for(&self, id: Uuid) -> Option<&str> {
        match &self.copied {
            Some((copied_id, code, _)) if *copied_id == id => Some(code.as_str()),
            _ => None,
        }
    }

    pub fn copy_otpauth_uri(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let Some(account) = self.account_by_id(id) else {
            return;
        };
        let uri = build_otpauth_uri(account);
        cx.write_to_clipboard(ClipboardItem::new_string(uri));
        self.copied = Some((id, "uri".into(), Instant::now()));
        cx.notify();
    }

    pub fn next_hotp(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let Some(index) = self.accounts.iter().position(|a| a.id == id) else {
            return;
        };
        self.accounts[index].counter = self.accounts[index].counter.saturating_add(1);
        self.accounts[index].updated_at = unix_now();
        let updated = self.accounts[index].clone();
        if let Err(e) = self.persist_account(&updated) {
            log::error!("failed to persist HOTP counter: {e}");
        }
        if let Some(store) = &self.store {
            let _ = store.set_hotp_counter(id, updated.counter, updated.updated_at);
        }
        self.copy_account(id, cx);
    }

    pub fn toggle_favorite(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let Some(index) = self.accounts.iter().position(|a| a.id == id) else {
            return;
        };
        self.accounts[index].favorite = !self.accounts[index].favorite;
        self.accounts[index].updated_at = unix_now();
        if let Err(e) = self.persist_account(&self.accounts[index].clone()) {
            log::error!("failed to persist favorite: {e}");
        }
        cx.notify();
    }

    pub fn move_account(&mut self, id: Uuid, up: bool, cx: &mut Context<Self>) {
        let Some(index) = self.accounts.iter().position(|a| a.id == id) else {
            return;
        };
        let target = if up {
            index.checked_sub(1)
        } else if index + 1 < self.accounts.len() {
            Some(index + 1)
        } else {
            None
        };
        let Some(target) = target else { return };
        self.accounts.swap(index, target);
        let now = unix_now();
        let mut changed: Vec<Account> = Vec::new();
        for (order, account) in self.accounts.iter_mut().enumerate() {
            let new_order = order as i64;
            if account.sort_order != new_order {
                account.sort_order = new_order;
                account.updated_at = now;
                changed.push(account.clone());
            }
        }
        let mut first_error: Option<String> = None;
        for account in &changed {
            if let Err(e) = self.persist_account(account) {
                first_error.get_or_insert(e);
            }
        }
        if let Some(e) = first_error {
            log::error!("failed to persist new account order: {e}");
        }
        cx.notify();
    }

    pub fn delete_account(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let Some(store) = &self.store else { return };
        if let Err(e) = store.delete_account(id) {
            log::error!("failed to delete account: {e}");
            return;
        }
        if let Some(index) = self.accounts.iter().position(|a| a.id == id) {
            self.accounts[index].secret.as_mut_slice().zeroize();
            self.accounts.remove(index);
        }
        self.backup.export_selected.remove(&id);
        self.account_menu_open = None;
        cx.notify();
    }

    /// Insert validated drafts. Identity duplicates are skipped unless
    /// `allow_identity_duplicates` is set (used when the user explicitly
    /// selected a flagged duplicate in an import preview — a new account is
    /// created, existing ones are never overwritten).
    /// Returns `(imported, skipped_duplicates)`.
    pub fn insert_drafts(
        &mut self,
        drafts: Vec<AccountDraft>,
        allow_identity_duplicates: bool,
    ) -> (usize, usize) {
        let (Some(store), Some(key)) = (&self.store, &self.vault_key) else {
            return (0, drafts.len());
        };
        let now = unix_now();
        let mut next_order = self
            .accounts
            .iter()
            .map(|a| a.sort_order)
            .max()
            .map(|m| m + 1)
            .unwrap_or(0);
        let key_slice = key.as_slice().to_vec();
        let mut imported = 0usize;
        let mut skipped = 0usize;
        for draft in drafts {
            if draft.validate().is_err() {
                skipped += 1;
                continue;
            }
            match find_duplicate(&draft, &self.accounts) {
                Some((_, DuplicateMatch::SameAccount)) if !allow_identity_duplicates => {
                    skipped += 1;
                    continue;
                }
                _ => {}
            }
            let account = draft.into_account(next_order, now);
            next_order += 1;
            match store.insert_account(&key_slice, &account) {
                Ok(()) => {
                    self.backup.export_selected.insert(account.id);
                    self.accounts.push(account);
                    imported += 1;
                }
                Err(e) => {
                    log::error!("failed to insert imported account: {e}");
                    skipped += 1;
                }
            }
        }
        self.accounts
            .sort_by_key(|a| (a.sort_order, a.created_at, a.id.to_string()));
        (imported, skipped)
    }

    pub fn make_candidates(&self, drafts: Vec<AccountDraft>) -> Vec<ImportCandidate> {
        drafts
            .into_iter()
            .map(|draft| {
                let (label, is_identity) = match find_duplicate(&draft, &self.accounts) {
                    Some((existing, DuplicateMatch::SameAccount)) => (
                        Some(format!(
                            "Same account as {} {}",
                            existing.issuer, existing.account_name
                        )),
                        true,
                    ),
                    Some((existing, DuplicateMatch::SameSecret)) => (
                        Some(format!(
                            "Same secret as {} {}",
                            existing.issuer, existing.account_name
                        )),
                        false,
                    ),
                    None => (None, false),
                };
                ImportCandidate {
                    selected: !is_identity,
                    duplicate_label: label,
                    duplicate_is_identity: is_identity,
                    draft,
                }
            })
            .collect()
    }

    // ---- security page actions -----------------------------------------------------

    pub fn verify_vault_integrity(&mut self, cx: &mut Context<Self>) {
        let Some(store) = self.store.as_ref() else {
            self.security.integrity_status = Some("Vault is locked.".into());
            cx.notify();
            return;
        };
        let Some(key) = self.vault_key.as_ref().map(|k| k.as_slice().to_vec()) else {
            self.security.integrity_status = Some("Vault is locked.".into());
            cx.notify();
            return;
        };
        let result = store.verify_integrity(&key);
        self.security.integrity_status = Some(match result {
            Ok(count) => format!("Integrity verified — {count} account(s) decrypted and checked."),
            Err(e) => format!("Integrity check failed: {e}"),
        });
        cx.notify();
    }

    pub fn change_master_password(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(key) = self.vault_key.as_ref().map(|k| k.as_slice().to_vec()) else {
            return;
        };
        let Some(meta) = self
            .store
            .as_ref()
            .and_then(|s| s.get_vault_meta().ok())
            .flatten()
        else {
            self.security.error = Some("Vault metadata unavailable.".into());
            cx.notify();
            return;
        };
        let current = self.security.current_field.read(cx).text();
        let new_password = self.security.new_field.read(cx).text();
        let confirm = self.security.confirm_field.read(cx).text();
        if new_password.chars().count() < 8 {
            self.security.error = Some("Use at least 8 characters for the new password.".into());
            cx.notify();
            return;
        }
        if new_password != confirm {
            self.security.error = Some("New passwords do not match.".into());
            cx.notify();
            return;
        }
        self.busy = true;
        self.security.error = None;
        self.security.success = None;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let unlocked =
                        winauth_crypto::unlock_vault(current.as_bytes(), &meta)?;
                    if unlocked.as_slice() != key.as_slice() {
                        return Err(winauth_crypto::CryptoError::WrongPasswordOrCorrupt);
                    }
                    winauth_crypto::rewrap_vault(
                        &key,
                        new_password.as_bytes(),
                        KdfParams::standard(),
                        meta.created_at,
                    )
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                match result {
                    Ok(new_meta) => {
                        if let Some(store) = &app.store {
                            let _ = store.set_vault_meta(&new_meta);
                        }
                        app.security.success =
                            Some("Master password changed. Your accounts are unchanged.".into());
                        app.clear_sensitive_on_render = true;
                    }
                    Err(_) => {
                        app.security.error = Some(
                            "Current password is incorrect, or the new password could not be applied."
                                .into(),
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    // ---- backup actions --------------------------------------------------------------

    pub fn begin_export(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let password = self.backup.export_pw_field.read(cx).text();
        let confirm = self.backup.export_confirm_field.read(cx).text();
        if password.chars().count() < 8 {
            self.backup.export_error =
                Some("Use at least 8 characters for the backup password.".into());
            cx.notify();
            return;
        }
        if password != confirm {
            self.backup.export_error = Some("Backup passwords do not match.".into());
            cx.notify();
            return;
        }
        let selected: Vec<Account> = self
            .accounts
            .iter()
            .filter(|a| self.backup.export_selected.contains(&a.id))
            .cloned()
            .collect();
        if selected.is_empty() {
            self.backup.export_error = Some("Select at least one account to export.".into());
            cx.notify();
            return;
        }
        let default_name = format!(
            "winauth-backup-{}.winauth-backup",
            format_date(unix_now()).replace(' ', "-")
        );
        let Some(path) = rfd::FileDialog::new()
            .set_title("Create encrypted WinAuth backup")
            .add_filter("WinAuth backup", &["winauth-backup"])
            .set_file_name(&default_name)
            .save_file()
        else {
            return;
        };
        self.busy = true;
        self.backup.export_error = None;
        self.backup.export_status = None;
        let count = selected.len();
        let path_display = path.display().to_string();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let payload = accounts_to_export_json(&selected);
                    let bytes = winauth_crypto::create_backup(
                        password.as_bytes(),
                        &payload,
                        KdfParams::standard(),
                        unix_now(),
                    )?;
                    write_atomic(&path, &bytes)
                        .map_err(|e| winauth_crypto::CryptoError::InvalidBackup(e))?;
                    Ok::<(), winauth_crypto::CryptoError>(())
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                match result {
                    Ok(()) => {
                        app.backup.export_status = Some(format!(
                            "Encrypted backup created for {count} account(s): {path_display}"
                        ));
                        app.clear_sensitive_on_render = true;
                    }
                    Err(e) => {
                        app.backup.export_error = Some(format!("Backup could not be written: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub fn choose_backup_file(&mut self, cx: &mut Context<Self>) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Select a WinAuth backup")
            .add_filter("WinAuth backup", &["winauth-backup", "json"])
            .add_filter("All files", &["*"])
            .pick_file()
        else {
            return;
        };
        self.backup.import_error = None;
        self.backup.import_status = None;
        self.backup.import_candidates = Vec::new();
        match std::fs::read(&path) {
            Ok(bytes) => match winauth_crypto::parse_backup(&bytes) {
                Ok(envelope) => {
                    self.backup.import_created_at = Some(envelope.created_at);
                    self.backup.import_path = Some(path);
                }
                Err(e) => {
                    self.backup.import_path = None;
                    self.backup.import_created_at = None;
                    self.backup.import_error = Some(e.to_string());
                }
            },
            Err(e) => {
                self.backup.import_error = Some(format!("Could not read file: {e}"));
            }
        }
        cx.notify();
    }

    pub fn start_backup_decrypt(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(path) = self.backup.import_path.clone() else {
            self.backup.import_error = Some("Choose a backup file first.".into());
            cx.notify();
            return;
        };
        let password = self.backup.import_pw_field.read(cx).text();
        if password.is_empty() {
            self.backup.import_error = Some("Enter the backup password.".into());
            cx.notify();
            return;
        }
        self.busy = true;
        self.backup.import_error = None;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let bytes = std::fs::read(&path)
                        .map_err(|e| format!("Could not read backup file: {e}"))?;
                    let envelope =
                        winauth_crypto::parse_backup(&bytes).map_err(|e| e.to_string())?;
                    let created_at = envelope.created_at;
                    let plaintext = winauth_crypto::decrypt_backup(password.as_bytes(), &envelope)
                        .map_err(|e| e.to_string())?;
                    let drafts = export_json_to_drafts(&plaintext)?;
                    Ok::<(i64, Vec<AccountDraft>), String>((created_at, drafts))
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                match result {
                    Ok((created_at, drafts)) => {
                        app.backup.import_created_at = Some(created_at);
                        app.backup.import_candidates = app.make_candidates(drafts);
                        app.backup.import_status = Some(format!(
                            "Decrypted {} account(s). Review the list, then import.",
                            app.backup.import_candidates.len()
                        ));
                    }
                    Err(message) => {
                        app.backup.import_candidates = Vec::new();
                        app.backup.import_error = Some(message);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub fn import_selected_backup_candidates(&mut self, cx: &mut Context<Self>) {
        let drafts: Vec<AccountDraft> = self
            .backup
            .import_candidates
            .iter()
            .filter(|c| c.selected)
            .map(|c| c.draft.clone())
            .collect();
        if drafts.is_empty() {
            self.backup.import_error = Some("Select at least one account to import.".into());
            cx.notify();
            return;
        }
        let (imported, skipped) = self.insert_drafts(drafts, true);
        self.backup.import_candidates = Vec::new();
        self.backup.import_status = Some(format!(
            "Imported {imported} account(s){}.",
            if skipped > 0 {
                format!(" ({skipped} duplicate(s) skipped)")
            } else {
                String::new()
            }
        ));
        self.clear_sensitive_on_render = true;
        cx.notify();
    }

    // ---- tick -------------------------------------------------------------------------

    fn on_tick(&mut self, cx: &mut Context<Self>) {
        // Follow the operating system theme when in System mode.
        if self.theme_mode == ThemeMode::System {
            if let Some(dark) = winauth_windows::system_uses_dark_theme() {
                if dark != self.system_dark {
                    self.system_dark = dark;
                    self.apply_theme(cx);
                }
            }
        }
        if self.phase != Phase::Vault {
            return;
        }
        // Clipboard auto-clear (only if the contents are still ours).
        if let Some((code, due)) = &self.pending_clipboard_clear {
            if Instant::now() >= *due {
                let code = code.clone();
                self.pending_clipboard_clear = None;
                let current = cx.read_from_clipboard().and_then(|item| item.text());
                if current.as_deref() == Some(code.as_str()) {
                    cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
                }
            }
        }
        // Copy feedback expiry.
        if let Some((_, _, at)) = &self.copied {
            if at.elapsed() > Duration::from_millis(1600) {
                self.copied = None;
            }
        }
        // Auto-lock.
        if let Some(limit) = self.settings.auto_lock_secs {
            if self.last_activity.elapsed() > Duration::from_secs(limit) {
                self.lock_vault(cx);
                return;
            }
        }
        let now = unix_now();
        if now != self.last_tick_second {
            self.last_tick_second = now;
        }
        cx.notify();
    }

    fn clear_clipboard_if_matches(&self, cx: &mut Context<Self>) {
        if let Some((code, _)) = &self.pending_clipboard_clear {
            let current = cx.read_from_clipboard().and_then(|item| item.text());
            if current.as_deref() == Some(code.as_str()) {
                cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
            }
        }
    }

    // ---- keyboard shortcuts --------------------------------------------------------------

    fn on_lock_action(&mut self, _: &LockVault, _window: &mut Window, cx: &mut Context<Self>) {
        self.lock_vault(cx);
    }

    fn on_focus_search(&mut self, _: &FocusSearch, window: &mut Window, cx: &mut Context<Self>) {
        if self.phase == Phase::Vault {
            let handle = self.search_field.read(cx).focus_handle();
            window.focus(&handle, cx);
        }
    }

    fn on_close_overlay(&mut self, _: &CloseOverlay, _window: &mut Window, cx: &mut Context<Self>) {
        if self.dialog.is_some() {
            self.dialog = None;
            cx.notify();
        } else if self.account_menu_open.is_some() {
            self.account_menu_open = None;
            cx.notify();
        } else if self.open_select.is_some() {
            self.open_select = None;
            cx.notify();
        }
    }

    fn on_titlebar_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        if event.click_count == 2 {
            window.zoom_window();
        } else {
            window.start_window_move();
        }
    }

    fn on_root_mouse_down(
        &mut self,
        _event: &MouseDownEvent,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        self.last_activity = Instant::now();
    }

    // ---- packet helpers used by screens/dialogs -------------------------------------------

    pub(crate) fn toggle_add_kind(&mut self, kind: AccountKind, cx: &mut Context<Self>) {
        if let Some(Dialog::Add(state)) = &mut self.dialog {
            state.kind = kind;
        }
        cx.notify();
    }

    pub(crate) fn titlebar(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let mode_icon = match self.theme_mode {
            ThemeMode::Dark => "moon",
            ThemeMode::Light => "sun",
            ThemeMode::System => "monitor",
        };
        let mode = self.theme_mode;
        let is_vault = self.phase == Phase::Vault;
        div()
            .h(px(44.0))
            .flex_none()
            .w_full()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .pl_4()
            .pr_2()
            .bg(theme.sidebar_bg)
            .border_b_1()
            .border_color(theme.border)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_titlebar_mouse_down))
            .child(components::logo(px(22.0)))
            .child(
                div()
                    .text_size(px(13.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_primary)
                    .child("WinAuth"),
            )
            .child(div().flex_1().h_full())
            .child(
                div()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(components::icon_button(
                        theme,
                        mode_icon,
                        theme.text_secondary,
                        cx.listener(move |this, _event, _window, cx| {
                            this.set_theme_mode(mode.next(), cx);
                        }),
                    )),
            )
            .child(if is_vault {
                div()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(components::icon_button(
                        theme,
                        "lock",
                        theme.text_secondary,
                        cx.listener(|this, _event, _window, cx| {
                            this.lock_vault(cx);
                        }),
                    ))
                    .into_any_element()
            } else {
                div().into_any_element()
            })
            .child(self.window_button(theme, "minus", false, cx, WindowCmd::Minimize))
            .child(self.window_button(theme, "square", false, cx, WindowCmd::Zoom))
            .child(self.window_button(theme, "x", true, cx, WindowCmd::Close))
    }

    fn window_button(
        &self,
        theme: Theme,
        icon_name: &str,
        is_close: bool,
        cx: &mut Context<Self>,
        cmd: WindowCmd,
    ) -> impl IntoElement {
        let hover_bg = if is_close {
            theme.danger
        } else {
            theme.surface_hover
        };
        div()
            .w(px(46.0))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .hover(move |style| style.bg(hover_bg))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |_this, _event, window, _cx| match cmd {
                    WindowCmd::Minimize => window.minimize_window(),
                    WindowCmd::Zoom => window.zoom_window(),
                    WindowCmd::Close => window.remove_window(),
                }),
            )
            .child(components::icon(icon_name, px(15.0), theme.text_secondary))
    }
}

impl Focusable for WinAuthApp {
    fn focus_handle(&self, _: &gpui::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WinAuthApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.clear_sensitive_on_render {
            self.clear_sensitive_on_render = false;
            let fields = [
                self.unlock_field.clone(),
                self.setup_password_field.clone(),
                self.setup_confirm_field.clone(),
                self.security.current_field.clone(),
                self.security.new_field.clone(),
                self.security.confirm_field.clone(),
                self.backup.export_pw_field.clone(),
                self.backup.export_confirm_field.clone(),
                self.backup.import_pw_field.clone(),
            ];
            for field in fields {
                field.update(cx, |field, cx| field.clear(window, cx));
            }
        }

        if !self.initial_focus_done {
            self.initial_focus_done = true;
            let handle = match self.phase {
                Phase::Setup => Some(self.setup_password_field.read(cx).focus_handle()),
                Phase::Unlock => Some(self.unlock_field.read(cx).focus_handle()),
                Phase::Vault => Some(self.search_field.read(cx).focus_handle()),
                Phase::Welcome => None,
            };
            if let Some(handle) = handle {
                window.focus(&handle, cx);
            }
        }

        if !self.close_hook_installed {
            self.close_hook_installed = true;
            let weak = cx.weak_entity();
            window.on_window_should_close(&*cx, move |_window, cx| {
                let _ = weak.update(cx, |app, cx| app.lock_vault(cx));
                true
            });
        }

        // System appearance changes (only matters for System theme mode,
        // which we also poll in on_tick; this keeps repaint latency low).
        let _ = WindowAppearance::Dark;

        let theme = self.theme;
        let mut root = div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(theme.bg)
            .font_family(FONT_UI)
            .text_color(theme.text_primary)
            .key_context("WinAuth")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_lock_action))
            .on_action(cx.listener(Self::on_focus_search))
            .on_action(cx.listener(Self::on_close_overlay))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_root_mouse_down))
            .child(self.titlebar(window, cx));

        let body: gpui::AnyElement = match self.phase {
            Phase::Welcome => self.render_welcome(cx).into_any_element(),
            Phase::Setup => self.render_setup(cx).into_any_element(),
            Phase::Unlock => self.render_unlock(cx).into_any_element(),
            Phase::Vault => self.render_main_shell(cx).into_any_element(),
        };
        root = root.child(body);

        if self.dialog.is_some() {
            root = root.child(self.render_dialog_overlay(window, cx));
        }

        root
    }
}

// ---- backup payload (de)serialization -------------------------------------------------

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct ExportedAccount {
    issuer: String,
    account_name: String,
    secret_base32: String,
    kind: AccountKind,
    digits: u8,
    algorithm: OtpAlgorithm,
    period_secs: u64,
    counter: u64,
    favorite: bool,
    icon_label: Option<String>,
    icon_color: Option<String>,
}

fn accounts_to_export_json(accounts: &[Account]) -> Vec<u8> {
    let exported: Vec<ExportedAccount> = accounts
        .iter()
        .map(|a| ExportedAccount {
            issuer: a.issuer.clone(),
            account_name: a.account_name.clone(),
            secret_base32: winauth_core::base32::encode(&a.secret),
            kind: a.kind,
            digits: a.digits,
            algorithm: a.algorithm,
            period_secs: a.period_secs,
            counter: a.counter,
            favorite: a.favorite,
            icon_label: a.icon_label.clone(),
            icon_color: a.icon_color.clone(),
        })
        .collect();
    serde_json::to_vec(&exported).unwrap_or_else(|_| b"[]".to_vec())
}

fn export_json_to_drafts(bytes: &[u8]) -> Result<Vec<AccountDraft>, String> {
    let exported: Vec<ExportedAccount> =
        serde_json::from_slice(bytes).map_err(|e| format!("Backup contents are invalid: {e}"))?;
    let mut drafts = Vec::new();
    for entry in exported {
        let secret = winauth_core::base32::decode(&entry.secret_base32)
            .map_err(|e| format!("Backup contains an invalid secret: {e}"))?;
        let draft = AccountDraft {
            issuer: entry.issuer,
            account_name: entry.account_name,
            secret,
            kind: entry.kind,
            digits: entry.digits,
            algorithm: entry.algorithm,
            period_secs: entry.period_secs,
            counter: entry.counter,
            favorite: entry.favorite,
            icon_label: entry.icon_label,
            icon_color: entry.icon_color,
        };
        draft
            .validate()
            .map_err(|e| format!("Backup contains an invalid account: {e}"))?;
        drafts.push(draft);
    }
    Ok(drafts)
}

/// Atomic file write: write to a sibling temp file, flush, then rename over
/// the destination so a crash never yields a truncated backup.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp_name = format!(
        ".{}.tmp-partial",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "winauth-backup".into())
    );
    let tmp = dir.join(tmp_name);
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("could not write temporary file: {e}"));
    }
    if path.exists() {
        std::fs::remove_file(path).map_err(|e| format!("could not replace existing file: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not finalize backup file: {e}")
    })
}

fn enroll_windows_unlock(vault_key: &[u8]) -> Result<(), String> {
    let protected = winauth_windows::dpapi_protect(vault_key, WINDOWS_UNLOCK_ENTROPY)
        .map_err(|e| e.to_string())?;
    winauth_windows::credential_set(WINDOWS_UNLOCK_TARGET, WINDOWS_UNLOCK_USER, &protected)
        .map_err(|e| e.to_string())
}

/// Icon helper re-exported for screens/dialogs.
pub(crate) fn icon_image(data: Vec<u8>) -> Arc<Image> {
    Arc::new(Image::from_bytes(gpui::ImageFormat::Png, data))
}

pub(crate) fn qr_img(data: Vec<u8>) -> gpui::Img {
    img(gpui::ImageSource::Image(icon_image(data)))
}

#[allow(dead_code)]
fn _unused(_: SharedString, _: WindowHandle<WinAuthApp>) {}
