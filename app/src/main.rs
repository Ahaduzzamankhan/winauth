//! WinAuth entry point: fonts, assets, keybindings, data directory and the
//! main window. All state lives in [`WinAuthApp`]; see `app.rs`.

mod actions;
mod app;
mod assets;
mod components;
mod dialogs;
mod screens;
mod text_field;
mod theme;

use std::borrow::Cow;
use std::path::PathBuf;

use gpui::{
    prelude::*, px, size, App, Bounds, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions,
};
use gpui_platform::application;
use winauth_storage::VaultStore;

use actions::{
    Backspace, CloseOverlay, Copy, Cut, Delete, DeleteWordLeft, DeleteWordRight, End, FocusSearch,
    Home, Left, LockVault, Paste, Right, SelectAll, SelectEnd, SelectHome, SelectLeft, SelectRight,
    SelectWordLeft, SelectWordRight, SubmitField, WordLeft, WordRight,
};
use app::{InitialConfig, UiSettings, WinAuthApp};
use theme::ThemeMode;

fn font_bytes() -> Vec<Cow<'static, [u8]>> {
    vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Regular.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Medium.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-SemiBold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Bold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/JetBrainsMono-SemiBold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf").as_slice()),
    ]
}

fn data_dir() -> PathBuf {
    if let Some(dirs) = directories::ProjectDirs::from("com", "Ahaduzzamankhan", "WinAuth") {
        dirs.data_dir().to_path_buf()
    } else {
        std::env::temp_dir().join("WinAuth")
    }
}

fn parse_secs_setting(value: Option<String>, default: Option<u64>) -> Option<u64> {
    match value.as_deref() {
        Some("never") => None,
        Some(text) => text.parse::<u64>().ok().or(default),
        None => default,
    }
}

fn load_config() -> InitialConfig {
    let dir = data_dir();
    let db_path = dir.join("vault.db");
    let (store, db_error) = match VaultStore::open(&db_path) {
        Ok(store) => (Some(store), None),
        Err(e) => {
            log::error!("failed to open vault database: {e}");
            (
                None,
                Some(format!("The vault database could not be opened: {e}")),
            )
        }
    };

    let (theme_mode, auto_lock, clipboard_clear, reduce_motion) = match &store {
        Some(store) => (
            ThemeMode::parse(
                &store
                    .get_setting("theme")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "dark".into()),
            ),
            parse_secs_setting(
                store.get_setting("auto_lock_secs").ok().flatten(),
                Some(300),
            ),
            parse_secs_setting(
                store.get_setting("clipboard_clear_secs").ok().flatten(),
                Some(30),
            ),
            store.get_setting("reduce_motion").ok().flatten().as_deref() == Some("true"),
        ),
        None => (ThemeMode::Dark, Some(300), Some(30), false),
    };

    let windows_unlock_available = matches!(
        winauth_windows::credential_get("WinAuth Vault Key"),
        Ok(Some(_))
    );

    InitialConfig {
        store,
        db_error,
        data_path: db_path,
        theme_mode,
        system_dark: winauth_windows::system_uses_dark_theme().unwrap_or(true),
        system_animations: winauth_windows::animations_enabled(),
        settings: UiSettings {
            auto_lock_secs: auto_lock,
            clipboard_clear_secs: clipboard_clear,
            reduce_motion,
        },
        windows_unlock_available,
    }
}

fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, None),
        KeyBinding::new("delete", Delete, None),
        KeyBinding::new("ctrl-backspace", DeleteWordLeft, None),
        KeyBinding::new("ctrl-delete", DeleteWordRight, None),
        KeyBinding::new("left", Left, None),
        KeyBinding::new("right", Right, None),
        KeyBinding::new("ctrl-left", WordLeft, None),
        KeyBinding::new("ctrl-right", WordRight, None),
        KeyBinding::new("shift-left", SelectLeft, None),
        KeyBinding::new("shift-right", SelectRight, None),
        KeyBinding::new("ctrl-shift-left", SelectWordLeft, None),
        KeyBinding::new("ctrl-shift-right", SelectWordRight, None),
        KeyBinding::new("home", Home, None),
        KeyBinding::new("end", End, None),
        KeyBinding::new("shift-home", SelectHome, None),
        KeyBinding::new("shift-end", SelectEnd, None),
        KeyBinding::new("ctrl-a", SelectAll, None),
        KeyBinding::new("cmd-a", SelectAll, None),
        KeyBinding::new("ctrl-x", Cut, None),
        KeyBinding::new("cmd-x", Cut, None),
        KeyBinding::new("ctrl-c", Copy, None),
        KeyBinding::new("cmd-c", Copy, None),
        KeyBinding::new("ctrl-v", Paste, None),
        KeyBinding::new("cmd-v", Paste, None),
        KeyBinding::new("enter", SubmitField, Some("TextField")),
        KeyBinding::new("ctrl-l", LockVault, None),
        KeyBinding::new("ctrl-k", FocusSearch, None),
        KeyBinding::new("escape", CloseOverlay, None),
    ]);
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    application()
        .with_assets(assets::WinAuthAssets)
        .run(|cx: &mut App| {
            if let Err(e) = cx.text_system().add_fonts(font_bytes()) {
                log::error!("failed to load bundled fonts: {e}");
            }

            bind_keys(cx);

            let config = load_config();
            let bounds = Bounds::centered(None, size(px(1180.0), px(760.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(920.0), px(600.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some("WinAuth".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                ..Default::default()
            };

            cx.open_window(options, |_window, cx| {
                cx.new(|cx| WinAuthApp::new(cx, config))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
