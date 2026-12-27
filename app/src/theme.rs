//! Theme system: dark (default), light and follow-system, resolved through a
//! GPUI global so every component (including text fields) sees the same
//! palette. Theme mode is persisted in the vault settings table.

use gpui::{rgb, Global, Hsla, WindowAppearance};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
    System,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
            ThemeMode::System => "system",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "light" => ThemeMode::Light,
            "system" => ThemeMode::System,
            _ => ThemeMode::Dark,
        }
    }

    pub fn next(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::System,
            ThemeMode::System => ThemeMode::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Dark => "Dark",
            ThemeMode::Light => "Light",
            ThemeMode::System => "System",
        }
    }

    pub fn resolve(self, dark: bool) -> Theme {
        match self {
            ThemeMode::Dark => Theme::dark(),
            ThemeMode::Light => Theme::light(),
            ThemeMode::System => {
                if dark {
                    Theme::dark()
                } else {
                    Theme::light()
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub bg: Hsla,
    pub sidebar_bg: Hsla,
    pub surface: Hsla,
    pub surface_hover: Hsla,
    pub surface_active: Hsla,
    pub elevated: Hsla,
    pub border: Hsla,
    pub border_strong: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_text: Hsla,
    pub accent_soft: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub success: Hsla,
    pub input_bg: Hsla,
}

fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

impl Theme {
    pub fn dark() -> Self {
        let accent = c(0x2f7cf6);
        Self {
            bg: c(0x0e0f12),
            sidebar_bg: c(0x111216),
            surface: c(0x17181d),
            surface_hover: c(0x1c1e24),
            surface_active: c(0x22242d),
            elevated: c(0x1b1c21),
            border: c(0x26282f),
            border_strong: c(0x363a44),
            text_primary: c(0xf2f3f5),
            text_secondary: c(0xa6abb5),
            text_muted: c(0x767d89),
            accent,
            accent_hover: c(0x4a8df7),
            accent_text: c(0xffffff),
            accent_soft: accent.opacity(0.16),
            danger: c(0xf0675f),
            danger_soft: c(0xf0675f).opacity(0.14),
            success: c(0x3fb68b),
            input_bg: c(0x141519),
        }
    }

    pub fn light() -> Self {
        let accent = c(0x2563eb);
        Self {
            bg: c(0xf4f5f7),
            sidebar_bg: c(0xffffff),
            surface: c(0xffffff),
            surface_hover: c(0xf0f1f4),
            surface_active: c(0xe8eaf0),
            elevated: c(0xffffff),
            border: c(0xe3e5ea),
            border_strong: c(0xc6cad4),
            text_primary: c(0x14161a),
            text_secondary: c(0x4d5563),
            text_muted: c(0x8a93a3),
            accent,
            accent_hover: c(0x1d4fd7),
            accent_text: c(0xffffff),
            accent_soft: accent.opacity(0.10),
            danger: c(0xd63a3a),
            danger_soft: c(0xd63a3a).opacity(0.08),
            success: c(0x12805c),
            input_bg: c(0xffffff),
        }
    }

    pub fn appearance_is_dark(&self, appearance: WindowAppearance) -> bool {
        let _ = appearance;
        // Kept for call-site symmetry; resolution itself lives in ThemeMode.
        true
    }
}

/// GPUI global carrying the currently resolved theme.
pub struct ThemeGlobal(pub Theme);

impl Global for ThemeGlobal {}

/// Font families bundled with the app (see `assets/fonts/`).
pub const FONT_UI: &str = "Inter";
pub const FONT_MONO: &str = "JetBrains Mono";
