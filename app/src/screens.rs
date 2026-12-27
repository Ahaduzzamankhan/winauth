//! Page screens: welcome / setup / unlock auth flows and the main
//! sidebar pages (overview, accounts, favorites, security, backup,
//! settings, about), plus the account card.

use std::time::Duration;

use gpui::{
    div, ease_out_quint, prelude::*, px, Animation, AnimationExt as _, AnyElement, Context, Entity,
    FontWeight, InteractiveElement as _, MouseButton, ParentElement as _, Render as _, Styled as _,
    Window,
};
use uuid::Uuid;
use winauth_core::{format_code_for_display, totp_window, Account, AccountKind};

use crate::app::{format_date, format_datetime, unix_now, Phase, WinAuthApp, APP_VERSION};
use crate::components;
use crate::dialogs::CandidateSource;
use crate::text_field::{TextField, TextFieldConfig, TextFieldEvent};
use crate::theme::{ThemeMode, FONT_MONO, FONT_UI};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Overview,
    Accounts,
    Favorites,
    Security,
    Backup,
    Settings,
    About,
}

impl Page {
    pub const ALL: [Page; 7] = [
        Page::Overview,
        Page::Accounts,
        Page::Favorites,
        Page::Security,
        Page::Backup,
        Page::Settings,
        Page::About,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::Accounts => "All Accounts",
            Page::Favorites => "Favorites",
            Page::Security => "Security",
            Page::Backup => "Backup & Restore",
            Page::Settings => "Settings",
            Page::About => "About",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Page::Overview => "home",
            Page::Accounts => "key",
            Page::Favorites => "star",
            Page::Security => "shield-check",
            Page::Backup => "database",
            Page::Settings => "settings",
            Page::About => "info",
        }
    }
}

pub const AUTO_LOCK_OPTIONS: [(&str, Option<u64>); 5] = [
    ("Never", None),
    ("After 1 minute", Some(60)),
    ("After 5 minutes", Some(300)),
    ("After 15 minutes", Some(900)),
    ("After 30 minutes", Some(1800)),
];

pub const CLIPBOARD_OPTIONS: [(&str, Option<u64>); 5] = [
    ("Never clear", None),
    ("After 15 seconds", Some(15)),
    ("After 30 seconds", Some(30)),
    ("After 1 minute", Some(60)),
    ("After 2 minutes", Some(120)),
];

fn password_strength(password: &str) -> (usize, &'static str) {
    let len = password.chars().count();
    let classes = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|&&present| present)
    .count();
    let mut score = 0usize;
    if len >= 8 {
        score += 1;
    }
    if len >= 12 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }
    if len >= 16 || classes == 4 {
        score += 1;
    }
    let label = match score {
        0 => "Too short",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Excellent",
    };
    (score.min(4), label)
}

impl WinAuthApp {
    // ---- shared field visibility toggles -------------------------------------

    pub(crate) fn swapped_field(
        &self,
        cx: &mut Context<Self>,
        old: &Entity<TextField>,
        masked: bool,
    ) -> Entity<TextField> {
        let (text, placeholder, mono) = {
            let field = old.read(cx);
            (field.text(), field.placeholder(), field.is_mono())
        };
        cx.new(|cx| {
            TextField::new(
                cx,
                TextFieldConfig {
                    placeholder: placeholder.to_string(),
                    initial: text,
                    masked,
                    mono,
                    plain: false,
                },
            )
        })
    }

    pub(crate) fn toggle_unlock_visibility(&mut self, cx: &mut Context<Self>) {
        self.unlock_show_password = !self.unlock_show_password;
        let show = self.unlock_show_password;
        let cloned = self.unlock_field.clone();
        self.unlock_field = self.swapped_field(cx, &cloned, !show);
        let new_field = self.unlock_field.clone();
        cx.subscribe(&new_field, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.attempt_unlock(cx);
            }
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn toggle_setup_password_visibility(&mut self, cx: &mut Context<Self>) {
        self.setup_show_password = !self.setup_show_password;
        let show = self.setup_show_password;
        let cloned = self.setup_password_field.clone();
        self.setup_password_field = self.swapped_field(cx, &cloned, !show);
        cx.notify();
    }

    pub(crate) fn toggle_setup_confirm_visibility(&mut self, cx: &mut Context<Self>) {
        self.setup_show_confirm = !self.setup_show_confirm;
        let show = self.setup_show_confirm;
        let cloned = self.setup_confirm_field.clone();
        self.setup_confirm_field = self.swapped_field(cx, &cloned, !show);
        let new_field = self.setup_confirm_field.clone();
        cx.subscribe(&new_field, |this, _, event, cx| {
            if matches!(event, TextFieldEvent::Submitted) {
                this.attempt_setup(cx);
            }
        })
        .detach();
        cx.notify();
    }

    // ---- auth screens -----------------------------------------------------------

    pub fn render_welcome(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let features: [(&str, &str, &str); 4] = [
            (
                "shield-check",
                "Encrypted by default",
                "Every secret is encrypted with XChaCha20-Poly1305 under a key derived from your master password with Argon2id.",
            ),
            (
                "qr",
                "Import in seconds",
                "Import accounts from QR code images or migration codes — no camera required.",
            ),
            (
                "clock",
                "Works fully offline",
                "RFC 6238 TOTP and RFC 4226 HOTP codes are generated locally on your PC. Nothing is uploaded.",
            ),
            (
                "database",
                "Take your vault anywhere",
                "Create password-protected encrypted backups and restore them on any machine.",
            ),
        ];

        let mut column = div()
            .w(px(480.0))
            .max_w_full()
            .flex()
            .flex_col()
            .items_center()
            .child(components::logo(px(84.0)))
            .child(
                div()
                    .mt_5()
                    .text_size(px(28.0))
                    .line_height(px(34.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.text_primary)
                    .child("Your codes, beautifully secure."),
            )
            .child(
                div()
                    .mt_2()
                    .text_size(px(14.5))
                    .line_height(px(21.0))
                    .text_color(theme.text_secondary)
                    .child(
                        "WinAuth is a fast, minimalist authenticator for Windows. \
                         Set a master password once — your accounts stay encrypted on this device.",
                    ),
            );

        if let Some(error) = self.db_error().map(|e| e.to_string()) {
            column = column.child(
                div()
                    .mt_4()
                    .w_full()
                    .child(components::error_banner(theme, &error)),
            );
        }

        let mut list = div().mt_7().w_full().flex().flex_col().gap_3();
        for (icon_name, title, description) in features {
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .bg(theme.surface)
                    .border_1()
                    .border_color(theme.border)
                    .rounded_xl()
                    .p_4()
                    .child(
                        div()
                            .size(px(36.0))
                            .flex_none()
                            .rounded_lg()
                            .bg(theme.accent_soft)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(components::icon(icon_name, px(18.0), theme.accent)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .line_height(px(17.0))
                                    .text_color(theme.text_secondary)
                                    .child(description),
                            ),
                    ),
            );
        }
        column = column.child(list);

        let db_blocked = self.db_error().is_some();
        column = column
            .child(div().mt_7().w(px(300.0)).child(components::primary_button(
                theme,
                "Create master password",
                Some("lock"),
                db_blocked,
                cx.listener(|this, _event, _window, cx| {
                    this.phase = Phase::Setup;
                    cx.notify();
                }),
            )))
            .child(
                div()
                    .mt_4()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("Open source · No account needed · Your data never leaves this device"),
            );

        div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .px_6()
            .py_8()
            .id("welcome-scroll")
            .overflow_y_scroll()
            .child(column)
    }

    fn auth_scaffold(
        &self,
        cx: &mut Context<Self>,
        title: &str,
        subtitle: &str,
        card: impl IntoElement,
    ) -> impl IntoElement {
        let _ = cx;
        let theme = self.theme;
        div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .px_6()
            .py_8()
            .id("auth-scroll")
            .overflow_y_scroll()
            .child(
                div()
                    .w(px(440.0))
                    .max_w_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(components::logo(px(56.0)))
                    .child(
                        div()
                            .mt_4()
                            .text_size(px(24.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child(title.to_string()),
                    )
                    .child(
                        div()
                            .mt_1()
                            .text_center()
                            .text_size(px(13.5))
                            .text_color(theme.text_secondary)
                            .child(subtitle.to_string()),
                    )
                    .child(
                        div()
                            .mt_6()
                            .w_full()
                            .bg(theme.surface)
                            .border_1()
                            .border_color(theme.border)
                            .rounded_xl()
                            .p_6()
                            .flex()
                            .flex_col()
                            .gap_4()
                            .child(card),
                    ),
            )
    }

    pub fn render_setup(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let password_text = self.setup_password_field.read(cx).text();
        let (score, strength_label) = password_strength(&password_text);
        let strength_color = match score {
            0 => theme.danger,
            1 => theme.danger,
            2 => gpui::rgb(0xd97706).into(),
            _ => theme.success,
        };

        let mut meter = div().flex().flex_row().gap_1().children((0..4).map(|i| {
            div().flex_1().h(px(4.0)).rounded_full().bg(if i < score {
                strength_color
            } else {
                theme.border
            })
        }));
        meter = meter.child(
            div()
                .flex_none()
                .ml_2()
                .text_size(px(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(strength_color)
                .child(if password_text.is_empty() {
                    String::new()
                } else {
                    strength_label.to_string()
                }),
        );

        let mut card = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(components::field_with_trailing(
                theme,
                "Master password",
                self.setup_password_field.clone(),
                if self.setup_show_password {
                    "eye-off"
                } else {
                    "eye"
                },
                cx.listener(|this, _event, _window, cx| {
                    this.toggle_setup_password_visibility(cx);
                }),
            ))
            .child(meter)
            .child(components::field_with_trailing(
                theme,
                "Confirm password",
                self.setup_confirm_field.clone(),
                if self.setup_show_confirm {
                    "eye-off"
                } else {
                    "eye"
                },
                cx.listener(|this, _event, _window, cx| {
                    this.toggle_setup_confirm_visibility(cx);
                }),
            ));

        if let Some(error) = self.setup_error().map(|e| e.to_string()) {
            card = card.child(components::error_banner(theme, &error));
        }

        card = card
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap_2()
                    .on_mouse_up(MouseButton::Left, cx.listener(|this, _event, _window, cx| {
                        this.setup_windows_unlock = !this.setup_windows_unlock;
                        cx.notify();
                    }))
                    .child(components::checkbox(
                        theme,
                        self.setup_windows_unlock,
                        cx.listener(|this, _event, _window, cx| {
                            this.setup_windows_unlock = !this.setup_windows_unlock;
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(13.0))
                            .text_color(theme.text_secondary)
                            .child(
                                "Also remember the vault key with Windows secure storage (DPAPI + Credential Manager) on this device",
                            ),
                    ),
            )
            .child(components::primary_button(
                theme,
                if self.is_busy() {
                    "Creating vault…"
                } else {
                    "Create vault"
                },
                Some("lock"),
                self.is_busy(),
                cx.listener(|this, _event, _window, cx| {
                    this.attempt_setup(cx);
                }),
            ))
            .child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(17.0))
                    .text_color(theme.text_muted)
                    .child(
                        "There is no password recovery: if you forget this password, \
                         only an encrypted backup can restore your accounts. \
                         Use a passphrase you can remember, or keep it in a password manager.",
                    ),
            );

        let scaffold = self.auth_scaffold(
            cx,
            "Set your master password",
            "This password encrypts every account secret on this device.",
            card,
        );
        div().flex_1().flex().flex_col().child(scaffold).child(
            div()
                .flex()
                .justify_center()
                .pb_6()
                .child(components::ghost_button(
                    theme,
                    "Back to welcome",
                    None,
                    cx.listener(|this, _event, _window, cx| {
                        this.phase = Phase::Welcome;
                        cx.notify();
                    }),
                )),
        )
    }

    pub fn render_unlock(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let mut card = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(components::field_with_trailing(
                theme,
                "Master password",
                self.unlock_field.clone(),
                if self.unlock_show_password {
                    "eye-off"
                } else {
                    "eye"
                },
                cx.listener(|this, _event, _window, cx| {
                    this.toggle_unlock_visibility(cx);
                }),
            ));

        if let Some(error) = self.unlock_error().map(|e| e.to_string()) {
            card = card.child(components::error_banner(theme, &error));
        }
        if let Some(error) = self.db_error().map(|e| e.to_string()) {
            card = card.child(components::error_banner(theme, &error));
        }

        card = card.child(components::primary_button(
            theme,
            if self.is_busy() {
                "Verifying…"
            } else {
                "Unlock vault"
            },
            Some("unlock"),
            self.is_busy(),
            cx.listener(|this, _event, _window, cx| {
                this.attempt_unlock(cx);
            }),
        ));

        if self.windows_unlock_available {
            card = card.child(components::secondary_button(
                theme,
                "Unlock with Windows secure storage",
                Some("shield-check"),
                false,
                cx.listener(|this, _event, _window, cx| {
                    this.attempt_windows_unlock(cx);
                }),
            ));
        }

        card = card.child(
            div()
                .text_size(px(12.0))
                .line_height(px(17.0))
                .text_color(theme.text_muted)
                .child(
                    "Forgot your password? The vault cannot be recovered without it. \
                     If you previously created an encrypted backup, restore it after unlocking.",
                ),
        );

        self.auth_scaffold(
            cx,
            "Welcome back",
            "Enter your master password to unlock WinAuth.",
            card,
        )
    }

    // ---- main shell ----------------------------------------------------------------

    pub fn render_main_shell(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_row()
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(self.render_content(cx)),
            )
    }

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let mut nav = div().mt_5().flex().flex_col().gap(px(2.0));
        for page in Page::ALL {
            let active = self.page == page;
            let (bg, fg, icon_color, weight) = if active {
                (
                    theme.accent_soft,
                    theme.accent,
                    theme.accent,
                    FontWeight::SEMIBOLD,
                )
            } else {
                (
                    theme.sidebar_bg,
                    theme.text_secondary,
                    theme.text_muted,
                    FontWeight::MEDIUM,
                )
            };
            nav = nav.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .h(px(36.0))
                    .px_3()
                    .rounded_lg()
                    .cursor_pointer()
                    .bg(bg)
                    .font_weight(weight)
                    .text_size(px(13.5))
                    .text_color(fg)
                    .hover(move |style| style.bg(theme.surface_hover))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            this.page = page;
                            this.account_menu_open = None;
                            this.open_select = None;
                            cx.notify();
                        }),
                    )
                    .child(components::icon(page.icon(), px(17.0), icon_color))
                    .child(page.label()),
            );
        }

        let auto_lock_text = match self.settings.auto_lock_secs {
            None => "Auto-lock off".to_string(),
            Some(secs) => {
                let remaining = secs.saturating_sub(self.last_activity.elapsed().as_secs());
                if remaining >= 3600 {
                    format!("Auto-locks in {}h", remaining / 3600)
                } else {
                    format!("Auto-locks in {}m", (remaining + 59) / 60)
                }
            }
        };

        div()
            .w(px(232.0))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(theme.sidebar_bg)
            .border_r_1()
            .border_color(theme.border)
            .px_3()
            .py_4()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .child(components::logo(px(30.0)))
                    .child(components::wordmark(theme))
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(format!("v{APP_VERSION}")),
                    ),
            )
            .child(nav)
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .rounded_xl()
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.surface)
                            .p_3()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(div().size(px(8.0)).rounded_full().bg(theme.success))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.text_primary)
                                            .child("Vault unlocked"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(auto_lock_text),
                            )
                            .child(components::secondary_button(
                                theme,
                                "Lock vault",
                                Some("lock"),
                                false,
                                cx.listener(|this, _event, _window, cx| {
                                    this.lock_vault(cx);
                                }),
                            )),
                    )
                    .child(self.theme_switcher(cx)),
            )
    }

    fn theme_switcher(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let modes: [(ThemeMode, &str, &str); 3] = [
            (ThemeMode::Dark, "moon", "Dark"),
            (ThemeMode::Light, "sun", "Light"),
            (ThemeMode::System, "monitor", "System"),
        ];
        let mut row = div()
            .flex()
            .flex_row()
            .gap(px(2.0))
            .p_1()
            .rounded_lg()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border);
        for (mode, icon_name, _label) in modes {
            let active = self.theme_mode == mode;
            row = row.child(
                div()
                    .flex_1()
                    .h(px(28.0))
                    .rounded_md()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(if active {
                        theme.surface_active
                    } else {
                        theme.surface
                    })
                    .hover(move |style| style.bg(theme.surface_hover))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            this.set_theme_mode(mode, cx);
                        }),
                    )
                    .child(components::icon(
                        icon_name,
                        px(15.0),
                        if active {
                            theme.accent
                        } else {
                            theme.text_muted
                        },
                    )),
            );
        }
        row
    }

    fn render_content(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let page = self.page;
        let content: AnyElement = match page {
            Page::Overview => self.render_overview(cx).into_any_element(),
            Page::Accounts => self.render_accounts_page(cx, false).into_any_element(),
            Page::Favorites => self.render_accounts_page(cx, true).into_any_element(),
            Page::Security => self.render_security(cx).into_any_element(),
            Page::Backup => self.render_backup(cx).into_any_element(),
            Page::Settings => self.render_settings(cx).into_any_element(),
            Page::About => self.render_about(cx).into_any_element(),
        };
        let anim_id = format!("page-{page:?}");
        div()
            .flex_1()
            .min_h_0()
            .id("main-scroll")
            .overflow_y_scroll()
            .child(
                div().px_8().py_6().flex().flex_col().gap_5().child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_5()
                        .child(content)
                        .with_animation(
                            anim_id.clone(),
                            Animation::new(self.anim_ms(190)).with_easing(ease_out_quint()),
                            |this, delta| this.opacity(delta),
                        ),
                ),
            )
    }

    fn page_header(
        &self,
        title: &str,
        subtitle: &str,
        actions: Option<AnyElement>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let mut header = div().flex().flex_row().items_start().gap_4().child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(24.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .text_size(px(13.5))
                        .text_color(theme.text_secondary)
                        .child(subtitle.to_string()),
                ),
        );
        if let Some(actions) = actions {
            header = header.child(actions);
        }
        header
    }

    fn search_control(&self) -> impl IntoElement {
        let theme = self.theme;
        div()
            .w(px(280.0))
            .flex_none()
            .h(px(36.0))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .rounded_lg()
            .bg(theme.input_bg)
            .border_1()
            .border_color(theme.border)
            .hover(move |style| style.border_color(theme.border_strong))
            .child(components::icon("search", px(15.0), theme.text_muted))
            .child(self.search_field.clone())
    }

    // ---- overview ---------------------------------------------------------------------

    fn stat_tile(
        &self,
        icon_name: &str,
        label: &str,
        value: impl Into<gpui::SharedString>,
    ) -> impl IntoElement {
        let theme = self.theme;
        div()
            .flex_1()
            .min_w(px(170.0))
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border)
            .rounded_xl()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .size(px(32.0))
                    .rounded_lg()
                    .bg(theme.accent_soft)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(components::icon(icon_name, px(16.0), theme.accent)),
            )
            .child(
                div()
                    .text_size(px(24.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.text_primary)
                    .child(value.into()),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme.text_secondary)
                    .child(label.to_string()),
            )
    }

    fn render_overview(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let now = unix_now().max(0) as u64;
        let total = self.accounts.len();
        let favorites = self.accounts.iter().filter(|a| a.favorite).count();
        let totp_count = self
            .accounts
            .iter()
            .filter(|a| a.kind == AccountKind::Totp)
            .count();
        let hotp_count = total - totp_count;

        let mut page = div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                self.page_header(
                    "Overview",
                    &format_date(unix_now()),
                    Some(
                        components::primary_button(
                            theme,
                            "Add account",
                            Some("plus"),
                            false,
                            cx.listener(|this, _event, window, cx| {
                                this.open_add_dialog(crate::dialogs::AddTab::Manual, window, cx);
                            }),
                        )
                        .into_any_element(),
                    ),
                ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_4()
                    .child(self.stat_tile("key", "Total accounts", total.to_string()))
                    .child(self.stat_tile("star", "Favorites", favorites.to_string()))
                    .child(self.stat_tile("clock", "Time-based (TOTP)", totp_count.to_string()))
                    .child(self.stat_tile(
                        "refresh",
                        "Counter-based (HOTP)",
                        hotp_count.to_string(),
                    )),
            );

        if total == 0 {
            page = page.child(
                div()
                    .w_full()
                    .bg(theme.surface)
                    .border_1()
                    .border_color(theme.border)
                    .rounded_xl()
                    .p_8()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_3()
                    .child(components::icon("key", px(36.0), theme.text_muted))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child("No accounts yet"),
                    )
                    .child(
                        div()
                            .text_size(px(13.5))
                            .text_color(theme.text_secondary)
                            .child("Add your first account manually, import it from a QR image, or paste an otpauth link."),
                    )
                    .child(
                        div()
                            .mt_2()
                            .flex()
                            .flex_row()
                            .gap_3()
                            .child(components::primary_button(
                                theme,
                                "Add account",
                                Some("plus"),
                                false,
                                cx.listener(|this, _event, window, cx| {
                                    this.open_add_dialog(crate::dialogs::AddTab::Manual, window, cx);
                                }),
                            ))
                            .child(components::secondary_button(
                                theme,
                                "Import from QR image",
                                Some("qr"),
                                false,
                                cx.listener(|this, _event, window, cx| {
                                    this.open_add_dialog(crate::dialogs::AddTab::QrImage, window, cx);
                                }),
                            )),
                    ),
            );
            return page;
        }

        // Favorites grid.
        let favorite_accounts: Vec<Account> = self
            .accounts
            .iter()
            .filter(|a| a.favorite)
            .cloned()
            .collect();
        if !favorite_accounts.is_empty() {
            let mut grid = div().flex().flex_row().flex_wrap().gap_4();
            for account in favorite_accounts {
                grid = grid.child(self.account_card(account, cx));
            }
            page = page
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(16.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child("Favorites"),
                        )
                        .child(components::ghost_button(
                            theme,
                            "View all",
                            None,
                            cx.listener(|this, _event, _window, cx| {
                                this.page = Page::Favorites;
                                cx.notify();
                            }),
                        )),
                )
                .child(grid);
        }

        // Expiring soon.
        let mut upcoming: Vec<(u64, Account)> = self
            .accounts
            .iter()
            .filter(|a| a.kind == AccountKind::Totp)
            .map(|a| (totp_window(now, a.period_secs).0, a.clone()))
            .collect();
        upcoming.sort_by_key(|(remaining, _)| *remaining);
        if !upcoming.is_empty() {
            let mut list = div()
                .w_full()
                .flex()
                .flex_col()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border)
                .rounded_xl()
                .p_4()
                .gap_1()
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child("Refreshing soon"),
                );
            for (remaining, account) in upcoming.into_iter().take(5) {
                let code = self.current_code(&account);
                let (_, fraction) = totp_window(now, account.period_secs);
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .py_2()
                        .child(components::avatar(
                            theme,
                            &account.issuer,
                            &account.account_name,
                            account.icon_label.as_deref(),
                            account.icon_color.as_deref(),
                            px(32.0),
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .truncate()
                                        .whitespace_nowrap()
                                        .child(if account.issuer.is_empty() {
                                            account.account_name.clone()
                                        } else {
                                            account.issuer.clone()
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_secondary)
                                        .truncate()
                                        .whitespace_nowrap()
                                        .child(account.account_name.clone()),
                                ),
                        )
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(15.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child(format_code_for_display(&code)),
                        )
                        .child(div().w(px(90.0)).child(components::progress_track(
                            theme,
                            fraction,
                            remaining <= 5,
                        )))
                        .child(
                            div()
                                .w(px(44.0))
                                .text_size(px(12.0))
                                .font_family(FONT_MONO)
                                .text_color(if remaining <= 5 {
                                    theme.danger
                                } else {
                                    theme.text_muted
                                })
                                .child(format!("{remaining}s")),
                        ),
                );
            }
            page = page.child(list);
        }
        page
    }

    // ---- accounts --------------------------------------------------------------------

    fn render_accounts_page(
        &mut self,
        cx: &mut Context<Self>,
        favorites_only: bool,
    ) -> impl IntoElement {
        let theme = self.theme;
        let query = self.search_query.trim().to_lowercase();
        let filtered: Vec<Account> = self
            .accounts
            .iter()
            .filter(|a| !favorites_only || a.favorite)
            .filter(|a| {
                query.is_empty()
                    || a.issuer.to_lowercase().contains(&query)
                    || a.account_name.to_lowercase().contains(&query)
            })
            .cloned()
            .collect();

        let title = if favorites_only {
            "Favorites"
        } else {
            "All Accounts"
        };
        let subtitle = if favorites_only {
            format!("{} favorite account(s)", filtered.len())
        } else {
            format!("{} account(s) · press Ctrl+K to search", filtered.len())
        };

        let actions = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .child(self.search_control())
            .child(components::primary_button(
                theme,
                "Add account",
                Some("plus"),
                false,
                cx.listener(|this, _event, window, cx| {
                    this.open_add_dialog(crate::dialogs::AddTab::Manual, window, cx);
                }),
            ));

        let mut page = div().flex().flex_col().gap_5().child(self.page_header(
            title,
            &subtitle,
            Some(actions.into_any_element()),
        ));

        if self.accounts.is_empty() {
            page = page.child(
                div()
                    .w_full()
                    .bg(theme.surface)
                    .border_1()
                    .border_color(theme.border)
                    .rounded_xl()
                    .p_8()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_3()
                    .child(components::icon("key", px(36.0), theme.text_muted))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child("No accounts yet"),
                    )
                    .child(
                        div()
                            .text_size(px(13.5))
                            .text_color(theme.text_secondary)
                            .child("Your encrypted vault is empty. Add an account to get started."),
                    ),
            );
        } else if filtered.is_empty() {
            let message = if favorites_only && self.search_query.trim().is_empty() {
                "No favorites yet. Tap the star on any account card to pin it here."
            } else {
                "No accounts match your search."
            };
            page = page.child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .py_10()
                    .child(components::icon("search", px(30.0), theme.text_muted))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .text_color(theme.text_secondary)
                            .child(message),
                    ),
            );
        } else {
            let mut grid = div().flex().flex_row().flex_wrap().gap_4();
            for account in filtered {
                grid = grid.child(self.account_card(account, cx));
            }
            page = page.child(grid);
        }
        page
    }

    fn account_card(&mut self, account: Account, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let now = unix_now().max(0) as u64;
        let id = account.id;
        let code = self.current_code(&account);
        let is_copied = self.copied_code_for(id) == Some(code.as_str());
        let menu_open = self.account_menu_open == Some(id);
        let index = self.accounts.iter().position(|a| a.id == id).unwrap_or(0);
        let is_first = index == 0;
        let is_last = index + 1 >= self.accounts.len();

        let issuer_display = if account.issuer.is_empty() {
            account.account_name.clone()
        } else {
            account.issuer.clone()
        };

        let code_anim_id = format!("otp-{id}-{code}");
        let display_code = format_code_for_display(&code);

        let mut card = div()
            .w(px(308.0))
            .flex_none()
            .flex()
            .flex_col()
            .gap_3()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border)
            .rounded_xl()
            .p_4()
            .hover(move |style| {
                style
                    .bg(theme.surface_hover)
                    .border_color(theme.border_strong)
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(components::avatar(
                        theme,
                        &account.issuer,
                        &account.account_name,
                        account.icon_label.as_deref(),
                        account.icon_color.as_deref(),
                        px(40.0),
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .truncate()
                                    .whitespace_nowrap()
                                    .child(issuer_display),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_secondary)
                                    .truncate()
                                    .whitespace_nowrap()
                                    .child(account.account_name.clone()),
                            ),
                    )
                    .child(components::icon_button(
                        theme,
                        if account.favorite {
                            "star-filled"
                        } else {
                            "star"
                        },
                        if account.favorite {
                            theme.accent
                        } else {
                            theme.text_muted
                        },
                        cx.listener(move |this, _event, _window, cx| {
                            this.toggle_favorite(id, cx);
                        }),
                    ))
                    .child(components::icon_button(
                        theme,
                        "more",
                        theme.text_muted,
                        cx.listener(move |this, _event, _window, cx| {
                            this.account_menu_open = if this.account_menu_open == Some(id) {
                                None
                            } else {
                                Some(id)
                            };
                            cx.notify();
                        }),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .cursor_pointer()
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            this.copy_account(id, cx);
                        }),
                    )
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(29.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child(display_code)
                            .with_animation(
                                code_anim_id,
                                Animation::new(self.anim_ms(240)).with_easing(ease_out_quint()),
                                |this, delta| this.opacity(delta),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(if is_copied {
                                components::icon("check", px(16.0), theme.success)
                                    .into_any_element()
                            } else {
                                components::icon("copy", px(16.0), theme.text_muted)
                                    .into_any_element()
                            })
                            .child(if is_copied {
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.success)
                                    .child("Copied")
                                    .into_any_element()
                            } else {
                                div().into_any_element()
                            }),
                    ),
            );

        // Meta row + countdown / next-code.
        let (remaining, fraction) = totp_window(now, account.period_secs);
        let meta_label = match account.kind {
            AccountKind::Totp => {
                format!("TOTP · {}s · {}", account.period_secs, account.algorithm)
            }
            AccountKind::Hotp => format!("HOTP · counter {}", account.counter),
        };
        card = card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .rounded_full()
                        .bg(theme.surface_active)
                        .px_2()
                        .py_0p5()
                        .text_size(px(11.0))
                        .text_color(theme.text_secondary)
                        .child(meta_label),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(format!("{}-digit", account.digits)),
                ),
        );

        card = match account.kind {
            AccountKind::Totp => card.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(div().flex_1().child(components::progress_track(
                        theme,
                        fraction,
                        remaining <= 5,
                    )))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(11.5))
                            .text_color(if remaining <= 5 {
                                theme.danger
                            } else {
                                theme.text_muted
                            })
                            .child(format!("{remaining}s")),
                    ),
            ),
            AccountKind::Hotp => {
                card.child(div().flex().flex_row().child(components::ghost_button(
                    theme,
                    "Next code",
                    Some("refresh"),
                    cx.listener(move |this, _event, _window, cx| {
                        this.next_hotp(id, cx);
                    }),
                )))
            }
        };

        if menu_open {
            let mut menu = div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .pt_3()
                .border_t_1()
                .border_color(theme.border);
            let items: [(&str, &str, bool, gpui::Hsla); 5] = [
                ("edit", "Edit details", false, theme.text_secondary),
                ("copy", "Copy setup link", false, theme.text_secondary),
                ("arrow-up", "Move earlier", is_first, theme.text_secondary),
                ("arrow-down", "Move later", is_last, theme.text_secondary),
                ("trash", "Delete account…", false, theme.danger),
            ];
            for (pos, (icon_name, label, disabled, color)) in items.into_iter().enumerate() {
                let item = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .h(px(32.0))
                    .px_2()
                    .rounded_lg()
                    .cursor_pointer()
                    .text_size(px(13.0))
                    .text_color(if disabled { theme.text_muted } else { color })
                    .hover(move |style| style.bg(theme.surface_hover))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, window, cx| {
                            if disabled {
                                return;
                            }
                            match pos {
                                0 => this.open_account_details(id, false, window, cx),
                                1 => this.copy_otpauth_uri(id, cx),
                                2 => this.move_account(id, true, cx),
                                3 => this.move_account(id, false, cx),
                                _ => this.open_account_details(id, true, window, cx),
                            }
                        }),
                    )
                    .child(components::icon(icon_name, px(15.0), color))
                    .child(label);
                menu = menu.child(item);
            }
            card = card.child(menu);
        }

        card
    }

    // ---- selects ------------------------------------------------------------------------

    fn handle_select_pick(&mut self, id: &'static str, idx: usize, cx: &mut Context<Self>) {
        match id {
            "auto_lock" => {
                if let Some((_, secs)) = AUTO_LOCK_OPTIONS.get(idx) {
                    self.set_auto_lock(*secs, cx);
                }
            }
            "clipboard_clear" => {
                if let Some((_, secs)) = CLIPBOARD_OPTIONS.get(idx) {
                    self.set_clipboard_clear(*secs, cx);
                }
            }
            _ => {}
        }
        self.open_select = None;
        cx.notify();
    }

    fn select_control(
        &mut self,
        id: &'static str,
        label: &str,
        description: &str,
        icon_name: &str,
        value_label: &str,
        options: &[&str],
        selected_idx: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let open = self.open_select == Some(id);

        let mut control =
            div()
                .relative()
                .w(px(200.0))
                .flex_none()
                .child(components::select_trigger(theme, value_label, open, {
                    cx.listener(move |this, _event, _window, cx| {
                        this.open_select = if this.open_select == Some(id) {
                            None
                        } else {
                            Some(id)
                        };
                        cx.notify();
                    })
                }));
        if open {
            let items: Vec<(String, bool, components::BoxClickHandler)> = options
                .iter()
                .enumerate()
                .map(|(idx, option)| {
                    let handler: components::BoxClickHandler =
                        Box::new(cx.listener(move |this, _event, _window, cx| {
                            this.handle_select_pick(id, idx, cx);
                        }));
                    ((*option).to_string(), idx == selected_idx, handler)
                })
                .collect();
            control = control.child(components::dropdown_panel(theme, px(42.0), items));
        }

        components::setting_row(
            theme,
            icon_name,
            label,
            description,
            control.into_any_element(),
        )
    }

    fn auto_lock_index(&self) -> usize {
        AUTO_LOCK_OPTIONS
            .iter()
            .position(|(_, secs)| *secs == self.settings.auto_lock_secs)
            .unwrap_or(2)
    }

    fn clipboard_index(&self) -> usize {
        CLIPBOARD_OPTIONS
            .iter()
            .position(|(_, secs)| *secs == self.settings.clipboard_clear_secs)
            .unwrap_or(2)
    }

    // ---- security -----------------------------------------------------------------------

    fn render_security(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let created = self.vault_created_at().map(format_date);
        let count = self.accounts.len();
        let windows_on = self.windows_unlock_available;

        let vault_card = components::section_card(
            theme,
            "Vault",
            Some("Encryption, key derivation and integrity."),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(self.kv_row("Status", "Unlocked"))
                .child(self.kv_row("Encryption", "XChaCha20-Poly1305 (24-byte nonce, AEAD)"))
                .child(self.kv_row("Key derivation", "Argon2id · 64 MiB · 3 passes · 4 lanes"))
                .child(self.kv_row("Created", created.as_deref().unwrap_or("—")))
                .child(self.kv_row("Accounts", &count.to_string())),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(components::secondary_button(
                    theme,
                    "Verify vault integrity",
                    Some("shield-check"),
                    false,
                    cx.listener(|this, _event, _window, cx| {
                        this.verify_vault_integrity(cx);
                    }),
                ))
                .child(if let Some(status) = &self.security.integrity_status {
                    div()
                        .flex_1()
                        .text_size(px(12.5))
                        .text_color(theme.text_secondary)
                        .child(status.clone())
                        .into_any_element()
                } else {
                    div().flex_1().into_any_element()
                }),
        );

        let mut password_card = components::section_card(
            theme,
            "Master password",
            Some("Changing it re-wraps the vault key; your accounts stay encrypted exactly as they are."),
        )
        .flex()
        .flex_col()
        .gap_4()
        .child(components::labeled_field(
            theme,
            "Current password",
            self.security.current_field.clone(),
        ))
        .child(components::labeled_field(
            theme,
            "New password",
            self.security.new_field.clone(),
        ))
        .child(components::labeled_field(
            theme,
            "Confirm new password",
            self.security.confirm_field.clone(),
        ));
        if let Some(error) = &self.security.error {
            password_card = password_card.child(components::error_banner(theme, error));
        }
        if let Some(success) = &self.security.success {
            password_card = password_card.child(components::success_banner(theme, success));
        }
        password_card =
            password_card.child(div().flex().flex_row().child(components::primary_button(
                theme,
                if self.is_busy() {
                    "Applying…"
                } else {
                    "Change password"
                },
                Some("lock"),
                self.is_busy(),
                cx.listener(|this, _event, _window, cx| {
                    this.change_master_password(cx);
                }),
            )));

        let auto_lock_value = AUTO_LOCK_OPTIONS[self.auto_lock_index()].0;
        let locking_card = components::section_card(theme, "Automatic locking", None)
            .flex()
            .flex_col()
            .gap_4()
            .child(self.select_control(
                "auto_lock",
                "Lock when idle",
                "WinAuth locks itself after this long without input.",
                "clock",
                auto_lock_value,
                &AUTO_LOCK_OPTIONS.map(|o| o.0),
                self.auto_lock_index(),
                cx,
            ))
            .child(components::setting_row(
                theme,
                "lock",
                "Lock now",
                "Immediately lock the vault and clear secret material from memory.",
                components::secondary_button(
                    theme,
                    "Lock vault",
                    Some("lock"),
                    false,
                    cx.listener(|this, _event, _window, cx| {
                        this.lock_vault(cx);
                    }),
                )
                .into_any_element(),
            ));

        let windows_card = components::section_card(
            theme,
            "Windows secure unlock",
            Some("Stores the vault key in Credential Manager, protected by DPAPI for your Windows user."),
        )
        .flex()
        .flex_col()
        .gap_4()
        .child(components::setting_row(
            theme,
            "unlock",
            "Unlock with Windows on this device",
            "Lets you open the vault without typing the master password on this PC. Anyone signed in as you can then open it.",
            components::toggle_switch(theme, windows_on, {
                cx.listener(move |this, _event, _window, cx| {
                    this.set_windows_unlock_enabled(!windows_on, cx);
                })
            })
            .into_any_element(),
        ));

        let clipboard_card = components::section_card(theme, "Clipboard", None)
            .flex()
            .flex_col()
            .gap_4()
            .child(self.select_control(
                "clipboard_clear",
                "Clear copied codes",
                "After copying a code, the clipboard is cleared — but only if it still contains that code.",
                "clipboard",
                CLIPBOARD_OPTIONS[self.clipboard_index()].0,
                &CLIPBOARD_OPTIONS.map(|o| o.0),
                self.clipboard_index(),
                cx,
            ));

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.page_header(
                "Security",
                "Master password, locking and clipboard behaviour.",
                None,
            ))
            .child(vault_card)
            .child(password_card)
            .child(locking_card)
            .child(windows_card)
            .child(clipboard_card)
    }

    fn kv_row(&self, label: &str, value: &str) -> impl IntoElement {
        let theme = self.theme;
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .child(
                div()
                    .w(px(150.0))
                    .flex_none()
                    .text_size(px(13.0))
                    .text_color(theme.text_secondary)
                    .child(label.to_string()),
            )
            .child(
                div()
                    .flex_1()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.text_primary)
                    .child(value.to_string()),
            )
    }

    // ---- backup & restore -------------------------------------------------------------------

    fn render_backup(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let selected_count = self.backup.export_selected.len();
        let total = self.accounts.len();

        let mut export_list = div()
            .h(px(208.0))
            .id("export-scroll")
            .overflow_y_scroll()
            .rounded_lg()
            .border_1()
            .border_color(theme.border)
            .bg(theme.input_bg)
            .p_1()
            .flex()
            .flex_col()
            .gap(px(2.0));
        if self.accounts.is_empty() {
            export_list = export_list.child(
                div()
                    .p_3()
                    .text_size(px(13.0))
                    .text_color(theme.text_muted)
                    .child("No accounts to export yet."),
            );
        }
        for account in self.accounts.clone() {
            let id = account.id;
            let checked = self.backup.export_selected.contains(&id);
            export_list = export_list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .h(px(38.0))
                    .px_2()
                    .rounded_md()
                    .cursor_pointer()
                    .hover(move |style| style.bg(theme.surface_hover))
                    .child(components::checkbox(theme, checked, {
                        cx.listener(move |this, _event, _window, cx| {
                            if this.backup.export_selected.contains(&id) {
                                this.backup.export_selected.remove(&id);
                            } else {
                                this.backup.export_selected.insert(id);
                            }
                            cx.notify();
                        })
                    }))
                    .child(components::avatar(
                        theme,
                        &account.issuer,
                        &account.account_name,
                        account.icon_label.as_deref(),
                        account.icon_color.as_deref(),
                        px(26.0),
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .truncate()
                                    .whitespace_nowrap()
                                    .child(if account.issuer.is_empty() {
                                        account.account_name.clone()
                                    } else {
                                        account.issuer.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .truncate()
                                    .whitespace_nowrap()
                                    .child(format!(
                                        "{} · {}",
                                        account.account_name,
                                        account.kind.as_str().to_uppercase()
                                    )),
                            ),
                    ),
            );
        }

        let mut export_card = components::section_card(
            theme,
            "Export accounts",
            Some("Creates a password-protected encrypted backup file (.winauth-backup). Secrets are never written in plaintext."),
        )
        .flex()
        .flex_col()
        .gap_4()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .text_color(theme.text_secondary)
                        .child(format!("{selected_count} of {total} selected")),
                )
                .child(components::ghost_button(theme, "Select all", None, {
                    cx.listener(|this, _event, _window, cx| {
                        this.backup.export_selected =
                            this.accounts.iter().map(|a| a.id).collect();
                        cx.notify();
                    })
                }))
                .child(components::ghost_button(theme, "Select none", None, {
                    cx.listener(|this, _event, _window, cx| {
                        this.backup.export_selected.clear();
                        cx.notify();
                    })
                })),
        )
        .child(export_list)
        .child(components::labeled_field(
            theme,
            "Backup password",
            self.backup.export_pw_field.clone(),
        ))
        .child(components::labeled_field(
            theme,
            "Confirm backup password",
            self.backup.export_confirm_field.clone(),
        ));
        if let Some(error) = &self.backup.export_error {
            export_card = export_card.child(components::error_banner(theme, error));
        }
        if let Some(status) = &self.backup.export_status {
            export_card = export_card.child(components::success_banner(theme, status));
        }
        export_card = export_card.child(div().flex().flex_row().child(components::primary_button(
            theme,
            if self.is_busy() {
                "Creating backup…"
            } else {
                "Create encrypted backup"
            },
            Some("download"),
            self.is_busy(),
            cx.listener(|this, _event, _window, cx| {
                this.begin_export(cx);
            }),
        )));

        let import_location = self
            .backup
            .import_path
            .as_ref()
            .map(|p| p.display().to_string());
        let mut restore_card = components::section_card(
            theme,
            "Restore accounts",
            Some("Decrypt a WinAuth backup, preview its accounts, then import the ones you choose. Existing accounts are never overwritten."),
        )
        .flex()
        .flex_col()
        .gap_4()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(components::secondary_button(
                    theme,
                    "Choose backup file…",
                    Some("upload"),
                    false,
                    cx.listener(|this, _event, _window, cx| {
                        this.choose_backup_file(cx);
                    }),
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_family(FONT_MONO)
                                .text_color(theme.text_secondary)
                                .truncate()
                                .whitespace_nowrap()
                                .child(
                                    import_location
                                        .clone()
                                        .unwrap_or_else(|| "No file chosen".to_string()),
                                ),
                        )
                        .child(if let Some(created) = self.backup.import_created_at {
                            div()
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .child(format!("Created {}", format_datetime(created)))
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        }),
                ),
        )
        .child(components::labeled_field(
            theme,
            "Backup password",
            self.backup.import_pw_field.clone(),
        ));
        if let Some(error) = &self.backup.import_error {
            restore_card = restore_card.child(components::error_banner(theme, error));
        }
        if let Some(status) = &self.backup.import_status {
            // Status stays visible during preview; shown as info once candidates exist is fine too.
            restore_card = restore_card.child(components::info_banner(theme, status));
        }
        restore_card = restore_card.child(div().flex().flex_row().gap_3().child(
            components::secondary_button(
                theme,
                if self.is_busy() {
                    "Decrypting…"
                } else {
                    "Decrypt & preview"
                },
                Some("unlock"),
                self.is_busy(),
                cx.listener(|this, _event, _window, cx| {
                    this.start_backup_decrypt(cx);
                }),
            ),
        ));

        if !self.backup.import_candidates.is_empty() {
            let mut candidates = div().flex().flex_col().gap_2().child(
                div()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.text_primary)
                    .child(format!(
                        "{} account(s) in backup — choose what to import",
                        self.backup.import_candidates.len()
                    )),
            );
            for (idx, candidate) in self.backup.import_candidates.iter().enumerate() {
                candidates = candidates.child(crate::dialogs::candidate_row(
                    theme,
                    candidate,
                    idx,
                    CandidateSource::Backup,
                    cx,
                ));
            }
            candidates = candidates.child(div().mt_1().flex().flex_row().child(
                components::primary_button(
                    theme,
                    "Import selected accounts",
                    Some("download"),
                    false,
                    cx.listener(|this, _event, _window, cx| {
                        this.import_selected_backup_candidates(cx);
                    }),
                ),
            ));
            restore_card = restore_card.child(candidates);
        }

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.page_header(
                "Backup & Restore",
                "Encrypted backups you fully control.",
                None,
            ))
            .child(export_card)
            .child(restore_card)
            .child(components::info_banner(theme, "Store backups somewhere safe and remember the backup password — it cannot be recovered. A backup can only be opened with its own password, independent of your master password."))
    }

    // ---- settings -----------------------------------------------------------------------------

    fn theme_option_row(
        &mut self,
        mode: ThemeMode,
        icon_name: &str,
        title: &str,
        description: &str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let selected = self.theme_mode == mode;
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(if selected { theme.accent } else { theme.border })
            .bg(if selected {
                theme.accent_soft
            } else {
                theme.surface
            })
            .cursor_pointer()
            .hover(move |style| style.bg(theme.surface_hover))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _event, _window, cx| {
                    this.set_theme_mode(mode, cx);
                }),
            )
            .child(
                div()
                    .size(px(34.0))
                    .flex_none()
                    .rounded_lg()
                    .bg(theme.accent_soft)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(components::icon(
                        icon_name,
                        px(17.0),
                        if selected {
                            theme.accent
                        } else {
                            theme.text_secondary
                        },
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.text_primary)
                            .child(title.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme.text_secondary)
                            .child(description.to_string()),
                    ),
            )
            .child(
                div()
                    .size(px(18.0))
                    .rounded_full()
                    .border_1()
                    .border_color(if selected {
                        theme.accent
                    } else {
                        theme.border_strong
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(if selected {
                        div()
                            .size(px(9.0))
                            .rounded_full()
                            .bg(theme.accent)
                            .into_any_element()
                    } else {
                        div().into_any_element()
                    }),
            )
    }

    fn render_settings(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let appearance = components::section_card(theme, "Appearance", None)
            .flex()
            .flex_col()
            .gap_2()
            .child(self.theme_option_row(
                ThemeMode::Dark,
                "moon",
                "Dark",
                "Deep charcoal interface — the default and easiest on the eyes at night.",
                cx,
            ))
            .child(self.theme_option_row(
                ThemeMode::Light,
                "sun",
                "Light",
                "Clean light surfaces for bright rooms and high-glare screens.",
                cx,
            ))
            .child(self.theme_option_row(
                ThemeMode::System,
                "monitor",
                "System",
                "Follows your Windows light/dark app theme automatically.",
                cx,
            ));

        let behavior = components::section_card(theme, "Behavior", None)
            .flex()
            .flex_col()
            .gap_4()
            .child(self.select_control(
                "auto_lock",
                "Lock when idle",
                "Lock the vault after this inactivity period.",
                "clock",
                AUTO_LOCK_OPTIONS[self.auto_lock_index()].0,
                &AUTO_LOCK_OPTIONS.map(|o| o.0),
                self.auto_lock_index(),
                cx,
            ))
            .child(self.select_control(
                "clipboard_clear",
                "Clear copied codes",
                "Automatically clear a copied code — only if the clipboard still holds it.",
                "clipboard",
                CLIPBOARD_OPTIONS[self.clipboard_index()].0,
                &CLIPBOARD_OPTIONS.map(|o| o.0),
                self.clipboard_index(),
                cx,
            ))
            .child(components::setting_row(
                theme,
                "refresh",
                "Reduce motion",
                "Minimises animations. Windows' own animation setting is always respected.",
                components::toggle_switch(theme, self.settings.reduce_motion, {
                    let current = self.settings.reduce_motion;
                    cx.listener(move |this, _event, _window, cx| {
                        this.set_reduce_motion(!current, cx);
                    })
                })
                .into_any_element(),
            ));

        let mut storage_card = components::section_card(
            theme,
            "Storage",
            Some("Your vault lives in a single encrypted SQLite database."),
        )
        .flex()
        .flex_col()
        .gap_4()
        .child(self.kv_row("Database", &self.data_path.display().to_string()))
        .child(self.kv_row("Format", "SQLite · WAL · schema v1"))
        .child(self.kv_row(
            "Plaintext on disk",
            "Settings and vault metadata only — never secrets or codes",
        ));
        storage_card = storage_card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(components::secondary_button(
                    theme,
                    "Verify vault integrity",
                    Some("shield-check"),
                    false,
                    cx.listener(|this, _event, _window, cx| {
                        this.verify_vault_integrity(cx);
                    }),
                ))
                .child(if let Some(status) = &self.security.integrity_status {
                    div()
                        .flex_1()
                        .text_size(px(12.5))
                        .text_color(theme.text_secondary)
                        .child(status.clone())
                        .into_any_element()
                } else {
                    div().flex_1().into_any_element()
                }),
        );

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(self.page_header(
                "Settings",
                "Appearance, locking, clipboard and storage.",
                None,
            ))
            .child(appearance)
            .child(behavior)
            .child(storage_card)
    }

    // ---- about ---------------------------------------------------------------------------------

    fn render_about(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme;
        let mut links = div()
            .w(px(540.0))
            .max_w_full()
            .flex()
            .flex_col()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border)
            .rounded_xl()
            .overflow_hidden();
        let rows: [(&str, &str, &str, Option<&str>); 3] = [
            (
                "external",
                "GitHub repository",
                "Ahaduzzamankhan/winauth",
                Some(crate::app::REPO_URL),
            ),
            (
                "shield-check",
                "Security policy",
                "SECURITY.md",
                Some(crate::app::REPO_URL),
            ),
            (
                "settings",
                "Built with",
                "Rust · GPUI · SQLite · Argon2id",
                None,
            ),
        ];
        for (pos, (icon_name, label, value, url)) in rows.into_iter().enumerate() {
            let mut row = div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .cursor_pointer()
                .hover(move |style| style.bg(theme.surface_hover))
                .child(
                    div()
                        .size(px(32.0))
                        .flex_none()
                        .rounded_lg()
                        .bg(theme.accent_soft)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(components::icon(icon_name, px(16.0), theme.accent)),
                )
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .child(label),
                )
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child(value),
                );
            if let Some(url) = url {
                row = row.on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |_this, _event, _window, cx| {
                        cx.open_url(url);
                    }),
                );
            }
            if pos > 0 {
                row = row.border_t_1().border_color(theme.border);
            }
            links = links.child(row);
        }

        div()
            .flex()
            .flex_col()
            .items_center()
            .gap_4()
            .px_4()
            .py_8()
            .child(components::logo(px(96.0)))
            .child(
                div()
                    .text_size(px(28.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.text_primary)
                    .child("WinAuth"),
            )
            .child(
                div()
                    .rounded_full()
                    .bg(theme.accent_soft)
                    .px_3()
                    .py_0p5()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.accent)
                    .child(format!("Version {APP_VERSION}")),
            )
            .child(
                div()
                    .w(px(540.0))
                    .max_w_full()
                    .text_center()
                    .text_size(px(13.5))
                    .line_height(px(20.0))
                    .text_color(theme.text_secondary)
                    .child(
                        "A secure, minimalist native Windows authenticator built with Rust and GPUI. \
                         TOTP and HOTP, encrypted storage, QR imports and encrypted backups — fully offline.",
                    ),
            )
            .child(links)
            .child(
                div()
                    .mt_2()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child(format!(
                        "© {} WinAuth contributors · MIT License · Windows 10 & 11 (64-bit)",
                        format_date(unix_now())
                            .rsplit(' ')
                            .next()
                            .unwrap_or("2026")
                    )),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("WinAuth is an independent open-source project and is not affiliated with Microsoft or Google."),
            )
    }
}
