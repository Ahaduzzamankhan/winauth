//! Modal dialogs: add account (manual / QR image / paste URI), import
//! preview candidate rows, and account details & editing (including the
//! setup QR code and confirmed deletion).

use std::sync::Arc;

use gpui::{
    div, ease_out_quint, img, prelude::*, px, Animation, AnimationExt as _, AnyElement, Context,
    Entity, FontWeight, Hsla, Image, ImageSource, InteractiveElement as _, MouseButton,
    ParentElement as _, Styled as _, Window,
};
use uuid::Uuid;
use winauth_core::{
    base32, build_otpauth_uri, find_duplicate, AccountDraft, AccountKind, DuplicateMatch,
    OtpAlgorithm,
};

use crate::app::{icon_image, unix_now, ImportCandidate, WinAuthApp};
use crate::components;
use crate::screens::Page;
use crate::text_field::{TextField, TextFieldConfig};
use crate::theme::Theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddTab {
    Manual,
    QrImage,
    PasteUri,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CandidateSource {
    Add,
    Backup,
}

pub struct AddAccountState {
    pub tab: AddTab,
    pub issuer_field: Entity<TextField>,
    pub name_field: Entity<TextField>,
    pub secret_field: Entity<TextField>,
    pub period_field: Entity<TextField>,
    pub counter_field: Entity<TextField>,
    pub icon_label_field: Entity<TextField>,
    pub paste_field: Entity<TextField>,
    pub kind: AccountKind,
    pub digits: u8,
    pub algorithm: OtpAlgorithm,
    pub favorite: bool,
    pub show_secret: bool,
    pub icon_color: Option<String>,
    pub error: Option<String>,
    pub candidates: Vec<ImportCandidate>,
    pub import_errors: Vec<String>,
    pub import_status: Option<String>,
}

impl AddAccountState {
    fn new(cx: &mut Context<WinAuthApp>, tab: AddTab) -> Self {
        let mut make = |config: TextFieldConfig| cx.new(|cx| TextField::new(cx, config));
        Self {
            tab,
            issuer_field: make(TextFieldConfig::text("e.g. GitHub")),
            name_field: make(TextFieldConfig::text("e.g. alice@example.com")),
            secret_field: make(TextFieldConfig {
                placeholder: "JBSWY3DPEHPK3PXP".into(),
                initial: String::new(),
                masked: true,
                mono: true,
                plain: false,
            }),
            period_field: make(TextFieldConfig {
                placeholder: "30".into(),
                initial: "30".into(),
                masked: false,
                mono: true,
                plain: false,
            }),
            counter_field: make(TextFieldConfig {
                placeholder: "0".into(),
                initial: "0".into(),
                masked: false,
                mono: true,
                plain: false,
            }),
            icon_label_field: make(TextFieldConfig::text("Optional, up to 2 characters")),
            paste_field: make(TextFieldConfig::text("otpauth://totp/…")),
            kind: AccountKind::Totp,
            digits: 6,
            algorithm: OtpAlgorithm::Sha1,
            favorite: false,
            show_secret: false,
            icon_color: None,
            error: None,
            candidates: Vec::new(),
            import_errors: Vec::new(),
            import_status: None,
        }
    }

    fn selected_count(&self) -> usize {
        self.candidates.iter().filter(|c| c.selected).count()
    }
}

pub struct AccountDetailsState {
    pub account_id: Uuid,
    pub issuer_field: Entity<TextField>,
    pub name_field: Entity<TextField>,
    pub secret_field: Entity<TextField>,
    pub period_field: Entity<TextField>,
    pub counter_field: Entity<TextField>,
    pub icon_label_field: Entity<TextField>,
    pub kind: AccountKind,
    pub digits: u8,
    pub algorithm: OtpAlgorithm,
    pub favorite: bool,
    pub show_secret: bool,
    pub icon_color: Option<String>,
    pub error: Option<String>,
    pub confirming_delete: bool,
    pub qr_image: Option<Arc<Image>>,
}

pub enum Dialog {
    Add(AddAccountState),
    Details(AccountDetailsState),
}

const ICON_COLORS: [Option<&str>; 9] = [
    None,
    Some("#2F7CF6"),
    Some("#6366F1"),
    Some("#0E9594"),
    Some("#8B5CF6"),
    Some("#B45309"),
    Some("#DB2777"),
    Some("#059669"),
    Some("#2563EB"),
];

/// One row in an import preview list (shared by the add dialog and the
/// Backup & Restore page).
pub fn candidate_row(
    theme: Theme,
    candidate: &ImportCandidate,
    idx: usize,
    source: CandidateSource,
    cx: &mut Context<WinAuthApp>,
) -> impl IntoElement {
    let draft = &candidate.draft;
    let (badge_bg, badge_fg) = if candidate.duplicate_is_identity {
        (theme.danger_soft, theme.danger)
    } else {
        (theme.accent_soft, theme.accent)
    };
    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_3()
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(theme.border)
        .bg(theme.surface)
        .child(components::checkbox(theme, candidate.selected, {
            cx.listener(move |this, _event, _window, cx| {
                this.toggle_candidate(source, idx, cx);
            })
        }))
        .child(components::avatar(
            theme,
            &draft.issuer,
            &draft.account_name,
            draft.icon_label.as_deref(),
            draft.icon_color.as_deref(),
            px(34.0),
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
                        .text_size(px(13.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .truncate()
                        .whitespace_nowrap()
                        .child(if draft.issuer.is_empty() {
                            draft.account_name.clone()
                        } else {
                            format!("{} · {}", draft.issuer, draft.account_name)
                        }),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_muted)
                        .child(format!(
                            "{} · {} digits · {}",
                            draft.kind.as_str().to_uppercase(),
                            draft.digits,
                            draft.algorithm
                        )),
                ),
        );
    if let Some(label) = &candidate.duplicate_label {
        row = row.child(
            div()
                .rounded_full()
                .bg(badge_bg)
                .px_2()
                .py_0p5()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(badge_fg)
                .child(label.clone()),
        );
    }
    row
}

fn segmented_button<H>(theme: Theme, label: &str, active: bool, on_click: H) -> impl IntoElement
where
    H: Fn(&gpui::MouseUpEvent, &mut Window, &mut gpui::App) + 'static,
{
    div()
        .flex_1()
        .h(px(32.0))
        .rounded_md()
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(13.0))
        .bg(if active {
            theme.surface_active
        } else {
            theme.surface
        })
        .text_color(if active {
            theme.text_primary
        } else {
            theme.text_secondary
        })
        .hover(move |style| style.bg(theme.surface_hover))
        .on_mouse_up(MouseButton::Left, on_click)
        .child(label.to_string())
}

fn segmented_shell(theme: Theme) -> gpui::Div {
    div()
        .flex()
        .flex_row()
        .gap(px(2.0))
        .p_1()
        .rounded_lg()
        .bg(theme.input_bg)
        .border_1()
        .border_color(theme.border)
}

fn labeled_segmented(theme: Theme, label: &str, control: gpui::AnyElement) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text_secondary)
                .child(label.to_string()),
        )
        .child(control)
}

impl WinAuthApp {
    pub(crate) fn toggle_candidate(
        &mut self,
        source: CandidateSource,
        idx: usize,
        cx: &mut Context<Self>,
    ) {
        match source {
            CandidateSource::Add => {
                if let Some(Dialog::Add(state)) = &mut self.dialog {
                    if let Some(candidate) = state.candidates.get_mut(idx) {
                        candidate.selected = !candidate.selected;
                    }
                }
            }
            CandidateSource::Backup => {
                if let Some(candidate) = self.backup.import_candidates.get_mut(idx) {
                    candidate.selected = !candidate.selected;
                }
            }
        }
        cx.notify();
    }

    pub fn open_add_dialog(&mut self, tab: AddTab, window: &mut Window, cx: &mut Context<Self>) {
        self.dialog = Some(Dialog::Add(AddAccountState::new(cx, tab)));
        self.account_menu_open = None;
        let handle = match &self.dialog {
            Some(Dialog::Add(state)) => match tab {
                AddTab::Manual => Some(state.issuer_field.read(cx).focus_handle()),
                AddTab::PasteUri => Some(state.paste_field.read(cx).focus_handle()),
                AddTab::QrImage => None,
            },
            _ => None,
        };
        if let Some(handle) = handle {
            window.focus(&handle, cx);
        }
        cx.notify();
    }

    pub fn open_account_details(
        &mut self,
        id: Uuid,
        confirming_delete: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(account) = self.account_by_id(id).cloned() else {
            return;
        };
        let make = |cx: &mut Context<Self>, config: TextFieldConfig| {
            cx.new(|cx| TextField::new(cx, config))
        };
        let secret_b32 = base32::encode(&account.secret);
        let qr_image = winauth_qr::render_qr_png(&build_otpauth_uri(&account), 256)
            .ok()
            .map(icon_image);
        let state = AccountDetailsState {
            account_id: id,
            issuer_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "Issuer".into(),
                    initial: account.issuer.clone(),
                    masked: false,
                    mono: false,
                    plain: false,
                },
            ),
            name_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "Account name".into(),
                    initial: account.account_name.clone(),
                    masked: false,
                    mono: false,
                    plain: false,
                },
            ),
            secret_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "Secret".into(),
                    initial: secret_b32,
                    masked: true,
                    mono: true,
                    plain: false,
                },
            ),
            period_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "30".into(),
                    initial: account.period_secs.to_string(),
                    masked: false,
                    mono: true,
                    plain: false,
                },
            ),
            counter_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "0".into(),
                    initial: account.counter.to_string(),
                    masked: false,
                    mono: true,
                    plain: false,
                },
            ),
            icon_label_field: make(
                cx,
                TextFieldConfig {
                    placeholder: "Optional, up to 2 characters".into(),
                    initial: account.icon_label.clone().unwrap_or_default(),
                    masked: false,
                    mono: false,
                    plain: false,
                },
            ),
            kind: account.kind,
            digits: account.digits,
            algorithm: account.algorithm,
            favorite: account.favorite,
            show_secret: false,
            icon_color: account.icon_color.clone(),
            error: None,
            confirming_delete,
            qr_image,
        };
        self.dialog = Some(Dialog::Details(state));
        self.account_menu_open = None;
        if let Some(Dialog::Details(state)) = &self.dialog {
            let handle = state.issuer_field.read(cx).focus_handle();
            window.focus(&handle, cx);
        }
        cx.notify();
    }

    fn close_dialog(&mut self, cx: &mut Context<Self>) {
        self.dialog = None;
        cx.notify();
    }

    // ---- overlay ---------------------------------------------------------------------

    pub fn render_dialog_overlay(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let panel: AnyElement = match &self.dialog {
            Some(Dialog::Add(state)) => self.render_add_dialog(state, cx).into_any_element(),
            Some(Dialog::Details(state)) => {
                self.render_details_dialog(state, cx).into_any_element()
            }
            None => div().into_any_element(),
        };
        div()
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(gpui::black().opacity(0.55))
            .flex()
            .items_center()
            .justify_center()
            .px_6()
            .py_6()
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _event, _window, cx| {
                    this.close_dialog(cx);
                }),
            )
            .child(
                div()
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_up(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(panel)
                    .with_animation(
                        "dialog-open",
                        Animation::new(self.anim_ms(180)).with_easing(ease_out_quint()),
                        |this, delta| this.opacity(delta),
                    ),
            )
            .into_any_element()
    }

    fn dialog_shell(
        &self,
        theme: Theme,
        title: &str,
        width: f32,
        cx: &mut Context<Self>,
        body: gpui::AnyElement,
        footer: gpui::AnyElement,
    ) -> impl IntoElement {
        div()
            .w(px(width))
            .max_w_full()
            .max_h(px(680.0))
            .flex()
            .flex_col()
            .rounded_xl()
            .bg(theme.elevated)
            .border_1()
            .border_color(theme.border_strong)
            .shadow_2xl()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_5()
                    .py_4()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(16.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child(title.to_string()),
                    )
                    .child(components::icon_button(
                        theme,
                        "x",
                        theme.text_secondary,
                        cx.listener(|this, _event, _window, cx| {
                            this.close_dialog(cx);
                        }),
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_5()
                    .id("dialog-scroll")
                    .overflow_y_scroll()
                    .child(body),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .px_5()
                    .py_4()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(footer),
            )
    }

    // ---- add dialog ---------------------------------------------------------------------

    fn render_add_dialog(
        &self,
        state: &AddAccountState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;

        let tabs: [(AddTab, &str, &str); 3] = [
            (AddTab::Manual, "pen", "Manual"),
            (AddTab::QrImage, "image", "QR image"),
            (AddTab::PasteUri, "clipboard", "Paste URI"),
        ];
        let mut tab_row = segmented_shell(theme);
        for (tab, icon_name, label) in tabs {
            let active = state.tab == tab;
            tab_row = tab_row.child(
                div()
                    .flex_1()
                    .h(px(34.0))
                    .rounded_md()
                    .cursor_pointer()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .text_size(px(13.0))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .bg(if active {
                        theme.surface_active
                    } else {
                        theme.input_bg
                    })
                    .text_color(if active {
                        theme.text_primary
                    } else {
                        theme.text_secondary
                    })
                    .hover(move |style| style.bg(theme.surface_hover))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            if let Some(Dialog::Add(s)) = &mut this.dialog {
                                s.tab = tab;
                                s.error = None;
                            }
                            cx.notify();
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
                    ))
                    .child(label),
            );
        }

        let body: AnyElement = match state.tab {
            AddTab::Manual => self.render_add_manual_body(state, cx).into_any_element(),
            AddTab::QrImage => self.render_add_qr_body(state, cx).into_any_element(),
            AddTab::PasteUri => self.render_add_paste_body(state, cx).into_any_element(),
        };

        let (primary_label, primary_icon, disabled) = match state.tab {
            AddTab::Manual => ("Add account", "check", false),
            AddTab::QrImage | AddTab::PasteUri => (
                "Import selected accounts",
                "download",
                state.selected_count() == 0,
            ),
        };
        let footer = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(components::ghost_button(
                theme,
                "Cancel",
                None,
                cx.listener(|this, _event, _window, cx| {
                    this.close_dialog(cx);
                }),
            ))
            .child(components::primary_button(
                theme,
                primary_label,
                Some(primary_icon),
                disabled,
                cx.listener(|this, _event, _window, cx| {
                    this.submit_add_dialog(cx);
                }),
            ));

        // Compose: shell header is replaced by the tabbed variant; we build
        // the panel manually here to include the tab row under the header.
        let mut panel_body = div().flex().flex_col().gap_4().child(tab_row).child(body);
        if let Some(error) = &state.error {
            panel_body = panel_body.child(components::error_banner(theme, error));
        }
        self.dialog_shell(
            theme,
            "Add account",
            560.0,
            cx,
            panel_body.into_any_element(),
            footer.into_any_element(),
        )
    }

    fn icon_color_row_add(
        &self,
        state: &AddAccountState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let mut row = div().flex().flex_row().items_center().gap_2();
        for color in ICON_COLORS {
            let selected = state.icon_color.as_deref() == color;
            let color_owned: Option<String> = color.map(|c| c.to_string());
            let dot: gpui::AnyElement = match color {
                Some(hex) => div()
                    .size(px(22.0))
                    .rounded_full()
                    .bg(gpui::rgb(
                        u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0x2f7cf6),
                    ))
                    .into_any_element(),
                None => div()
                    .size(px(22.0))
                    .rounded_full()
                    .bg(theme.surface_active)
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(components::icon("check", px(11.0), theme.text_muted))
                    .into_any_element(),
            };
            row = row.child(
                div()
                    .size(px(28.0))
                    .rounded_full()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_1()
                    .border_color(if selected {
                        theme.accent
                    } else {
                        theme.elevated
                    })
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            if let Some(Dialog::Add(s)) = &mut this.dialog {
                                s.icon_color = color_owned.clone();
                            }
                            cx.notify();
                        }),
                    )
                    .child(dot),
            );
        }
        labeled_segmented(theme, "Tile colour", row.into_any_element())
    }

    fn render_add_manual_body(
        &self,
        state: &AddAccountState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let kind_row = segmented_shell(theme)
            .child(segmented_button(
                theme,
                "Time-based (TOTP)",
                state.kind == AccountKind::Totp,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.toggle_add_kind(AccountKind::Totp, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "Counter-based (HOTP)",
                state.kind == AccountKind::Hotp,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.toggle_add_kind(AccountKind::Hotp, cx);
                    })
                },
            ));

        let algo_row = segmented_shell(theme)
            .child(segmented_button(
                theme,
                "SHA1",
                state.algorithm == OtpAlgorithm::Sha1,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_add_algorithm(OtpAlgorithm::Sha1, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "SHA256",
                state.algorithm == OtpAlgorithm::Sha256,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_add_algorithm(OtpAlgorithm::Sha256, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "SHA512",
                state.algorithm == OtpAlgorithm::Sha512,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_add_algorithm(OtpAlgorithm::Sha512, cx);
                    })
                },
            ));

        let digits_row = segmented_shell(theme)
            .child(segmented_button(theme, "6 digits", state.digits == 6, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_add_digits(6, cx);
                })
            }))
            .child(segmented_button(theme, "7 digits", state.digits == 7, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_add_digits(7, cx);
                })
            }))
            .child(segmented_button(theme, "8 digits", state.digits == 8, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_add_digits(8, cx);
                })
            }));

        let number_row = match state.kind {
            AccountKind::Totp => div()
                .flex()
                .flex_row()
                .gap_4()
                .child(div().w(px(200.0)).child(components::labeled_field(
                    theme,
                    "Period (seconds)",
                    state.period_field.clone(),
                )))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child("How often the code refreshes. 30 seconds is the standard."),
                ),
            AccountKind::Hotp => div()
                .flex()
                .flex_row()
                .gap_4()
                .child(div().w(px(200.0)).child(components::labeled_field(
                    theme,
                    "Starting counter",
                    state.counter_field.clone(),
                )))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child("The counter increments every time you generate the next code."),
                ),
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(components::labeled_field(theme, "Issuer", state.issuer_field.clone()))
            .child(components::labeled_field(theme, "Account name", state.name_field.clone()))
            .child(components::field_with_trailing(
                theme,
                "Secret key",
                state.secret_field.clone(),
                if state.show_secret { "eye-off" } else { "eye" },
                cx.listener(|this, _event, _window, cx| {
                    this.toggle_add_secret_visibility(cx);
                }),
            ))
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("Base32 secret from the service's setup screen. Spaces and lower case are fine."),
            )
            .child(labeled_segmented(theme, "Type", kind_row.into_any_element()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .child(labeled_segmented(theme, "Algorithm", algo_row.into_any_element())),
                    )
                    .child(
                        div()
                            .flex_1()
                            .child(labeled_segmented(theme, "Code length", digits_row.into_any_element())),
                    ),
            )
            .child(number_row)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .child(components::labeled_field(theme, "Icon label", state.icon_label_field.clone())),
                    )
                    .child(div().flex_1().child(self.icon_color_row_add(state, cx))),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Favorite"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child("Pin this account to the Favorites page."),
                            ),
                    )
                    .child(components::toggle_switch(theme, state.favorite, {
                        cx.listener(|this, _event, _window, cx| {
                            if let Some(Dialog::Add(s)) = &mut this.dialog {
                                s.favorite = !s.favorite;
                            }
                            cx.notify();
                        })
                    })),
            )
    }

    fn candidate_list(
        &self,
        theme: Theme,
        candidates: &[ImportCandidate],
        source: CandidateSource,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut list = div().flex().flex_col().gap_2();
        for (idx, candidate) in candidates.iter().enumerate() {
            list = list.child(candidate_row(theme, candidate, idx, source, cx));
        }
        list
    }

    fn render_add_qr_body(
        &self,
        state: &AddAccountState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let mut body = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_size(px(13.0))
                    .line_height(px(19.0))
                    .text_color(theme.text_secondary)
                    .child("Choose a QR code image (PNG, JPEG, GIF or BMP) exported from your other authenticator app. WinAuth decodes it locally and shows a preview — nothing is imported until you confirm."),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .child(components::secondary_button(
                        theme,
                        "Choose QR image…",
                        Some("image"),
                        false,
                        cx.listener(|this, _event, _window, cx| {
                            this.pick_qr_image_add(cx);
                        }),
                    )),
            );
        if let Some(status) = &state.import_status {
            body = body.child(components::info_banner(theme, status));
        }
        for error in &state.import_errors {
            body = body.child(components::error_banner(theme, error));
        }
        if !state.candidates.is_empty() {
            body =
                body.child(self.candidate_list(theme, &state.candidates, CandidateSource::Add, cx));
        }
        body
    }

    fn render_add_paste_body(
        &self,
        state: &AddAccountState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let mut body = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_size(px(13.0))
                    .line_height(px(19.0))
                    .text_color(theme.text_secondary)
                    .child("Paste an otpauth:// provisioning link or a Google Authenticator migration code, then review the preview before importing."),
            )
            .child(components::labeled_field(theme, "Provisioning URI", state.paste_field.clone()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .child(components::secondary_button(
                        theme,
                        "Parse URI",
                        Some("check"),
                        false,
                        cx.listener(|this, _event, _window, cx| {
                            this.parse_paste_uri(cx);
                        }),
                    )),
            );
        for error in &state.import_errors {
            body = body.child(components::error_banner(theme, error));
        }
        if !state.candidates.is_empty() {
            body =
                body.child(self.candidate_list(theme, &state.candidates, CandidateSource::Add, cx));
        }
        body
    }
}

impl WinAuthApp {
    pub(crate) fn set_add_algorithm(&mut self, algorithm: OtpAlgorithm, cx: &mut Context<Self>) {
        if let Some(Dialog::Add(state)) = &mut self.dialog {
            state.algorithm = algorithm;
        }
        cx.notify();
    }

    pub(crate) fn set_add_digits(&mut self, digits: u8, cx: &mut Context<Self>) {
        if let Some(Dialog::Add(state)) = &mut self.dialog {
            state.digits = digits;
        }
        cx.notify();
    }

    pub(crate) fn toggle_add_secret_visibility(&mut self, cx: &mut Context<Self>) {
        let (cloned, show) = match &self.dialog {
            Some(Dialog::Add(state)) => (state.secret_field.clone(), !state.show_secret),
            _ => return,
        };
        if let Some(Dialog::Add(s)) = &mut self.dialog {
            s.show_secret = show;
        }
        let replacement = self.swapped_field(cx, &cloned, !show);
        if let Some(Dialog::Add(s)) = &mut self.dialog {
            s.secret_field = replacement;
        }
        cx.notify();
    }

    fn pick_qr_image_add(&mut self, cx: &mut Context<Self>) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Select a QR code image")
            .add_filter("Images", &["png", "jpg", "jpeg", "gif", "bmp"])
            .pick_file()
        else {
            return;
        };
        if let Some(Dialog::Add(state)) = &mut self.dialog {
            state.import_status = Some("Decoding QR image…".into());
            state.import_errors = Vec::new();
            state.candidates = Vec::new();
        }
        self.busy = true;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let payloads = winauth_qr::decode_qr_image_file(&path);
                    match payloads {
                        Ok(payloads) => Ok(winauth_qr::payloads_to_drafts(&payloads)),
                        Err(e) => Err(e.to_string()),
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                let prepared: Option<(Vec<ImportCandidate>, Vec<String>)> = match &result {
                    Ok((drafts, errors)) => {
                        let candidates = app.make_candidates(drafts.clone());
                        Some((candidates, errors.clone()))
                    }
                    Err(_) => None,
                };
                if let Some(Dialog::Add(state)) = &mut app.dialog {
                    match (prepared, &result) {
                        (Some((candidates, errors)), _) => {
                            state.candidates = candidates;
                            state.import_errors = errors;
                            state.import_status = Some(format!(
                                "Found {} account(s). Review and import.",
                                state.candidates.len()
                            ));
                        }
                        (None, Err(message)) => {
                            state.candidates = Vec::new();
                            state.import_errors = vec![message.clone()];
                            state.import_status = None;
                        }
                        (None, Ok(_)) => {}
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn parse_paste_uri(&mut self, cx: &mut Context<Self>) {
        let text = match &self.dialog {
            Some(Dialog::Add(state)) => state.paste_field.read(cx).text(),
            _ => return,
        };
        let (drafts, errors) = winauth_qr::payloads_to_drafts(&[text]);
        let candidates = self.make_candidates(drafts);
        if let Some(Dialog::Add(state)) = &mut self.dialog {
            state.import_errors = errors;
            state.import_status = if candidates.is_empty() {
                None
            } else {
                Some(format!(
                    "Found {} account(s). Review and import.",
                    candidates.len()
                ))
            };
            state.candidates = candidates;
        }
        cx.notify();
    }

    fn parse_positive(value: &str, fallback: u64, label: &str) -> Result<u64, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Ok(fallback);
        }
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("{label} must be a whole number."))
    }

    fn submit_add_dialog(&mut self, cx: &mut Context<Self>) {
        // QR / paste import path.
        let tab = match &self.dialog {
            Some(Dialog::Add(state)) => state.tab,
            _ => return,
        };
        if tab != AddTab::Manual {
            let drafts: Vec<AccountDraft> = match &self.dialog {
                Some(Dialog::Add(state)) => state
                    .candidates
                    .iter()
                    .filter(|c| c.selected)
                    .map(|c| c.draft.clone())
                    .collect(),
                _ => Vec::new(),
            };
            if drafts.is_empty() {
                return;
            }
            let (imported, skipped) = self.insert_drafts(drafts, true);
            let _ = imported;
            let _ = skipped;
            self.dialog = None;
            self.page = Page::Accounts;
            cx.notify();
            return;
        }

        // Manual path.
        let raw = match &self.dialog {
            Some(Dialog::Add(state)) => (
                state.issuer_field.read(cx).text(),
                state.name_field.read(cx).text(),
                state.secret_field.read(cx).text(),
                state.period_field.read(cx).text(),
                state.counter_field.read(cx).text(),
                state.icon_label_field.read(cx).text(),
                state.kind,
                state.digits,
                state.algorithm,
                state.favorite,
                state.icon_color.clone(),
            ),
            _ => return,
        };
        let (
            issuer,
            name,
            secret_text,
            period_text,
            counter_text,
            icon_label,
            kind,
            digits,
            algorithm,
            favorite,
            icon_color,
        ) = raw;

        let outcome: Result<AccountDraft, String> = (|| {
            let secret =
                base32::decode(&secret_text).map_err(|e| format!("Invalid secret: {e}"))?;
            let period = Self::parse_positive(&period_text, 30, "Period")?;
            let counter = Self::parse_positive(&counter_text, 0, "Counter")?;
            let label = icon_label.trim();
            let draft = AccountDraft {
                issuer: issuer.trim().to_string(),
                account_name: name.trim().to_string(),
                secret,
                kind,
                digits,
                algorithm,
                period_secs: period,
                counter,
                favorite,
                icon_label: if label.is_empty() {
                    None
                } else {
                    Some(label.chars().take(2).collect())
                },
                icon_color,
            };
            draft.validate().map_err(|e| e.to_string())?;
            Ok(draft)
        })();

        match outcome {
            Ok(draft) => {
                let duplicate = find_duplicate(&draft, &self.accounts);
                if let Some((existing, kind)) = duplicate {
                    let message = match kind {
                        DuplicateMatch::SameAccount => format!(
                            "An account for {} {} already exists.",
                            existing.issuer, existing.account_name
                        ),
                        DuplicateMatch::SameSecret => format!(
                            "This secret is already stored on {} {}.",
                            existing.issuer, existing.account_name
                        ),
                    };
                    if let Some(Dialog::Add(state)) = &mut self.dialog {
                        state.error = Some(message);
                    }
                    cx.notify();
                    return;
                }
                let (imported, _) = self.insert_drafts(vec![draft], false);
                if imported == 1 {
                    self.dialog = None;
                    self.page = Page::Accounts;
                } else if let Some(Dialog::Add(state)) = &mut self.dialog {
                    state.error =
                        Some("This account could not be added. It may already exist.".into());
                }
                cx.notify();
            }
            Err(message) => {
                if let Some(Dialog::Add(state)) = &mut self.dialog {
                    state.error = Some(message);
                }
                cx.notify();
            }
        }
    }

    // ---- details dialog -----------------------------------------------------------------

    fn set_details_kind(&mut self, kind: AccountKind, cx: &mut Context<Self>) {
        if let Some(Dialog::Details(state)) = &mut self.dialog {
            state.kind = kind;
        }
        cx.notify();
    }

    fn set_details_algorithm(&mut self, algorithm: OtpAlgorithm, cx: &mut Context<Self>) {
        if let Some(Dialog::Details(state)) = &mut self.dialog {
            state.algorithm = algorithm;
        }
        cx.notify();
    }

    fn set_details_digits(&mut self, digits: u8, cx: &mut Context<Self>) {
        if let Some(Dialog::Details(state)) = &mut self.dialog {
            state.digits = digits;
        }
        cx.notify();
    }

    fn toggle_details_secret_visibility(&mut self, cx: &mut Context<Self>) {
        let cloned = match &self.dialog {
            Some(Dialog::Details(state)) => state.secret_field.clone(),
            _ => return,
        };
        let show = match &self.dialog {
            Some(Dialog::Details(state)) => !state.show_secret,
            _ => false,
        };
        let replacement = self.swapped_field(cx, &cloned, !show);
        if let Some(Dialog::Details(state)) = &mut self.dialog {
            state.show_secret = show;
            state.secret_field = replacement;
        }
        cx.notify();
    }

    fn save_details(&mut self, cx: &mut Context<Self>) {
        let raw = match &self.dialog {
            Some(Dialog::Details(state)) => (
                state.account_id,
                state.issuer_field.read(cx).text(),
                state.name_field.read(cx).text(),
                state.secret_field.read(cx).text(),
                state.period_field.read(cx).text(),
                state.counter_field.read(cx).text(),
                state.icon_label_field.read(cx).text(),
                state.kind,
                state.digits,
                state.algorithm,
                state.favorite,
                state.icon_color.clone(),
            ),
            _ => return,
        };
        let (
            id,
            issuer,
            name,
            secret_text,
            period_text,
            counter_text,
            icon_label,
            kind,
            digits,
            algorithm,
            favorite,
            icon_color,
        ) = raw;

        let outcome: Result<winauth_core::Account, String> = (|| {
            let secret =
                base32::decode(&secret_text).map_err(|e| format!("Invalid secret: {e}"))?;
            let period = Self::parse_positive(&period_text, 30, "Period")?;
            let counter = Self::parse_positive(&counter_text, 0, "Counter")?;
            let label = icon_label.trim();
            let draft = AccountDraft {
                issuer: issuer.trim().to_string(),
                account_name: name.trim().to_string(),
                secret,
                kind,
                digits,
                algorithm,
                period_secs: period,
                counter,
                favorite,
                icon_label: if label.is_empty() {
                    None
                } else {
                    Some(label.chars().take(2).collect())
                },
                icon_color,
            };
            draft.validate().map_err(|e| e.to_string())?;
            // Duplicate check excluding this account.
            let others: Vec<winauth_core::Account> = self
                .accounts
                .iter()
                .filter(|a| a.id != id)
                .cloned()
                .collect();
            if let Some((existing, _)) = find_duplicate(&draft, &others) {
                return Err(format!(
                    "Another account ({}) already uses this name or secret.",
                    if existing.issuer.is_empty() {
                        existing.account_name.clone()
                    } else {
                        format!("{} {}", existing.issuer, existing.account_name)
                    }
                ));
            }
            let mut updated = self
                .account_by_id(id)
                .cloned()
                .ok_or_else(|| "Account no longer exists.".to_string())?;
            updated.issuer = draft.issuer;
            updated.account_name = draft.account_name;
            updated.secret = draft.secret;
            updated.kind = draft.kind;
            updated.digits = draft.digits;
            updated.algorithm = draft.algorithm;
            updated.period_secs = draft.period_secs;
            updated.counter = draft.counter;
            updated.favorite = draft.favorite;
            updated.icon_label = draft.icon_label;
            updated.icon_color = draft.icon_color;
            updated.updated_at = unix_now();
            Ok(updated)
        })();

        match outcome {
            Ok(updated) => match self.persist_account(&updated) {
                Ok(()) => {
                    if let Some(index) = self.accounts.iter().position(|a| a.id == id) {
                        self.accounts[index] = updated;
                    }
                    self.dialog = None;
                    cx.notify();
                }
                Err(e) => {
                    if let Some(Dialog::Details(state)) = &mut self.dialog {
                        state.error = Some(format!("Could not save: {e}"));
                    }
                    cx.notify();
                }
            },
            Err(message) => {
                if let Some(Dialog::Details(state)) = &mut self.dialog {
                    state.error = Some(message);
                }
                cx.notify();
            }
        }
    }

    fn render_details_dialog(
        &self,
        state: &AccountDetailsState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme;
        let id = state.account_id;

        let kind_row = segmented_shell(theme)
            .child(segmented_button(
                theme,
                "Time-based (TOTP)",
                state.kind == AccountKind::Totp,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_details_kind(AccountKind::Totp, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "Counter-based (HOTP)",
                state.kind == AccountKind::Hotp,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_details_kind(AccountKind::Hotp, cx);
                    })
                },
            ));
        let algo_row = segmented_shell(theme)
            .child(segmented_button(
                theme,
                "SHA1",
                state.algorithm == OtpAlgorithm::Sha1,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_details_algorithm(OtpAlgorithm::Sha1, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "SHA256",
                state.algorithm == OtpAlgorithm::Sha256,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_details_algorithm(OtpAlgorithm::Sha256, cx);
                    })
                },
            ))
            .child(segmented_button(
                theme,
                "SHA512",
                state.algorithm == OtpAlgorithm::Sha512,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.set_details_algorithm(OtpAlgorithm::Sha512, cx);
                    })
                },
            ));
        let digits_row = segmented_shell(theme)
            .child(segmented_button(theme, "6 digits", state.digits == 6, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_details_digits(6, cx);
                })
            }))
            .child(segmented_button(theme, "7 digits", state.digits == 7, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_details_digits(7, cx);
                })
            }))
            .child(segmented_button(theme, "8 digits", state.digits == 8, {
                cx.listener(|this, _event, _window, cx| {
                    this.set_details_digits(8, cx);
                })
            }));

        let number_field = match state.kind {
            AccountKind::Totp => {
                components::labeled_field(theme, "Period (seconds)", state.period_field.clone())
            }
            AccountKind::Hotp => {
                components::labeled_field(theme, "Counter", state.counter_field.clone())
            }
        };

        // Tile colour row for details.
        let mut color_row = div().flex().flex_row().items_center().gap_2();
        for color in ICON_COLORS {
            let selected = state.icon_color.as_deref() == color;
            let color_owned: Option<String> = color.map(|c| c.to_string());
            let dot: AnyElement = match color {
                Some(hex) => div()
                    .size(px(22.0))
                    .rounded_full()
                    .bg(gpui::rgb(
                        u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0x2f7cf6),
                    ))
                    .into_any_element(),
                None => div()
                    .size(px(22.0))
                    .rounded_full()
                    .bg(theme.surface_active)
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(components::icon("check", px(11.0), theme.text_muted))
                    .into_any_element(),
            };
            color_row = color_row.child(
                div()
                    .size(px(28.0))
                    .rounded_full()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_1()
                    .border_color(if selected {
                        theme.accent
                    } else {
                        theme.elevated
                    })
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(move |this, _event, _window, cx| {
                            if let Some(Dialog::Details(s)) = &mut this.dialog {
                                s.icon_color = color_owned.clone();
                            }
                            cx.notify();
                        }),
                    )
                    .child(dot),
            );
        }

        let mut body = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(components::labeled_field(
                theme,
                "Issuer",
                state.issuer_field.clone(),
            ))
            .child(components::labeled_field(
                theme,
                "Account name",
                state.name_field.clone(),
            ))
            .child(components::field_with_trailing(
                theme,
                "Secret key (Base32)",
                state.secret_field.clone(),
                if state.show_secret { "eye-off" } else { "eye" },
                cx.listener(|this, _event, _window, cx| {
                    this.toggle_details_secret_visibility(cx);
                }),
            ))
            .child(labeled_segmented(
                theme,
                "Type",
                kind_row.into_any_element(),
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .child(div().flex_1().child(labeled_segmented(
                        theme,
                        "Algorithm",
                        algo_row.into_any_element(),
                    )))
                    .child(div().flex_1().child(labeled_segmented(
                        theme,
                        "Code length",
                        digits_row.into_any_element(),
                    ))),
            )
            .child(div().w(px(220.0)).child(number_field))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .child(div().flex_1().child(components::labeled_field(
                        theme,
                        "Icon label",
                        state.icon_label_field.clone(),
                    )))
                    .child(div().flex_1().child(labeled_segmented(
                        theme,
                        "Tile colour",
                        color_row.into_any_element(),
                    ))),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Favorite"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child("Pin this account to the Favorites page."),
                            ),
                    )
                    .child(components::toggle_switch(theme, state.favorite, {
                        cx.listener(|this, _event, _window, cx| {
                            if let Some(Dialog::Details(s)) = &mut this.dialog {
                                s.favorite = !s.favorite;
                            }
                            cx.notify();
                        })
                    })),
            );

        if let Some(error) = &state.error {
            body = body.child(components::error_banner(theme, error));
        }

        // Setup QR code.
        let qr_block: AnyElement = match &state.qr_image {
            Some(image) => div()
                .flex()
                .flex_col()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .bg(gpui::white())
                        .rounded_lg()
                        .p_3()
                        .child(img(ImageSource::Image(image.clone())).size(px(168.0))),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.text_secondary)
                        .child("Setup QR code — scan with another authenticator app"),
                )
                .child(components::ghost_button(
                    theme,
                    "Copy setup link",
                    Some("copy"),
                    {
                        cx.listener(move |this, _event, _window, cx| {
                            this.copy_otpauth_uri(id, cx);
                        })
                    },
                ))
                .into_any_element(),
            None => div()
                .text_size(px(12.5))
                .text_color(theme.text_muted)
                .child("QR preview unavailable for this account.")
                .into_any_element(),
        };
        body = body.child(qr_block);

        // Danger zone.
        let delete_block: AnyElement = if state.confirming_delete {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .rounded_lg()
                .bg(theme.danger_soft)
                .p_4()
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.danger)
                        .child("Delete this account permanently?"),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(theme.text_secondary)
                        .child("This removes the account and its secret from the vault. This cannot be undone (an encrypted backup made beforehand can restore it)."),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(components::ghost_button(theme, "Keep account", None, {
                            cx.listener(|this, _event, _window, cx| {
                                if let Some(Dialog::Details(s)) = &mut this.dialog {
                                    s.confirming_delete = false;
                                }
                                cx.notify();
                            })
                        }))
                        .child(components::danger_button(theme, "Delete account", Some("trash"), {
                            cx.listener(move |this, _event, _window, cx| {
                                this.delete_account(id, cx);
                                this.dialog = None;
                                cx.notify();
                            })
                        })),
                )
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.danger)
                                .child("Delete account"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(theme.text_secondary)
                                .child("Remove this account from the vault."),
                        ),
                )
                .child(components::secondary_button(
                    theme,
                    "Delete…",
                    Some("trash"),
                    false,
                    {
                        cx.listener(|this, _event, _window, cx| {
                            if let Some(Dialog::Details(s)) = &mut this.dialog {
                                s.confirming_delete = true;
                            }
                            cx.notify();
                        })
                    },
                ))
                .into_any_element()
        };
        body = body.child(delete_block);

        let footer = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(components::ghost_button(theme, "Cancel", None, {
                cx.listener(|this, _event, _window, cx| {
                    this.close_dialog(cx);
                })
            }))
            .child(components::primary_button(
                theme,
                "Save changes",
                Some("check"),
                false,
                {
                    cx.listener(|this, _event, _window, cx| {
                        this.save_details(cx);
                    })
                },
            ));

        self.dialog_shell(
            theme,
            "Account details",
            560.0,
            cx,
            body.into_any_element(),
            footer.into_any_element(),
        )
    }
}
