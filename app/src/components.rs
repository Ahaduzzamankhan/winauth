//! Reusable GPUI building blocks: buttons, icon badges, avatar tiles,
//! toggles, checkboxes, cards and dropdown menus. All take the current
//! [`Theme`] explicitly so light/dark switching is consistent everywhere.

use std::sync::Arc;

use gpui::{
    div, ease_out_quint, img, prelude::*, px, relative, svg, Animation, AnimationExt as _, App,
    Hsla, Image, ImageFormat, ImageSource, Img, MouseButton, MouseUpEvent, Pixels, Svg, Window,
};

use crate::assets::LOGO_PNG;
use crate::text_field::TextField;
use crate::theme::{Theme, FONT_UI};

pub type BoxClickHandler = Box<dyn Fn(&MouseUpEvent, &mut Window, &mut App) + 'static>;

pub fn icon(name: &str, size: Pixels, color: Hsla) -> Svg {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(size)
        .text_color(color)
}

/// Full-colour application logo (PNG rendered from the SVG at build time).
pub fn logo(size: Pixels) -> Img {
    let image = Arc::new(Image::from_bytes(ImageFormat::Png, LOGO_PNG.to_vec()));
    img(ImageSource::Image(image)).size(size)
}

pub fn wordmark(theme: Theme) -> impl IntoElement {
    div()
        .font_family(FONT_UI)
        .text_size(px(16.0))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(theme.text_primary)
        .child("WinAuth")
}

const AVATAR_PALETTE: [u32; 8] = [
    0x2f7cf6, 0x6366f1, 0x0e9594, 0x8b5cf6, 0xb45309, 0xdb2777, 0x059669, 0x2563eb,
];

fn palette_for(seed: &str) -> Hsla {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    gpui::rgb(AVATAR_PALETTE[(hash % AVATAR_PALETTE.len() as u64) as usize]).into()
}

fn parse_color_hex(text: &str) -> Option<Hsla> {
    let hex = text.trim().strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let value = u32::from_str_radix(hex, 16).ok()?;
    Some(gpui::rgb(value).into())
}

pub fn initials_for(issuer: &str, account_name: &str, icon_label: Option<&str>) -> String {
    if let Some(label) = icon_label {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(2).collect::<String>().to_uppercase();
        }
    }
    let source = if issuer.trim().is_empty() {
        account_name
    } else {
        issuer
    };
    let mut initials = String::new();
    for word in source.split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        if let Some(first) = word.chars().next() {
            initials.push_str(&first.to_uppercase().collect::<String>());
        }
        if initials.chars().count() >= 2 {
            break;
        }
    }
    if initials.is_empty() {
        "?".to_string()
    } else {
        initials
    }
}

/// Coloured rounded tile with issuer initials, used on account cards.
pub fn avatar(
    theme: Theme,
    issuer: &str,
    account_name: &str,
    icon_label: Option<&str>,
    icon_color: Option<&str>,
    size: Pixels,
) -> impl IntoElement {
    let _ = theme;
    let background = icon_color.and_then(parse_color_hex).unwrap_or_else(|| {
        palette_for(if issuer.is_empty() {
            account_name
        } else {
            issuer
        })
    });
    let label = initials_for(issuer, account_name, icon_label);
    let font_size = px(f32::from(size) * 0.38);
    div()
        .size(size)
        .flex_none()
        .rounded(px(10.0))
        .bg(background)
        .flex()
        .items_center()
        .justify_center()
        .font_family(FONT_UI)
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_size(font_size)
        .text_color(gpui::Hsla {
            h: 0.0,
            s: 0.0,
            l: 1.0,
            a: 1.0,
        })
        .child(label)
}

fn button_shell<H>(on_click: H) -> gpui::Div
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_2()
        .h(px(36.0))
        .px_4()
        .rounded_lg()
        .cursor_pointer()
        .font_family(FONT_UI)
        .text_size(px(14.0))
        .font_weight(gpui::FontWeight::MEDIUM)
        .on_mouse_up(MouseButton::Left, on_click)
}

pub fn primary_button<H>(
    theme: Theme,
    label: &str,
    icon_name: Option<&str>,
    disabled: bool,
    on_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let mut button = button_shell(on_click)
        .bg(theme.accent)
        .text_color(theme.accent_text)
        .hover(move |style| style.bg(theme.accent_hover));
    if disabled {
        button = button.opacity(0.55);
    }
    if let Some(name) = icon_name {
        button = button.child(icon(name, px(16.0), theme.accent_text));
    }
    button.child(label.to_string())
}

pub fn secondary_button<H>(
    theme: Theme,
    label: &str,
    icon_name: Option<&str>,
    disabled: bool,
    on_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let mut button = button_shell(on_click)
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border)
        .text_color(theme.text_primary)
        .hover(move |style| {
            style
                .bg(theme.surface_hover)
                .border_color(theme.border_strong)
        });
    if disabled {
        button = button.opacity(0.55);
    }
    if let Some(name) = icon_name {
        button = button.child(icon(name, px(16.0), theme.text_secondary));
    }
    button.child(label.to_string())
}

pub fn ghost_button<H>(
    theme: Theme,
    label: &str,
    icon_name: Option<&str>,
    on_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let mut button = button_shell(on_click)
        .text_color(theme.text_secondary)
        .hover(move |style| style.bg(theme.surface_hover).text_color(theme.text_primary));
    if let Some(name) = icon_name {
        button = button.child(icon(name, px(16.0), theme.text_secondary));
    }
    button.child(label.to_string())
}

pub fn danger_button<H>(
    theme: Theme,
    label: &str,
    icon_name: Option<&str>,
    on_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let mut button = button_shell(on_click)
        .bg(theme.danger)
        .text_color(gpui::white())
        .hover(move |style| style.opacity(0.9));
    if let Some(name) = icon_name {
        button = button.child(icon(name, px(16.0), gpui::white()));
    }
    button.child(label.to_string())
}

pub fn icon_button<H>(theme: Theme, icon_name: &str, color: Hsla, on_click: H) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    div()
        .size(px(30.0))
        .flex_none()
        .rounded_lg()
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |style| style.bg(theme.surface_hover))
        .on_mouse_up(MouseButton::Left, on_click)
        .child(icon(icon_name, px(17.0), color))
}

pub fn toggle_switch<H>(theme: Theme, on: bool, on_click: H) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let from_left = if on { 3.0 } else { 23.0 };
    let to_left = if on { 23.0 } else { 3.0 };
    let anim_id: &'static str = if on { "toggle-on" } else { "toggle-off" };
    div()
        .w(px(44.0))
        .h(px(24.0))
        .flex_none()
        .rounded_full()
        .cursor_pointer()
        .bg(if on {
            theme.accent
        } else {
            theme.border_strong
        })
        .relative()
        .on_mouse_up(MouseButton::Left, on_click)
        .child(
            div()
                .absolute()
                .top(px(3.0))
                .left(px(to_left))
                .size(px(18.0))
                .rounded_full()
                .bg(gpui::white())
                .shadow_sm()
                .with_animation(
                    anim_id,
                    Animation::new(std::time::Duration::from_millis(160))
                        .with_easing(ease_out_quint()),
                    move |this, delta| this.left(px(from_left + (to_left - from_left) * delta)),
                ),
        )
}

pub fn checkbox<H>(theme: Theme, checked: bool, on_click: H) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    let mut box_div = div()
        .size(px(18.0))
        .flex_none()
        .rounded(px(5.0))
        .border_1()
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .on_mouse_up(MouseButton::Left, move |event, window, cx| {
            cx.stop_propagation();
            on_click(event, window, cx);
        });
    if checked {
        box_div = box_div
            .bg(theme.accent)
            .border_color(theme.accent)
            .child(icon("check", px(12.0), theme.accent_text));
    } else {
        box_div = box_div
            .bg(theme.input_bg)
            .border_color(theme.border_strong)
            .hover(move |style| style.border_color(theme.accent));
    }
    box_div
}

pub fn labeled_field(
    theme: Theme,
    label: &str,
    field: gpui::Entity<TextField>,
) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .text_size(px(13.0))
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(theme.text_secondary)
                .child(label.to_string()),
        )
        .child(field)
}

pub fn field_with_trailing<H>(
    theme: Theme,
    label: &str,
    field: gpui::Entity<TextField>,
    trailing_icon: &str,
    on_trailing_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    div()
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .text_size(px(13.0))
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(theme.text_secondary)
                .child(label.to_string()),
        )
        .child(
            div().relative().child(field).child(
                div()
                    .absolute()
                    .right(px(4.0))
                    .top(px(3.0))
                    .child(icon_button(
                        theme,
                        trailing_icon,
                        theme.text_muted,
                        on_trailing_click,
                    )),
            ),
        )
}

pub fn error_banner(theme: Theme, message: &str) -> impl IntoElement {
    div()
        .w_full()
        .rounded_lg()
        .bg(theme.danger_soft)
        .px_3()
        .py_2()
        .text_size(px(13.0))
        .text_color(theme.danger)
        .child(message.to_string())
}

pub fn success_banner(theme: Theme, message: &str) -> impl IntoElement {
    div()
        .w_full()
        .rounded_lg()
        .bg(theme.success.opacity(0.12))
        .px_3()
        .py_2()
        .text_size(px(13.0))
        .text_color(theme.success)
        .child(message.to_string())
}

pub fn info_banner(theme: Theme, message: &str) -> impl IntoElement {
    div()
        .w_full()
        .rounded_lg()
        .bg(theme.accent_soft)
        .px_3()
        .py_2()
        .text_size(px(13.0))
        .text_color(theme.text_secondary)
        .child(message.to_string())
}

pub fn section_card(theme: Theme, title: &str, subtitle: Option<&str>) -> gpui::Div {
    let mut header = div().flex().flex_col().gap(px(2.0)).child(
        div()
            .text_size(px(15.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.text_primary)
            .child(title.to_string()),
    );
    if let Some(subtitle) = subtitle {
        header = header.child(
            div()
                .text_size(px(13.0))
                .text_color(theme.text_secondary)
                .child(subtitle.to_string()),
        );
    }
    div()
        .w_full()
        .flex()
        .flex_col()
        .gap_4()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border)
        .rounded_xl()
        .p_5()
        .child(header)
}

pub fn setting_row(
    theme: Theme,
    icon_name: &str,
    title: &str,
    description: &str,
    control: gpui::AnyElement,
) -> impl IntoElement {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_3()
        .child(
            div()
                .size(px(34.0))
                .flex_none()
                .rounded_lg()
                .bg(theme.accent_soft)
                .flex()
                .items_center()
                .justify_center()
                .child(icon(icon_name, px(17.0), theme.accent)),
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
                        .font_weight(gpui::FontWeight::MEDIUM)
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
        .child(control)
}

/// Trigger row for a custom select control.
pub fn select_trigger<H>(
    theme: Theme,
    value_label: &str,
    open: bool,
    on_click: H,
) -> impl IntoElement
where
    H: Fn(&MouseUpEvent, &mut Window, &mut App) + 'static,
{
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .h(px(36.0))
        .px_3()
        .rounded_lg()
        .bg(theme.input_bg)
        .border_1()
        .border_color(if open { theme.accent } else { theme.border })
        .cursor_pointer()
        .text_size(px(14.0))
        .text_color(theme.text_primary)
        .hover(move |style| style.border_color(theme.border_strong))
        .on_mouse_up(MouseButton::Left, on_click)
        .child(div().min_w_0().truncate().child(value_label.to_string()))
        .child(icon("chevron-down", px(16.0), theme.text_muted))
}

/// Absolutely-positioned dropdown panel; the parent must be `relative`.
/// Items are `(label, is_selected, click_handler)`.
pub fn dropdown_panel(
    theme: Theme,
    top: Pixels,
    items: Vec<(String, bool, BoxClickHandler)>,
) -> impl IntoElement {
    let mut panel = div()
        .absolute()
        .top(top)
        .left(px(0.0))
        .right(px(0.0))
        .flex()
        .flex_col()
        .gap(px(2.0))
        .p_1()
        .rounded_lg()
        .bg(theme.elevated)
        .border_1()
        .border_color(theme.border_strong)
        .shadow_lg();
    for (label, selected, handler) in items {
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .h(px(32.0))
            .px_3()
            .rounded_md()
            .cursor_pointer()
            .text_size(px(13.5))
            .on_mouse_up(MouseButton::Left, handler);
        row = if selected {
            row.bg(theme.accent_soft)
                .text_color(theme.accent)
                .font_weight(gpui::FontWeight::MEDIUM)
        } else {
            row.text_color(theme.text_primary)
                .hover(move |style| style.bg(theme.surface_hover))
        };
        panel = panel.child(row.child(label).child(if selected {
            icon("check", px(15.0), theme.accent)
        } else {
            icon("check", px(15.0), theme.elevated)
        }));
    }
    panel
}

pub fn progress_track(theme: Theme, fraction: f32, danger: bool) -> impl IntoElement {
    let fill_color = if danger { theme.danger } else { theme.accent };
    div()
        .w_full()
        .h(px(3.0))
        .rounded_full()
        .bg(theme.border)
        .child(
            div()
                .h_full()
                .w(relative(fraction.clamp(0.0, 1.0)))
                .rounded_full()
                .bg(fill_color),
        )
}
