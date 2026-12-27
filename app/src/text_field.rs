//! Single-line text input entity modelled on GPUI's official input example,
//! extended with password masking, a borderless ("plain") variant for use
//! inside composite controls, word-wise editing and a submit event.
//!
//! The field theme is read from the [`ThemeGlobal`] on every render, so
//! theme switches apply instantly without recreating fields.

use std::ops::Range;

use gpui::{
    div, fill, point, prelude::*, px, relative, size, App, Bounds, ClipboardItem, Context,
    CursorStyle, Element, ElementId, ElementInputHandler, Entity, EntityInputHandler, EventEmitter,
    FocusHandle, Focusable, GlobalElementId, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, PaintQuad, Pixels, Point, ShapedLine, SharedString, Style, TextRun,
    UTF16Selection, UnderlineStyle, Window,
};
use unicode_segmentation::UnicodeSegmentation as _;

use crate::actions::{
    Backspace, Copy, Cut, Delete, DeleteWordLeft, DeleteWordRight, End, Home, Left, Paste, Right,
    SelectAll, SelectEnd, SelectHome, SelectLeft, SelectRight, SelectWordLeft, SelectWordRight,
    SubmitField, WordLeft, WordRight,
};
use crate::theme::{ThemeGlobal, FONT_MONO, FONT_UI};

#[derive(Debug, Clone)]
pub enum TextFieldEvent {
    Changed(String),
    Submitted,
}

impl EventEmitter<TextFieldEvent> for TextField {}

pub struct TextField {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    masked: bool,
    mono: bool,
    plain: bool,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
}

pub struct TextFieldConfig {
    pub placeholder: String,
    pub initial: String,
    pub masked: bool,
    pub mono: bool,
    pub plain: bool,
}

impl TextFieldConfig {
    pub fn text(placeholder: impl Into<String>) -> Self {
        Self {
            placeholder: placeholder.into(),
            initial: String::new(),
            masked: false,
            mono: false,
            plain: false,
        }
    }

    pub fn password(placeholder: impl Into<String>) -> Self {
        Self {
            placeholder: placeholder.into(),
            masked: true,
            mono: true,
            plain: false,
            initial: String::new(),
        }
    }
}

impl TextField {
    pub fn new(cx: &mut Context<Self>, config: TextFieldConfig) -> Self {
        let initial_len = config.initial.len();
        Self {
            focus_handle: cx.focus_handle(),
            content: SharedString::from(config.initial),
            placeholder: SharedString::from(config.placeholder),
            masked: config.masked,
            mono: config.mono,
            plain: config.plain,
            selected_range: initial_len..initial_len,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
        }
    }

    pub fn focus_handle(&self) -> FocusHandle {
        self.focus_handle.clone()
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn is_masked(&self) -> bool {
        self.masked
    }

    pub fn is_mono(&self) -> bool {
        self.mono
    }

    pub fn placeholder(&self) -> SharedString {
        self.placeholder.clone()
    }

    pub fn set_content(&mut self, text: &str, window: &Window, cx: &mut Context<Self>) {
        self.content = SharedString::from(text.to_string());
        let end = self.content.len();
        self.selected_range = end..end;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(TextFieldEvent::Changed(text.to_string()));
        cx.notify();
    }

    pub fn clear(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.set_content("", window, cx);
    }

    fn display_text(&self) -> (String, bool) {
        if self.content.is_empty() {
            (self.placeholder.to_string(), true)
        } else if self.masked {
            ("•".repeat(self.content.chars().count()), false)
        } else {
            (self.content.to_string(), false)
        }
    }

    fn display_len_utf8(&self) -> usize {
        self.display_text().0.len()
    }

    /// Map a byte offset in the real content to a byte offset in the display
    /// string (identical unless masked).
    fn real_to_display_byte(&self, offset: usize) -> usize {
        if !self.masked {
            return offset;
        }
        let char_count = self.content[..offset.min(self.content.len())]
            .chars()
            .count();
        char_count * '•'.len_utf8()
    }

    /// Inverse of [`Self::real_to_display_byte`].
    fn display_to_real_byte(&self, display_offset: usize) -> usize {
        if !self.masked {
            return display_offset.min(self.content.len());
        }
        let char_index = display_offset / '•'.len_utf8();
        match self.content.char_indices().nth(char_index) {
            Some((index, _)) => index,
            None => self.content.len(),
        }
    }

    fn display_offset_to_utf16(&self, display_offset: usize) -> usize {
        let display = self.display_text().0;
        let mut units = 0usize;
        for (index, ch) in display.char_indices() {
            if index >= display_offset {
                break;
            }
            units += ch.len_utf16();
        }
        units
    }

    fn utf16_to_display_byte(&self, utf16_offset: usize) -> usize {
        let display = self.display_text().0;
        let (mut units, mut byte_index) = (0usize, 0usize);
        for (index, ch) in display.char_indices() {
            if units >= utf16_offset {
                byte_index = index;
                return byte_index;
            }
            units += ch.len_utf16();
            byte_index = index + ch.len_utf8();
        }
        let _ = byte_index;
        display.len()
    }

    fn range_to_display_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.display_offset_to_utf16(self.real_to_display_byte(range.start))
            ..self.display_offset_to_utf16(self.real_to_display_byte(range.end))
    }

    fn range_from_display_utf16(&self, range: &Range<usize>) -> Range<usize> {
        let start = self.display_to_real_byte(self.utf16_to_display_byte(range.start));
        let end = self.display_to_real_byte(self.utf16_to_display_byte(range.end));
        start..end.max(start)
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }

    fn previous_word_boundary(&self, offset: usize) -> usize {
        let mut index = offset;
        let mut seen_space = false;
        while index > 0 {
            let prev = self.previous_boundary(index);
            let ch = self.content[prev..index].chars().next().unwrap_or(' ');
            if ch.is_whitespace() {
                if !seen_space && prev == offset.saturating_sub(1) {
                    // continue past the single space before the word
                }
                seen_space = true;
                index = prev;
                // stop at the start of the whitespace run preceding a word
                let before = self.previous_boundary(index);
                let before_ch = if before < index {
                    self.content[before..index].chars().next().unwrap_or(' ')
                } else {
                    ' '
                };
                if !before_ch.is_whitespace() {
                    break;
                }
                continue;
            }
            break;
        }
        index
    }

    fn next_word_boundary(&self, offset: usize) -> usize {
        let mut index = offset;
        let len = self.content.len();
        while index < len {
            let next = self.next_boundary(index);
            let ch = self.content[index..next].chars().next().unwrap_or(' ');
            index = next;
            if ch.is_whitespace() {
                break;
            }
        }
        // Skip any whitespace following the word.
        while index < len {
            let next = self.next_boundary(index);
            let ch = self.content[index..next].chars().next().unwrap_or('x');
            if !ch.is_whitespace() {
                break;
            }
            index = next;
        }
        index
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            let range = self.selected_range.clone();
            self.selected_range = range.end..range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_selected(&mut self, text: &str, window: &Window, cx: &mut Context<Self>) {
        let range = self.selected_range.clone();
        self.content =
            (self.content[0..range.start].to_owned() + text + &self.content[range.end..]).into();
        let at = range.start + text.len();
        self.selected_range = at..at;
        self.selection_reversed = false;
        self.marked_range.take();
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(TextFieldEvent::Changed(self.content.to_string()));
        cx.notify();
    }

    // ---- editing actions ---------------------------------------------------

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn word_left(&mut self, _: &WordLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(
            self.previous_word_boundary(self.cursor_offset()),
            window,
            cx,
        );
    }

    fn word_right(&mut self, _: &WordRight, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.next_word_boundary(self.cursor_offset()), window, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_word_left(
        &mut self,
        _: &SelectWordLeft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_to(
            self.previous_word_boundary(self.cursor_offset()),
            window,
            cx,
        );
    }

    fn select_word_right(
        &mut self,
        _: &SelectWordRight,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_to(self.next_word_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx);
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn select_home(&mut self, _: &SelectHome, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(0, window, cx);
    }

    fn select_end(&mut self, _: &SelectEnd, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.content.len(), window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                window.play_system_bell();
                return;
            }
            self.select_to(prev, window, cx);
        }
        self.replace_selected("", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                window.play_system_bell();
                return;
            }
            self.select_to(next, window, cx);
        }
        self.replace_selected("", window, cx);
    }

    fn delete_word_left(
        &mut self,
        _: &DeleteWordLeft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.previous_word_boundary(self.cursor_offset());
        self.select_to(target, window, cx);
        self.replace_selected("", window, cx);
    }

    fn delete_word_right(
        &mut self,
        _: &DeleteWordRight,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.next_word_boundary(self.cursor_offset());
        self.select_to(target, window, cx);
        self.replace_selected("", window, cx);
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let single_line = text.replace(['\n', '\r', '\t'], " ");
            self.replace_selected(&single_line, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            self.copy(&Copy, window, cx);
            self.replace_selected("", window, cx);
        }
    }

    fn submit(&mut self, _: &SubmitField, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(TextFieldEvent::Submitted);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        window.request_virtual_keyboard();
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        let display_index = line.closest_index_for_x(position.x - bounds.left());
        self.display_to_real_byte(display_index)
    }
}

impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_display_utf16(&range_utf16);
        actual_range.replace(self.range_to_display_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_display_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_display_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.display_offset_to_utf16(self.display_len_utf8()))
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_display_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range| self.range_from_display_utf16(range))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.selected_range = range.clone();
        self.replace_selected(new_text, window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range| self.range_from_display_utf16(range))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if new_text.is_empty() {
            self.marked_range = None;
        } else {
            self.marked_range = Some(range.start..range.start + new_text.len());
        }
        let inserted_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                let start = selected.start.min(inserted_utf16);
                let end = selected.end.min(inserted_utf16);
                // Convert from inserted-text utf16 offsets to real ranges.
                let a = range.start
                    + new_text
                        .char_indices()
                        .nth(start)
                        .map(|(i, _)| i)
                        .unwrap_or(new_text.len());
                let b = range.start
                    + new_text
                        .char_indices()
                        .nth(end)
                        .map(|(i, _)| i)
                        .unwrap_or(new_text.len());
                a..b
            })
            .unwrap_or_else(|| {
                let at = range.start + new_text.len();
                at..at
            });
        self.selection_reversed = false;
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(TextFieldEvent::Changed(self.content.to_string()));
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let (display, _) = self.display_text();
        if last_layout.text.as_ref() != display.as_str() {
            return None;
        }
        let range = self.range_from_display_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(self.real_to_display_byte(range.start)),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(self.real_to_display_byte(range.end)),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;
        let (display, _) = self.display_text();
        if last_layout.text.as_ref() != display.as_str() {
            return None;
        }
        let display_index = last_layout.closest_index_for_x(line_point.x);
        Some(self.display_offset_to_utf16(display_index))
    }
}

struct TextElement {
    input: Entity<TextField>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let theme = cx.read_global::<ThemeGlobal, _>(|global, _| global.0);
        let (display_text, is_placeholder) = input.display_text();
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let text_color = if is_placeholder {
            theme.text_muted
        } else {
            theme.text_primary
        };
        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            let start = input.real_to_display_byte(marked_range.start);
            let end = input.real_to_display_byte(marked_range.end);
            vec![
                TextRun {
                    len: start,
                    ..run.clone()
                },
                TextRun {
                    len: end - start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len() - end,
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text.into(), font_size, &runs, None);

        let display_cursor = input.real_to_display_byte(cursor);
        let cursor_pos = line.x_for_index(display_cursor);
        let (selection, cursor_quad) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos, bounds.top()),
                        size(px(1.5), bounds.bottom() - bounds.top()),
                    ),
                    theme.accent,
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left()
                                + line
                                    .x_for_index(input.real_to_display_byte(selected_range.start)),
                            bounds.top(),
                        ),
                        point(
                            bounds.left()
                                + line.x_for_index(input.real_to_display_byte(selected_range.end)),
                            bounds.bottom(),
                        ),
                    ),
                    theme.accent.opacity(0.28),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor: cursor_quad,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection);
        }
        let line = prepaint.line.take().unwrap();
        line.paint(
            bounds.origin,
            window.line_height(),
            gpui::TextAlign::Left,
            None,
            window,
            cx,
        )
        .unwrap();

        if focus_handle.is_focused(window) {
            if let Some(cursor) = prepaint.cursor.take() {
                window.paint_quad(cursor);
            }
        }

        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextField {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.read_global::<ThemeGlobal, _>(|global, _| global.0);
        let family = if self.mono { FONT_MONO } else { FONT_UI };

        let mut field = div()
            .flex()
            .flex_row()
            .items_center()
            .key_context("TextField")
            .track_focus(&<Self as Focusable>::focus_handle(self, cx))
            .cursor(CursorStyle::IBeam)
            .text_color(theme.text_primary)
            .font_family(family)
            .text_size(px(14.0))
            .line_height(px(20.0))
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::word_left))
            .on_action(cx.listener(Self::word_right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_word_left))
            .on_action(cx.listener(Self::select_word_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::select_home))
            .on_action(cx.listener(Self::select_end))
            .on_action(cx.listener(Self::delete_word_left))
            .on_action(cx.listener(Self::delete_word_right))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move));

        if self.plain {
            field = field.w_full().h_full().min_w_0();
        } else {
            field = field
                .w_full()
                .h(px(36.0))
                .px_3()
                .rounded_lg()
                .bg(theme.input_bg)
                .border_1()
                .border_color(theme.border)
                .hover(move |style| style.border_color(theme.border_strong))
                .focus(move |style| style.border_color(theme.accent));
        }

        field.child(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .items_center()
                .child(TextElement { input: cx.entity() }),
        )
    }
}
