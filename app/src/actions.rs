//! GPUI actions: text editing (handled by `TextField`) and application-level
//! shortcuts (handled by the root view).

use gpui::actions;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        WordLeft,
        WordRight,
        SelectLeft,
        SelectRight,
        SelectWordLeft,
        SelectWordRight,
        SelectAll,
        Home,
        End,
        SelectHome,
        SelectEnd,
        DeleteWordLeft,
        DeleteWordRight,
        Paste,
        Cut,
        Copy,
        SubmitField,
    ]
);

actions!(winauth_app, [LockVault, FocusSearch, CloseOverlay]);
