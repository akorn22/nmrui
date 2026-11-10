//! Which-key style hint bar above the bottom edge.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::keymap::{Bindings, Context};
use crate::state::connect::ConnectFlow;
use crate::state::mode::Mode;
use crate::ui::Ui;

/// Cells between two hints.
const SEPARATOR: &str = "   ";
/// The single leading space before the first hint.
const LEADING: &str = " ";

/// Draw the hint bar. `details_shown` says whether this frame shows the inline
/// details panel; the `e` hint is then dropped because the key only says so.
pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect, details_shown: bool) {
    let theme = &ui.theme;
    if area.height == 0 {
        return;
    }
    let hints = fit_hints(&hints(app.mode(), ui, details_shown), area.width);
    let mut spans = vec![Span::raw(LEADING)];
    for (index, hint) in hints.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw(SEPARATOR));
        }
        spans.push(Span::styled(
            hint.key.to_owned(),
            Style::default()
                .fg(theme.yellow())
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            hint.description.to_owned(),
            Style::default().fg(theme.muted()),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.bg())),
        area,
    );
}

/// One key hint together with the priority that decides whether it survives a
/// narrow terminal. Higher priorities are kept first.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hint {
    key: String,
    description: &'static str,
    priority: u8,
}

impl Hint {
    /// Cells this hint uses when rendered: the key, a space and the description.
    fn width(&self) -> usize {
        UnicodeWidthStr::width(self.key.as_str()) + 1 + UnicodeWidthStr::width(self.description)
    }
}

fn hint(key: impl Into<String>, description: &'static str, priority: u8) -> Hint {
    Hint {
        key: key.into(),
        description,
        priority,
    }
}

/// Pick the hints that fit in `width`, highest priority first, and return them
/// in their original display order.
///
/// The highest-priority hint always stays, so the bar is never empty; the rest
/// join while the bar still fits, stopping at the first that does not. An entry
/// is never cut in half: a hint either fits whole or is left out.
fn fit_hints(hints: &[Hint], width: u16) -> Vec<Hint> {
    let width = width as usize;
    let mut order: Vec<usize> = (0..hints.len()).collect();
    // A stable sort keeps the display order for hints of equal priority.
    order.sort_by_key(|index| std::cmp::Reverse(hints[*index].priority));

    let mut chosen = vec![false; hints.len()];
    let mut used = 0usize;
    for (rank, index) in order.into_iter().enumerate() {
        let cost = hints[index].width()
            + if rank == 0 {
                LEADING.len()
            } else {
                SEPARATOR.len()
            };
        if rank > 0 && used + cost > width {
            break;
        }
        chosen[index] = true;
        used += cost;
    }

    hints
        .iter()
        .zip(chosen)
        .filter(|(_, keep)| *keep)
        .map(|(hint, _)| hint.clone())
        .collect()
}

/// Browse-mode hint order. The hint bar shows these commands' first chord in
/// this order; the label and priority come from the command's [`HintSpec`].
const BROWSE_HINT_ORDER: &[&str] = &[
    "help",
    "connect",
    "disconnect",
    "forget",
    "toggle_autoconnect",
    "edit",
    "new_profile",
    "add_hidden",
    "toggle_wifi",
    "rescan",
    "filter",
    "details",
    "quit",
];

/// Confirm, failed, in-flight and overlay hints, in display order.
const CONFIRM_HINT_ORDER: &[&str] = &["confirm", "cancel"];
const FAILED_HINT_ORDER: &[&str] = &["retry", "close"];
const IN_FLIGHT_HINT_ORDER: &[&str] = &["cancel"];
const OVERLAY_HINT_ORDER: &[&str] = &["close"];
const FORM_HINT_ORDER: &[&str] = &[
    "save",
    "close",
    "delete",
    "edit_field",
    "next_field",
    "prev_field",
    "toggle",
    "cycle_next",
    "cycle_prev",
    "generate_key",
    "add_peer",
    "remove_peer",
    "top",
    "bottom",
];

fn hints(mode: &Mode, ui: &Ui, details_shown: bool) -> Vec<Hint> {
    let ascii = ui.theme.ascii;
    let enter = if ascii { "Enter" } else { "⏎" };
    let keymap = ui.keymap();
    match mode {
        Mode::Browse(_) => {
            let mut browse = ordered_hints(keymap.browse(), BROWSE_HINT_ORDER, ascii);
            if details_shown {
                browse.retain(|hint| hint.description != "details");
            }
            browse
        }
        Mode::Filter(_) => vec![
            hint(enter, "apply", 2),
            hint("Esc", "cancel", 1),
            hint("type", "to filter", 0),
        ],
        Mode::Connect(ConnectFlow::NeedPassword(_)) => {
            vec![hint(enter, "connect", 1), hint("Esc", "cancel", 0)]
        }
        Mode::Connect(ConnectFlow::AgentPassword(_)) => {
            vec![hint(enter, "submit", 1), hint("Esc", "cancel", 0)]
        }
        Mode::Connect(ConnectFlow::InFlight(_)) => ordered_hints(
            keymap.bindings(Context::InFlight),
            IN_FLIGHT_HINT_ORDER,
            ascii,
        ),
        Mode::Connect(ConnectFlow::Failed(_)) => {
            ordered_hints(keymap.bindings(Context::Failed), FAILED_HINT_ORDER, ascii)
        }
        Mode::ConfirmForget(_) => {
            ordered_hints(keymap.bindings(Context::Confirm), CONFIRM_HINT_ORDER, ascii)
        }
        Mode::Editor(editor) => {
            if editor.can_cycle_security() {
                let mut list = vec![hint(enter, "connect", 2)];
                if let Some(chord) = keymap
                    .bindings(Context::Editor)
                    .first_chord("cycle_security_next")
                {
                    list.push(hint(chord.label(ascii), "security", 1));
                }
                list.push(hint("Esc", "cancel", 0));
                list
            } else if editor.is_add() {
                vec![hint(enter, "connect", 1), hint("Esc", "cancel", 0)]
            } else {
                vec![hint(enter, "save", 1), hint("Esc", "cancel", 0)]
            }
        }
        Mode::ProfileEditor(editor) => {
            let mut form = ordered_hints(keymap.bindings(Context::Form), FORM_HINT_ORDER, ascii);
            retain_wireguard_hints(&mut form, editor.has_wireguard());
            form
        }
        Mode::NewProfileEditor(editor) => {
            // Create mode has no delete, so its hint is left out.
            let mut form = ordered_hints(keymap.bindings(Context::Form), FORM_HINT_ORDER, ascii);
            form.retain(|hint| hint.description != "delete");
            retain_wireguard_hints(&mut form, editor.has_wireguard());
            form
        }
        Mode::Chooser(_) => vec![hint(enter, "choose", 1), hint("Esc", "cancel", 0)],
        Mode::ImportPath(_) => vec![hint(enter, "load", 1), hint("Esc", "cancel", 0)],
        Mode::Details(_) | Mode::Help(_) => {
            ordered_hints(keymap.bindings(Context::Overlay), OVERLAY_HINT_ORDER, ascii)
        }
    }
}

/// Build hints from a context in `order`, using each command's first chord and
/// its hint label and priority. Unbound commands are skipped.
fn ordered_hints(bindings: &Bindings, order: &[&str], ascii: bool) -> Vec<Hint> {
    order
        .iter()
        .filter_map(|command| {
            let spec = bindings.hint(command)?;
            let chord = bindings.first_chord(command)?;
            Some(hint(chord.label(ascii), spec.label, spec.priority))
        })
        .collect()
}

/// WireGuard-only hints, dropped for every other profile kind.
const WIREGUARD_HINTS: &[&str] = &["generate key", "add peer", "remove peer"];

fn retain_wireguard_hints(hints: &mut Vec<Hint>, wireguard: bool) {
    if !wireguard {
        hints.retain(|hint| !WIREGUARD_HINTS.contains(&hint.description));
    }
}

#[cfg(test)]
mod tests {
    use super::{Hint, SEPARATOR, fit_hints, hint};

    /// Cells the rendered bar uses for `hints`, leading space and separators
    /// included.
    fn bar_width(hints: &[Hint]) -> usize {
        match hints.len() {
            0 => 0,
            count => {
                1 + hints.iter().map(|hint| hint.width()).sum::<usize>()
                    + SEPARATOR.len() * (count - 1)
            }
        }
    }

    #[test]
    fn hints_are_kept_in_display_order() {
        let hints = [
            hint("?", "help", 9),
            hint("d", "disconnect", 5),
            hint("q", "quit", 1),
        ];
        assert_eq!(fit_hints(&hints, 200), hints.to_vec());
    }

    #[test]
    fn higher_priority_wins_when_only_one_fits() {
        let hints = [hint("a", "first", 1), hint("b", "second", 5)];
        let width = bar_width(&[hints[1].clone()]);
        assert_eq!(fit_hints(&hints, width as u16), vec![hints[1].clone()]);
    }

    #[test]
    fn top_priority_always_stays() {
        let hints = [hint("a", "low", 1), hint("?", "help", 9)];
        assert_eq!(fit_hints(&hints, 0), vec![hints[1].clone()]);
    }

    #[test]
    fn exact_fit_keeps_every_hint() {
        let hints = [hint("a", "one", 2), hint("b", "two", 1)];
        assert_eq!(fit_hints(&hints, bar_width(&hints) as u16), hints.to_vec());
    }

    #[test]
    fn stops_at_the_first_hint_that_does_not_fit() {
        // The low-priority `c` would still fit after the wide `b` is skipped,
        // but the bar keeps a contiguous priority prefix.
        let hints = [
            hint("a", "one", 2),
            hint("b", "a much longer hint", 1),
            hint("c", "two", 0),
        ];
        let width = 1 + hints[0].width() + SEPARATOR.len() + hints[2].width();
        assert_eq!(fit_hints(&hints, width as u16), vec![hints[0].clone()]);
    }

    #[test]
    fn nothing_is_cut() {
        let hints = [
            hint("?", "help", 9),
            hint("d", "disconnect", 8),
            hint("x", "forget", 7),
            hint("a", "autoconnect", 6),
            hint("q", "quit", 5),
        ];
        for width in 0..=40u16 {
            let chosen = fit_hints(&hints, width);
            assert!(!chosen.is_empty(), "width {width}");
            for hint in &chosen {
                assert!(
                    hints.contains(hint),
                    "width {width}: {hint:?} is not a hint"
                );
            }
            if chosen.len() > 1 {
                assert!(
                    bar_width(&chosen) <= width as usize,
                    "width {width}: {chosen:?} uses {}",
                    bar_width(&chosen)
                );
            }
        }
    }

    #[test]
    fn help_is_always_kept_in_browse_mode() {
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;

        let ui = Ui::new(Theme::new(false, false, false));
        let list = super::hints(&Mode::Browse(Browse::new()), &ui, false);
        for width in 0..=120u16 {
            let chosen = fit_hints(&list, width);
            assert!(
                chosen.iter().any(|hint| hint.key == "?"),
                "width {width} dropped the help hint"
            );
        }
    }

    #[test]
    fn ascii_uses_enter_for_connect() {
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;

        let ui = Ui::new(Theme::new(false, false, true));
        let list = super::hints(&Mode::Browse(Browse::new()), &ui, false);
        assert!(list.iter().any(|hint| hint.key == "Enter"));
        assert!(!list.iter().any(|hint| hint.key == "⏎"));
    }

    #[test]
    fn details_hint_is_dropped_while_the_panel_is_shown() {
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;

        let ui = Ui::new(Theme::new(false, false, false));
        let mode = Mode::Browse(Browse::new());
        let hidden = super::hints(&mode, &ui, false);
        let shown = super::hints(&mode, &ui, true);
        assert!(hidden.iter().any(|hint| hint.key == "e"));
        assert!(!shown.iter().any(|hint| hint.key == "e"));
        assert_eq!(shown.len(), hidden.len() - 1);
    }

    #[test]
    fn hints_follow_a_custom_keymap() {
        use crate::keymap::Keymap;
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;

        let table = "[browse]\nrescan = [\"F5\"]\n"
            .parse::<toml::Table>()
            .expect("parse keys");
        let (keymap, warnings) = Keymap::from_config(&table);
        assert!(warnings.is_empty(), "{warnings:?}");

        let ui = Ui::with_keymap(Theme::new(false, false, false), keymap);
        let list = super::hints(&Mode::Browse(Browse::new()), &ui, false);
        assert!(
            list.iter()
                .any(|hint| hint.key == "F5" && hint.description == "rescan"),
            "{list:?}"
        );
        assert!(
            !list
                .iter()
                .any(|hint| hint.description == "rescan" && hint.key == "r"),
            "{list:?}"
        );
    }

    #[test]
    fn delete_hint_is_present_in_edit_mode_and_absent_in_create_mode() {
        use crate::nm::profile::parse;
        use crate::nm::{NewProfileKind, RawSettings};
        use crate::state::form::ProfileEditor;
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;
        use uuid::Uuid;

        let ui = Ui::new(Theme::new(false, false, false));

        let raw = RawSettings::new();
        let settings = parse(&raw).settings;
        let edit = Mode::ProfileEditor(ProfileEditor::new(
            Uuid::nil(),
            raw,
            settings,
            Browse::new(),
        ));
        let create = Mode::NewProfileEditor(ProfileEditor::new_profile(
            NewProfileKind::Wifi,
            Browse::new(),
        ));

        let edit_hints = super::hints(&edit, &ui, false);
        assert!(
            edit_hints
                .iter()
                .any(|hint| hint.key == "D" && hint.description == "delete"),
            "{edit_hints:?}"
        );

        let create_hints = super::hints(&create, &ui, false);
        assert!(
            !create_hints
                .iter()
                .any(|hint| hint.key == "D" && hint.description == "delete"),
            "{create_hints:?}"
        );
    }

    #[test]
    fn wireguard_hints_appear_only_for_wireguard_profiles() {
        use crate::nm::NewProfileKind;
        use crate::state::form::ProfileEditor;
        use crate::state::mode::{Browse, Mode};
        use crate::theme::Theme;
        use crate::ui::Ui;

        let ui = Ui::new(Theme::new(false, false, false));
        let wireguard = Mode::NewProfileEditor(ProfileEditor::new_profile(
            NewProfileKind::Wireguard,
            Browse::new(),
        ));
        let wifi = Mode::NewProfileEditor(ProfileEditor::new_profile(
            NewProfileKind::Wifi,
            Browse::new(),
        ));

        let wireguard_hints = super::hints(&wireguard, &ui, false);
        for description in ["generate key", "add peer", "remove peer"] {
            assert!(
                wireguard_hints
                    .iter()
                    .any(|hint| hint.description == description),
                "{description} missing: {wireguard_hints:?}"
            );
        }

        let wifi_hints = super::hints(&wifi, &ui, false);
        for description in ["generate key", "add peer", "remove peer"] {
            assert!(
                !wifi_hints
                    .iter()
                    .any(|hint| hint.description == description),
                "{description} must not appear: {wifi_hints:?}"
            );
        }
    }
}
