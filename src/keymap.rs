//! Vim-flavored key mapping. Only `KeyEventKind::Press` reaches this module.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::action::Action;
use crate::state::connect::ConnectFlow;
use crate::state::mode::Mode;

/// Map a key event to a semantic action for the current mode.
#[must_use]
pub fn map_key(key: &KeyEvent, mode: &Mode) -> Option<Action> {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        return match key.code {
            KeyCode::Char('c') => Some(Action::Quit),
            KeyCode::Char('d') if matches!(mode, Mode::Browse(_)) => Some(Action::HalfPage(1)),
            KeyCode::Char('u') if matches!(mode, Mode::Browse(_)) => Some(Action::HalfPage(-1)),
            _ => None,
        };
    }

    match mode {
        Mode::Browse(_) => map_browse(key),
        Mode::Filter(_) => map_input(key),
        Mode::Connect(ConnectFlow::NeedPassword(_) | ConnectFlow::AgentPassword(_)) => {
            map_input(key)
        }
        Mode::Connect(ConnectFlow::InFlight(_)) => match key.code {
            KeyCode::Esc => Some(Action::Escape),
            _ => None,
        },
        Mode::Connect(ConnectFlow::Failed(_)) => match key.code {
            KeyCode::Enter => Some(Action::Enter),
            KeyCode::Esc | KeyCode::Char('q') => Some(Action::Escape),
            _ => None,
        },
        Mode::ConfirmForget(_) => match key.code {
            KeyCode::Enter | KeyCode::Char('y') => Some(Action::Enter),
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('q') => Some(Action::Escape),
            _ => None,
        },
        Mode::Editor(editor) => {
            if editor.can_cycle_security() {
                match key.code {
                    KeyCode::Tab => Some(Action::CycleSecurity(1)),
                    KeyCode::BackTab => Some(Action::CycleSecurity(-1)),
                    _ => map_input(key),
                }
            } else {
                map_input(key)
            }
        }
        Mode::Details(_) => match key.code {
            KeyCode::Esc | KeyCode::Char('e') | KeyCode::Char('q') => Some(Action::Escape),
            _ => None,
        },
        Mode::Help(_) => match key.code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => Some(Action::Escape),
            _ => None,
        },
    }
}

fn map_browse(key: &KeyEvent) -> Option<Action> {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => Some(Action::Move(1)),
        KeyCode::Char('k') | KeyCode::Up => Some(Action::Move(-1)),
        KeyCode::Char('g') => Some(Action::Top),
        KeyCode::Char('G') => Some(Action::Bottom),
        KeyCode::Char('h') | KeyCode::Left => Some(Action::SwitchTab(-1)),
        KeyCode::Char('l') | KeyCode::Right => Some(Action::SwitchTab(1)),
        KeyCode::Char('1') => Some(Action::SetTab(0)),
        KeyCode::Char('2') => Some(Action::SetTab(1)),
        KeyCode::Char('3') => Some(Action::SetTab(2)),
        KeyCode::Char('4') => Some(Action::SetTab(3)),
        KeyCode::Tab | KeyCode::BackTab => Some(Action::SwitchPane),
        KeyCode::Enter => Some(Action::Enter),
        KeyCode::Char('d') => Some(Action::Disconnect),
        KeyCode::Char('x') => Some(Action::Forget),
        KeyCode::Char('a') => Some(Action::ToggleAutoconnect),
        KeyCode::Char('w') => Some(Action::ToggleWifi),
        KeyCode::Char('H') => Some(Action::AddConnection),
        KeyCode::Char('R') => Some(Action::EditConnection),
        KeyCode::Char('r') => Some(Action::Rescan),
        KeyCode::Char('/') => Some(Action::Filter),
        KeyCode::Char('e') => Some(Action::Details),
        KeyCode::Char('?') => Some(Action::Help),
        KeyCode::Char('q') => Some(Action::Quit),
        KeyCode::Esc => Some(Action::Escape),
        _ => None,
    }
}

fn map_input(key: &KeyEvent) -> Option<Action> {
    match key.code {
        KeyCode::Enter => Some(Action::Enter),
        KeyCode::Esc => Some(Action::Escape),
        KeyCode::Backspace => Some(Action::Backspace),
        KeyCode::Delete => Some(Action::Delete),
        KeyCode::Left => Some(Action::Left),
        KeyCode::Right => Some(Action::Right),
        KeyCode::Home => Some(Action::Home),
        KeyCode::End => Some(Action::End),
        KeyCode::Char(character) => Some(Action::Char(character)),
        _ => None,
    }
}
