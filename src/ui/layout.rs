//! Screen layout and the minimum-size check.

use ratatui::layout::{Constraint, Layout, Rect};

pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 18;

#[derive(Debug, Clone, Copy)]
pub struct Rects {
    pub tabline: Rect,
    pub sidebar: Rect,
    pub main: Rect,
    pub statusline: Rect,
    pub keyhints: Rect,
}

/// Split the terminal. Returns `None` when the terminal is too small.
#[must_use]
pub fn compute(area: Rect) -> Option<Rects> {
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        return None;
    }

    let vertical = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(area);

    let sidebar_width = (area.width / 4).clamp(22, 30);
    let horizontal = Layout::horizontal([Constraint::Length(sidebar_width), Constraint::Min(30)])
        .split(vertical[1]);

    Some(Rects {
        tabline: vertical[0],
        sidebar: horizontal[0],
        main: horizontal[1],
        statusline: vertical[2],
        keyhints: vertical[3],
    })
}
