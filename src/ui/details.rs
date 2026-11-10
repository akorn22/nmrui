//! Inline details panel for the current selection.
//!
//! The panel reuses the shared column layout so its label and value columns
//! stay aligned, and the standard rounded [`pane_block`] for its border.

use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};
use unicode_width::UnicodeWidthStr;

use crate::ui::Ui;
use crate::ui::columns::{self, Align, Cell, Column};
use crate::ui::list::pane_block;

/// One-cell leading indent, matching the list rows.
const INDENT: usize = 1;

/// Label (muted) and value columns.
const DETAIL_COLUMNS: &[Column] = &[
    Column::keep(0, Align::Left), // label
    Column::flex(0, Align::Left), // value
];

/// Natural width of the panel for `rows`, borders and indent included.
#[must_use]
pub fn natural_width(rows: &[(String, String)]) -> u16 {
    (columns::total_width(&natural_columns(rows)) + 2 + INDENT) as u16
}

/// Widest label and value across every row.
fn natural_columns(rows: &[(String, String)]) -> [usize; 2] {
    let mut widths = [0usize; 2];
    for (label, value) in rows {
        widths[0] = widths[0].max(UnicodeWidthStr::width(label.as_str()));
        widths[1] = widths[1].max(UnicodeWidthStr::width(value.as_str()));
    }
    widths
}

/// Draw the details panel for `title` and `rows` in `area`.
pub fn draw(frame: &mut Frame, ui: &Ui, area: Rect, title: &str, rows: &[(String, String)]) {
    let theme = &ui.theme;
    let block = pane_block(
        Line::from(Span::styled(
            format!(" {title} "),
            Style::default().fg(theme.fg()),
        )),
        false,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width as usize <= INDENT {
        return;
    }

    let rows_area = Rect::new(
        inner.x + INDENT as u16,
        inner.y,
        inner.width - INDENT as u16,
        inner.height,
    );
    let widths = columns::layout(
        DETAIL_COLUMNS,
        &natural_columns(rows),
        rows_area.width as usize,
    );
    for (row, (label, value)) in rows.iter().enumerate() {
        if row as u16 >= rows_area.height {
            break;
        }
        let rect = Rect::new(rows_area.x, rows_area.y + row as u16, rows_area.width, 1);
        let line = columns::line(
            &widths,
            DETAIL_COLUMNS,
            vec![
                Cell::new(label.clone(), Style::default().fg(theme.muted())),
                Cell::new(value.clone(), Style::default().fg(theme.fg())),
            ],
        );
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(theme.bg())),
            rect,
        );
    }
}
