//! Noice-style toast notifications.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use crate::theme::Theme;

const TOAST_TTL: Duration = Duration::from_secs(4);
/// Maximum number of toasts kept in the queue.
pub const MAX_TOASTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Success,
    Error,
    Warning,
    Info,
}

/// Identifies a queued toast so it can be dismissed early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToastId(u64);

#[derive(Debug, Clone)]
pub struct Toast {
    id: ToastId,
    text: String,
    level: ToastLevel,
    expires: Instant,
}

impl Toast {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn level(&self) -> ToastLevel {
        self.level
    }
}

#[derive(Debug, Default)]
pub struct Toasts {
    items: VecDeque<Toast>,
    next_id: u64,
}

impl Toasts {
    /// Queue a toast and return its id so it can be dismissed early.
    pub fn push(&mut self, text: impl Into<String>, level: ToastLevel, now: Instant) -> ToastId {
        let id = ToastId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        if self.items.len() >= MAX_TOASTS {
            self.items.pop_front();
        }
        self.items.push_back(Toast {
            id,
            text: text.into(),
            level,
            expires: now + TOAST_TTL,
        });
        id
    }

    /// Remove a toast from the queue, if it has not expired yet.
    pub fn dismiss(&mut self, id: ToastId) {
        self.items.retain(|toast| toast.id != id);
    }

    pub fn tick(&mut self, now: Instant) {
        while self.items.front().is_some_and(|toast| now >= toast.expires) {
            self.items.pop_front();
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Toast> + ExactSizeIterator {
        self.items.iter()
    }
}

/// Keep the first row of `area` clear: inside the main area that row belongs
/// to the list, and a toast there would cover it.
const TOP_INSET: u16 = 1;

/// Draw toasts anchored to the top-right of `area`.
pub fn draw(frame: &mut Frame, toasts: &Toasts, theme: &Theme, area: Rect) {
    if toasts.is_empty() || area.width < 12 || area.height < 3 {
        return;
    }

    let width = area.width.saturating_sub(2).min(44);
    let height = 3u16;
    let gap = 1u16;
    let top = area.y + TOP_INSET;
    let available = area.height.saturating_sub(TOP_INSET);
    let max_visible = available.saturating_add(gap) / (height + gap);
    let visible = toasts
        .iter()
        .rev()
        .take(max_visible as usize)
        .collect::<Vec<_>>();

    for (index, toast) in visible.iter().enumerate() {
        let y = top + index as u16 * (height + gap);
        if y + height > area.y + area.height {
            break;
        }
        let toast_area = Rect::new(area.x + area.width - width - 1, y, width, height);
        draw_toast(frame, toast, theme, toast_area);
    }
}

fn draw_toast(frame: &mut Frame, toast: &Toast, theme: &Theme, area: Rect) {
    let color = match toast.level {
        ToastLevel::Success => theme.green(),
        ToastLevel::Error => theme.red(),
        ToastLevel::Warning => theme.yellow(),
        ToastLevel::Info => theme.blue(),
    };
    let icon = match toast.level {
        ToastLevel::Success => theme.icons.connected,
        ToastLevel::Error => theme.icons.disconnected,
        ToastLevel::Warning => "!",
        ToastLevel::Info => theme.icons.dot,
    };

    let shadow = Rect::new(
        area.x.saturating_add(1),
        area.y.saturating_add(1),
        area.width,
        area.height,
    );
    frame.render_widget(Clear, shadow);
    frame.render_widget(
        Block::default().style(Style::default().bg(theme.shadow())),
        shadow,
    );

    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(ratatui::widgets::Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color))
        .style(Style::default().bg(theme.surface()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let line = Line::from(vec![
        Span::styled(
            format!(" {icon} "),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(toast.text.clone(), Style::default().fg(theme.fg())),
    ]);
    frame.render_widget(Paragraph::new(line), inner);
}

#[cfg(test)]
mod tests {
    use super::{ToastLevel, Toasts};
    use std::time::Instant;

    #[test]
    fn dismiss_removes_only_the_matching_toast() {
        let now = Instant::now();
        let mut toasts = Toasts::default();
        let loading = toasts.push("Loading…", ToastLevel::Info, now);
        let _warning = toasts.push("A warning", ToastLevel::Warning, now);

        toasts.dismiss(loading);

        assert_eq!(toasts.len(), 1);
        assert_eq!(
            toasts.iter().next().map(|toast| toast.text()),
            Some("A warning")
        );
    }

    #[test]
    fn dismiss_after_the_toast_expired_is_a_no_op() {
        let now = Instant::now();
        let mut toasts = Toasts::default();
        let loading = toasts.push("Loading…", ToastLevel::Info, now);
        toasts.tick(now + super::TOAST_TTL);

        toasts.dismiss(loading);

        assert!(toasts.is_empty());
    }
}
