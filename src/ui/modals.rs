//! Rounded floating modals with a dim drop shadow.

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap},
};

use crate::app::App;
use crate::nm::SecurityKind;
use crate::state::connect::ConnectFlow;
use crate::state::mode::{ConnectionEditor, Details, Mode};
use crate::theme::Theme;
use crate::ui::Ui;

/// Draw whichever modal the current mode requires.
pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    match app.mode() {
        Mode::Browse(_) => {}
        Mode::Filter(filter) => draw_filter(frame, app, ui, area, filter.query(), filter.cursor()),
        Mode::Connect(ConnectFlow::NeedPassword(flow)) => {
            let target = flow.target().label();
            let value = flow.input().value();
            let cursor = flow.input().cursor();
            draw_password(frame, ui, area, &target, value, cursor);
        }
        Mode::Connect(ConnectFlow::AgentPassword(flow)) => {
            draw_agent_password(
                frame,
                ui,
                area,
                flow.ssid(),
                flow.input().value(),
                flow.input().cursor(),
            );
        }
        Mode::Connect(ConnectFlow::InFlight(flow)) => {
            draw_in_flight(frame, ui, area, flow.target().label(), flow.started());
        }
        Mode::Connect(ConnectFlow::Failed(flow)) => {
            draw_failed(frame, ui, area, flow.target().label(), flow.error());
        }
        Mode::ConfirmForget(confirm) => draw_confirm(frame, ui, area, confirm.name()),
        Mode::Editor(editor) => draw_editor(frame, ui, area, editor),
        Mode::Details(details) => draw_details(frame, ui, area, details),
        Mode::Help(_) => draw_help(frame, ui, area),
    }
}

/// The "terminal too small" panel.
pub fn draw_too_small(frame: &mut Frame, area: Rect, theme: &Theme) {
    frame.render_widget(Clear, area);
    frame
        .buffer_mut()
        .set_style(area, Style::default().bg(theme.bg()).fg(theme.fg()));
    let width = area.width.saturating_sub(4).min(48);
    let height = 5.min(area.height);
    let rect = centered(area, width, height);
    let lines = vec![
        Line::from(Span::styled(
            "terminal too small",
            Style::default()
                .fg(theme.yellow())
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(
                "need at least {}×{}",
                crate::ui::layout::MIN_WIDTH,
                crate::ui::layout::MIN_HEIGHT
            ),
            Style::default().fg(theme.muted()),
        )),
        Line::from(Span::styled(
            "resize the terminal or press q to quit",
            Style::default().fg(theme.muted()),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .style(Style::default().bg(theme.surface())),
        rect,
    );
}

fn draw_password(frame: &mut Frame, ui: &Ui, area: Rect, target: &str, value: &str, cursor: usize) {
    let theme = &ui.theme;
    let rect = centered(area, 56.min(area.width.saturating_sub(4)), 9);
    let block = modal_block(format!(" Connect · {target} "), theme.blue(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let lines = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.lock),
                Style::default().fg(theme.yellow()),
            ),
            Span::styled("Password", Style::default().fg(theme.fg())),
        ])),
        lines[0],
    );

    frame.render_widget(
        Paragraph::new(input_line(
            value,
            cursor,
            lines[1].width as usize,
            true,
            "enter password",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        lines[1],
    );

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter connect    Esc cancel",
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        lines[3],
    );
}

/// NetworkManager's own password request, visually distinct from nmru's
/// connect prompt so the two are not confused.
fn draw_agent_password(
    frame: &mut Frame,
    ui: &Ui,
    area: Rect,
    ssid: &str,
    value: &str,
    cursor: usize,
) {
    let theme = &ui.theme;
    let rect = centered(area, 56.min(area.width.saturating_sub(4)), 9);
    let block = modal_block(
        format!(" NetworkManager · password for {ssid} "),
        theme.yellow(),
        theme,
    );
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let lines = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.lock),
                Style::default().fg(theme.yellow()),
            ),
            Span::styled(
                "NetworkManager is asking for the password",
                Style::default().fg(theme.fg()),
            ),
        ])),
        lines[0],
    );

    frame.render_widget(
        Paragraph::new(input_line(
            value,
            cursor,
            lines[1].width as usize,
            true,
            "enter password",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        lines[1],
    );

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter submit    Esc cancel",
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        lines[3],
    );
}

fn draw_filter(frame: &mut Frame, app: &App, ui: &Ui, area: Rect, query: &str, cursor: usize) {
    let theme = &ui.theme;
    let rect = centered(area, 52.min(area.width.saturating_sub(4)), 7);
    let block = modal_block(
        format!(" Filter · {} ", app.nav().tab().label()),
        theme.purple(),
        theme,
    );
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 3 {
        return;
    }

    let lines = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.search),
                Style::default().fg(theme.purple()),
            ),
            Span::styled("Filter", Style::default().fg(theme.fg())),
        ])),
        lines[0],
    );
    frame.render_widget(
        Paragraph::new(input_line(
            query,
            cursor,
            lines[1].width as usize,
            false,
            "type to filter",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        lines[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter apply    Esc cancel",
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        lines[2],
    );
}

fn draw_in_flight(
    frame: &mut Frame,
    ui: &Ui,
    area: Rect,
    target: String,
    started: std::time::Instant,
) {
    let theme = &ui.theme;
    let rect = centered(area, 48.min(area.width.saturating_sub(4)), 7);
    let block = modal_block(" Connecting ".into(), theme.yellow(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let elapsed = started.elapsed().as_millis();
    let spinner = theme.spinner(elapsed);
    let lines = vec![
        Line::from(vec![
            Span::styled(format!(" {spinner} "), Style::default().fg(theme.yellow())),
            Span::styled(target, Style::default().fg(theme.fg())),
        ]),
        Line::from(Span::styled(
            "Esc to cancel",
            Style::default().fg(theme.muted()),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .style(Style::default().bg(theme.surface())),
        inner,
    );
}

fn draw_failed(
    frame: &mut Frame,
    ui: &Ui,
    area: Rect,
    target: String,
    error: &crate::nm::AppError,
) {
    let theme = &ui.theme;
    let rect = centered(area, 60.min(area.width.saturating_sub(4)), 10);
    let block = modal_block(" Connection failed ".into(), theme.red(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let lines = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(2),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.disconnected),
                Style::default().fg(theme.red()),
            ),
            Span::styled(target, Style::default().fg(theme.fg())),
        ])),
        lines[0],
    );
    let message = error.to_string();
    frame.render_widget(
        Paragraph::new(message)
            .wrap(Wrap { trim: true })
            .style(Style::default().fg(theme.red())),
        lines[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter retry    Esc close",
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        lines[2],
    );
}

fn draw_confirm(frame: &mut Frame, ui: &Ui, area: Rect, name: &str) {
    let theme = &ui.theme;
    let rect = centered(area, 54.min(area.width.saturating_sub(4)), 8);
    let block = modal_block(format!(" Forget · {name} "), theme.red(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let lines = vec![
        Line::from(Span::styled(
            "Delete this saved profile?",
            Style::default().fg(theme.fg()),
        )),
        Line::from(Span::styled(
            "Its secrets and settings will be removed from NetworkManager.",
            Style::default().fg(theme.muted()),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Enter forget    Esc cancel",
            Style::default().fg(theme.muted()),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .alignment(Alignment::Center)
            .style(Style::default().bg(theme.surface())),
        inner,
    );
}

fn draw_editor(frame: &mut Frame, ui: &Ui, area: Rect, editor: &ConnectionEditor) {
    let theme = &ui.theme;
    let add = editor.is_add();
    let existing = editor.existing_profile().is_some();
    let title = if !add {
        " Edit saved profile ".to_owned()
    } else if existing {
        " Hidden Wi-Fi ".to_owned()
    } else {
        " New hidden Wi-Fi ".to_owned()
    };
    let color = if add { theme.blue() } else { theme.cyan() };
    let rect = centered(
        area,
        58.min(area.width.saturating_sub(4)),
        if add { 10 } else { 8 },
    );
    let block = modal_block(title, color, theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    if add {
        let lines = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    format!(" {} ", theme.icons.wifi),
                    Style::default().fg(theme.blue()),
                ),
                Span::styled(editor.kind().field_label(), Style::default().fg(theme.fg())),
            ])),
            lines[0],
        );
        frame.render_widget(
            Paragraph::new(input_line(
                editor.name(),
                editor.cursor(),
                lines[1].width as usize,
                false,
                "enter hidden SSID",
                theme,
            ))
            .style(Style::default().bg(theme.surface())),
            lines[1],
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    format!(
                        " {} ",
                        if existing {
                            theme.icons.saved
                        } else {
                            theme.icons.lock
                        }
                    ),
                    Style::default().fg(if existing {
                        theme.cyan()
                    } else {
                        theme.yellow()
                    }),
                ),
                if existing {
                    Span::styled(
                        "Existing saved profile will be reused",
                        Style::default().fg(theme.fg()),
                    )
                } else {
                    Span::styled(
                        format!(
                            "Security: {}",
                            editor.security().unwrap_or(SecurityKind::Open).label()
                        ),
                        Style::default().fg(theme.fg()),
                    )
                },
                if existing {
                    Span::styled(
                        "   (security is unchanged)",
                        Style::default().fg(theme.muted()),
                    )
                } else {
                    Span::styled(
                        "   (Tab / Shift-Tab to change)",
                        Style::default().fg(theme.muted()),
                    )
                },
            ])),
            lines[2],
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                if existing {
                    "Enter connect    Esc cancel"
                } else {
                    "Enter connect    Tab change security    Esc cancel"
                },
                Style::default().fg(theme.muted()),
            )))
            .alignment(Alignment::Center),
            lines[5],
        );
    } else {
        let lines = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    format!(" {} ", theme.icons.saved),
                    Style::default().fg(theme.cyan()),
                ),
                Span::styled(editor.kind().field_label(), Style::default().fg(theme.fg())),
            ])),
            lines[0],
        );
        frame.render_widget(
            Paragraph::new(input_line(
                editor.name(),
                editor.cursor(),
                lines[1].width as usize,
                false,
                "enter a new name",
                theme,
            ))
            .style(Style::default().bg(theme.surface())),
            lines[1],
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Enter save    Esc cancel",
                Style::default().fg(theme.muted()),
            )))
            .alignment(Alignment::Center),
            lines[3],
        );
    }
}

fn draw_details(frame: &mut Frame, ui: &Ui, area: Rect, details: &Details) {
    let theme = &ui.theme;
    let width = (area.width * 3 / 5)
        .clamp(40, 78)
        .min(area.width.saturating_sub(4));
    let height = (details.rows().len() as u16 + 4).min(area.height.saturating_sub(2));
    let rect = centered(area, width, height);
    let block = modal_block(format!(" {} ", details.title()), theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let label_width = 14usize.min(inner.width as usize / 3);
    let lines = details
        .rows()
        .iter()
        .map(|(label, value)| {
            Line::from(vec![
                Span::styled(
                    format!(" {}", crate::ui::list::pad(label, label_width)),
                    Style::default().fg(theme.muted()),
                ),
                Span::styled(value.clone(), Style::default().fg(theme.fg())),
            ])
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(theme.surface())),
        inner,
    );
}

fn draw_help(frame: &mut Frame, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    let rows = [
        ("j / k, ↓ / ↑", "move selection"),
        ("g / G", "top / bottom"),
        ("Ctrl-d / Ctrl-u", "half page down / up"),
        ("Tab / Shift-Tab", "switch pane"),
        ("h / l, 1–4", "switch tab"),
        ("Enter", "connect / activate"),
        ("d", "disconnect"),
        ("x", "forget saved profile"),
        ("a", "toggle autoconnect"),
        ("R", "edit saved profile"),
        ("H", "add hidden Wi-Fi"),
        ("w", "toggle Wi-Fi radio"),
        ("r", "rescan (cooldown-aware)"),
        ("/", "filter current list"),
        ("e", "details"),
        ("?", "toggle this help"),
        ("q", "quit"),
    ];
    let width = 76.min(area.width.saturating_sub(4));
    let height = (rows.len() as u16 + 2).min(area.height.saturating_sub(2));
    let rect = centered(area, width, height);
    let block = modal_block(" Keybindings ".into(), theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let key_width = 18usize.min(inner.width as usize / 2);
    let lines = rows
        .iter()
        .map(|(key, description)| {
            Line::from(vec![
                Span::styled(
                    format!(" {}", crate::ui::list::pad(key, key_width)),
                    Style::default()
                        .fg(theme.yellow())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled((*description).to_owned(), Style::default().fg(theme.fg())),
            ])
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(theme.surface())),
        inner,
    );
}

fn modal_block<'a>(title: String, color: ratatui::style::Color, theme: &Theme) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color))
        .style(Style::default().bg(theme.surface()))
        .title(Line::from(Span::styled(
            title,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )))
}

fn draw_shadow_and_clear(frame: &mut Frame, rect: Rect, theme: &Theme) {
    let shadow = Rect::new(
        rect.x.saturating_add(1),
        rect.y.saturating_add(1),
        rect.width,
        rect.height,
    );
    frame.render_widget(Clear, shadow);
    frame.render_widget(
        Block::default().style(Style::default().bg(theme.shadow())),
        shadow,
    );
    frame.render_widget(Clear, rect);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width.saturating_sub(width)) / 2,
        area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    )
}

fn input_line<'a>(
    value: &str,
    cursor: usize,
    width: usize,
    masked: bool,
    placeholder: &str,
    theme: &Theme,
) -> Line<'a> {
    let width = width.saturating_sub(2);
    if value.is_empty() {
        return Line::from(vec![
            Span::raw(" "),
            Span::styled(
                theme.icons.cursor,
                Style::default().fg(theme.bg()).bg(theme.blue()),
            ),
            Span::styled(
                format!(" {placeholder}"),
                Style::default()
                    .fg(theme.muted())
                    .add_modifier(Modifier::ITALIC),
            ),
        ]);
    }

    let characters = value.chars().collect::<Vec<_>>();
    let cursor = cursor.min(characters.len());
    let max = width.saturating_sub(1).max(1);
    let start = if cursor >= max { cursor + 1 - max } else { 0 };
    let end = (start + max).min(characters.len());
    let mut spans = vec![Span::raw(" ")];
    if start > 0 {
        spans.push(Span::styled("…", Style::default().fg(theme.muted())));
    }
    for (index, original) in characters.iter().enumerate().take(end).skip(start) {
        let character = if masked {
            if theme.ascii { '*' } else { '•' }
        } else {
            *original
        };
        let style = if index == cursor {
            Style::default().fg(theme.bg()).bg(theme.blue())
        } else {
            Style::default().fg(theme.fg())
        };
        spans.push(Span::styled(character.to_string(), style));
    }
    if cursor == characters.len() {
        spans.push(Span::styled(
            theme.icons.cursor,
            Style::default().fg(theme.bg()).bg(theme.blue()),
        ));
    }
    Line::from(spans)
}
