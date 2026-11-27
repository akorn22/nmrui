//! Rounded floating modals with a dim drop shadow.

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap},
};
use unicode_width::UnicodeWidthStr;

use crate::action::SecretKind;
use crate::app::App;
use crate::keymap::Context;
use crate::nm::{NewProfileKind, SecurityKind};
use crate::state::connect::{ConnectFlow, Remember};
use crate::state::mode::{Chooser, ConnectionEditor, Details, Mode};
use crate::theme::Theme;
use crate::ui::Ui;

/// Smallest modal width, borders included.
///
/// It is a round, comfortable floor: wider than the longest small footer
/// (`Enter connect    Esc cancel`, 27 cells) plus its borders, and wide enough
/// for the password and filter prompts to keep their input rows usable.
const MODAL_MIN_WIDTH: u16 = 36;

/// Blank cells kept between the content and each side border.
///
/// The content rows already start with their own one-cell indent (the left
/// padding), so [`modal_rect`] only adds the matching right-hand cell. The two
/// together give the widest row a blank cell before the right border.
const MODAL_PADDING: u16 = 1;

/// Margin kept between a modal and the screen edge, in cells.
const MODAL_MARGIN: u16 = 2;

/// Blank rows between a modal's body and its key-hint footer.
const FOOTER_GAP: u16 = 1;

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
                flow.kind(),
                flow.input().value(),
                flow.input().cursor(),
                flow.remember(),
            );
        }
        Mode::Connect(ConnectFlow::InFlight(flow)) => {
            draw_in_flight(frame, ui, area, flow.target().label(), flow.started());
        }
        Mode::Connect(ConnectFlow::Failed(flow)) => {
            draw_failed(frame, ui, area, flow.target().label(), flow.error());
        }
        Mode::ConfirmForget(confirm) => draw_confirm(frame, ui, area, confirm.name()),
        Mode::Chooser(chooser) => draw_chooser(frame, ui, area, chooser),
        Mode::ImportPath(path) => draw_import_path(frame, ui, area, path.query(), path.cursor()),
        Mode::Editor(editor) => draw_editor(frame, ui, area, editor),
        Mode::ProfileEditor(editor) => crate::ui::form::draw(frame, ui, area, editor),
        Mode::NewProfileEditor(editor) => crate::ui::form::draw(frame, ui, area, editor),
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
    let content_width = lines.iter().map(line_width).max().unwrap_or(0);
    let rect = modal_rect(
        area,
        content_width,
        content_height(lines.len() as u16, false),
    );
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .style(Style::default().bg(theme.surface())),
        rect,
    );
}

fn draw_password(frame: &mut Frame, ui: &Ui, area: Rect, target: &str, value: &str, cursor: usize) {
    let theme = &ui.theme;
    let title = format!(" Connect · {target} ");
    let label = Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.lock),
            Style::default().fg(theme.yellow()),
        ),
        Span::styled("Password", Style::default().fg(theme.fg())),
    ]);
    let placeholder = input_line("", 0, 0, true, "enter password", theme);
    let footer = "Enter connect    Esc cancel";
    let content_width = text_width(&title)
        .max(line_width(&label))
        .max(line_width(&placeholder))
        .max(text_width(footer));
    let rect = modal_rect(area, content_width, content_height(2, true));
    let block = modal_block(title, theme.blue(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let rows = Layout::vertical([Constraint::Length(1); 4]).split(inner);

    frame.render_widget(Paragraph::new(label), rows[0]);
    frame.render_widget(
        Paragraph::new(input_line(
            value,
            cursor,
            rows[1].width as usize,
            true,
            "enter password",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        rows[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[3],
    );
}

/// NetworkManager's own secret request, visually distinct from nmrui's connect
/// prompt so the two are not confused.
fn draw_agent_password(
    frame: &mut Frame,
    ui: &Ui,
    area: Rect,
    kind: &SecretKind,
    value: &str,
    cursor: usize,
    remember: Option<Remember>,
) {
    let theme = &ui.theme;
    let (title, label_text, message, placeholder) = match kind {
        SecretKind::WifiPsk { ssid } => (
            format!(" NetworkManager · password for {ssid} "),
            "NetworkManager is asking for the password".to_owned(),
            None,
            "enter password",
        ),
        SecretKind::Vpn { name, key, message } => (
            format!(" VPN · {name} "),
            if key == "password" {
                "Password".to_owned()
            } else {
                key.clone()
            },
            message.clone(),
            "enter secret",
        ),
    };
    let label = Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.lock),
            Style::default().fg(theme.yellow()),
        ),
        Span::styled(label_text, Style::default().fg(theme.fg())),
    ]);
    let message_line = message.map(|message| {
        Line::from(vec![
            Span::raw(" "),
            Span::styled(message, Style::default().fg(theme.muted())),
        ])
    });
    let remember_line = remember.map(|remember| remember_line(remember, theme));
    let placeholder_line = input_line("", 0, 0, true, placeholder, theme);
    let toggle_chord = if remember.is_some() {
        ui.keymap()
            .bindings(Context::AgentPrompt)
            .first_chord("toggle_remember")
    } else {
        None
    };
    let footer = match toggle_chord {
        Some(chord) => format!(
            "Enter submit    {} remember    Esc cancel",
            chord.label(ui.theme.ascii)
        ),
        None => "Enter submit    Esc cancel".to_owned(),
    };
    let body = 1 + u16::from(message_line.is_some()) + 1 + u16::from(remember_line.is_some());
    let content_width = text_width(&title)
        .max(line_width(&label))
        .max(message_line.as_ref().map_or(0, line_width))
        .max(line_width(&placeholder_line))
        .max(remember_line.as_ref().map_or(0, line_width))
        .max(text_width(&footer));
    let rect = modal_rect(area, content_width, content_height(body, true));
    let block = modal_block(title, theme.yellow(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < body + 2 {
        return;
    }

    let rows = Layout::vertical(vec![Constraint::Length(1); body as usize + 2]).split(inner);

    let mut row = 0;
    frame.render_widget(Paragraph::new(label), rows[row]);
    row += 1;
    if let Some(message_line) = message_line {
        frame.render_widget(Paragraph::new(message_line), rows[row]);
        row += 1;
    }
    frame.render_widget(
        Paragraph::new(input_line(
            value,
            cursor,
            rows[row].width as usize,
            true,
            placeholder,
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        rows[row],
    );
    row += 1;
    if let Some(remember_line) = remember_line {
        frame.render_widget(Paragraph::new(remember_line), rows[row]);
    }
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[body as usize + 1],
    );
}

/// The `[x] remember in wallet` row of the agent prompt.
fn remember_line(remember: Remember, theme: &Theme) -> Line<'static> {
    match remember {
        Remember::Available(checked) => {
            let mark = if checked { 'x' } else { ' ' };
            Line::from(vec![
                Span::styled(" ", Style::default()),
                Span::styled(format!("[{mark}] "), Style::default().fg(theme.fg())),
                Span::styled("remember in wallet", Style::default().fg(theme.fg())),
            ])
        }
        Remember::Unavailable => Line::from(vec![
            Span::styled(" ", Style::default()),
            Span::styled("[ ] ", Style::default().fg(theme.muted())),
            Span::styled("remember", Style::default().fg(theme.muted())),
            Span::styled(" (wallet unavailable)", Style::default().fg(theme.muted())),
        ]),
    }
}

fn draw_filter(frame: &mut Frame, app: &App, ui: &Ui, area: Rect, query: &str, cursor: usize) {
    let theme = &ui.theme;
    let title = format!(" Filter · {} ", app.nav().tab().label());
    let label = Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.search),
            Style::default().fg(theme.purple()),
        ),
        Span::styled("Filter", Style::default().fg(theme.fg())),
    ]);
    let placeholder = input_line("", 0, 0, false, "type to filter", theme);
    let footer = "Enter apply    Esc cancel";
    let content_width = text_width(&title)
        .max(line_width(&label))
        .max(line_width(&placeholder))
        .max(text_width(footer));
    let rect = modal_rect(area, content_width, content_height(2, true));
    let block = modal_block(title, theme.purple(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let rows = Layout::vertical([Constraint::Length(1); 4]).split(inner);

    frame.render_widget(Paragraph::new(label), rows[0]);
    frame.render_widget(
        Paragraph::new(input_line(
            query,
            cursor,
            rows[1].width as usize,
            false,
            "type to filter",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        rows[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[3],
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
    let title = " Connecting ".to_owned();
    let footer = key_footer(ui, Context::InFlight, &[("cancel", "to cancel")]);
    let content_width = text_width(&title)
        .max(text_width(&target) + 3)
        .max(text_width(&footer));
    let rect = modal_rect(area, content_width, content_height(1, true));
    let block = modal_block(title, theme.yellow(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 3 {
        return;
    }

    let elapsed = started.elapsed().as_millis();
    let spinner = theme.spinner(elapsed);
    let rows = Layout::vertical([Constraint::Length(1); 3]).split(inner);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {spinner} "), Style::default().fg(theme.yellow())),
            Span::styled(target, Style::default().fg(theme.fg())),
        ]))
        .alignment(Alignment::Center),
        rows[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[2],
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
    let title = " Connection failed ".to_owned();
    let label = Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.disconnected),
            Style::default().fg(theme.red()),
        ),
        Span::styled(target, Style::default().fg(theme.fg())),
    ]);
    let message = error.to_string();
    let footer = key_footer(
        ui,
        Context::Failed,
        &[("retry", "retry"), ("close", "close")],
    );
    let content_width = text_width(&title)
        .max(line_width(&label))
        .max(text_width(&message))
        .max(text_width(&footer));
    // The message wraps, so its height depends on the width the modal ends up
    // with; measure the wrap at the width the modal will have.
    let provisional = modal_rect(area, content_width, content_height(1, true));
    let message_rows = wrap_rows(&message, provisional.width.saturating_sub(2));
    let rect = modal_rect(area, content_width, content_height(1 + message_rows, true));
    let block = modal_block(title, theme.red(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(message_rows),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(Paragraph::new(label), rows[0]);
    frame.render_widget(
        Paragraph::new(message)
            .wrap(Wrap { trim: true })
            .style(Style::default().fg(theme.red())),
        rows[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[3],
    );
}

fn draw_confirm(frame: &mut Frame, ui: &Ui, area: Rect, name: &str) {
    let theme = &ui.theme;
    let title = format!(" Forget · {name} ");
    let body = [
        "Delete this saved profile?",
        "Its secrets and settings will be removed from NetworkManager.",
    ];
    let footer = key_footer(
        ui,
        Context::Confirm,
        &[("confirm", "forget"), ("cancel", "cancel")],
    );
    let content_width = text_width(&title)
        .max(body.iter().map(|line| text_width(line)).max().unwrap_or(0))
        .max(text_width(&footer));
    let rect = modal_rect(area, content_width, content_height(2, true));
    let block = modal_block(title, theme.red(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let lines = vec![
        Line::from(Span::styled(body[0], Style::default().fg(theme.fg()))),
        Line::from(Span::styled(body[1], Style::default().fg(theme.muted()))),
        Line::from(""),
        Line::from(Span::styled(footer, Style::default().fg(theme.muted()))),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .alignment(Alignment::Center)
            .style(Style::default().bg(theme.surface())),
        inner,
    );
}

/// Ask for the path of a wg-quick file to import.
fn draw_import_path(frame: &mut Frame, ui: &Ui, area: Rect, value: &str, cursor: usize) {
    let theme = &ui.theme;
    let title = " Import file ".to_owned();
    let label = Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.dot),
            Style::default().fg(theme.cyan()),
        ),
        Span::styled("Path", Style::default().fg(theme.fg())),
    ]);
    let placeholder = input_line("", 0, 0, true, "path to .conf or .ovpn file", theme);
    let footer = "Enter load    Esc cancel";
    let content_width = text_width(&title)
        .max(line_width(&label))
        .max(line_width(&placeholder))
        .max(text_width(footer));
    let rect = modal_rect(area, content_width, content_height(2, true));
    let block = modal_block(title, theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < 4 {
        return;
    }

    let rows = Layout::vertical([Constraint::Length(1); 4]).split(inner);
    frame.render_widget(Paragraph::new(label), rows[0]);
    frame.render_widget(
        Paragraph::new(input_line(
            value,
            cursor,
            rows[1].width as usize,
            true,
            "path to .conf or .ovpn file",
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        rows[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[3],
    );
}

fn draw_chooser(frame: &mut Frame, ui: &Ui, area: Rect, chooser: &Chooser) {
    let theme = &ui.theme;
    let title = " New profile ".to_owned();
    let bindings = ui.keymap().bindings(Context::Chooser);
    let options = NewProfileKind::ALL.map(|kind| {
        let command = match kind {
            NewProfileKind::Wifi => "wifi",
            NewProfileKind::Ethernet => "ethernet",
            NewProfileKind::Wireguard => "wireguard",
        };
        let key = bindings
            .first_chord(command)
            .map_or_else(String::new, |chord| chord.label(theme.ascii));
        (kind, key)
    });
    let import_key = bindings
        .first_chord("import")
        .map_or_else(String::new, |chord| chord.label(theme.ascii));
    let import_row = format!(" {import_key}  Import file…");
    let footer = key_footer(
        ui,
        Context::Chooser,
        &[("confirm", "choose"), ("cancel", "cancel")],
    );
    let content_width = options
        .iter()
        .map(|(kind, key)| text_width(&format!(" {key}  {}", kind.label())))
        .chain([
            text_width(&import_row),
            text_width(&title),
            text_width(&footer),
        ])
        .max()
        .unwrap_or(0);

    let body = NewProfileKind::ALL.len() as u16 + 1;
    let rect = modal_rect(area, content_width, content_height(body, true));
    let block = modal_block(title, theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < body + 2 {
        return;
    }

    let rows = Layout::vertical(vec![Constraint::Length(1); (body + 2) as usize]).split(inner);
    for (index, (kind, key)) in options.iter().enumerate() {
        let selected = *kind == chooser.selected();
        let row_style = if selected {
            Style::default().bg(theme.selection())
        } else {
            Style::default()
        };
        let line = Line::from(vec![
            Span::raw(" "),
            Span::styled(format!("{key}  "), Style::default().fg(theme.yellow())),
            Span::styled(kind.label(), Style::default().fg(theme.fg())),
        ]);
        frame.render_widget(Paragraph::new(line).style(row_style), rows[index]);
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                format!("{import_key}  "),
                Style::default().fg(theme.yellow()),
            ),
            Span::styled("Import file…", Style::default().fg(theme.fg())),
        ])),
        rows[NewProfileKind::ALL.len()],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[body as usize + 1],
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

    let label = if add {
        Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.wifi),
                Style::default().fg(theme.blue()),
            ),
            Span::styled(editor.kind().field_label(), Style::default().fg(theme.fg())),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                format!(" {} ", theme.icons.saved),
                Style::default().fg(theme.cyan()),
            ),
            Span::styled(editor.kind().field_label(), Style::default().fg(theme.fg())),
        ])
    };
    let placeholder = if add {
        "enter hidden SSID"
    } else {
        "enter a new name"
    };
    let placeholder_line = input_line("", 0, 0, false, placeholder, theme);

    let footer = if !add {
        "Enter save    Esc cancel"
    } else if existing {
        "Enter connect    Esc cancel"
    } else {
        "Enter connect    Tab change security    Esc cancel"
    };

    // The add form carries one extra line describing the security choice.
    let extra = add.then(|| {
        if existing {
            Line::from(vec![
                Span::styled(
                    format!(" {} ", theme.icons.saved),
                    Style::default().fg(theme.cyan()),
                ),
                Span::styled(
                    "Existing saved profile will be reused",
                    Style::default().fg(theme.fg()),
                ),
                Span::styled(
                    "   (security is unchanged)",
                    Style::default().fg(theme.muted()),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled(
                    format!(" {} ", theme.icons.lock),
                    Style::default().fg(theme.yellow()),
                ),
                Span::styled(
                    format!(
                        "Security: {}",
                        editor.security().unwrap_or(SecurityKind::Open).label()
                    ),
                    Style::default().fg(theme.fg()),
                ),
                Span::styled(
                    "   (Tab / Shift-Tab to change)",
                    Style::default().fg(theme.muted()),
                ),
            ])
        }
    });

    let mut content_width = text_width(&title)
        .max(line_width(&label))
        .max(line_width(&placeholder_line))
        .max(text_width(footer));
    if let Some(extra) = &extra {
        content_width = content_width.max(line_width(extra));
    }

    let body = if add { 3 } else { 2 };
    let rect = modal_rect(area, content_width, content_height(body, true));
    let block = modal_block(title, color, theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height < body + 2 {
        return;
    }

    let mut constraints = vec![Constraint::Length(1); body as usize];
    constraints.push(Constraint::Length(1));
    constraints.push(Constraint::Length(1));
    let rows = Layout::vertical(constraints).split(inner);

    frame.render_widget(Paragraph::new(label), rows[0]);
    frame.render_widget(
        Paragraph::new(input_line(
            editor.name(),
            editor.cursor(),
            rows[1].width as usize,
            false,
            placeholder,
            theme,
        ))
        .style(Style::default().bg(theme.surface())),
        rows[1],
    );
    if let Some(extra) = extra {
        frame.render_widget(Paragraph::new(extra), rows[2]);
    }
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer,
            Style::default().fg(theme.muted()),
        )))
        .alignment(Alignment::Center),
        rows[body as usize + 1],
    );
}

fn draw_details(frame: &mut Frame, ui: &Ui, area: Rect, details: &Details) {
    let theme = &ui.theme;
    let title = format!(" {} ", details.title());
    let rows = details.rows();
    let label_width = 14usize;
    let value_width = rows
        .iter()
        .map(|(_, value)| UnicodeWidthStr::width(value.as_str()))
        .max()
        .unwrap_or(0);
    let content_width = text_width(&title).max((1 + label_width + value_width) as u16);
    let rect = modal_rect(
        area,
        content_width,
        content_height(rows.len() as u16, false),
    );
    let block = modal_block(title, theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let label_width = label_width.min(inner.width as usize / 3);
    let lines = rows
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
    let rows = ui.keymap().browse().help_rows(theme.ascii);
    let title = " Keybindings ".to_owned();
    let key_width = 18usize;
    let description_width = rows
        .iter()
        .map(|(_, description)| UnicodeWidthStr::width(*description))
        .max()
        .unwrap_or(0);
    let content_width = text_width(&title).max((1 + key_width + description_width) as u16);
    let rect = modal_rect(
        area,
        content_width,
        content_height(rows.len() as u16, false),
    );
    let block = modal_block(title, theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);

    let key_width = key_width.min(inner.width as usize / 2);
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

/// Build a modal footer from a context's first chords, e.g.
/// `⏎ forget    Esc cancel`. Commands that are unbound are omitted.
fn key_footer(ui: &Ui, context: Context, parts: &[(&str, &str)]) -> String {
    parts
        .iter()
        .filter_map(|(command, verb)| {
            let chord = ui.keymap().bindings(context).first_chord(command)?;
            Some(format!("{} {verb}", chord.label(ui.theme.ascii)))
        })
        .collect::<Vec<_>>()
        .join("    ")
}

pub(crate) fn modal_block<'a>(
    title: String,
    color: ratatui::style::Color,
    theme: &Theme,
) -> Block<'a> {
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

pub(crate) fn draw_shadow_and_clear(frame: &mut Frame, rect: Rect, theme: &Theme) {
    // The shadow is the one-cell strip to the right of the modal and the
    // one-row strip below it, offset by one cell as before. Only the background
    // is set, so the symbols and foregrounds underneath stay visible.
    let right = Rect::new(
        rect.x.saturating_add(rect.width),
        rect.y.saturating_add(1),
        1,
        rect.height,
    );
    let bottom = Rect::new(
        rect.x.saturating_add(1),
        rect.y.saturating_add(rect.height),
        rect.width,
        1,
    );
    let shadow = Style::default().bg(theme.shadow());
    frame.buffer_mut().set_style(right, shadow);
    frame.buffer_mut().set_style(bottom, shadow);
    frame.render_widget(Clear, rect);
}

/// Size and center a modal around content that is `content_width` cells wide
/// (the widest of its title, body and footer) and `content_height` rows tall.
///
/// The content width already includes the rows' one-cell left indent, so the
/// rect adds [`MODAL_PADDING`] blank cells on the right plus one border cell on
/// each side, keeps at least [`MODAL_MIN_WIDTH`] cells, and leaves a
/// [`MODAL_MARGIN`]-cell margin to the screen edge. Content larger than the
/// screen is clipped, never overflowing.
fn modal_rect(area: Rect, content_width: u16, content_height: u16) -> Rect {
    let max_width = area.width.saturating_sub(MODAL_MARGIN * 2).max(1);
    let max_height = area.height.saturating_sub(MODAL_MARGIN * 2).max(1);
    let width = content_width
        .saturating_add(MODAL_PADDING)
        .saturating_add(2)
        .max(MODAL_MIN_WIDTH)
        .min(max_width);
    let height = content_height.saturating_add(2).min(max_height);
    centered(area, width, height)
}

/// Height of a modal's content for `body` rows plus an optional footer, which
/// is preceded by exactly one blank row. There is no blank row at the top or
/// bottom.
fn content_height(body: u16, footer: bool) -> u16 {
    if footer { body + FOOTER_GAP + 1 } else { body }
}

/// Display width of a plain string, in cells.
fn text_width(text: &str) -> u16 {
    UnicodeWidthStr::width(text) as u16
}

/// Display width of a styled line, in cells.
fn line_width(line: &Line) -> u16 {
    line.spans
        .iter()
        .map(|span| UnicodeWidthStr::width(span.content.as_ref()))
        .sum::<usize>() as u16
}

/// Rows `text` needs when word-wrapped to `width` cells.
///
/// This mirrors the greedy wrap of `Paragraph`: words break at whitespace, and
/// a word wider than the line is split across rows.
fn wrap_rows(text: &str, width: u16) -> u16 {
    let width = width.max(1) as usize;
    let mut rows = 1u16;
    let mut used = 0usize;
    for word in text.split_whitespace() {
        let word = UnicodeWidthStr::width(word);
        if used == 0 {
            used = word;
        } else if used + 1 + word <= width {
            used += 1 + word;
        } else {
            rows += 1;
            used = word;
        }
        while used > width {
            rows += 1;
            used -= width;
        }
    }
    rows
}

pub(crate) fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width.saturating_sub(width)) / 2,
        area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    )
}

pub(crate) fn input_line<'a>(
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

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend, layout::Rect};

    use super::{
        MODAL_MIN_WIDTH, MODAL_PADDING, content_height, draw_confirm, draw_help, modal_rect,
        text_width, wrap_rows,
    };
    use crate::theme::Theme;
    use crate::ui::Ui;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn modal_rect_adds_a_border_and_padding_around_the_content() {
        let area = Rect::new(0, 0, 100, 28);
        let rect = modal_rect(area, 40, 3);
        // Content, one right-padding cell (the left padding is the row indent)
        // and one border cell on each side.
        assert_eq!(rect.width, 40 + MODAL_PADDING + 2);
        assert_eq!(rect.height, 3 + 2);
        assert_eq!(rect, Rect::new(28, 11, 43, 5));
    }

    #[test]
    fn modal_rect_keeps_a_minimum_width() {
        let area = Rect::new(0, 0, 100, 28);
        let rect = modal_rect(area, 8, 1);
        assert_eq!(rect.width, MODAL_MIN_WIDTH);
        // The minimum is centred like any other width.
        assert_eq!(rect.x, (100 - MODAL_MIN_WIDTH) / 2);
    }

    #[test]
    fn modal_rect_clamps_to_the_screen_with_a_margin() {
        let area = Rect::new(0, 0, 100, 28);
        let rect = modal_rect(area, 500, 500);
        assert_eq!(rect, Rect::new(2, 2, 96, 24));
    }

    #[test]
    fn modal_rect_clips_on_a_tiny_screen() {
        let area = Rect::new(0, 0, 20, 8);
        let rect = modal_rect(area, 40, 10);
        assert_eq!(rect, Rect::new(2, 2, 16, 4));
        assert!(rect.right() <= area.right());
        assert!(rect.bottom() <= area.bottom());
    }

    #[test]
    fn content_height_leaves_one_blank_row_before_a_footer() {
        assert_eq!(content_height(2, false), 2);
        assert_eq!(content_height(2, true), 4);
        assert_eq!(content_height(1, true), 3);
    }

    #[test]
    fn wrap_rows_matches_a_greedy_wrap() {
        assert_eq!(wrap_rows("", 10), 1);
        assert_eq!(wrap_rows("short", 10), 1);
        // "one two three" is 13 cells, so it needs two rows at 10.
        assert_eq!(wrap_rows("one two three", 10), 2);
        // A word longer than the line is split across rows.
        assert_eq!(wrap_rows("abcdefghijklmnop", 5), 4);
    }

    #[test]
    fn shadow_keeps_the_symbols_under_it() {
        let area = Rect::new(0, 0, 80, 20);
        let backend = TestBackend::new(area.width, area.height);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let ui = Ui::new(Theme::new(false, false, false));

        let body = "Its secrets and settings will be removed from NetworkManager.";
        let content_width = text_width(" Forget · office ")
            .max(text_width("Delete this saved profile?"))
            .max(text_width(body))
            .max(text_width("Enter forget    Esc cancel"));
        let rect = modal_rect(area, content_width, content_height(2, true));

        terminal
            .draw(|frame| {
                let frame_area = frame.area();
                for y in frame_area.top()..frame_area.bottom() {
                    for x in frame_area.left()..frame_area.right() {
                        frame.buffer_mut()[(x, y)].set_symbol("X");
                    }
                }
                draw_confirm(frame, &ui, frame_area, "office");
            })
            .expect("draw frame");

        let buffer = terminal.backend().buffer();
        for y in rect.y + 1..=rect.y + rect.height {
            let cell = &buffer[(rect.x + rect.width, y)];
            assert_eq!(cell.symbol(), "X", "right shadow row {y}");
            assert_eq!(
                cell.bg,
                ui.theme.shadow(),
                "right shadow row {y} background"
            );
        }
        for x in rect.x + 1..=rect.x + rect.width {
            assert_eq!(
                buffer[(x, rect.y + rect.height)].symbol(),
                "X",
                "bottom shadow column {x}"
            );
        }
        // The modal itself is cleared rather than the cells around it.
        assert_ne!(buffer[(rect.x, rect.y)].symbol(), "X");
    }

    #[test]
    fn modal_rows_leave_a_cell_before_the_right_border() {
        let area = Rect::new(0, 0, 100, 28);
        let backend = TestBackend::new(area.width, area.height);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let ui = Ui::new(Theme::new(false, false, false));
        terminal
            .draw(|frame| draw_help(frame, &ui, frame.area()))
            .expect("draw frame");

        // Measure the modal the same way `draw_help` does.
        let rows = ui.keymap().browse().help_rows(false);
        let key_width = 18usize;
        let description_width = rows
            .iter()
            .map(|(_, description)| UnicodeWidthStr::width(*description))
            .max()
            .unwrap_or(0);
        let content_width =
            text_width(" Keybindings ").max((1 + key_width + description_width) as u16);
        let rect = modal_rect(
            area,
            content_width,
            content_height(rows.len() as u16, false),
        );
        let buffer = terminal.backend().buffer();
        let last_inside = rect.x + rect.width - 2;
        for y in rect.y + 1..rect.y + rect.height - 1 {
            assert_eq!(
                buffer[(last_inside, y)].symbol(),
                " ",
                "row {y} touches the right border"
            );
        }
    }

    #[test]
    fn modal_footer_uses_the_active_chords() {
        let table = "[confirm]\nconfirm = [\"F5\"]\n"
            .parse::<toml::Table>()
            .expect("parse keys");
        let (keymap, warnings) = crate::keymap::Keymap::from_config(&table);
        assert!(warnings.is_empty(), "{warnings:?}");
        let ui = Ui::with_keymap(Theme::new(false, false, false), keymap);
        assert_eq!(
            super::key_footer(
                &ui,
                crate::keymap::Context::Confirm,
                &[("confirm", "forget"), ("cancel", "cancel")]
            ),
            "F5 forget    Esc cancel"
        );
    }
}
