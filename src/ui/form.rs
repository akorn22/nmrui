//! Large centered form used by the saved-profile editor.

use ratatui::{
    Frame,
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};
use unicode_width::UnicodeWidthStr;

use crate::state::form::{
    EditBuffer, EditorStyle, Field, FieldKey, FormState, ProfileEditor, Section,
};
use crate::theme::Theme;
use crate::ui::Ui;
use crate::ui::columns::{fit, pad};
use crate::ui::list::visible_range;
use crate::ui::modals::{centered, draw_shadow_and_clear, input_line, modal_block};

/// The form is allowed to grow to this width; the terminal keeps a two-cell
/// margin on each side.
const FORM_MAX_WIDTH: u16 = 100;

/// Draw the profile editor.
pub fn draw<S: EditorStyle>(frame: &mut Frame, ui: &Ui, area: Rect, editor: &ProfileEditor<S>) {
    let theme = &ui.theme;
    let form = editor.form();
    let title = editor.title();

    let rows = form_rows(form);
    let body_height = rows.len() as u16;
    let rect = form_rect(area, body_height);
    let block = modal_block(title, theme.cyan(), theme);
    let inner = block.inner(rect);
    draw_shadow_and_clear(frame, rect, theme);
    frame.render_widget(block, rect);
    if inner.height == 0 {
        return;
    }

    let body_area = inner;

    let cursor_row = rows
        .iter()
        .position(|row| matches!(row, FormRow::Field(index) if *index == form.cursor()))
        .unwrap_or(0);
    let (start, end) = visible_range(body_area.height as usize, cursor_row, rows.len());
    let label_width = form
        .fields()
        .iter()
        .enumerate()
        .filter(|(index, _)| !form.is_hidden(*index))
        .map(|(_, field)| UnicodeWidthStr::width(field.label()))
        .max()
        .unwrap_or(0);

    for (row, slot) in rows[start..end].iter().zip(body_area.y..body_area.bottom()) {
        let row_area = Rect::new(body_area.x, slot, body_area.width, 1);
        match row {
            FormRow::Section(section) => {
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        section_header(*section, row_area.width),
                        Style::default().fg(theme.muted()),
                    ))),
                    row_area,
                );
            }
            FormRow::Field(index) => {
                let Some(field) = form.fields().get(*index) else {
                    continue;
                };
                let selected = *index == form.cursor();
                if selected {
                    frame.buffer_mut().set_style(
                        row_area,
                        Style::default().bg(theme.selection()).fg(theme.fg()),
                    );
                }
                let editing = form
                    .editing()
                    .and_then(|(edit_index, buffer)| (edit_index == *index).then_some(buffer));
                let line = field_line(
                    field,
                    editing,
                    label_width,
                    row_area.width,
                    selected,
                    theme,
                    editor.secret_hint(),
                );
                frame.render_widget(
                    Paragraph::new(line).style(Style::default().bg(if selected {
                        theme.selection()
                    } else {
                        theme.surface()
                    })),
                    row_area,
                );
            }
            FormRow::Error(index) => {
                let Some(field) = form.fields().get(*index) else {
                    continue;
                };
                let Some(error) = field.error() else {
                    continue;
                };
                let indent = (3 + label_width + 2).min(row_area.width as usize);
                let width = (row_area.width as usize).saturating_sub(indent);
                let line = Line::from(vec![
                    Span::raw(" ".repeat(indent)),
                    Span::styled(fit(error, width), Style::default().fg(theme.red())),
                ]);
                frame.render_widget(
                    Paragraph::new(line).style(Style::default().bg(theme.surface())),
                    row_area,
                );
            }
        }
    }
}

/// One line of the form body.
#[derive(Debug, Clone, Copy)]
enum FormRow {
    Section(Section),
    Field(usize),
    Error(usize),
}

fn form_rows(form: &FormState) -> Vec<FormRow> {
    let mut rows = Vec::new();
    let mut section = None;
    for (index, field) in form.fields().iter().enumerate() {
        if form.is_hidden(index) {
            continue;
        }
        if section != Some(field.section()) {
            section = Some(field.section());
            rows.push(FormRow::Section(field.section()));
        }
        rows.push(FormRow::Field(index));
        if field.error().is_some() {
            rows.push(FormRow::Error(index));
        }
    }
    rows
}

fn field_line(
    field: &Field,
    editing: Option<EditBuffer<'_>>,
    label_width: usize,
    width: u16,
    selected: bool,
    theme: &Theme,
    secret_hint: &str,
) -> Line<'static> {
    let marker = if field.changed() {
        Span::styled("•", Style::default().fg(theme.yellow()))
    } else {
        Span::raw(" ")
    };
    let label_style = if selected {
        Style::default().fg(theme.fg())
    } else {
        Style::default().fg(theme.muted())
    };
    // Warning rows carry a full sentence; don't pad them to the longest field
    // label or the text is clipped on an 80-column terminal.
    let label_width = if matches!(
        field.key(),
        FieldKey::SecurityNoCaWarning | FieldKey::SecuritySystemDomainWarning
    ) {
        UnicodeWidthStr::width(field.label())
    } else {
        label_width
    };
    let mut spans = vec![
        Span::raw(" "),
        marker,
        Span::raw(" "),
        Span::styled(pad(field.label(), label_width), label_style),
        Span::raw("  "),
    ];

    let value_width = (width as usize).saturating_sub(3 + label_width + 2);
    match editing {
        Some(EditBuffer::Text(input)) => {
            spans.extend(
                input_line(input.value(), input.cursor(), value_width, false, "", theme).spans,
            );
        }
        Some(EditBuffer::Secret(input)) => {
            spans.extend(
                input_line(
                    input.value(),
                    input.cursor(),
                    value_width,
                    true,
                    secret_hint,
                    theme,
                )
                .spans,
            );
        }
        _ => {
            let value = field.display_value(theme.ascii);
            let style = if field.is_read_only() {
                Style::default().fg(theme.muted())
            } else {
                Style::default().fg(theme.fg())
            };
            spans.push(Span::styled(fit(&value, value_width), style));
        }
    }
    Line::from(spans)
}

fn section_header(section: Section, width: u16) -> String {
    let prefix = format!("── {} ", section.label());
    let prefix_width = UnicodeWidthStr::width(prefix.as_str());
    if width as usize <= prefix_width {
        return prefix.chars().take(width as usize).collect();
    }
    let mut out = prefix;
    out.extend(std::iter::repeat_n('─', width as usize - prefix_width));
    out
}

/// Size and center the form: at most [`FORM_MAX_WIDTH`] wide, never wider than
/// the screen minus its margin, and tall enough for its content up to the
/// screen minus two rows.
fn form_rect(area: Rect, content_height: u16) -> Rect {
    let width = FORM_MAX_WIDTH.min(area.width.saturating_sub(4)).max(1);
    let max_height = area.height.saturating_sub(2).max(1);
    let height = content_height.saturating_add(2).min(max_height);
    centered(area, width, height)
}
