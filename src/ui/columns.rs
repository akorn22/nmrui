//! Content-sized column layout shared by every list row.
//!
//! Each list describes its columns with [`Column`] specs and measures the
//! widest content of each column across *all* of its rows, so the columns stay
//! aligned while scrolling. [`layout`] turns that measurement plus the
//! available width into one width per column: it grows the flex column when
//! there is room, shrinks it before dropping anything, drops optional columns
//! by priority, and only truncates the flex column as a last resort.

use ratatui::{
    style::Style,
    text::{Line, Span},
};
use unicode_width::UnicodeWidthStr;

/// Horizontal alignment of a column's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

/// Priority of a column that must stay: it is dropped only once every optional
/// column is gone.
pub const KEEP: u8 = 10;

/// One column of a list row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// Width floor. Flex columns shrink towards it.
    pub min: usize,
    /// Width cap; `None` is unbounded.
    pub max: Option<usize>,
    /// Alignment of the content inside the resolved width.
    pub align: Align,
    /// Drop order: lower values are dropped first.
    pub priority: u8,
    /// Whether the column may absorb leftover space. At most one per list.
    pub flex: bool,
    /// Optional detail columns are dropped first, before the flex column
    /// shrinks.
    pub optional: bool,
}

impl Column {
    /// A required column.
    #[must_use]
    pub const fn keep(min: usize, align: Align) -> Self {
        Self {
            min,
            max: None,
            align,
            priority: KEEP,
            flex: false,
            optional: false,
        }
    }

    /// An optional detail column, dropped in `priority` order before any
    /// required column starts to shrink.
    #[must_use]
    pub const fn optional(priority: u8, align: Align) -> Self {
        Self {
            min: 0,
            max: None,
            align,
            priority,
            flex: false,
            optional: true,
        }
    }

    /// The single column that may absorb leftover space. It is never dropped;
    /// when the list does not fit it is truncated instead.
    #[must_use]
    pub const fn flex(min: usize, align: Align) -> Self {
        Self {
            min,
            max: None,
            align,
            priority: KEEP,
            flex: true,
            optional: false,
        }
    }

    /// Cap this column at `max` cells.
    #[must_use]
    pub const fn capped(mut self, max: usize) -> Self {
        self.max = Some(max);
        self
    }
}

/// Resolve one width per column for `available` cells.
///
/// `natural[i]` is the widest content of column `i` across every row of the
/// list. A zero natural width hides the column. The widths, together with one
/// cell of gap between every pair of visible columns, never add up to more
/// than `available`.
#[must_use]
pub fn layout(specs: &[Column], natural: &[usize], available: usize) -> Vec<usize> {
    debug_assert_eq!(specs.len(), natural.len(), "one natural width per column");

    let mut widths = vec![0usize; specs.len()];
    for (index, spec) in specs.iter().enumerate() {
        let natural = natural[index];
        widths[index] = if natural == 0 {
            0
        } else {
            let capped = spec.max.map_or(natural, |max| natural.min(max));
            capped.max(spec.min)
        };
    }

    // 1. Room for everything: the slack goes to the flex column.
    if total(&widths) <= available {
        grow(specs, &mut widths, available);
        return widths;
    }

    // 2. Still too wide: drop optional detail columns, lowest priority first.
    //    They always go before the name column is allowed to shrink.
    if total(&widths) > available {
        let mut order: Vec<usize> = (0..specs.len())
            .filter(|index| specs[*index].optional && widths[*index] > 0)
            .collect();
        order.sort_by_key(|index| specs[*index].priority);
        for index in order {
            if total(&widths) <= available {
                break;
            }
            widths[index] = 0;
        }
    }

    // 3. Shrink the flex column from its natural width towards its minimum.
    if total(&widths) > available {
        let mut over = total(&widths) - available;
        for (spec, width) in specs.iter().zip(widths.iter_mut()) {
            if over == 0 {
                break;
            }
            if spec.flex {
                let take = width.saturating_sub(spec.min).min(over);
                *width -= take;
                over -= take;
            }
        }
    }

    // 4. Still too wide: drop the remaining non-flex columns, lowest priority
    //    first. The flex column is the name/SSID one and is truncated instead
    //    of dropped.
    if total(&widths) > available {
        let mut order: Vec<usize> = (0..specs.len())
            .filter(|index| !specs[*index].flex && widths[*index] > 0)
            .collect();
        order.sort_by_key(|index| specs[*index].priority);
        for index in order {
            if total(&widths) <= available {
                break;
            }
            widths[index] = 0;
        }
    }

    // 5. Nothing left to drop: truncate the flex column below its minimum so
    //    the row still fits.
    let over = total(&widths).saturating_sub(available);
    if over > 0
        && let Some(index) = specs.iter().position(|spec| spec.flex)
    {
        widths[index] = widths[index].saturating_sub(over);
    }

    // 6. Dropping may have freed enough room to widen the flex column again.
    grow(specs, &mut widths, available);
    widths
}

/// Cells used by `widths`, including the one-cell gaps between visible columns.
fn total(widths: &[usize]) -> usize {
    let visible = widths.iter().filter(|width| **width > 0).count();
    widths.iter().sum::<usize>() + visible.saturating_sub(1)
}

/// Cells used by `widths`, including the one-cell gaps between visible columns.
///
/// This is the natural width a list needs for these columns, which callers use
/// to size panes (like the sidebar) around their content.
#[must_use]
pub fn total_width(widths: &[usize]) -> usize {
    total(widths)
}

/// Hand leftover space to the flex column, if there is one.
fn grow(specs: &[Column], widths: &mut [usize], available: usize) {
    let left = available.saturating_sub(total(widths));
    if left == 0 {
        return;
    }
    for (index, spec) in specs.iter().enumerate() {
        if spec.flex && widths[index] > 0 {
            let cap = spec.max.unwrap_or(usize::MAX);
            widths[index] += left.min(cap.saturating_sub(widths[index]));
            break;
        }
    }
}

/// Truncate to `width` display cells, using an ellipsis when necessary.
#[must_use]
pub fn fit(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for character in text.chars() {
        let char_width = unicode_width::UnicodeWidthChar::width(character).unwrap_or(0);
        if used + char_width + 1 > width {
            break;
        }
        out.push(character);
        used += char_width;
    }
    out.push('…');
    out
}

/// Truncate and pad to exactly `width` display cells, aligned left.
#[must_use]
pub fn pad(text: &str, width: usize) -> String {
    let fitted = fit(text, width);
    let used = UnicodeWidthStr::width(fitted.as_str());
    let mut out = fitted;
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Truncate and pad to exactly `width` display cells, aligned right.
#[must_use]
pub fn pad_right(text: &str, width: usize) -> String {
    let fitted = fit(text, width);
    let used = UnicodeWidthStr::width(fitted.as_str());
    let mut out = String::with_capacity(width);
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out.push_str(&fitted);
    out
}

/// Format `text` to exactly `width` cells with the given alignment.
#[must_use]
pub fn place(text: &str, width: usize, align: Align) -> String {
    match align {
        Align::Left => pad(text, width),
        Align::Right => pad_right(text, width),
    }
}

/// One styled, untruncated column value ready to be laid out.
#[derive(Debug, Clone)]
pub struct Cell {
    pub text: String,
    pub style: Style,
}

impl Cell {
    /// Build a cell from its content and style.
    #[must_use]
    pub fn new(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }
}

/// Join resolved columns into a line, skipping hidden ones and separating the
/// rest with a single space.
#[must_use]
pub fn line<'a>(widths: &[usize], specs: &[Column], cells: Vec<Cell>) -> Line<'a> {
    let mut spans: Vec<Span<'a>> = Vec::new();
    for (index, cell) in cells.into_iter().enumerate() {
        let width = widths.get(index).copied().unwrap_or(0);
        if width == 0 {
            continue;
        }
        if !spans.is_empty() {
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(
            place(&cell.text, width, specs[index].align),
            cell.style,
        ));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::{Align, Column, fit, layout, pad_right, place, total};
    use unicode_width::UnicodeWidthStr;

    fn total_of(widths: &[usize]) -> usize {
        total(widths)
    }

    #[test]
    fn natural_widths_are_kept_when_they_fit() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(6, Align::Left),
            Column::keep(0, Align::Right),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 10, 5, 4];
        let widths = layout(&specs, &natural, total_of(&natural));
        assert_eq!(widths, natural);
    }

    #[test]
    fn leftover_space_goes_to_the_flex_column() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(6, Align::Left),
            Column::keep(0, Align::Right),
        ];
        let natural = [2, 10, 5];
        let widths = layout(&specs, &natural, total_of(&natural) + 7);
        assert_eq!(widths, [2, 17, 5]);
        // Beyond the flex cap the rest stays as trailing padding.
        let capped = [
            Column::keep(2, Align::Left),
            Column::flex(6, Align::Left).capped(12),
            Column::keep(0, Align::Right),
        ];
        let widths = layout(&capped, &natural, total_of(&natural) + 7);
        assert_eq!(widths, [2, 12, 5]);
        assert!(total_of(&widths) <= total_of(&natural) + 7);
    }

    #[test]
    fn optional_columns_drop_before_the_flex_shrinks() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(4, Align::Left),
            Column::keep(0, Align::Right),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 20, 6, 8];
        let widths = layout(&specs, &natural, total_of(&natural) - 9);
        // The optional column went, so the flex column stays at natural width.
        assert_eq!(widths, [2, 20, 6, 0]);
    }

    #[test]
    fn optional_columns_are_dropped_before_the_name_is_cut() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(6, Align::Left),
            Column::keep(0, Align::Right),
            Column::optional(1, Align::Right),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 20, 5, 8, 8];
        // Fits the full 20-cell name once both optional columns are gone.
        let widths = layout(&specs, &natural, 29);
        assert_eq!(widths, [2, 20, 5, 0, 0]);
    }

    #[test]
    fn name_is_truncated_only_after_optional_columns_are_gone() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(6, Align::Left),
            Column::keep(0, Align::Right),
            Column::optional(1, Align::Right),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 20, 5, 8, 8];
        // All optional columns are gone and the name still does not fit.
        let widths = layout(&specs, &natural, 20);
        assert_eq!(widths, [2, 11, 5, 0, 0]);
    }

    #[test]
    fn optional_drops_follow_priority() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(4, Align::Left),
            Column::optional(1, Align::Right),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 10, 5, 5];
        // Only the lowest priority optional column has to go.
        let widths = layout(&specs, &natural, 19);
        assert_eq!(widths[3], 0, "lowest priority column should be dropped");
        assert_eq!(widths[2], 5, "higher priority column should stay");
        // Squeeze harder: both optional columns go.
        let widths = layout(&specs, &natural, 15);
        assert_eq!(widths[2], 0);
        assert_eq!(widths[3], 0);
    }

    #[test]
    fn output_never_exceeds_available_width() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(4, Align::Left),
            Column::keep(0, Align::Right),
            Column::optional(1, Align::Right),
            Column::optional(0, Align::Right),
            Column::keep(0, Align::Right),
        ];
        let natural = [2, 40, 6, 17, 8, 1];
        for available in 0..=total_of(&natural) {
            let widths = layout(&specs, &natural, available);
            assert!(
                total_of(&widths) <= available,
                "available {available}: {widths:?} uses {}",
                total_of(&widths)
            );
        }
    }

    #[test]
    fn empty_columns_are_hidden() {
        let specs = [
            Column::keep(2, Align::Left),
            Column::flex(4, Align::Left),
            Column::optional(0, Align::Right),
        ];
        let natural = [2, 6, 0];
        let widths = layout(&specs, &natural, 100);
        assert_eq!(widths[2], 0);
    }

    #[test]
    fn min_width_is_respected_when_shrinking() {
        let specs = [Column::flex(8, Align::Left), Column::keep(0, Align::Right)];
        let natural = [20, 5];
        // Fits once the flex column reaches its minimum, without any drop.
        let widths = layout(&specs, &natural, 14);
        assert_eq!(widths, [8, 5]);
    }

    #[test]
    fn columns_are_dropped_when_flex_is_at_its_minimum() {
        let specs = [Column::flex(8, Align::Left), Column::keep(0, Align::Right)];
        let natural = [20, 5];
        // The flex column cannot shrink below 8, so the state column goes.
        let widths = layout(&specs, &natural, 10);
        assert_eq!(widths[1], 0);
        // The freed space is handed back to the flex column.
        assert_eq!(widths[0], 10);
    }

    #[test]
    fn wide_glyphs_are_measured_in_display_cells() {
        // CJK and emoji glyphs are two cells wide each.
        assert_eq!(UnicodeWidthStr::width("日本語"), 6);
        assert_eq!(UnicodeWidthStr::width("🌐"), 2);
        assert_eq!(pad_right("日本語", 8), "  日本語");
        assert_eq!(place("🌐", 4, Align::Left), "🌐  ");
        assert_eq!(fit("日本語", 4), "日…");

        let specs = [Column::keep(0, Align::Left)];
        let widths = layout(&specs, &[6], 6);
        assert_eq!(widths, [6]);
    }
}
