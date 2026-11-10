//! Screen layout, pane sizing, and the minimum-size check.

use ratatui::layout::{Constraint, Layout, Rect};

use crate::app::App;
use crate::ui::{details, devices};

pub const MIN_WIDTH: u16 = 60;

/// Minimum terminal height.
///
/// With the old three-row bordered tabline and statusline, the chrome needed
/// `3 + 3 + 1 = 7` rows, so `18` left the body `11` rows. The bars are a single
/// row each now, so the chrome only needs `3`; `18 - 4 = 14` keeps the body at
/// the same eleven rows.
pub const MIN_HEIGHT: u16 = 14;

/// Narrowest sidebar. This is the width that shows `eth0 disconnected` in
/// full (a two-cell icon column, the interface and the longest device state,
/// plus the two border cells and the inter-column gaps).
pub const MIN_SIDEBAR_WIDTH: u16 = 22;

/// Main areas at least this wide put the details panel beside the list.
pub const DETAILS_WIDE_WIDTH: u16 = 120;

/// The details panel never takes more than this share of the main width.
pub const DETAILS_MAX_WIDTH_PCT: u16 = 45;

/// Minimum number of list rows kept when the panel is stacked below the list.
pub const DETAILS_LIST_MIN_ROWS: u16 = 5;

#[derive(Debug, Clone, Copy)]
pub struct Rects {
    pub tabline: Rect,
    pub sidebar: Rect,
    pub main: Rect,
    pub statusline: Rect,
    pub keyhints: Rect,
}

/// Split the terminal.
///
/// `sidebar_content` is the natural width of the widest sidebar row, without
/// the pane borders. Returns `None` when the terminal is too small.
#[must_use]
pub fn compute(area: Rect, sidebar_content: u16) -> Option<Rects> {
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        return None;
    }

    let vertical = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(area);

    let sidebar_width = sidebar_width(area.width, sidebar_content);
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

/// Width of the sidebar pane, borders included, for content that is
/// `content` cells wide.
///
/// Clamped to at least [`MIN_SIDEBAR_WIDTH`] and at most a third of the
/// terminal. When a very narrow terminal makes those two bounds conflict the
/// floor wins, because a sidebar narrower than that cannot show a device row.
#[must_use]
pub fn sidebar_width(area_width: u16, content: u16) -> u16 {
    let natural = content.saturating_add(2);
    let max = (area_width / 3).max(MIN_SIDEBAR_WIDTH);
    natural.clamp(MIN_SIDEBAR_WIDTH, max)
}

/// Where the inline details panel goes inside the main area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailsPlacement {
    /// Not enough room: the details stay a modal.
    Hidden,
    /// List on the left, panel on the right.
    Side { list: Rect, panel: Rect },
    /// List on top, panel below.
    Stacked { list: Rect, panel: Rect },
}

/// Decide where the inline details panel goes.
///
/// * A main area at least [`DETAILS_WIDE_WIDTH`] wide puts the list and panel
///   side by side. The panel keeps `panel_width` cells but never more than
///   [`DETAILS_MAX_WIDTH_PCT`] percent of `main`.
/// * Otherwise the panel stacks below the list as long as the list keeps at
///   least [`DETAILS_LIST_MIN_ROWS`] rows (or all of its rows, if it has
///   fewer) and the panel keeps every detail row.
/// * Elsewhere there is no panel and `e` falls back to the modal.
///
/// `panel_width` is the panel's natural width, borders included.
#[must_use]
pub fn details_placement(
    main: Rect,
    list_rows: usize,
    detail_rows: usize,
    panel_width: u16,
) -> DetailsPlacement {
    if main.width == 0 || main.height == 0 || detail_rows == 0 {
        return DetailsPlacement::Hidden;
    }

    if main.width >= DETAILS_WIDE_WIDTH {
        let cap = (u32::from(main.width) * u32::from(DETAILS_MAX_WIDTH_PCT) / 100) as u16;
        let panel_width = panel_width.min(cap);
        if panel_width > 0 {
            let list = Rect::new(main.x, main.y, main.width - panel_width, main.height);
            let panel = Rect::new(main.x + list.width, main.y, panel_width, main.height);
            return DetailsPlacement::Side { list, panel };
        }
    }

    let panel_height = (detail_rows as u16).saturating_add(2);
    let list_floor = (list_rows as u16).min(DETAILS_LIST_MIN_ROWS);
    let list_height = list_floor.saturating_add(2).max(2);
    if main.height >= list_height.saturating_add(panel_height) {
        let list = Rect::new(main.x, main.y, main.width, main.height - panel_height);
        let panel = Rect::new(main.x, main.y + list.height, main.width, panel_height);
        return DetailsPlacement::Stacked { list, panel };
    }

    DetailsPlacement::Hidden
}

/// A fully resolved frame: the pane rectangles, where the inline details panel
/// goes, and the rows it shows.
#[derive(Debug)]
pub struct FrameLayout {
    pub rects: Rects,
    pub details: DetailsPlacement,
    pub inline: Option<(String, Vec<(String, String)>)>,
}

/// Resolve the whole frame for `app` at `area`.
///
/// This is the single place that sizes the panes and places the details panel,
/// shared by the renderer and by [`App::details_panel_visible`] so `Details`
/// agrees with what is on screen. Returns `None` when `area` is too small.
#[must_use]
pub fn frame(app: &App, area: Rect) -> Option<FrameLayout> {
    let rects = compute(area, devices::natural_width(app.data()))?;
    let inline = app.inline_details();
    let details = inline
        .as_ref()
        .map_or(DetailsPlacement::Hidden, |(_, rows)| {
            details_placement(
                rects.main,
                app.current_list_len(),
                rows.len(),
                details::natural_width(rows),
            )
        });
    Some(FrameLayout {
        rects,
        details,
        inline,
    })
}

#[cfg(test)]
mod tests {
    use ratatui::layout::Rect;

    use super::{
        DETAILS_LIST_MIN_ROWS, DETAILS_MAX_WIDTH_PCT, DETAILS_WIDE_WIDTH, DetailsPlacement,
        MIN_SIDEBAR_WIDTH, details_placement, sidebar_width,
    };

    #[test]
    fn sidebar_grows_with_its_content() {
        // Short content still gets the floor.
        assert_eq!(sidebar_width(200, 6), MIN_SIDEBAR_WIDTH);
        // `eth0 disconnected` is 20 cells wide and needs a 22-cell pane.
        assert_eq!(sidebar_width(200, 20), 22);
        // Wider content widens the pane...
        assert_eq!(sidebar_width(200, 60), 62);
    }

    #[test]
    fn sidebar_is_capped_at_a_third_of_the_terminal() {
        let area_width = 120;
        let cap = area_width / 3;
        assert_eq!(sidebar_width(area_width, 200), cap);
        // At the minimum terminal width the cap and the floor collide and the
        // floor wins, so the sidebar stays readable.
        assert_eq!(sidebar_width(60, 20), MIN_SIDEBAR_WIDTH);
    }

    fn main(width: u16, height: u16) -> Rect {
        Rect::new(0, 0, width, height)
    }

    #[test]
    fn wide_main_area_splits_side_by_side() {
        let placement = details_placement(main(DETAILS_WIDE_WIDTH, 40), 6, 8, 30);
        match placement {
            DetailsPlacement::Side { list, panel } => {
                assert_eq!(list, Rect::new(0, 0, DETAILS_WIDE_WIDTH - 30, 40));
                assert_eq!(panel, Rect::new(DETAILS_WIDE_WIDTH - 30, 0, 30, 40));
            }
            other => panic!("expected side placement, got {other:?}"),
        }
    }

    #[test]
    fn wide_boundary_falls_back_to_stacking() {
        // One cell short of wide: the panel has to stack instead.
        let placement = details_placement(main(DETAILS_WIDE_WIDTH - 1, 40), 6, 8, 30);
        assert!(matches!(placement, DetailsPlacement::Stacked { .. }));
    }

    #[test]
    fn wide_panel_is_capped_at_its_share() {
        let width = 200;
        let cap = (width as u32 * DETAILS_MAX_WIDTH_PCT as u32 / 100) as u16;
        let placement = details_placement(main(width, 40), 6, 8, 1000);
        match placement {
            DetailsPlacement::Side { list, panel } => {
                assert_eq!(panel.width, cap);
                assert_eq!(list.width, width - cap);
            }
            other => panic!("expected side placement, got {other:?}"),
        }
    }

    #[test]
    fn narrow_main_area_stacks_when_the_height_allows() {
        let placement = details_placement(main(100, 30), 6, 8, 30);
        match placement {
            DetailsPlacement::Stacked { list, panel } => {
                assert_eq!(panel.height, 10);
                assert_eq!(panel.y, 20);
                assert_eq!(list.height, 20);
                assert_eq!(list.y, 0);
            }
            other => panic!("expected stacked placement, got {other:?}"),
        }
    }

    #[test]
    fn stacking_boundary_needs_five_list_rows_and_the_full_panel() {
        // 5 list content rows + 2 borders + 8 detail rows + 2 borders.
        let needed = DETAILS_LIST_MIN_ROWS + 2 + 8 + 2;
        assert!(matches!(
            details_placement(main(100, needed), 6, 8, 30),
            DetailsPlacement::Stacked { .. }
        ));
        assert!(matches!(
            details_placement(main(100, needed - 1), 6, 8, 30),
            DetailsPlacement::Hidden
        ));
    }

    #[test]
    fn short_list_needs_less_room_than_the_five_row_floor() {
        // A one-row list only needs three rows, so a shorter main area still
        // fits it together with a two-row panel.
        assert!(matches!(
            details_placement(main(100, 7), 1, 2, 20),
            DetailsPlacement::Stacked { .. }
        ));
    }

    #[test]
    fn no_details_means_no_panel() {
        assert!(matches!(
            details_placement(main(200, 40), 6, 0, 30),
            DetailsPlacement::Hidden
        ));
        assert!(matches!(
            details_placement(main(0, 0), 6, 8, 30),
            DetailsPlacement::Hidden
        ));
    }
}
