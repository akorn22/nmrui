//! Rendering entry point.

pub mod columns;
pub mod details;
pub mod devices;
pub mod keyhints;
pub mod layout;
pub mod list;
pub mod modals;
pub mod statusline;
pub mod tabline;
pub mod toasts;

use ratatui::Frame;

use crate::app::App;
use crate::theme::Theme;

/// Bundles the theme with drawing code so tests can render deterministically.
pub struct Ui {
    pub theme: Theme,
}

impl Ui {
    #[must_use]
    pub fn new(theme: Theme) -> Self {
        Self { theme }
    }

    /// Draw one frame.
    pub fn draw(&self, frame: &mut Frame, app: &App) {
        let area = frame.area();
        list::paint_background(frame, area, &self.theme);

        let Some(frame_layout) = layout::frame(app, area) else {
            modals::draw_too_small(frame, area, &self.theme);
            return;
        };
        let rects = frame_layout.rects;

        tabline::draw(frame, app, self, rects.tabline);
        devices::draw(frame, app, self, rects.sidebar);
        statusline::draw(frame, app, self, rects.statusline);
        let details_shown = !matches!(frame_layout.details, layout::DetailsPlacement::Hidden);
        keyhints::draw(frame, app, self, rects.keyhints, details_shown);

        let (list_area, panel_area) = match frame_layout.details {
            layout::DetailsPlacement::Hidden => (rects.main, None),
            layout::DetailsPlacement::Side { list, panel }
            | layout::DetailsPlacement::Stacked { list, panel } => (list, Some(panel)),
        };
        list::draw(frame, app, self, list_area);
        if let (Some(panel_area), Some((title, rows))) = (panel_area, frame_layout.inline.as_ref())
        {
            details::draw(frame, self, panel_area, title, rows);
        }

        toasts::draw(frame, app.toasts(), &self.theme, rects.main);
        modals::draw(frame, app, self, area);
    }
}
