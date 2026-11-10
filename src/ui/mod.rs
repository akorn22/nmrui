//! Rendering entry point.

pub mod columns;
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

        let Some(rects) = layout::compute(area) else {
            modals::draw_too_small(frame, area, &self.theme);
            return;
        };

        tabline::draw(frame, app, self, rects.tabline);
        devices::draw(frame, app, self, rects.sidebar);
        list::draw(frame, app, self, rects.main);
        statusline::draw(frame, app, self, rects.statusline);
        keyhints::draw(frame, app, self, rects.keyhints);
        toasts::draw(frame, app.toasts(), &self.theme, rects.main);
        modals::draw(frame, app, self, area);
    }
}
