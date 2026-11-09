//! Tab, pane, and per-list selection state.

/// Top bufferline tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Tab {
    #[default]
    Wifi,
    Ethernet,
    Vpn,
    Saved,
}

impl Tab {
    pub const ALL: [Self; 4] = [Self::Wifi, Self::Ethernet, Self::Vpn, Self::Saved];

    #[must_use]
    pub fn index(self) -> usize {
        match self {
            Self::Wifi => 0,
            Self::Ethernet => 1,
            Self::Vpn => 2,
            Self::Saved => 3,
        }
    }

    #[must_use]
    pub fn from_index(index: usize) -> Self {
        match index % 4 {
            0 => Self::Wifi,
            1 => Self::Ethernet,
            2 => Self::Vpn,
            _ => Self::Saved,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Ethernet => "Ethernet",
            Self::Vpn => "VPN",
            Self::Saved => "Saved",
        }
    }

    #[must_use]
    pub fn next(self, delta: i32) -> Self {
        let index = self.index() as i32 + delta;
        Self::from_index(index.rem_euclid(4) as usize)
    }
}

/// Which of the two main panes has keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Pane {
    Devices,
    #[default]
    List,
}

impl Pane {
    #[must_use]
    pub fn toggled(self) -> Self {
        match self {
            Self::Devices => Self::List,
            Self::List => Self::Devices,
        }
    }
}

/// Orthogonal navigation state. Selections are kept per tab and pane.
#[derive(Debug, Clone)]
pub struct Nav {
    tab: Tab,
    pane: Pane,
    selected: [[usize; 2]; 4],
}

impl Nav {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tab: Tab::Wifi,
            pane: Pane::List,
            selected: [[0; 2]; 4],
        }
    }

    #[must_use]
    pub fn tab(&self) -> Tab {
        self.tab
    }

    #[must_use]
    pub fn pane(&self) -> Pane {
        self.pane
    }

    #[must_use]
    pub fn selected(&self, tab: Tab, pane: Pane) -> usize {
        self.selected[tab.index()][pane as usize]
    }

    #[must_use]
    pub fn current(&self) -> usize {
        self.selected(self.tab, self.pane)
    }

    pub fn set_current(&mut self, index: usize) {
        self.selected[self.tab.index()][self.pane as usize] = index;
    }

    pub fn switch_pane(&mut self) {
        self.pane = self.pane.toggled();
    }

    pub fn activate_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.pane = Pane::List;
    }

    pub fn switch_tab(&mut self, delta: i32) {
        self.activate_tab(self.tab.next(delta));
    }

    /// Move the current selection by `delta`, clamped to `[0, len)`.
    pub fn move_selection(&mut self, delta: i32, len: usize) {
        if len == 0 {
            self.set_current(0);
            return;
        }
        let current = self.current() as i32;
        let next = (current + delta).clamp(0, len.saturating_sub(1) as i32);
        self.set_current(next as usize);
    }

    /// Move by a half page. The UI does not know its height here, so a
    /// comfortable fixed step is used.
    pub fn move_half_page(&mut self, direction: i32, len: usize) {
        self.move_selection(direction * 8, len);
    }

    pub fn top(&mut self) {
        self.set_current(0);
    }

    pub fn bottom(&mut self, len: usize) {
        self.set_current(len.saturating_sub(1));
    }

    /// Clamp the current selection to a list length.
    pub fn clamp(&mut self, len: usize) {
        if len == 0 {
            self.set_current(0);
        } else if self.current() >= len {
            self.set_current(len - 1);
        }
    }
}

impl Default for Nav {
    fn default() -> Self {
        Self::new()
    }
}
