//! Scan lifecycle. There is no separate `busy` flag: the spinner is derived
//! from `InFlight`.

use std::time::{Duration, Instant};

/// NetworkManager's minimum practical interval between scans.
pub const SCAN_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanState {
    #[default]
    Never,
    Idle {
        last: Instant,
    },
    InFlight {
        started: Instant,
    },
    Cooldown {
        until: Instant,
    },
}

impl ScanState {
    #[must_use]
    pub fn is_in_flight(self) -> bool {
        matches!(self, Self::InFlight { .. })
    }

    #[must_use]
    pub fn in_cooldown(self, now: Instant) -> bool {
        matches!(self, Self::Cooldown { until } if now < until)
    }

    #[must_use]
    pub fn can_scan(self, now: Instant) -> bool {
        match self {
            Self::Never | Self::Idle { .. } => true,
            Self::InFlight { .. } => false,
            Self::Cooldown { until } => now >= until,
        }
    }

    /// Start a scan if allowed.
    pub fn begin(&mut self, now: Instant) -> bool {
        if self.can_scan(now) {
            *self = Self::InFlight { started: now };
            true
        } else {
            false
        }
    }

    /// A scan finished successfully at `now`.
    pub fn finish(&mut self, now: Instant) -> Instant {
        *self = Self::Cooldown {
            until: now + SCAN_COOLDOWN,
        };
        now
    }

    /// Advance timers; returns true if a redraw is warranted.
    pub fn tick(&mut self, now: Instant, last_scan: Option<Instant>) -> bool {
        if let Self::Cooldown { until } = *self
            && now >= until
        {
            *self = Self::Idle {
                last: last_scan.unwrap_or(now),
            };
            return true;
        }
        false
    }

    /// Short label for the list title.
    #[must_use]
    pub fn label(self, now: Instant, last_scan: Option<Instant>) -> String {
        match self {
            Self::Never => "not scanned".into(),
            Self::InFlight { .. } => "scanning".into(),
            Self::Cooldown { until } => {
                let remaining = until.saturating_duration_since(now).as_secs();
                format!("rescan in {remaining}s")
            }
            Self::Idle { .. } => match last_scan {
                Some(last) => {
                    let seconds = now.saturating_duration_since(last).as_secs();
                    format!("scanned {seconds}s ago")
                }
                None => "ready to scan".into(),
            },
        }
    }
}
