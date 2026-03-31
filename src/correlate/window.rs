//! Temporal windowing for correlation.
//!
//! Events within the same [`TimeWindow`] are candidates for
//! correlation into attack chains.

use crate::event::timestamp::{DurationSeconds, EpochSeconds};

/// Configuration for the temporal correlation window.
#[derive(Debug, Clone)]
pub struct WindowConfig {
    duration: DurationSeconds,
}

impl WindowConfig {
    /// Create a new window configuration.
    #[must_use]
    pub fn new(duration: DurationSeconds) -> Self {
        Self { duration }
    }

    /// The window duration.
    #[must_use]
    pub fn duration(&self) -> DurationSeconds {
        self.duration
    }
}

/// A half-open time window `[start, end)`.
#[derive(Debug, Clone)]
pub struct TimeWindow {
    start: EpochSeconds,
    end: EpochSeconds,
}

impl TimeWindow {
    /// Create a window starting at `start` with the given duration.
    #[must_use]
    pub fn from_start(start: EpochSeconds, duration: DurationSeconds) -> Self {
        Self {
            start,
            end: EpochSeconds::new(start.value() + duration.value()),
        }
    }

    /// Whether the window contains a timestamp.
    #[must_use]
    pub fn contains(&self, ts: EpochSeconds) -> bool {
        ts >= self.start && ts < self.end
    }

    /// The window start.
    #[must_use]
    pub fn start(&self) -> EpochSeconds {
        self.start
    }

    /// The window end.
    #[must_use]
    pub fn end(&self) -> EpochSeconds {
        self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_contains_interior_point() {
        let w = TimeWindow::from_start(EpochSeconds::new(100), DurationSeconds::new(50));
        assert!(w.contains(EpochSeconds::new(120)));
    }

    #[test]
    fn window_contains_start_boundary() {
        let w = TimeWindow::from_start(EpochSeconds::new(100), DurationSeconds::new(50));
        assert!(w.contains(EpochSeconds::new(100)));
    }

    #[test]
    fn window_excludes_end_boundary() {
        let w = TimeWindow::from_start(EpochSeconds::new(100), DurationSeconds::new(50));
        assert!(!w.contains(EpochSeconds::new(150)));
    }

    #[test]
    fn window_excludes_before_start() {
        let w = TimeWindow::from_start(EpochSeconds::new(100), DurationSeconds::new(50));
        assert!(!w.contains(EpochSeconds::new(99)));
    }
}
