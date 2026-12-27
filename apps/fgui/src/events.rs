//! Events delivered to the UI thread over one channel.

use crate::live::LiveEvent;
use crate::scanjob::Outcome;

/// Result of loading the signature database off the UI thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbReport {
    pub count: usize,
    pub duplicates: usize,
}

#[derive(Debug)]
pub enum UiEvent {
    /// A background scan finished or failed.
    ScanDone(Outcome),
    /// A live-monitoring detection or notice.
    Live(LiveEvent),
    /// Result of probing the signature database at startup or after a scan.
    DbState(Result<DbReport, String>),
}
