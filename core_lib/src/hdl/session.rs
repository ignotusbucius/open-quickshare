//! What sending and receiving have in common.
use std::time::Duration;

use tokio::time::Instant;

/// Whether progress is worth a message to the UI: at most 20 a second, however
/// small the files are, and always for the last byte of the transfer.
pub(crate) fn progress_due(last: &mut Option<Instant>, complete: bool) -> bool {
    let now = Instant::now();
    let due = complete || last.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(50));
    if due {
        *last = Some(now);
    }
    due
}
