//! What sending and receiving have in common.
use std::time::Duration;

use tokio::sync::broadcast::{Sender, error::RecvError};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::channel::{self, ChannelMessage, TransferAction};
use crate::errors::AppError;

/// How long a peer that no longer reads can hold up the end of a session.
pub(crate) const GOODBYE_LIMIT: Duration = Duration::from_secs(2);

/// Context of an error that leaves the session without a channel it can use,
/// as opposed to one that only ends an attempt to upgrade it.
#[derive(Debug)]
pub(crate) struct SessionLost;

impl std::fmt::Display for SessionLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the connection is lost")
    }
}

/// Whether the session ended in an orderly way.
pub(crate) fn is_not_an_error(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref(), Some(AppError::NotAnError))
}

/// Whether an error from an upgrade ends the whole session.
pub(crate) fn ends_session(e: &anyhow::Error) -> bool {
    is_not_an_error(e) || e.downcast_ref::<SessionLost>().is_some()
}

/// The user's commands for one session.
///
/// A task of its own reads the shared channel, which holds only a few messages,
/// progress of other transfers included. A session that is busy with an upgrade
/// for a while would lose commands there.
#[derive(Debug)]
pub(crate) struct Commands {
    /// Cancelled when the user cancels the transfer.
    pub cancel: CancellationToken,
    /// Accept and Decline.
    pub answers: mpsc::Receiver<TransferAction>,
    _reader: DropGuard,
}

impl Commands {
    pub fn subscribe(sender: &Sender<ChannelMessage>, id: String) -> Self {
        let mut receiver = sender.subscribe();
        let cancel = CancellationToken::new();
        let cancelled = cancel.clone();
        let (answer, answers) = mpsc::channel(4);
        let ended = CancellationToken::new();
        let reader = ended.clone();
        tokio::spawn(async move {
            loop {
                let msg = tokio::select! {
                    _ = reader.cancelled() => return,
                    msg = receiver.recv() => msg,
                };
                let msg = match msg {
                    Ok(msg) => msg,
                    Err(RecvError::Closed) => return,
                    Err(e) => {
                        error!("{id}: channel error: {e}");
                        continue;
                    }
                };
                if msg.id != id {
                    continue;
                }
                let channel::Message::Lib { action } = msg.msg else {
                    continue;
                };
                debug!("{id}: got: {action:?}");
                match action {
                    TransferAction::TransferCancel => cancelled.cancel(),
                    // Full means that the user already answered.
                    answered => drop(answer.try_send(answered)),
                }
            }
        });
        Self {
            cancel,
            answers,
            _reader: ended.drop_guard(),
        }
    }
}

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
