//! What sending and receiving have in common.
use std::time::Duration;

use anyhow::anyhow;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast::{Sender, error::RecvError};
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::channel::{self, ChannelMessage, TransferAction};
use crate::errors::AppError;
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
use crate::location_nearby_connections::v1_frame::FrameType;
use crate::location_nearby_connections::{BandwidthUpgradeNegotiationFrame, OfflineFrame};
use crate::utils::read_frame_resumable;

/// How long a peer that no longer reads can hold up the end of a session.
pub(crate) const GOODBYE_LIMIT: Duration = Duration::from_secs(2);
/// A single frame that can't be written for this long means the peer stopped
/// reading: end cleanly instead of hanging the transfer, the UI and, during an
/// upgrade, the Wi-Fi radio.
pub(crate) const WRITE_LIMIT: Duration = Duration::from_secs(20);
/// Nearby drops a peer it has not heard from for 30 s.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// How long the introduction on a new channel, and its answer, may take.
const INTRODUCTION_LIMIT: Duration = Duration::from_secs(10);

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

/// While the old channel is drained: whether a failed write only means that the
/// peer closed it. It is then done with it, as when a read finds it closed. One
/// that no longer reads is not, and never turns to the new channel.
pub(crate) fn peer_closed(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<std::io::Error>())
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

/// When to send keep-alives during a long wait, the first one in a while.
pub(crate) fn keepalive_ticks() -> Interval {
    let mut ticks = interval_at(Instant::now() + KEEPALIVE_INTERVAL, KEEPALIVE_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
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

/// Read one plaintext `[u32 len][frame]` message (the new TCP channel during a
/// bandwidth upgrade, before encryption resumes).
async fn read_plain_frame<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>, anyhow::Error> {
    read_frame_resumable(stream, &mut Vec::new()).await
}

/// Write one plaintext `[u32 len][frame]` message.
async fn send_plain_frame<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> Result<(), anyhow::Error> {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// The bandwidth-upgrade frame in an encoded `OfflineFrame`, if it is one.
fn upgrade_frame(data: &[u8]) -> Option<BandwidthUpgradeNegotiationFrame> {
    let v1 = OfflineFrame::decode(data).ok()?.v1?;
    if v1.r#type() != FrameType::BandwidthUpgradeNegotiation {
        return None;
    }
    v1.bandwidth_upgrade_negotiation
}

/// Whether this is a peer saying who it is.
#[cfg(all(feature = "experimental", target_os = "linux"))]
fn is_introduction(data: &[u8]) -> bool {
    upgrade_frame(data).is_some_and(|f| {
        f.event_type() == EventType::ClientIntroduction
            && f.client_introduction
                .is_some_and(|i| !i.endpoint_id().is_empty())
    })
}

/// Introduce ourselves on a new channel the peer listens on. If this fails, the
/// peer can't have read all of it and is still on the old channel: the new one
/// is of no use, like one that couldn't be connected.
pub(crate) async fn introduce_ourselves<W: AsyncWrite + Unpin>(
    stream: &mut W,
    introduction: &OfflineFrame,
) -> Result<(), anyhow::Error> {
    let introduction = introduction.encode_to_vec();
    tokio::time::timeout(INTRODUCTION_LIMIT, send_plain_frame(stream, &introduction))
        .await
        .map_err(|_| anyhow!("couldn't introduce ourselves in time"))?
}

/// Wait for the peer's answer to our introduction. Only sent by a peer that
/// announced it; left unread, it would be taken for the first frame of the
/// session on this channel. The peer may have switched to the new channel by
/// now, so any failure ends the session: the old one can't be relied on.
pub(crate) async fn introduction_acknowledged<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<(), anyhow::Error> {
    let answer = async {
        let answer = read_plain_frame(stream).await?;
        // Google's has no body.
        let event = upgrade_frame(&answer).map(|f| f.event_type());
        if event != Some(EventType::ClientIntroductionAck) {
            return Err(anyhow!("not a CLIENT_INTRODUCTION_ACK"));
        }
        Ok(())
    };
    match tokio::time::timeout(INTRODUCTION_LIMIT, answer).await {
        Ok(r) => r.map_err(|e| e.context(SessionLost)),
        Err(_) => Err(anyhow!("introduction not acknowledged in time").context(SessionLost)),
    }
}

/// Take the peer's introduction on a new channel it opened to us, and
/// acknowledge it. `false` if none came: the peer is then still on the old
/// channel. Once the ACK is on its way it may not be, so that failure ends the
/// session.
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub(crate) async fn accept_introduction<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ack: &OfflineFrame,
) -> Result<bool, anyhow::Error> {
    match tokio::time::timeout(INTRODUCTION_LIMIT, read_plain_frame(stream)).await {
        Ok(Ok(f)) if is_introduction(&f) => {}
        Ok(Ok(_)) => {
            warn!("BWU: the peer sent something else than its introduction");
            return Ok(false);
        }
        Ok(Err(e)) => {
            warn!("BWU: no introduction from the peer: {e}");
            return Ok(false);
        }
        Err(_) => {
            warn!("BWU: no introduction from the peer in time");
            return Ok(false);
        }
    }
    let ack = ack.encode_to_vec();
    match tokio::time::timeout(INTRODUCTION_LIMIT, send_plain_frame(stream, &ack)).await {
        Ok(r) => r.map(|()| true).map_err(|e| e.context(SessionLost)),
        Err(_) => Err(anyhow!("couldn't acknowledge the introduction").context(SessionLost)),
    }
}

/// Where the time of an upgrade went, in milliseconds.
#[derive(Debug)]
pub(crate) struct UpgradeTimes {
    lap: Instant,
    pub join: u128,
    pub connect: u128,
    pub introduction: u128,
    pub drain: u128,
}

impl UpgradeTimes {
    pub fn start() -> Self {
        Self {
            lap: Instant::now(),
            join: 0,
            connect: 0,
            introduction: 0,
            drain: 0,
        }
    }

    /// The time since the last call, or since the start.
    pub fn lap(&mut self) -> u128 {
        let now = Instant::now();
        let lap = now.duration_since(std::mem::replace(&mut self.lap, now));
        lap.as_millis()
    }
}

impl std::fmt::Display for UpgradeTimes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "join {} ms, connect {} ms, introduction {} ms, drain {} ms",
            self.join, self.connect, self.introduction, self.drain
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn an_introduction_that_does_not_get_through_leaves_the_session_alone() {
        let introduction = OfflineFrame {
            version: Some(1),
            v1: None,
        };
        let (mut reset, peer) = tokio::io::duplex(64);
        drop(peer);
        let (mut stalled, _peer) = tokio::io::duplex(2);
        for channel in [&mut reset, &mut stalled] {
            let e = introduce_ourselves(channel, &introduction)
                .await
                .unwrap_err();
            assert!(!ends_session(&e), "{e}");
        }
    }
}
