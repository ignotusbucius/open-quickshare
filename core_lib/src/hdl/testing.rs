//! The other device, for tests: a scripted peer that speaks the encrypted
//! protocol over any stream, and the frames it needs.
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use hmac::{Hmac, KeyInit, Mac};
use libaes::Cipher;
use prost::Message;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use super::{InnerState, TransferState, WifiUpgradable};
use crate::channel::{ChannelMessage, Message as Channel, TransferAction};
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::{
    Medium, WifiHotspotCredentials, WifiLanSocket,
};
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
    ClientIntroduction, EventType, UpgradePathInfo,
};
use crate::location_nearby_connections::payload_transfer_frame::{
    PacketType, PayloadChunk, PayloadHeader, payload_header::PayloadType,
};
use crate::location_nearby_connections::v1_frame::FrameType;
use crate::location_nearby_connections::{
    BandwidthUpgradeNegotiationFrame, DisconnectionFrame, KeepAliveFrame, OfflineFrame,
    PayloadTransferFrame, V1Frame, offline_frame::Version,
};
use crate::securegcm::DeviceToDeviceMessage;
use crate::securemessage::{EncScheme, Header, HeaderAndBody, SecureMessage, SigScheme};
use crate::sharing_nearby;
use crate::utils::read_frame_resumable;

/// More than what stays on Bluetooth.
pub(crate) const LARGE: u64 = 1024 * 1024 + 1;

const OURS: [u8; 32] = [1; 32];
const THEIRS: [u8; 32] = [2; 32];

/// Fail rather than hang if something never happens. No session waits this
/// long, and with a paused clock it costs nothing.
pub(crate) async fn patiently<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(600), work)
        .await
        .expect("nothing happens")
}

/// The next connection to a network the test hosts.
pub(crate) async fn accepted(listener: &TcpListener) -> TcpStream {
    let tcp = patiently(listener.accept()).await.unwrap().0;
    // A paused clock doesn't wait for the acknowledgement of a small packet.
    tcp.set_nodelay(true).unwrap();
    tcp
}

/// Give a session the keys of a finished handshake. The two ends of one
/// session take a different `side`.
pub(crate) fn set_keys(state: &mut InnerState, side: bool) {
    let (ours, theirs) = if side { (OURS, THEIRS) } else { (THEIRS, OURS) };
    state.encrypt_key = Some(ours.to_vec());
    state.send_hmac_key = Some(ours.to_vec());
    state.decrypt_key = Some(theirs.to_vec());
    state.recv_hmac_key = Some(theirs.to_vec());
}

/// Speaks to a session that has the keys of `set_keys(_, true)`.
pub(crate) struct Peer<S> {
    pub socket: S,
    rx_buf: Vec<u8>,
    sent: i32,
    received: i32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    pub fn new(socket: S) -> Self {
        Self {
            socket,
            rx_buf: Vec::new(),
            sent: 0,
            received: 0,
        }
    }

    /// Carry the session on over another channel.
    pub fn on<T>(self, socket: T) -> Peer<T> {
        Peer {
            socket,
            rx_buf: Vec::new(),
            sent: self.sent,
            received: self.received,
        }
    }

    /// The bytes of the next encrypted frame, to be written in order.
    pub fn seal(&mut self, frame: &OfflineFrame) -> Vec<u8> {
        self.sent += 1;
        let message = DeviceToDeviceMessage {
            sequence_number: Some(self.sent),
            message: Some(frame.encode_to_vec()),
        };
        let mut cipher = Cipher::new_256(&THEIRS);
        cipher.set_auto_padding(true);
        let header_and_body = HeaderAndBody {
            body: cipher.cbc_encrypt(&[7; 16], &message.encode_to_vec()),
            header: Header {
                encryption_scheme: EncScheme::Aes256Cbc.into(),
                signature_scheme: SigScheme::HmacSha256.into(),
                iv: Some(vec![7; 16]),
                ..Default::default()
            },
        }
        .encode_to_vec();
        let mut hmac = Hmac::<Sha256>::new_from_slice(&THEIRS).unwrap();
        hmac.update(&header_and_body);
        let secure = SecureMessage {
            header_and_body,
            signature: hmac.finalize().into_bytes().to_vec(),
        };
        prefixed(&secure.encode_to_vec())
    }

    pub async fn send(&mut self, frame: OfflineFrame) {
        let bytes = self.seal(&frame);
        self.socket.write_all(&bytes).await.unwrap();
    }

    pub async fn send_sharing(&mut self, frame: &sharing_nearby::Frame) {
        for part in split(frame) {
            self.send(part).await;
        }
    }

    /// The next frame, or `None` once the session closed the channel.
    pub async fn recv(&mut self) -> Option<OfflineFrame> {
        let read = read_frame_resumable(&mut self.socket, &mut self.rx_buf);
        let data = patiently(read).await.ok()?;
        let Ok(secure) = SecureMessage::decode(&*data) else {
            return Some(OfflineFrame::decode(&*data).unwrap());
        };
        let hb = HeaderAndBody::decode(&*secure.header_and_body).unwrap();
        let mut cipher = Cipher::new_256(&OURS);
        cipher.set_auto_padding(true);
        let message = cipher.cbc_decrypt(hb.header.iv(), &hb.body);
        let message = DeviceToDeviceMessage::decode(&*message).unwrap();
        self.received += 1;
        assert_eq!(message.sequence_number(), self.received);
        Some(OfflineFrame::decode(message.message()).unwrap())
    }

    /// The next upgrade frame, skipping what else the session has to say.
    pub async fn recv_upgrade(&mut self) -> (EventType, UpgradePathInfo) {
        loop {
            let frame = self.recv().await.expect("the session closed the channel");
            if let Some(bwu) = frame.v1.unwrap().bandwidth_upgrade_negotiation {
                return (
                    bwu.event_type(),
                    bwu.upgrade_path_info.clone().unwrap_or_default(),
                );
            }
        }
    }

    /// Everything until the session closes the channel.
    pub async fn recv_rest(&mut self) -> Vec<OfflineFrame> {
        let mut frames = Vec::new();
        while let Some(frame) = self.recv().await {
            frames.push(frame);
        }
        frames
    }
}

pub(crate) fn prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn offline(v1: V1Frame) -> OfflineFrame {
    OfflineFrame {
        version: Some(Version::V1.into()),
        v1: Some(v1),
    }
}

pub(crate) fn upgrade(event: EventType, info: Option<UpgradePathInfo>) -> OfflineFrame {
    offline(V1Frame {
        r#type: Some(FrameType::BandwidthUpgradeNegotiation.into()),
        bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
            event_type: Some(event.into()),
            upgrade_path_info: info,
            // Google's ACK has no body.
            client_introduction_ack: None,
            client_introduction: (event == EventType::ClientIntroduction).then(|| {
                ClientIntroduction {
                    endpoint_id: Some("PEER".into()),
                    ..Default::default()
                }
            }),
        }),
        ..Default::default()
    })
}

/// An introduction that doesn't say of whom.
pub(crate) fn empty_introduction() -> OfflineFrame {
    let mut frame = upgrade(EventType::ClientIntroduction, None);
    let v1 = frame.v1.as_mut().unwrap();
    let negotiation = v1.bandwidth_upgrade_negotiation.as_mut().unwrap();
    negotiation.client_introduction = None;
    frame
}

/// "Join my network": the fake one, where 127.0.0.1 is this test.
pub(crate) fn hotspot_offer(port: u16, ack: bool) -> OfflineFrame {
    upgrade(
        EventType::UpgradePathAvailable,
        Some(UpgradePathInfo {
            medium: Some(Medium::WifiHotspot.into()),
            wifi_hotspot_credentials: Some(WifiHotspotCredentials {
                ssid: Some("phone".into()),
                password: Some("secret123".into()),
                gateway: Some("127.0.0.1".into()),
                port: Some(port.into()),
                frequency: Some(5180),
            }),
            supports_client_introduction_ack: Some(ack),
            ..Default::default()
        }),
    )
}

/// "Reach me over the LAN", at an address of this machine that isn't among those
/// of its interfaces, or the sender would see through it.
pub(crate) const LAN_HOST: [u8; 4] = [127, 0, 0, 2];

pub(crate) fn lan_offer(port: u16) -> OfflineFrame {
    upgrade(
        EventType::UpgradePathAvailable,
        Some(UpgradePathInfo {
            medium: Some(Medium::WifiLan.into()),
            wifi_lan_socket: Some(WifiLanSocket {
                ip_address: Some(LAN_HOST.to_vec()),
                wifi_port: Some(port.into()),
            }),
            ..Default::default()
        }),
    )
}

pub(crate) fn keepalive(ack: bool) -> OfflineFrame {
    offline(V1Frame {
        r#type: Some(FrameType::KeepAlive.into()),
        keep_alive: Some(KeepAliveFrame { ack: Some(ack) }),
        ..Default::default()
    })
}

pub(crate) fn disconnection() -> OfflineFrame {
    offline(V1Frame {
        r#type: Some(FrameType::Disconnection.into()),
        disconnection: Some(DisconnectionFrame::default()),
        ..Default::default()
    })
}

fn payload(header: PayloadHeader, chunk: PayloadChunk) -> OfflineFrame {
    offline(V1Frame {
        r#type: Some(FrameType::PayloadTransfer.into()),
        payload_transfer: Some(PayloadTransferFrame {
            packet_type: Some(PacketType::Data.into()),
            payload_header: Some(header),
            payload_chunk: Some(chunk),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// A file chunk; an empty one is the last.
pub(crate) fn file_chunk(id: i64, total: u64, offset: u64, body: Vec<u8>) -> OfflineFrame {
    payload(
        PayloadHeader {
            id: Some(id),
            r#type: Some(PayloadType::File.into()),
            total_size: Some(total as i64),
            ..Default::default()
        },
        PayloadChunk {
            offset: Some(offset as i64),
            flags: Some(body.is_empty().into()),
            body: Some(body),
            ..Default::default()
        },
    )
}

/// The two chunks a sharing frame is sent in.
pub(crate) fn split(frame: &sharing_nearby::Frame) -> [OfflineFrame; 2] {
    let body = frame.encode_to_vec();
    let size = body.len() as i64;
    let header = PayloadHeader {
        id: Some(rand::random()),
        r#type: Some(PayloadType::Bytes.into()),
        total_size: Some(size),
        ..Default::default()
    };
    let chunk = |offset, flags, body| PayloadChunk {
        offset: Some(offset),
        flags: Some(flags),
        body: Some(body),
        ..Default::default()
    };
    [
        payload(header.clone(), chunk(0, 0, body)),
        payload(header, chunk(size, 1, Vec::new())),
    ]
}

fn sharing(v1: sharing_nearby::V1Frame) -> sharing_nearby::Frame {
    sharing_nearby::Frame {
        version: Some(sharing_nearby::frame::Version::V1.into()),
        v1: Some(v1),
    }
}

pub(crate) fn cancel() -> sharing_nearby::Frame {
    sharing(sharing_nearby::V1Frame {
        r#type: Some(sharing_nearby::v1_frame::FrameType::Cancel.into()),
        ..Default::default()
    })
}

pub(crate) fn paired_key_result() -> sharing_nearby::Frame {
    sharing(sharing_nearby::V1Frame {
        r#type: Some(sharing_nearby::v1_frame::FrameType::PairedKeyResult.into()),
        paired_key_result: Some(Default::default()),
        ..Default::default()
    })
}

pub(crate) fn response(
    status: sharing_nearby::connection_response_frame::Status,
) -> sharing_nearby::Frame {
    sharing(sharing_nearby::V1Frame {
        r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
        connection_response: Some(sharing_nearby::ConnectionResponseFrame {
            status: Some(status.into()),
        }),
        ..Default::default()
    })
}

pub(crate) fn accept() -> sharing_nearby::Frame {
    response(sharing_nearby::connection_response_frame::Status::Accept)
}

pub(crate) fn introduction(files: &[(i64, &str, u64)]) -> sharing_nearby::Frame {
    sharing(sharing_nearby::V1Frame {
        r#type: Some(sharing_nearby::v1_frame::FrameType::Introduction.into()),
        introduction: Some(sharing_nearby::IntroductionFrame {
            file_metadata: files
                .iter()
                .map(|(id, name, size)| sharing_nearby::FileMetadata {
                    payload_id: Some(*id),
                    name: Some(name.to_string()),
                    size: Some(*size as i64),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

pub(crate) fn frame_type(frame: &OfflineFrame) -> FrameType {
    frame.v1.as_ref().unwrap().r#type()
}

pub(crate) fn event(frame: &OfflineFrame) -> Option<EventType> {
    let v1 = frame.v1.as_ref().unwrap();
    v1.bandwidth_upgrade_negotiation
        .as_ref()
        .map(|b| b.event_type())
}

/// Whether a frame carries a part of a file.
pub(crate) fn is_file(frame: &OfflineFrame) -> bool {
    let v1 = frame.v1.as_ref().unwrap();
    v1.payload_transfer
        .as_ref()
        .and_then(|p| p.payload_header.as_ref())
        .is_some_and(|h| h.r#type() == PayloadType::File)
}

/// A plaintext frame off a new channel.
pub(crate) async fn read_plain<S: AsyncRead + Unpin>(stream: &mut S) -> OfflineFrame {
    let mut rx_buf = Vec::new();
    let read = read_frame_resumable(stream, &mut rx_buf);
    let data = patiently(read).await.unwrap();
    OfflineFrame::decode(&*data).unwrap()
}

pub(crate) async fn write_plain<S: AsyncWrite + Unpin>(stream: &mut S, frame: &OfflineFrame) {
    let bytes = prefixed(&frame.encode_to_vec());
    stream.write_all(&bytes).await.unwrap();
}

/// The user's side of the internal channel.
pub(crate) fn command(
    sender: &broadcast::Sender<ChannelMessage>,
    id: &str,
    action: TransferAction,
) {
    let msg = Channel::Lib { action };
    let id = id.to_owned();
    sender.send(ChannelMessage { id, msg }).unwrap();
}

/// Messages of another transfer, more than the channel holds.
pub(crate) async fn flood(sender: &broadcast::Sender<ChannelMessage>) {
    for _ in 0..100 {
        command(sender, "another", TransferAction::ConsentAccept);
        // The reading tasks get to run, as with progress at the normal rate.
        tokio::task::yield_now().await;
    }
}

/// The states reported for `id` so far, without repetitions.
pub(crate) fn states(ui: &mut broadcast::Receiver<ChannelMessage>, id: &str) -> Vec<TransferState> {
    let mut states = Vec::new();
    loop {
        match ui.try_recv() {
            Ok(msg) if msg.id == id => {
                if let Some(state) = msg.msg.as_client().and_then(|c| c.state.clone())
                    && states.last() != Some(&state)
                {
                    states.push(state);
                }
            }
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(_) => return states,
        }
    }
}

/// Wait until `state` is reported for `id`.
pub(crate) async fn reported(
    ui: &mut broadcast::Receiver<ChannelMessage>,
    id: &str,
    state: TransferState,
) {
    loop {
        let msg = patiently(ui.recv()).await.unwrap();
        if msg.id == id && msg.msg.as_client().and_then(|c| c.state.as_ref()) == Some(&state) {
            return;
        }
    }
}

/// Ping without reading the answers, until the session no longer reads either.
pub(crate) async fn ping_without_reading<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    let second = std::time::Duration::from_secs(1);
    while tokio::time::timeout(second, peer.send(keepalive(false)))
        .await
        .is_ok()
    {}
}

/// A file of its own, removed afterwards.
pub(crate) struct TestFile(pub PathBuf);

impl TestFile {
    pub fn new(size: u64) -> Self {
        let file = Self::missing();
        std::fs::File::create(&file.0)
            .and_then(|f| f.set_len(size))
            .unwrap();
        file
    }

    /// The path only.
    pub fn missing() -> Self {
        // Not the process id: runs in containers can share it and the directory.
        let name = format!("oqs-test-{:016x}.txt", rand::random::<u64>());
        Self(std::env::temp_dir().join(name))
    }

    pub fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }

    pub fn name(&self) -> String {
        self.0.file_name().unwrap().to_string_lossy().into_owned()
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A connection whose send queue and writes the test controls.
#[derive(Debug)]
pub(crate) struct Line {
    pub inner: DuplexStream,
    pub control: Arc<LineControl>,
}

#[derive(Debug, Default)]
pub(crate) struct LineControl {
    /// `usize::MAX`: can't tell, as over Bluetooth.
    pub unsent: AtomicUsize,
    /// The peer no longer reads.
    pub blocked: AtomicBool,
}

impl Line {
    pub fn new() -> (Self, Peer<DuplexStream>, Arc<LineControl>) {
        let (inner, theirs) = tokio::io::duplex(128 * 1024);
        let control = Arc::new(LineControl::default());
        let line = Self {
            inner,
            control: control.clone(),
        };
        (line, Peer::new(theirs), control)
    }
}

impl WifiUpgradable for Line {
    fn is_low_bandwidth(&self) -> bool {
        false
    }
    fn upgrade_to_tcp(&mut self, _tcp: TcpStream) -> bool {
        false
    }
    fn unsent_bytes(&self) -> Option<usize> {
        Some(self.control.unsent.load(Ordering::Relaxed)).filter(|n| *n != usize::MAX)
    }
}

impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.control.blocked.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Connect to a session that hosts the fake hotspot at 127.0.0.`n`.
pub(crate) async fn join_hotspot(n: u8) -> TcpStream {
    let address = (
        std::net::Ipv4Addr::new(127, 0, 0, n),
        super::HOTSPOT_TCP_PORT,
    );
    TcpStream::connect(address).await.unwrap()
}
