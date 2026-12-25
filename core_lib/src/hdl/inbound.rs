use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow};
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use libaes::{AES_256_KEY_LEN, Cipher};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use prost::Message;
use rand::RngExt;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast::{Receiver, Sender};

use super::{InnerState, TransferState};
use crate::channel::{self, ChannelMessage, MessageClient, TransferAction, TransferKind};
use crate::hdl::TextPayloadInfo;
use crate::hdl::info::{InternalFileInfo, TransferMetadata, TransferPayload, TransferPayloadKind};
use crate::location_nearby_connections::payload_transfer_frame::{
    PacketType, PayloadChunk, PayloadHeader, payload_header,
};
use crate::location_nearby_connections::{KeepAliveFrame, OfflineFrame, PayloadTransferFrame};
use crate::securegcm::ukey2_alert::AlertType;
use crate::securegcm::{
    DeviceToDeviceMessage, GcmMetadata, Type, Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit,
    Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit, ukey2_message,
};
use crate::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use crate::sharing_nearby::wifi_credentials_metadata::SecurityType;
use crate::sharing_nearby::{paired_key_result_frame, text_metadata};
use crate::utils::{
    DeviceType, RemoteDeviceInfo, encode_point, gen_ecdsa_keypair, gen_random, get_download_dir,
    hkdf_extract_expand, p256_public_key, stream_read_exact, to_four_digit_string,
};
use crate::{location_nearby_connections, sharing_nearby};

type HmacSha256 = Hmac<Sha256>;

const SANE_FRAME_LENGTH: i32 = 5 * 1024 * 1024;
const SANITY_DURATION: Duration = Duration::from_micros(10);

#[cfg(test)]
mod dest_name_tests {
    use super::dest_file_name;

    #[test]
    fn fixes_generic_extension_from_mime() {
        // The observed case: a PDF sent as a .tmp cache file.
        assert_eq!(
            dest_file_name("cache123.tmp", "application/pdf"),
            "cache123.pdf"
        );
        // No extension + a known MIME type → gains the right one.
        assert!(dest_file_name("noext", "application/pdf").ends_with(".pdf"));
        // A good, specific extension is left alone.
        assert_eq!(dest_file_name("photo.jpg", "image/jpeg"), "photo.jpg");
        assert_eq!(dest_file_name("real.pdf", "application/pdf"), "real.pdf");
        // Unknown/default MIME type → keep the sender's name untouched.
        assert_eq!(
            dest_file_name("data.tmp", "application/octet-stream"),
            "data.tmp"
        );
    }
}

/// Pick the on-disk name for a received file: keep the sender's name, but if its
/// extension is missing or generic (e.g. a `.tmp` cache file), fix it from the
/// declared MIME type so e.g. a PDF sent as `cache123.tmp` lands as `cache123.pdf`.
fn dest_file_name(name: &str, mime_type: &str) -> String {
    let path = std::path::Path::new(name);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let generic = matches!(
        ext.as_deref(),
        None | Some("tmp") | Some("bin") | Some("dat")
    );
    if !generic || mime_type.is_empty() || mime_type == "application/octet-stream" {
        return name.to_string();
    }
    match mime_guess::get_mime_extensions_str(mime_type).and_then(|exts| exts.first()) {
        Some(good) => path.with_extension(good).to_string_lossy().into_owned(),
        None => name.to_string(),
    }
}

/// If `buf` begins with a complete `[len][OfflineFrame]` that is a bandwidth-upgrade
/// CLIENT_INTRODUCTION, returns the peer's endpoint_id. Used by the TCP server to
/// route an upgraded connection to its in-flight BLE session instead of treating it
/// as a fresh transfer. Returns None if not (yet) a client introduction.
pub fn peek_client_introduction(buf: &[u8]) -> Option<String> {
    use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || buf.len() < 4 + len {
        return None;
    }
    let frame = OfflineFrame::decode(&buf[4..4 + len]).ok()?;
    let v1 = frame.v1?;
    if v1.r#type() != location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
    {
        return None;
    }
    let bwu = v1.bandwidth_upgrade_negotiation?;
    if bwu.event_type() != EventType::ClientIntroduction {
        return None;
    }
    Some(bwu.client_introduction?.endpoint_id().to_string())
}

/// Read one length-prefixed `[4-byte len][frame]` message from a stream (plaintext).
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub(crate) async fn read_frame_from<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<Vec<u8>, anyhow::Error> {
    let mut len_buf = [0u8; 4];
    stream_read_exact(stream, &mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > SANE_FRAME_LENGTH as usize {
        return Err(anyhow!("bad frame length {len}"));
    }
    let mut data = vec![0u8; len];
    stream_read_exact(stream, &mut data).await?;
    Ok(data)
}

/// Write a length-prefixed `[4-byte len][frame]` message to a stream (plaintext).
#[cfg(all(feature = "experimental", target_os = "linux"))]
async fn send_frame_on<W: AsyncWrite + Unpin>(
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

/// Payloads at or below this finish over Bluetooth without a hotspot upgrade
/// (the receive-side twin of the send path's pure-Bluetooth size guard).
const SMALL_RECEIVE_BYTES: u64 = 1024 * 1024;

/// How long the sender gets to answer a role-switch request with its hotspot.
const ROLE_SWITCH_OFFER_TIMEOUT: Duration = Duration::from_secs(15);

/// Read one `[u32 BE len][frame]` off `socket`, accumulating in `rx_buf`.
///
/// Cancel-safe: a partly received frame stays in `rx_buf`, so dropping this
/// future (a `select!` branch losing, a timeout firing) and calling it again
/// later resumes the same frame. The bandwidth-upgrade waits rely on that --
/// they time out and then carry on over the same channel.
async fn read_frame_resumable<S: AsyncRead + Unpin>(
    socket: &mut S,
    rx_buf: &mut Vec<u8>,
) -> Result<Vec<u8>, anyhow::Error> {
    loop {
        let have = rx_buf.len();
        let want = if have < 4 {
            4
        } else {
            let len = u32::from_be_bytes(rx_buf[..4].try_into()?) as usize;
            // Not unreasonably big, to avoid allocation attacks.
            if len > SANE_FRAME_LENGTH as usize {
                error!("Message length too big");
                return Err(anyhow!("bad frame length {len}"));
            }
            if have == 4 + len {
                let mut frame = std::mem::take(rx_buf);
                frame.drain(..4);
                return Ok(frame);
            }
            4 + len
        };

        // Never read past the current frame: nothing of the next one may be
        // left behind in `rx_buf` when the socket is swapped.
        let n = (&mut *socket)
            .take((want - have) as u64)
            .read_buf(rx_buf)
            .await?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
    }
}

/// A sender that leaves the network never closes the connection, so silence is
/// the only sign. Phones send a keep-alive every 5 s even with nothing to say.
/// A frame that broke off halfway counts as a sign of life once, so giving up
/// takes up to twice this.
const PEER_SILENCE_LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub struct InboundRequest<S = TcpStream> {
    socket: S,
    /// The frame currently being read off `socket` (see `read_frame`).
    rx_buf: Vec<u8>,
    pub state: InnerState,
    sender: Sender<ChannelMessage>,
    receiver: Receiver<ChannelMessage>,
    /// Set (BLE sessions) to enable offering a Wi-Fi bandwidth upgrade once the
    /// encrypted connection is established.
    bwu_tcp_port: Option<u16>,
    /// Set by the state machine when it's time to run the bandwidth-upgrade
    /// handoff; consumed by the BLE session loop (which owns a MigratableStream).
    bwu_pending: bool,
    /// Wi-Fi upgrade retries used so far (the phone's Wi-Fi often returns a
    /// few seconds into a BLE-only transfer).
    bwu_attempts: u8,
    /// WIFI_LAN offers made after the user accepted; caps the post-consent
    /// delay before falling back to the hotspot.
    post_accept_lan_tries: u8,
    /// When to re-offer the Wi-Fi upgrade, if scheduled.
    bwu_retry_at: Option<tokio::time::Instant>,
    /// The sender's advertised LAN address (from its ConnectionRequest's
    /// medium_metadata); decides the bandwidth-upgrade path.
    remote_ip: Option<[u8; 4]>,
    /// Whether the sender's ConnectionRequest advertised Wi-Fi Direct GO or
    /// Wi-Fi Hotspot host support in `medium_metadata.medium_role`.
    peer_can_host_wifi: bool,
    /// Host our own hotspot for the next upgrade attempt (no shared LAN with
    /// the sender, or the LAN offer already failed once).
    bwu_try_hotspot: bool,
    /// Our own 4-byte Nearby Connections endpoint ID (for CLIENT_INTRODUCTION
    /// when joining a peer-hosted Wi-Fi Direct / hotspot upgrade).
    local_endpoint_id: Option<[u8; 4]>,
    /// True once an upgraded WPA2 channel negotiated unencrypted framing
    /// (`UpgradePathInfo.supports_disabling_encryption`).
    plaintext_channel: bool,
    /// Last time a file-progress `ChannelMessage` was broadcast, used to
    /// throttle UI updates (~20 Hz) instead of broadcasting + sleeping on
    /// every 64 KiB chunk.
    last_progress_emit: Option<tokio::time::Instant>,
    /// How long the sender may stay silent mid-transfer (`PEER_SILENCE_LIMIT`).
    silence_limit: Duration,
    /// Keeps a hotspot we host for the upgrade alive for the length of the
    /// transfer; torn down (and Wi-Fi restored) on drop.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    hotspot_guard: Option<crate::hdl::HotspotGuard>,
    /// Keeps our membership of a phone-hosted Wi-Fi Direct / hotspot alive for
    /// the length of the transfer; leaves it (and restores Wi-Fi) on drop.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    join_guard: Option<crate::hdl::JoinGuard>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> InboundRequest<S> {
    pub fn new(socket: S, id: String, sender: Sender<ChannelMessage>) -> Self {
        let receiver = sender.subscribe();

        Self {
            socket,
            state: InnerState {
                id,
                server_seq: 0,
                client_seq: 0,
                state: TransferState::Initial,
                encryption_done: true,
                ..Default::default()
            },
            sender,
            rx_buf: Vec::new(),
            receiver,
            bwu_tcp_port: None,
            bwu_pending: false,
            bwu_attempts: 0,
            post_accept_lan_tries: 0,
            bwu_retry_at: None,
            remote_ip: None,
            peer_can_host_wifi: false,
            bwu_try_hotspot: false,
            local_endpoint_id: None,
            plaintext_channel: false,
            silence_limit: PEER_SILENCE_LIMIT,
            last_progress_emit: None,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            hotspot_guard: None,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            join_guard: None,
        }
    }

    /// Enable Wi-Fi bandwidth upgrade for this (BLE) session.
    pub fn set_bwu_tcp_port(&mut self, port: u16) {
        self.bwu_tcp_port = Some(port);
    }

    /// Record our advertised 4-byte endpoint ID so a role-switched BWU can
    /// introduce itself on the phone's Wi-Fi Direct / hotspot socket.
    pub fn set_local_endpoint_id(&mut self, id: [u8; 4]) {
        self.local_endpoint_id = Some(id);
    }

    /// Consume the "run the bandwidth upgrade now" flag.
    pub fn take_bwu_pending(&mut self) -> bool {
        std::mem::take(&mut self.bwu_pending)
    }

    /// Schedule a Wi-Fi upgrade re-offer with backoff. A transfer that fell
    /// back to BLE stays painfully slow otherwise; the phone's Wi-Fi usually
    /// comes back a few seconds after it leaves the share-sheet scan.
    fn schedule_bwu_retry(&mut self) {
        const DELAYS: [u64; 3] = [6, 15, 30];
        if self.bwu_tcp_port.is_none() {
            return;
        }
        let Some(delay) = DELAYS.get(self.bwu_attempts as usize) else {
            return;
        };
        self.bwu_attempts += 1;
        self.bwu_retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(*delay));
        info!("BWU: will re-offer the Wi-Fi upgrade in {delay}s");
    }

    /// A WIFI_LAN offer failed (or timed out). The phone's share screen drops
    /// its Wi-Fi during discovery and rejoins a few seconds after the
    /// connection lands — an early failure usually just means "not back on
    /// the network yet". The hotspot can't start before the user accepts
    /// anyway (consent gate), so LAN re-offers during the consent window are
    /// free; after acceptance one quick LAN attempt is allowed before the
    /// disruptive hotspot, keeping the genuinely-LAN-less case only a couple
    /// of seconds slower than escalating immediately.
    fn bwu_failure_fallback(&mut self) {
        // Guard the one-time initial path pick in do_bwu.
        self.bwu_attempts = self.bwu_attempts.saturating_add(1);
        let accepted = self.state.state == TransferState::ReceivingFiles;
        let lan_plausible = crate::utils::listen_ipv4().is_some();
        if lan_plausible && !accepted {
            self.bwu_try_hotspot = false;
            self.bwu_retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(4));
            info!("BWU: will re-offer WIFI_LAN in 4s (hotspot is gated on consent anyway)");
        } else if lan_plausible && self.post_accept_lan_tries == 0 {
            self.post_accept_lan_tries += 1;
            self.bwu_try_hotspot = false;
            self.bwu_retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(2));
            info!("BWU: one more WIFI_LAN offer in 2s, then the hotspot");
        } else {
            self.bwu_try_hotspot = true;
            self.bwu_retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(2));
            info!("BWU: falling back to the hotspot path in 2s");
        }
    }

    /// True once a scheduled upgrade re-offer is due (consumes the schedule).
    pub fn bwu_retry_due(&mut self) -> bool {
        match self.bwu_retry_at {
            Some(at) if tokio::time::Instant::now() >= at => {
                self.bwu_retry_at = None;
                true
            }
            _ => false,
        }
    }

    /// Build a BANDWIDTH_UPGRADE_NEGOTIATION OfflineFrame for the given event.
    fn bwu_frame(
        event_type: location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType,
        upgrade_path_info: Option<
            location_nearby_connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo,
        >,
        client_introduction: Option<
            location_nearby_connections::bandwidth_upgrade_negotiation_frame::ClientIntroduction,
        >,
    ) -> OfflineFrame {
        use location_nearby_connections::BandwidthUpgradeNegotiationFrame;
        OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        .into(),
                ),
                bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                    event_type: Some(event_type.into()),
                    upgrade_path_info,
                    client_introduction,
                    client_introduction_ack: None,
                }),
                ..Default::default()
            }),
        }
    }

    /// Offer a Wi-Fi-LAN bandwidth upgrade: send an encrypted UPGRADE_PATH_AVAILABLE
    /// over the current (BLE) channel advertising our TCP ip:port.
    async fn send_upgrade_path_available(
        &mut self,
        ip: [u8; 4],
        port: u16,
    ) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            EventType, UpgradePathInfo,
            upgrade_path_info::{Medium, WifiLanSocket},
        };

        info!(
            "BWU: offering WIFI_LAN upgrade at {}.{}.{}.{}:{port}",
            ip[0], ip[1], ip[2], ip[3]
        );

        let frame = Self::bwu_frame(
            EventType::UpgradePathAvailable,
            Some(UpgradePathInfo {
                medium: Some(Medium::WifiLan.into()),
                wifi_lan_socket: Some(WifiLanSocket {
                    ip_address: Some(ip.to_vec()),
                    wifi_port: Some(port as i32),
                }),
                supports_client_introduction_ack: Some(true),
                ..Default::default()
            }),
            None,
        );
        self.encrypt_and_send(&frame).await
    }

    /// Build a plaintext CLIENT_INTRODUCTION_ACK (sent over the new TCP channel).
    fn bwu_ack_frame() -> OfflineFrame {
        use location_nearby_connections::BandwidthUpgradeNegotiationFrame;
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            ClientIntroductionAck, EventType,
        };
        OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        .into(),
                ),
                bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                    event_type: Some(EventType::ClientIntroductionAck.into()),
                    client_introduction_ack: Some(ClientIntroductionAck {}),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    async fn read_frame(&mut self) -> Result<Vec<u8>, anyhow::Error> {
        read_frame_resumable(&mut self.socket, &mut self.rx_buf).await
    }

    /// Read one encrypted frame from the current channel and return the decrypted
    /// OfflineFrame (advancing client_seq). Used to drain the BLE channel during a
    /// bandwidth upgrade without dispatching to the payload state machine.
    async fn read_encrypted_offline_frame(&mut self) -> Result<OfflineFrame, anyhow::Error> {
        let data = loop {
            let data = self.read_frame().await?;
            if data.is_empty() {
                return Err(anyhow!("bad frame length 0"));
            }
            if self.plaintext_channel {
                return Ok(OfflineFrame::decode(&*data)?);
            }
            if !is_plaintext_keepalive(&data) {
                break data;
            }
            debug!("ignoring a plaintext keep-alive on the encrypted channel");
        };

        let smsg = SecureMessage::decode(&*data)?;
        let mut hmac = HmacSha256::new_from_slice(self.state.recv_hmac_key.as_ref().unwrap())?;
        hmac.update(&smsg.header_and_body);
        if hmac.verify_slice(&smsg.signature).is_err() {
            return Err(anyhow!("hmac!=signature"));
        }
        let header_and_body = HeaderAndBody::decode(&*smsg.header_and_body)?;
        let key = self.state.decrypt_key.as_ref().unwrap();
        let mut cipher = Cipher::new_256(key[..AES_256_KEY_LEN].try_into()?);
        cipher.set_auto_padding(true);
        let decrypted = cipher.cbc_decrypt(header_and_body.header.iv(), &header_and_body.body);
        let d2d_msg = DeviceToDeviceMessage::decode(&*decrypted)?;

        let seq = self.get_client_seq_inc().await;
        if d2d_msg.sequence_number() != seq {
            return Err(anyhow!(
                "seq invalid ({} vs {})",
                d2d_msg.sequence_number(),
                seq
            ));
        }
        Ok(OfflineFrame::decode(d2d_msg.message())?)
    }

    pub async fn handle(&mut self) -> Result<(), anyhow::Error> {
        let receiving = self.state.state == TransferState::ReceivingFiles;
        let buffered = self.rx_buf.len();
        tokio::select! {
            _ = tokio::time::sleep(self.silence_limit), if receiving => {
                // A big frame over slow Bluetooth takes a while; only give up
                // if not a single byte of it came in.
                if self.rx_buf.len() == buffered {
                    return Err(anyhow!("nothing from the sender for {:?}", self.silence_limit));
                }
            }
            i = self.receiver.recv() => {
                match i {
                    Ok(channel_msg) => {
                        if channel_msg.id != self.state.id {
                            return Ok(());
                        }

                        if let channel::Message::Lib { action } = &channel_msg.msg {
                            debug!("inbound: got: {:?}", channel_msg);
                            match action {
                                TransferAction::ConsentAccept => {
                                    // The window and the notification both offer
                                    // Accept; a second one would truncate the
                                    // files already being written.
                                    if self.state.state != TransferState::WaitingForUserConsent {
                                        debug!("ignoring Accept in {:?}", self.state.state);
                                        return Ok(());
                                    }
                                    self.accept_transfer().await?;
                                },
                                TransferAction::ConsentDecline => {
                                    self.update_state(
                                        |e| {
                                            e.state = TransferState::Rejected;
                                        },
                                        true,
                                    ).await;

                                    self.reject_transfer(Some(
                                        sharing_nearby::connection_response_frame::Status::Reject
                                    )).await?;
                                    return Err(anyhow!(crate::errors::AppError::NotAnError));
                                },
                                TransferAction::TransferCancel => {
                                    self.update_state(
                                        |e| {
                                            e.state = TransferState::Cancelled;
                                        },
                                        true,
                                    ).await;
                                    self.disconnection().await?;
                                    return Err(anyhow!(crate::errors::AppError::NotAnError));
                                },
                            }
                        }

                    }
                    Err(e) => {
                        error!("inbound: channel error: {}", e);
                    }
                }
            },
            frame = read_frame_resumable(&mut self.socket, &mut self.rx_buf) => {
                self._handle(frame?).await?
            }
        }

        Ok(())
    }

    /// Tell the user that a transfer they were shown is gone. Without this a BLE
    /// session that drops keeps its Accept button, or its progress bar, forever.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    pub async fn report_connection_lost(&mut self) {
        if matches!(
            self.state.state,
            TransferState::WaitingForUserConsent | TransferState::ReceivingFiles
        ) {
            self.update_state(|e| e.state = TransferState::Disconnected, true)
                .await;
        }
    }

    pub async fn _handle(&mut self, frame_data: Vec<u8>) -> Result<(), anyhow::Error> {
        let current_state = &self.state;
        // Now determine what will be the request type based on current state
        match current_state.state {
            TransferState::Initial => {
                debug!("Handling State::Initial frame");
                let frame = location_nearby_connections::OfflineFrame::decode(&*frame_data)?;
                let rdi = self.process_connection_request(&frame)?;
                info!("RemoteDeviceInfo: {:?}", rdi);

                // Advance current state
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::ReceivedConnectionRequest;
                        e.remote_device_info = Some(rdi);
                    },
                    false,
                )
                .await;
            }
            TransferState::ReceivedConnectionRequest => {
                debug!("Handling State::ReceivedConnectionRequest frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.process_ukey2_client_init(&msg).await?;

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentUkeyServerInit;
                        e.client_init_msg_data = Some(frame_data);
                    },
                    false,
                )
                .await;
            }
            TransferState::SentUkeyServerInit => {
                debug!("Handling State::SentUkeyServerInit frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.process_ukey2_client_finish(&msg, &frame_data).await?;

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::ReceivedUkeyClientFinish;
                    },
                    false,
                )
                .await;
            }
            TransferState::ReceivedUkeyClientFinish => {
                debug!("Handling State::ReceivedUkeyClientFinish frame");
                let frame = location_nearby_connections::OfflineFrame::decode(&*frame_data)?;
                self.process_connection_response(&frame).await?;

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentConnectionResponse;
                    },
                    false,
                )
                .await;

                // The encrypted connection is up: flag a Wi-Fi bandwidth upgrade
                // (BLE sessions only). The BLE session loop runs the handoff.
                if self.bwu_tcp_port.is_some() {
                    self.bwu_pending = true;
                }
            }
            _ => {
                if self.plaintext_channel {
                    let offline = OfflineFrame::decode(&*frame_data)?;
                    self.process_offline_frame(offline).await?;
                } else if is_plaintext_keepalive(&frame_data) {
                    debug!("ignoring a plaintext keep-alive on the encrypted channel");
                } else {
                    debug!("Handling SecureMessage frame");
                    let smsg = SecureMessage::decode(&*frame_data)?;
                    self.decrypt_and_process_secure_message(&smsg).await?;
                }
            }
        }

        Ok(())
    }

    fn process_connection_request(
        &mut self,
        frame: &location_nearby_connections::OfflineFrame,
    ) -> Result<RemoteDeviceInfo, anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        if v1_frame.r#type() != location_nearby_connections::v1_frame::FrameType::ConnectionRequest
        {
            return Err(anyhow!(format!(
                "Unexpected frame type: {:?}",
                v1_frame.r#type()
            )));
        }

        let connection_request = v1_frame
            .connection_request
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        debug!(
            "ConnectionRequest: endpoint_id={:?} device_type={:?} mediums={:?} medium_metadata={:?}",
            connection_request.endpoint_id,
            connection_request.device_type,
            connection_request.mediums,
            connection_request.medium_metadata
        );
        // The sender's advertised LAN address picks the upgrade path later:
        // same subnet → offer our LAN socket; different/absent → host a hotspot.
        // `mediums` is no guide: a Pixel on our own network omits WIFI_LAN
        // here and still takes the LAN offer a few seconds in.
        self.peer_can_host_wifi = connection_request
            .medium_metadata
            .as_ref()
            .and_then(|m| m.medium_role.as_ref())
            .map(|r| {
                r.support_wifi_direct_group_owner == Some(true)
                    || r.support_wifi_hotspot_host == Some(true)
            })
            .unwrap_or(false);
        self.remote_ip = connection_request
            .medium_metadata
            .as_ref()
            .and_then(|m| m.ip_address.as_ref())
            .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok());

        let endpoint_info = connection_request
            .endpoint_info
            .as_ref()
            .ok_or_else(|| anyhow!("Missing endpoint info"))?;

        // Check if endpoint info length is greater than 17
        if endpoint_info.len() <= 17 {
            return Err(anyhow!("Endpoint info too short"));
        }

        let device_name_length = endpoint_info[17] as usize;
        // Validate length including device name
        if endpoint_info.len() < device_name_length + 18 {
            return Err(anyhow!(
                "Endpoint info too short to contain the device name"
            ));
        }

        // Extract and validate device name based on length
        let device_name = std::str::from_utf8(&endpoint_info[18..(18 + device_name_length)])
            .map_err(|_| anyhow!("Device name is not valid UTF-8"))?;

        // Parsing the device type
        let raw_device_type = (endpoint_info[0] & 7) >> 1_usize;

        Ok(RemoteDeviceInfo {
            name: device_name.to_string(),
            device_type: DeviceType::from_raw_value(raw_device_type),
        })
    }

    async fn process_ukey2_client_init(&mut self, msg: &Ukey2Message) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ClientInit {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ClientInit",
                msg.message_type
            ));
        }

        let client_init = match Ukey2ClientInit::decode(msg.message_data()) {
            Ok(uk2ci) => uk2ci,
            Err(e) => {
                self.send_ukey2_alert(AlertType::BadMessageData).await?;
                return Err(anyhow!("UKey2: Ukey2ClientInit::decode: {}", e));
            }
        };

        if client_init.version() != 1 {
            self.send_ukey2_alert(AlertType::BadVersion).await?;
            return Err(anyhow!("UKey2: client_init.version != 1"));
        }

        if client_init.random().len() != 32 {
            self.send_ukey2_alert(AlertType::BadRandom).await?;
            return Err(anyhow!("UKey2: client_init.random.len != 32"));
        }

        // Searching for preferred cipher commitment
        let mut found = false;
        for commitment in &client_init.cipher_commitments {
            trace!("CipherCommitment: {:?}", commitment.handshake_cipher());
            if Ukey2HandshakeCipher::P256Sha512 == commitment.handshake_cipher() {
                found = true;
                self.update_state(
                    |e| {
                        e.cipher_commitment = Some(commitment.clone());
                    },
                    false,
                )
                .await;
                break;
            }
        }

        if !found {
            self.send_ukey2_alert(AlertType::BadHandshakeCipher).await?;
            return Err(anyhow!("UKey2: badHandshakeCipher"));
        }

        if client_init.next_protocol() != "AES_256_CBC-HMAC_SHA256" {
            self.send_ukey2_alert(AlertType::BadNextProtocol).await?;
            return Err(anyhow!(
                "UKey2: badNextProtocol: {}",
                client_init.next_protocol()
            ));
        }

        let (secret_key, public_key) = gen_ecdsa_keypair();

        let encoded_point = public_key.to_sec1_point(false);
        let x = encoded_point.x().unwrap();
        let y = encoded_point.y().unwrap();

        let pkey = GenericPublicKey {
            r#type: PublicKeyType::EcP256.into(),
            ec_p256_public_key: Some(EcP256PublicKey {
                x: encode_point(Bytes::from(x.to_vec()))?,
                y: encode_point(Bytes::from(y.to_vec()))?,
            }),
            ..Default::default()
        };

        let server_init = Ukey2ServerInit {
            version: Some(1),
            random: Some(rand::rng().random::<[u8; 32]>().to_vec()),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512.into()),
            public_key: Some(pkey.encode_to_vec()),
        };

        let server_init_msg = Ukey2Message {
            message_type: Some(ukey2_message::Type::ServerInit.into()),
            message_data: Some(server_init.encode_to_vec()),
        };

        let server_init_data = server_init_msg.encode_to_vec();
        self.update_state(
            |e| {
                e.private_key = Some(secret_key);
                e.public_key = Some(public_key);
                e.server_init_data = Some(server_init_data.clone());
            },
            false,
        )
        .await;

        self.send_frame(server_init_data).await?;

        Ok(())
    }

    async fn process_ukey2_client_finish(
        &mut self,
        msg: &Ukey2Message,
        frame_data: &Vec<u8>,
    ) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ClientFinish {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ClientFinish",
                msg.message_type
            ));
        }

        let sha512 = Sha512::digest(frame_data);
        if self.state.cipher_commitment.as_ref().unwrap().commitment() != &sha512[..] {
            error!("cipher_commitment isn't equals to sha512(frame_data)");
            return Err(anyhow!("UKey2: cipher_commitment != sha512"));
        }

        let client_finish = match Ukey2ClientFinished::decode(msg.message_data()) {
            Ok(uk2cf) => uk2cf,
            Err(e) => {
                return Err(anyhow!("UKey2: Ukey2ClientFinished::decode: {}", e));
            }
        };

        if client_finish.public_key.is_none() {
            return Err(anyhow!("UKey2: client_finish.public_key None"));
        }

        let client_public_key = match GenericPublicKey::decode(client_finish.public_key()) {
            Ok(cpk) => cpk,
            Err(e) => {
                return Err(anyhow!("UKey2: GenericPublicKey::decode: {}", e));
            }
        };

        self.finalize_key_exchange(client_public_key).await?;

        Ok(())
    }

    async fn process_connection_response(
        &mut self,
        frame: &location_nearby_connections::OfflineFrame,
    ) -> Result<(), anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        if v1_frame.r#type() != location_nearby_connections::v1_frame::FrameType::ConnectionResponse
        {
            return Err(anyhow!(format!(
                "Unexpected frame type: {:?}",
                v1_frame.r#type()
            )));
        }

        // Over Bluetooth, present as WINDOWS: Android GmsCore has no
        // dynamic-role-switch rule for LINUX (`g3 test environment`), so
        // UPGRADE_PATH_REQUEST is silently ignored unless we advertise a
        // supported consumer OS. A LAN connection needs no upgrade, and another
        // Open QuickShare sending to us would wait for the offer a real
        // Windows receiver makes -- stay LINUX there.
        let os_type = if self.bwu_tcp_port.is_some() {
            location_nearby_connections::os_info::OsType::Windows
        } else {
            location_nearby_connections::os_info::OsType::Linux
        };
        let response = location_nearby_connections::OfflineFrame {
			version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
			v1: Some(location_nearby_connections::V1Frame {
				r#type: Some(location_nearby_connections::v1_frame::FrameType::ConnectionResponse.into()),
				connection_response: Some(location_nearby_connections::ConnectionResponseFrame {
					response: Some(location_nearby_connections::connection_response_frame::ResponseStatus::Accept.into()),
					os_info: Some(location_nearby_connections::OsInfo {
						r#type: Some(os_type.into())
					}),
					..Default::default()
				}),
				..Default::default()
			})
		};

        self.send_frame(response.encode_to_vec()).await?;

        let paired_encryption = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::PairedKeyEncryption.into()),
                paired_key_encryption: Some(sharing_nearby::PairedKeyEncryptionFrame {
                    secret_id_hash: Some(gen_random(6)),
                    signed_data: Some(gen_random(72)),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&paired_encryption).await?;

        Ok(())
    }

    async fn decrypt_and_process_secure_message(
        &mut self,
        smsg: &SecureMessage,
    ) -> Result<(), anyhow::Error> {
        let mut hmac = HmacSha256::new_from_slice(self.state.recv_hmac_key.as_ref().unwrap())?;
        hmac.update(&smsg.header_and_body);
        if hmac.verify_slice(&smsg.signature).is_err() {
            return Err(anyhow!("hmac!=signature"));
        }

        let header_and_body = HeaderAndBody::decode(&*smsg.header_and_body)?;

        let msg_data = header_and_body.body;
        let key = self.state.decrypt_key.as_ref().unwrap();

        let mut cipher = Cipher::new_256(key[..AES_256_KEY_LEN].try_into()?);
        cipher.set_auto_padding(true);
        let decrypted = cipher.cbc_decrypt(header_and_body.header.iv(), &msg_data);

        let d2d_msg = DeviceToDeviceMessage::decode(&*decrypted)?;

        let seq = self.get_client_seq_inc().await;
        if d2d_msg.sequence_number() != seq {
            return Err(anyhow!(
                "Error d2d_msg.sequence_number invalid ({} vs {})",
                d2d_msg.sequence_number(),
                seq
            ));
        }

        let offline = location_nearby_connections::OfflineFrame::decode(d2d_msg.message())?;
        self.process_offline_frame(offline).await
    }

    /// Dispatch a decrypted OfflineFrame (payload transfers, keep-alives, …).
    /// Factored out so the bandwidth-upgrade drain can process non-BWU frames the
    /// phone keeps sending over BLE while the upgrade completes.
    async fn process_offline_frame(&mut self, offline: OfflineFrame) -> Result<(), anyhow::Error> {
        let v1_frame = offline
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;
        debug!(
            "inbound frame: type={:?} (raw={:?})",
            v1_frame.r#type(),
            v1_frame.r#type
        );
        match v1_frame.r#type() {
            location_nearby_connections::v1_frame::FrameType::PayloadTransfer => {
                trace!("Received FrameType::PayloadTransfer");
                let payload_transfer = v1_frame
                    .payload_transfer
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;

                let header = payload_transfer
                    .payload_header
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;
                let chunk = payload_transfer
                    .payload_chunk
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;

                // Interop forensics: a working peer's exact chunk shape is the
                // template for our own sender (Windows is stricter than
                // Android about these fields).
                debug!(
                    "payload frame: id={} type={:?} total_size={:?} name={:?} sensitive={:?} parent={:?} | chunk offset={:?} index={:?} flags={:?} body_len={}",
                    header.id(),
                    header.r#type(),
                    header.total_size,
                    header.file_name,
                    header.is_sensitive,
                    header.parent_folder,
                    chunk.offset,
                    chunk.index,
                    chunk.flags,
                    chunk.body.as_ref().map(|b| b.len()).unwrap_or(0)
                );

                // Track chunk counts per payload for the AUTO_RESUME answer
                // after a mid-transfer channel switch.
                *self
                    .state
                    .payload_chunk_counts
                    .entry(header.id())
                    .or_insert(0) += 1;

                match header.r#type() {
                    payload_header::PayloadType::Bytes => {
                        info!("Processing PayloadType::Bytes");
                        let payload_id = header.id();

                        if header.total_size() > SANE_FRAME_LENGTH.into() {
                            self.state.payload_buffers.remove(&payload_id);
                            return Err(anyhow!(
                                "Payload too large: {} bytes",
                                header.total_size()
                            ));
                        }

                        self.state
                            .payload_buffers
                            .entry(payload_id)
                            .or_insert_with(|| Vec::with_capacity(header.total_size() as usize));

                        // Get the current length of the buffer, if it exists, without holding a mutable borrow.
                        let buffer_len = self.state.payload_buffers.get(&payload_id).unwrap().len();
                        if chunk.offset() != buffer_len as i64 {
                            self.state.payload_buffers.remove(&payload_id);
                            return Err(anyhow!(
                                "Unexpected chunk offset: {}, expected: {}",
                                chunk.offset(),
                                buffer_len
                            ));
                        }

                        let buffer = self.state.payload_buffers.get_mut(&payload_id).unwrap();
                        if let Some(body) = &chunk.body {
                            buffer.extend(body);
                        }

                        if (chunk.flags() & 1) == 1 {
                            debug!("Chunk flags & 1 == 1 ?? End of data ??");

                            if self.state.text_payload.is_some()
                                && self.state.text_payload.as_ref().unwrap().get_i64_value()
                                    == payload_id
                            {
                                info!("Transfer finished");

                                match self.state.text_payload.clone().unwrap() {
                                    TextPayloadInfo::Url(_) => {
                                        let payload = std::str::from_utf8(&buffer)?.to_owned();
                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload =
                                                        Some(TransferPayload::Url(payload));
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    TextPayloadInfo::Text(_) => {
                                        let payload = std::str::from_utf8(&buffer)?.to_owned();
                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload =
                                                        Some(TransferPayload::Text(payload));
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    // FIXME: ChannelMessage's structure needs to be redone as well
                                    // It needs to have TextPayloadInfo instead of TextPayloadType
                                    TextPayloadInfo::Wifi((_, ssid, security_type)) => {
                                        // ~~Payload seems to be within two DLE (0x10) characters
                                        // At least for WpaPsk, not sure about Wep~~
                                        //
                                        // Nope, that's wrong, my Wi-Fi password just happened to have 16 characters
                                        // which tripped up the previous logic.
                                        //
                                        // So, the password seems to start with 0x0A followed by a byte indicating
                                        // the password or payload length. And, the payload ends with 0x10 0x??
                                        // The last byte is sometimes 00 and other times 01
                                        fn parse_password_payload(
                                            buffer: &mut Vec<u8>,
                                        ) -> anyhow::Result<String>
                                        {
                                            if buffer.len() < 4 {
                                                anyhow::bail!("Buffer too short ({buffer:?})");
                                            }

                                            if buffer[(buffer.len() - 1) - 1] != 0x10 {
                                                anyhow::bail!(
                                                    "Buffer ({buffer:?}) doesn't ends with 0x10 0x?? as expected"
                                                );
                                            }

                                            let len = *buffer
                                                .get(1)
                                                .expect("Validated for minimum length of 4")
                                                as usize;

                                            let payload_buffer = buffer.get(2..2 + len).with_context(||anyhow!( "Buffer too short ({buffer:?}) can't retrieve payload of length {len}"))?;

                                            Ok(String::from_utf8(payload_buffer.to_owned())?)
                                        }

                                        let payload = match security_type {
                                            kind @ SecurityType::UnknownSecurityType => {
                                                kind.as_str_name().into()
                                            }
                                            SecurityType::Open => "".into(),
                                            SecurityType::WpaPsk | SecurityType::Wep => {
                                                parse_password_payload(buffer)
                                                    .inspect_err(|err| error!("{err:#}"))
                                                    .unwrap_or_default()
                                            }
                                        };

                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload = Some(TransferPayload::Wifi {
                                                        ssid,
                                                        password: payload,
                                                        security_type: security_type,
                                                    });
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                }

                                self.update_state(
                                    |e| {
                                        e.state = TransferState::Finished;
                                    },
                                    true,
                                )
                                .await;
                                self.disconnection().await?;
                                return Err(anyhow!(crate::errors::AppError::NotAnError));
                            } else {
                                let inner_frame = sharing_nearby::Frame::decode(buffer.as_slice())?;
                                self.process_transfer_setup(&inner_frame).await?;
                            }
                        }
                    }
                    payload_header::PayloadType::File => {
                        trace!("Processing PayloadType::File");
                        let payload_id = header.id();

                        let file_internal = self
                            .state
                            .transferred_files
                            .get_mut(&payload_id)
                            .ok_or_else(|| {
                                anyhow!("File payload ID ({}) is not known", payload_id)
                            })?;

                        let current_offset = file_internal.bytes_transferred;
                        if chunk.offset() != current_offset {
                            return Err(anyhow!(
                                "Invalid offset into file {}, expected {}",
                                chunk.offset(),
                                current_offset
                            ));
                        }

                        let chunk_size = chunk.body().len();
                        if current_offset + chunk_size as i64 > file_internal.total_size {
                            return Err(anyhow!(
                                "Transferred file size exceeds previously specified value: {} vs {}",
                                current_offset + chunk_size as i64,
                                file_internal.total_size
                            ));
                        }

                        if !chunk.body().is_empty() {
                            file_internal
                                .file
                                .as_ref()
                                .unwrap()
                                .write_all_at(chunk.body(), current_offset as u64)?;
                            file_internal.bytes_transferred += chunk_size as i64;
                            let file_done =
                                file_internal.bytes_transferred >= file_internal.total_size;

                            let now = tokio::time::Instant::now();
                            let should_emit = file_done
                                || self.last_progress_emit.is_none_or(|t| {
                                    now.duration_since(t) >= Duration::from_millis(50)
                                });
                            if should_emit {
                                self.last_progress_emit = Some(now);
                            }

                            self.update_state(
                                |e| {
                                    if let Some(tmd) = e.transfer_metadata.as_mut() {
                                        tmd.ack_bytes += chunk_size as u64;
                                    }
                                },
                                should_emit,
                            )
                            .await;
                        } else if (chunk.flags() & 1) == 1 {
                            self.state.transferred_files.remove(&payload_id);
                            if self.state.transferred_files.is_empty() {
                                info!("Transfer finished");
                                self.update_state(
                                    |e| {
                                        e.state = TransferState::Finished;
                                    },
                                    true,
                                )
                                .await;
                                self.disconnection().await?;
                                return Err(anyhow!(crate::errors::AppError::NotAnError));
                            }
                        }
                    }
                    payload_header::PayloadType::Stream => {
                        error!("Unhandled PayloadType::Stream: {:?}", header.r#type())
                    }
                    payload_header::PayloadType::UnknownPayloadType => {
                        error!(
                            "Invalid PayloadType::UnknownPayloadType: {:?}",
                            header.r#type()
                        )
                    }
                }
            }
            location_nearby_connections::v1_frame::FrameType::Disconnection => {
                return Err(anyhow!("the sender disconnected"));
            }
            location_nearby_connections::v1_frame::FrameType::KeepAlive => {
                trace!("Sending keepalive");
                self.send_keepalive(true).await?;
            }
            location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation => {
                // A BWU frame outside do_bwu: the phone finishing (or retrying)
                // the channel switch late. Answer LAST_WRITE so it can close
                // its prior channel instead of timing the session out.
                use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
                let event = v1_frame
                    .bandwidth_upgrade_negotiation
                    .as_ref()
                    .map(|b| b.event_type());
                debug!("Late BWU frame: {event:?}");
                if event == Some(EventType::LastWriteToPriorChannel) {
                    let frame = Self::bwu_frame(EventType::SafeToClosePriorChannel, None, None);
                    let _ = self.encrypt_and_send(&frame).await;
                }
            }
            location_nearby_connections::v1_frame::FrameType::AutoResume => {
                // The sender resumes a payload after a mid-transfer channel
                // switch: acknowledge with how many chunks we already hold.
                use location_nearby_connections::auto_resume_frame::EventType as ResumeEvent;
                let Some(ar) = v1_frame.auto_resume.as_ref() else {
                    warn!("AUTO_RESUME frame without body");
                    return Ok(());
                };
                info!(
                    "AUTO_RESUME from sender: event={:?} payload_id={:?} next_chunk={:?} version={:?}",
                    ar.event_type(),
                    ar.pending_payload_id,
                    ar.next_payload_chunk_index,
                    ar.version
                );
                if ar.event_type() == ResumeEvent::PayloadResumeTransferStart {
                    let received = ar
                        .pending_payload_id
                        .and_then(|id| self.state.payload_chunk_counts.get(&id).copied())
                        .unwrap_or(0);
                    let ack = OfflineFrame {
                        version: Some(
                            location_nearby_connections::offline_frame::Version::V1.into(),
                        ),
                        v1: Some(location_nearby_connections::V1Frame {
                            r#type: Some(
                                location_nearby_connections::v1_frame::FrameType::AutoResume.into(),
                            ),
                            auto_resume: Some(location_nearby_connections::AutoResumeFrame {
                                event_type: Some(ResumeEvent::PayloadResumeTransferAck.into()),
                                pending_payload_id: ar.pending_payload_id,
                                next_payload_chunk_index: Some(received),
                                version: ar.version,
                            }),
                            ..Default::default()
                        }),
                    };
                    info!(
                        "AUTO_RESUME: acking payload {:?} at chunk {received}",
                        ar.pending_payload_id
                    );
                    self.encrypt_and_send(&ack).await?;
                }
            }
            _ => {
                error!("Unhandled offline frame encrypted: {:?}", offline);
            }
        }

        Ok(())
    }

    async fn process_transfer_setup(
        &mut self,
        frame: &sharing_nearby::Frame,
    ) -> Result<(), anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        debug!(
            "process_transfer_setup: state={:?} inner frame type={:?}",
            self.state.state,
            v1_frame.r#type()
        );

        if v1_frame.r#type() == sharing_nearby::v1_frame::FrameType::Cancel {
            info!("Transfer canceled");
            self.update_state(
                |e| {
                    e.state = TransferState::Cancelled;
                },
                true,
            )
            .await;
            self.disconnection().await?;
            return Err(anyhow!(crate::errors::AppError::NotAnError));
        }

        match self.state.state {
            TransferState::SentConnectionResponse => {
                debug!("Processing State::SentConnectionResponse");
                self.process_paired_key_encryption_frame(v1_frame).await?;
                self.update_state(
                    |e| {
                        e.state = TransferState::SentPairedKeyResult;
                    },
                    false,
                )
                .await;
            }
            TransferState::SentPairedKeyResult => {
                debug!("Processing State::SentPairedKeyResult");
                self.process_paired_key_result(v1_frame).await?;
                self.update_state(
                    |e| {
                        e.state = TransferState::ReceivedPairedKeyResult;
                    },
                    false,
                )
                .await;
            }
            TransferState::ReceivedPairedKeyResult => {
                debug!("Processing State::ReceivedPairedKeyResult");
                // Newer senders (Pixel) may interleave extra frames before the
                // introduction; wait for the actual introduction instead of erroring.
                if v1_frame.introduction.is_some() {
                    self.process_introduction(v1_frame).await?;
                } else {
                    debug!(
                        "Awaiting introduction; ignoring frame type={:?}",
                        v1_frame.r#type()
                    );
                }
            }
            _ => {
                info!(
                    "Unhandled connection state in process_transfer_setup: {:?}",
                    self.state.state
                );
            }
        }

        Ok(())
    }

    async fn process_paired_key_encryption_frame(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_encryption.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        let paired_result = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::PairedKeyResult.into()),
                paired_key_result: Some(sharing_nearby::PairedKeyResultFrame {
                    status: Some(paired_key_result_frame::Status::Unable.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&paired_result).await?;

        Ok(())
    }

    async fn process_paired_key_result(
        &self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_result.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        Ok(())
    }

    async fn process_introduction(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        let introduction = v1_frame
            .introduction
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        // No need to inform the channel here, we'll do it anyway with files info
        self.update_state(
            |e| {
                e.state = TransferState::WaitingForUserConsent;
            },
            false,
        )
        .await;

        if !introduction.file_metadata.is_empty() && introduction.text_metadata.is_empty() {
            trace!("process_introduction: handling file_metadata");
            let mut files_name = Vec::with_capacity(introduction.file_metadata.len());
            let mut saved_paths = Vec::with_capacity(introduction.file_metadata.len());
            let mut total_bytes: u64 = 0;

            for file in &introduction.file_metadata {
                let resolved_name = dest_file_name(file.name(), file.mime_type());
                info!("File name: {} (as {})", file.name(), resolved_name);

                let mut dest = get_download_dir();
                dest.push(&resolved_name);

                info!("Destination: {:?}", dest);
                if dest.exists() {
                    let mut counter = 1;
                    dest.pop();

                    loop {
                        // How name conflict resolution happens in most software,
                        // lorem.txt
                        // lorem (1).txt
                        // ...
                        let incremented_file_path = {
                            let file_path = PathBuf::from(&resolved_name);

                            let incremented_file_stem = format!(
                                "{} ({counter})",
                                file_path
                                    .file_stem()
                                    .and_then(|it| it.to_str())
                                    .expect("Must be UTF-8 since Path is derived from String"),
                            );

                            let incremented_file_path =
                                file_path.with_file_name(incremented_file_stem);

                            file_path
                                .extension()
                                .map(|it| incremented_file_path.with_extension(it))
                                .unwrap_or_else(|| incremented_file_path)
                        };

                        dest.push(incremented_file_path);
                        if !dest.exists() {
                            break;
                        }
                        dest.pop();
                        counter += 1;
                    }

                    info!("New destination: {:?}", dest);
                }

                saved_paths.push(dest.to_string_lossy().into_owned());
                let info = InternalFileInfo {
                    payload_id: file.payload_id(),
                    file_url: dest,
                    bytes_transferred: 0,
                    total_size: file.size(),
                    file: None,
                };
                total_bytes += info.total_size as u64;
                self.state.transferred_files.insert(file.payload_id(), info);
                files_name.push(resolved_name.clone());
            }

            let metadata = TransferMetadata {
                id: self.state.id.clone(),
                source: self.state.remote_device_info.clone(),
                payload_kind: TransferPayloadKind::Files,
                payload_preview: Default::default(),
                payload: Some(TransferPayload::Files(files_name)),
                destination: Some(get_download_dir().to_string_lossy().into_owned()),
                saved_paths: Some(saved_paths),
                pin_code: self.state.pin_code.clone(),
                total_bytes,
                ack_bytes: Default::default(),
            };

            info!("Asking for user consent: {:?}", metadata);
            self.update_state(
                |e| {
                    e.transfer_metadata = Some(metadata);
                },
                true,
            )
            .await;
        } else if introduction.text_metadata.len() == 1 {
            trace!("process_introduction: handling text_metadata");
            let meta = introduction.text_metadata.first().unwrap();

            match meta.r#type() {
                text_metadata::Type::Url => {
                    let metadata = TransferMetadata {
                        id: self.state.id.clone(),
                        source: self.state.remote_device_info.clone(),
                        destination: None,
                        saved_paths: None,
                        payload_kind: TransferPayloadKind::Url,
                        payload_preview: Some(meta.text_title.clone().unwrap_or_default()),
                        pin_code: self.state.pin_code.clone(),
                        payload: Default::default(),
                        total_bytes: Default::default(),
                        ack_bytes: Default::default(),
                    };

                    info!("Asking for user consent: {:?}", metadata);
                    self.update_state(
                        |e| {
                            e.text_payload = Some(TextPayloadInfo::Url(meta.payload_id()));
                            e.transfer_metadata = Some(metadata);
                        },
                        true,
                    )
                    .await;
                }
                text_metadata::Type::PhoneNumber
                | text_metadata::Type::Address
                | text_metadata::Type::Text => {
                    let metadata = TransferMetadata {
                        id: self.state.id.clone(),
                        source: self.state.remote_device_info.clone(),
                        destination: None,
                        saved_paths: None,
                        payload_kind: TransferPayloadKind::Text,
                        payload_preview: Some(meta.text_title.clone().unwrap_or_default()),
                        pin_code: self.state.pin_code.clone(),
                        payload: Default::default(),
                        total_bytes: Default::default(),
                        ack_bytes: Default::default(),
                    };

                    info!("Asking for user consent: {:?}", metadata);
                    self.update_state(
                        |e| {
                            e.text_payload = Some(TextPayloadInfo::Text(meta.payload_id()));
                            e.transfer_metadata = Some(metadata);
                        },
                        true,
                    )
                    .await;
                }
                text_metadata::Type::Unknown => {
                    // Reject transfer
                    self.reject_transfer(Some(
						sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType,
					))
					.await?;
                }
            }
        } else if introduction.wifi_credentials_metadata.len() == 1 {
            trace!("process_introduction: handling wifi_credentials_metadata");
            let meta = introduction.wifi_credentials_metadata.first().unwrap();

            let metadata = TransferMetadata {
                id: self.state.id.clone(),
                source: self.state.remote_device_info.clone(),
                destination: None,
                saved_paths: None,
                payload_kind: TransferPayloadKind::WiFi,
                payload_preview: Some(meta.ssid.clone().unwrap_or_default()),
                pin_code: self.state.pin_code.clone(),
                payload: Default::default(),
                total_bytes: Default::default(),
                ack_bytes: Default::default(),
            };

            self.update_state(
                |e| {
                    e.text_payload = Some(TextPayloadInfo::Wifi((
                        meta.payload_id(),
                        meta.ssid().to_owned(),
                        meta.security_type(),
                    )));
                    e.transfer_metadata = Some(metadata);
                },
                true,
            )
            .await;
        } else {
            // Reject transfer
            self.reject_transfer(Some(
                sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType,
            ))
            .await?;
        }

        Ok(())
    }

    async fn disconnection(&mut self) -> Result<(), anyhow::Error> {
        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::Disconnection.into(),
                ),
                disconnection: Some(location_nearby_connections::DisconnectionFrame {
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        if self.state.encryption_done {
            self.encrypt_and_send(&frame).await
        } else {
            self.send_frame(frame.encode_to_vec()).await
        }
    }

    async fn accept_transfer(&mut self) -> Result<(), anyhow::Error> {
        let ids: Vec<i64> = self.state.transferred_files.keys().cloned().collect();

        for id in ids {
            let mfi = self.state.transferred_files.get_mut(&id).unwrap();

            let file = File::create(&mfi.file_url)?;
            info!("Created file: {:?}", file);
            mfi.file = Some(file);
        }

        let frame = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(sharing_nearby::connection_response_frame::Status::Accept.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&frame).await?;

        self.update_state(
            |e| {
                e.state = TransferState::ReceivingFiles;
            },
            true,
        )
        .await;

        if self.bwu_try_hotspot {
            self.bwu_pending = true;
            self.bwu_retry_at = None;
        }

        Ok(())
    }

    async fn reject_transfer(
        &mut self,
        reason: Option<sharing_nearby::connection_response_frame::Status>,
    ) -> Result<(), anyhow::Error> {
        let sreason = if let Some(r) = reason {
            r
        } else {
            sharing_nearby::connection_response_frame::Status::Reject
        };

        let frame = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(sreason.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&frame).await?;

        Ok(())
    }

    async fn finalize_key_exchange(
        &mut self,
        raw_peer_key: GenericPublicKey,
    ) -> Result<(), anyhow::Error> {
        let peer_p256_key = raw_peer_key
            .ec_p256_public_key
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        let peer_key = p256_public_key(&peer_p256_key.x, &peer_p256_key.y)?;
        let priv_key = self.state.private_key.as_ref().unwrap();

        let dhs = diffie_hellman(priv_key.to_nonzero_scalar(), peer_key.as_affine());
        let derived_secret = Sha256::digest(dhs.raw_secret_bytes());

        let mut ukey_info: Vec<u8> = vec![];
        ukey_info.extend_from_slice(self.state.client_init_msg_data.as_ref().unwrap());
        ukey_info.extend_from_slice(self.state.server_init_data.as_ref().unwrap());

        let auth_label = "UKEY2 v1 auth".as_bytes();
        let next_label = "UKEY2 v1 next".as_bytes();

        let auth_string = hkdf_extract_expand(auth_label, &derived_secret, &ukey_info, 32)?;
        let next_secret = hkdf_extract_expand(next_label, &derived_secret, &ukey_info, 32)?;

        let salt_hex = "82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510";
        let salt =
            hex::decode(salt_hex).map_err(|e| anyhow!("Failed to decode salt_hex: {}", e))?;

        let d2d_client = hkdf_extract_expand(&salt, &next_secret, "client".as_bytes(), 32)?;
        let d2d_server = hkdf_extract_expand(&salt, &next_secret, "server".as_bytes(), 32)?;

        let key_salt_hex = "BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E";
        let key_salt = hex::decode(key_salt_hex)
            .map_err(|e| anyhow!("Failed to decode key_salt_hex: {}", e))?;

        let client_key = hkdf_extract_expand(&key_salt, &d2d_client, "ENC:2".as_bytes(), 32)?;
        let client_hmac_key = hkdf_extract_expand(&key_salt, &d2d_client, "SIG:1".as_bytes(), 32)?;
        let server_key = hkdf_extract_expand(&key_salt, &d2d_server, "ENC:2".as_bytes(), 32)?;
        let server_hmac_key = hkdf_extract_expand(&key_salt, &d2d_server, "SIG:1".as_bytes(), 32)?;

        self.update_state(
            |e| {
                e.decrypt_key = Some(client_key);
                e.recv_hmac_key = Some(client_hmac_key);
                e.encrypt_key = Some(server_key);
                e.send_hmac_key = Some(server_hmac_key);
                e.pin_code = Some(to_four_digit_string(&auth_string));
                e.encryption_done = true;
            },
            false,
        )
        .await;

        info!("Pin code: {:?}", self.state.pin_code);

        Ok(())
    }

    async fn send_ukey2_alert(&mut self, atype: AlertType) -> Result<(), anyhow::Error> {
        let alert = Ukey2Alert {
            r#type: Some(atype.into()),
            error_message: None,
        };

        let data = Ukey2Message {
            message_type: Some(atype.into()),
            message_data: Some(alert.encode_to_vec()),
        };

        self.send_frame(data.encode_to_vec()).await
    }

    async fn send_encrypted_frame(
        &mut self,
        frame: &sharing_nearby::Frame,
    ) -> Result<(), anyhow::Error> {
        let frame_data = frame.encode_to_vec();
        let body_size = frame_data.len();

        let payload_header = PayloadHeader {
            id: Some(rand::rng().random_range(i64::MIN..i64::MAX)),
            r#type: Some(payload_header::PayloadType::Bytes.into()),
            total_size: Some(body_size as i64),
            is_sensitive: Some(false),
            ..Default::default()
        };

        let transfer = PayloadTransferFrame {
            packet_type: Some(PacketType::Data.into()),
            payload_chunk: Some(PayloadChunk {
                offset: Some(0),
                flags: Some(0),
                body: Some(frame_data),
                ..Default::default()
            }),
            payload_header: Some(payload_header.clone()),
            ..Default::default()
        };

        let wrapper = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
                ),
                payload_transfer: Some(transfer),
                ..Default::default()
            }),
        };

        // Encrypt and send offline
        self.encrypt_and_send(&wrapper).await?;

        // Send lastChunk
        let transfer = PayloadTransferFrame {
            packet_type: Some(PacketType::Data.into()),
            payload_chunk: Some(PayloadChunk {
                offset: Some(body_size as i64),
                flags: Some(1), // lastChunk
                body: Some(vec![]),
                ..Default::default()
            }),
            payload_header: Some(payload_header),
            ..Default::default()
        };

        let wrapper = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
                ),
                payload_transfer: Some(transfer),
                ..Default::default()
            }),
        };

        // Encrypt and send offline
        self.encrypt_and_send(&wrapper).await?;

        Ok(())
    }

    async fn encrypt_and_send(&mut self, frame: &OfflineFrame) -> Result<(), anyhow::Error> {
        if self.plaintext_channel {
            return self.send_frame(frame.encode_to_vec()).await;
        }
        let d2d_msg = DeviceToDeviceMessage {
            sequence_number: Some(self.get_server_seq_inc().await),
            message: Some(frame.encode_to_vec()),
        };

        let key = self.state.encrypt_key.as_ref().unwrap();
        let msg_data = d2d_msg.encode_to_vec();
        let iv = gen_random(16);

        let mut cipher = Cipher::new_256(&key[..AES_256_KEY_LEN].try_into().unwrap());
        cipher.set_auto_padding(true);
        let encrypted = cipher.cbc_encrypt(&iv, &msg_data);

        let hb = HeaderAndBody {
            body: encrypted,
            header: Header {
                encryption_scheme: EncScheme::Aes256Cbc.into(),
                signature_scheme: SigScheme::HmacSha256.into(),
                iv: Some(iv),
                public_metadata: Some(
                    GcmMetadata {
                        r#type: Type::DeviceToDeviceMessage.into(),
                        version: Some(1),
                    }
                    .encode_to_vec(),
                ),
                ..Default::default()
            },
        };

        let mut hmac = HmacSha256::new_from_slice(self.state.send_hmac_key.as_ref().unwrap())?;
        hmac.update(&hb.encode_to_vec());
        let result = hmac.finalize();

        let smsg = SecureMessage {
            header_and_body: hb.encode_to_vec(),
            signature: result.into_bytes().to_vec(),
        };

        self.send_frame(smsg.encode_to_vec()).await?;

        Ok(())
    }

    async fn send_keepalive(&mut self, ack: bool) -> Result<(), anyhow::Error> {
        let ack_frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(location_nearby_connections::v1_frame::FrameType::KeepAlive.into()),
                keep_alive: Some(KeepAliveFrame { ack: Some(ack) }),
                ..Default::default()
            }),
        };

        if self.state.encryption_done {
            self.encrypt_and_send(&ack_frame).await
        } else {
            self.send_frame(ack_frame.encode_to_vec()).await
        }
    }

    async fn send_frame(&mut self, data: Vec<u8>) -> Result<(), anyhow::Error> {
        let length = data.len();

        // Prepare length prefix in big-endian format
        let length_bytes = [
            (length >> 24) as u8,
            (length >> 16) as u8,
            (length >> 8) as u8,
            length as u8,
        ];

        let mut prefixed_length = Vec::with_capacity(length + 4);
        prefixed_length.extend_from_slice(&length_bytes);
        prefixed_length.extend_from_slice(&data);

        self.socket.write_all(&prefixed_length).await?;
        self.socket.flush().await?;

        Ok(())
    }

    async fn get_server_seq_inc(&mut self) -> i32 {
        self.update_state(
            |e| {
                e.server_seq += 1;
            },
            false,
        )
        .await;

        self.state.server_seq
    }

    async fn get_client_seq_inc(&mut self) -> i32 {
        self.update_state(
            |e| {
                e.client_seq += 1;
            },
            false,
        )
        .await;

        self.state.client_seq
    }

    async fn update_state<F>(&mut self, f: F, inform: bool)
    where
        F: FnOnce(&mut InnerState),
    {
        f(&mut self.state);

        if !inform {
            return;
        }

        trace!("Sending msg into the channel");
        let _ = self.sender.send(ChannelMessage {
            id: self.state.id.clone(),
            msg: channel::Message::Client(MessageClient {
                kind: TransferKind::Inbound,
                state: Some(self.state.state.clone()),
                metadata: self.state.transfer_metadata.clone(),
            }),
        });
        // Add a small sleep timer to allow the Tokio runtime to have
        // some spare time to process channel's message. Otherwise it
        // get spammed by new requests. Currently set to 10 micro secs.
        tokio::time::sleep(SANITY_DURATION).await;
    }
}

impl<S> Drop for InboundRequest<S> {
    /// A transfer that was cut short leaves no half-written files behind: they
    /// carry the real name and look like the finished thing.
    fn drop(&mut self) {
        for info in self.state.transferred_files.values() {
            // `file` is only set once we have created it ourselves.
            if info.file.is_some() && info.bytes_transferred < info.total_size {
                debug!("removing incomplete file {:?}", info.file_url);
                if let Err(e) = std::fs::remove_file(&info.file_url) {
                    warn!("couldn't remove {:?}: {e}", info.file_url);
                }
            }
        }
    }
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
impl InboundRequest<crate::hdl::MigratableStream> {
    /// Fully drain the prior (BLE) channel after the peer has connected on the
    /// new one. The peer keeps streaming payload over BLE until it sends
    /// LAST_WRITE_TO_PRIOR_CHANNEL, so the drain must be uncapped: process every
    /// in-flight frame, answer the peer's LAST_WRITE with SAFE_TO_CLOSE, and
    /// wait for its SAFE_TO_CLOSE to our own LAST_WRITE. Reading everything
    /// before the swap is what guarantees no payload bytes are lost — a
    /// fixed-count drain deadlocks a mid-payload switch (the count is consumed
    /// by chunks, the peer's LAST_WRITE is never read, and it waits forever).
    async fn drain_prior_channel(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        self.encrypt_and_send(&Self::bwu_frame(
            EventType::LastWriteToPriorChannel,
            None,
            None,
        ))
        .await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut peer_last_write = false;
        let mut peer_safe_to_close = false;
        while !(peer_last_write && peer_safe_to_close) {
            let offline = match tokio::time::timeout_at(
                deadline,
                self.read_encrypted_offline_frame(),
            )
            .await
            {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    debug!("BWU drain: prior channel ended ({e})");
                    break;
                }
                Err(_) => {
                    warn!("BWU drain: deadline reached; proceeding with the swap");
                    break;
                }
            };
            match offline.v1.as_ref().map(|v| v.r#type()) {
                Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation,
                ) => {
                    let event = offline
                        .v1
                        .as_ref()
                        .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
                        .map(|b| b.event_type());
                    match event {
                        Some(EventType::LastWriteToPriorChannel) => {
                            debug!("BWU drain: peer LAST_WRITE → sending SAFE_TO_CLOSE");
                            peer_last_write = true;
                            let _ = self
                                .encrypt_and_send(&Self::bwu_frame(
                                    EventType::SafeToClosePriorChannel,
                                    None,
                                    None,
                                ))
                                .await;
                        }
                        Some(EventType::SafeToClosePriorChannel) => {
                            debug!("BWU drain: peer SAFE_TO_CLOSE");
                            peer_safe_to_close = true;
                        }
                        other => debug!("BWU drain: event {other:?}"),
                    }
                }
                Some(location_nearby_connections::v1_frame::FrameType::KeepAlive) => {
                    // Never write to a channel we already LAST_WRITE'd.
                }
                _ => {
                    // In-flight payload (and any late handshake frames): process
                    // so nothing is lost across the switch.
                    if let Err(e) = self.process_offline_frame(offline).await {
                        debug!("BWU drain: error processing frame: {e}");
                    }
                }
            }
        }
        Ok(())
    }

    /// Close out the prior (BLE) channel after `drain_prior_channel`: send the
    /// unencrypted `DISCONNECTION` frame and give it a brief moment to flush
    /// through the weave bridge before dropping the BLE side.
    async fn close_prior_channel(&mut self) {
        // The phone says goodbye first, once it has handled our SAFE_TO_CLOSE.
        // Ours must not get there earlier: the phone would still expect an
        // encrypted frame, discard it, and hold the new channel back for 10 s
        // waiting for another one.
        let wait_for_goodbye = async {
            while let Ok(data) = self.read_frame().await {
                if is_plaintext_disconnection(&data) {
                    return true;
                }
            }
            false
        };
        match tokio::time::timeout(Duration::from_millis(500), wait_for_goodbye).await {
            Ok(true) => debug!("BWU: phone closed the prior channel"),
            Ok(false) => debug!("BWU: prior channel ended without a DISCONNECTION"),
            Err(_) => debug!("BWU: no DISCONNECTION from the phone in time"),
        }

        let disc = OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::Disconnection.into(),
                ),
                disconnection: Some(location_nearby_connections::DisconnectionFrame {
                    request_safe_to_disconnect: Some(false),
                    ack_safe_to_disconnect: Some(false),
                }),
                ..Default::default()
            }),
        };
        let _ = self.send_frame(disc.encode_to_vec()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Run the Wi-Fi bandwidth upgrade: offer a TCP path over the (encrypted) BLE
    /// channel, accept the phone, exchange the plaintext CLIENT_INTRODUCTION/ACK,
    /// drain the BLE channel, then swap the socket to TCP so the (large) payload
    /// streams over Wi-Fi with the same keys/sequence numbers. On failure the
    /// session stays on BLE — never worse than BLE-only.
    pub async fn do_bwu(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        if matches!(self.socket, crate::hdl::MigratableStream::Tcp(_)) {
            return Ok(());
        }

        // Pick the upgrade path. Same LAN → offer our LAN ip:port (phone
        // connects to us over the network). Different or unknown network →
        // host a hotspot the phone joins. A failed attempt flips the choice
        // for the retry, so a wrong guess costs one round, never the transfer.
        if self.bwu_attempts == 0 {
            self.bwu_try_hotspot = match self.remote_ip {
                Some(ip) => !crate::utils::same_subnet(ip),
                None => crate::utils::listen_ipv4().is_none(),
            };
        }
        if self.bwu_try_hotspot {
            // Hosting a hotspot tears this machine off its own Wi-Fi -- don't
            // do that before the user has even accepted the transfer. The
            // harmless WIFI_LAN offer still goes out early (matching Android),
            // but the disruptive path waits for consent; poll again shortly
            // without burning a retry-ladder slot.
            if self.state.state != TransferState::ReceivingFiles {
                debug!("BWU: hotspot path deferred until the transfer is accepted");
                self.bwu_retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(2));
                return Ok(());
            }
            // A small payload is over Bluetooth sooner than a hotspot comes
            // up, and bringing one up drops the Wi-Fi this machine is on --
            // which cut exactly those transfers short. Stay on Bluetooth.
            let total_bytes = self
                .state
                .transfer_metadata
                .as_ref()
                .map(|m| m.total_bytes)
                .unwrap_or(0);
            if total_bytes <= SMALL_RECEIVE_BYTES {
                info!("BWU: {total_bytes}-byte payload; staying on Bluetooth, no hotspot");
                return Ok(());
            }
            return self.do_bwu_hotspot().await;
        }

        // The offer names one address; with a bind list in force, listen on
        // just that one rather than the wildcard.
        let ip = crate::utils::listen_ipv4()
            .ok_or_else(|| anyhow!("no local IPv4 address for bandwidth upgrade"))?;
        let bind_ip = match crate::listen::bind_targets() {
            Some(_) => std::net::Ipv4Addr::from(ip),
            None => std::net::Ipv4Addr::UNSPECIFIED,
        };
        let listener = bind_upgrade_listener(bind_ip, crate::hdl::HOTSPOT_TCP_PORT).await?;
        let port = listener.local_addr()?.port();

        // Offer WIFI_LAN over the encrypted BLE channel.
        self.send_upgrade_path_available(ip, port).await?;

        // Wait for the phone to connect over TCP -- while KEEPING the BLE
        // channel read: a phone whose Wi-Fi is still down reports
        // UPGRADE_FAILURE over BLE and then waits for the session to carry
        // on. Blocking deaf in accept() here stalled exactly those transfers
        // to death. Generous deadline: rejoining Wi-Fi can take beyond 15s.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut tcp = loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((s, peer)) => {
                        info!("BWU: phone connected over TCP from {peer}");
                        break s;
                    }
                    Err(e) => {
                        warn!("BWU: TCP accept failed ({e}); staying on BLE");
                        self.bwu_failure_fallback();
                        return Ok(());
                    }
                },
                frame = self.read_encrypted_offline_frame() => {
                    let offline = match frame {
                        Ok(f) => f,
                        Err(e) => {
                            self.bwu_failure_fallback();
                            return Err(e);
                        }
                    };
                    let is_upgrade_failure = offline
                        .v1
                        .as_ref()
                        .filter(|v| {
                            v.r#type()
                                == location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        })
                        .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
                        .map(|b| b.event_type() == EventType::UpgradeFailure)
                        .unwrap_or(false);
                    if is_upgrade_failure {
                        warn!("BWU: phone reported UPGRADE_FAILURE; continuing over BLE");
                        self.bwu_failure_fallback();
                        return Ok(());
                    }
                    // Keep the handshake moving (paired-key frames, keep-alives,
                    // even the consent response arrive here).
                    if let Err(e) = self.process_offline_frame(offline).await {
                        debug!("BWU wait: error processing frame: {e}");
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    warn!("BWU: no TCP upgrade within timeout; staying on BLE");
                    self.bwu_failure_fallback();
                    return Ok(());
                }
            }
        };

        // Plaintext CLIENT_INTRODUCTION → CLIENT_INTRODUCTION_ACK on the new socket.
        let intro = read_frame_from(&mut tcp).await?;
        if let Ok(f) = OfflineFrame::decode(&*intro) {
            debug!(
                "BWU: TCP intro frame type={:?}",
                f.v1.as_ref().map(|v| v.r#type())
            );
        }
        send_frame_on(&mut tcp, &Self::bwu_ack_frame().encode_to_vec()).await?;

        let _ = tcp.set_nodelay(true);
        // Drain the BLE channel completely, then close & swap.
        self.drain_prior_channel().await?;
        self.close_prior_channel().await;

        // Swap to the TCP channel; the payload loop resumes over Wi-Fi.
        self.rx_buf.clear();
        self.socket = crate::hdl::MigratableStream::Tcp(tcp);
        info!("BWU: upgraded to Wi-Fi-LAN; payload continues over TCP");
        // Announce ourselves on the new channel (both sides restart keep-alives
        // after a channel switch); also un-sticks a sender waiting to see the
        // receiver's traffic before resuming the payload.
        let _ = self.send_keepalive(false).await;
        Ok(())
    }

    /// Ask the sending phone to host a Wi-Fi Direct / hotspot group via
    /// Nearby Connections' dynamic role switch (`UPGRADE_PATH_REQUEST`), then
    /// join it as a Wi-Fi client (`join_wifi`).
    ///
    /// Letting the phone host avoids Linux client-card SoftAP limits (Intel LAR
    /// `no IR`, EU channel restrictions, 2.4 GHz ceiling) and needs zero
    /// incoming firewall rules on Linux because the TCP connection is outbound.
    /// Returns `Ok(true)` if upgraded, `Ok(false)` to fall back to a local AP.
    async fn try_role_switch_join(&mut self) -> Result<bool, anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::{
            Medium as UpMedium, UpgradePathRequest,
        };
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            ClientIntroduction, EventType, UpgradePathInfo,
        };
        use location_nearby_connections::medium_metadata::WifiDirectAuthType;
        use location_nearby_connections::v1_frame::FrameType;
        use location_nearby_connections::{MediumMetadata, MediumRole};

        let Some(local_eid) = self.local_endpoint_id else {
            return Ok(false);
        };
        if !self.peer_can_host_wifi {
            info!("BWU: sender didn't advertise Wi-Fi host role; skipping role switch");
            return Ok(false);
        }

        // Request WIFI_HOTSPOT specifically: when the receiver presents as
        // WINDOWS, Android's WIFI_DIRECT handler switches to WinRT device-name
        // / WPS-PIN auth and leaves `ssid`/`password` empty, whereas
        // WIFI_HOTSPOT always spawns a 5 GHz WPA2 hotspot with explicit
        // SSID + password + gateway + port.
        let req_info = UpgradePathInfo {
            medium: Some(UpMedium::WifiHotspot.into()),
            upgrade_path_request: Some(UpgradePathRequest {
                mediums: vec![UpMedium::WifiHotspot.into()],
                medium_meta_data: Some(MediumMetadata {
                    supports_5_ghz: Some(true),
                    supports_6_ghz: Some(true),
                    ap_frequency: Some(-1),
                    medium_role: Some(MediumRole {
                        support_wifi_direct_group_client: Some(true),
                        support_wifi_hotspot_client: Some(true),
                        support_wifi_direct_group_owner: Some(false),
                        support_wifi_hotspot_host: Some(false),
                        ..Default::default()
                    }),
                    supported_wifi_direct_auth_types: vec![
                        WifiDirectAuthType::WifiDirectWithPassword.into(),
                    ],
                    ..Default::default()
                }),
            }),
            ..Default::default()
        };

        info!(
            "BWU: requesting role switch (UPGRADE_PATH_REQUEST) so phone hosts 5 GHz Wi-Fi Hotspot"
        );
        self.encrypt_and_send(&Self::bwu_frame(
            EventType::UpgradePathRequest,
            Some(req_info),
            None,
        ))
        .await?;

        // A phone that declines says so at once (UPGRADE_FAILURE); one that
        // agrees first has to bring its hotspot up, which takes a Pixel
        // anywhere from one to several seconds. Giving up early and hosting
        // our own while the phone's is still starting loses the transfer.
        let deadline = tokio::time::Instant::now() + ROLE_SWITCH_OFFER_TIMEOUT;
        let offer = loop {
            let offline = match tokio::time::timeout_at(
                deadline,
                self.read_encrypted_offline_frame(),
            )
            .await
            {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    info!(
                        "BWU: phone didn't answer UPGRADE_PATH_REQUEST in time; falling back to local hotspot"
                    );
                    return Ok(false);
                }
            };
            let frame_type = offline.v1.as_ref().map(|v| v.r#type());
            if frame_type == Some(FrameType::BandwidthUpgradeNegotiation) {
                if let Some(bwu) = offline
                    .v1
                    .as_ref()
                    .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
                {
                    match bwu.event_type() {
                        EventType::UpgradePathAvailable => {
                            if let Some(upi) = bwu.upgrade_path_info.clone() {
                                break upi;
                            }
                            info!("BWU: role-switch offer had no UpgradePathInfo; falling back");
                            return Ok(false);
                        }
                        EventType::UpgradeFailure => {
                            info!(
                                "BWU: phone declined UPGRADE_PATH_REQUEST (UPGRADE_FAILURE); falling back to local hotspot"
                            );
                            return Ok(false);
                        }
                        other => {
                            debug!("BWU: role-switch wait: ignoring BWU event {other:?}");
                            continue;
                        }
                    }
                }
            }
            if let Err(e) = self.process_offline_frame(offline).await {
                debug!("BWU: role-switch wait: error processing frame: {e}");
            }
        };

        let medium = offer.medium();
        let offer_disables_enc = offer.supports_disabling_encryption == Some(true);
        let wants_ack = offer.supports_client_introduction_ack == Some(true);
        let creds = offer
            .wifi_direct_credentials
            .as_ref()
            .map(|c| {
                (
                    c.ssid().to_owned(),
                    c.password().to_owned(),
                    c.gateway().to_owned(),
                    c.port(),
                    c.frequency(),
                )
            })
            .or_else(|| {
                offer.wifi_hotspot_credentials.as_ref().map(|c| {
                    (
                        c.ssid().to_owned(),
                        c.password().to_owned(),
                        c.gateway().to_owned(),
                        c.port(),
                        c.frequency(),
                    )
                })
            });
        let Some((ssid, password, gateway, port, freq)) = creds else {
            info!("BWU: role-switch {medium:?} offer had no Wi-Fi credentials; falling back");
            return Ok(false);
        };
        if ssid.is_empty() || password.is_empty() {
            info!("BWU: role-switch {medium:?} offer had empty SSID/password; falling back");
            return Ok(false);
        }

        info!(
            "BWU: phone hosts {medium:?} '{ssid}' (gateway {gateway}:{port}, freq {freq} MHz, unencrypted={offer_disables_enc}); joining"
        );
        let guard = match crate::hdl::join_wifi(&ssid, &password).await {
            Ok(g) => g,
            Err(e) => {
                warn!("BWU: couldn't join phone's '{ssid}' ({e}); falling back to local hotspot");
                return Ok(false);
            }
        };
        let gw: std::net::Ipv4Addr = match gateway.parse() {
            Ok(ip) => ip,
            Err(_) => {
                warn!("BWU: unusable phone gateway '{gateway}'; falling back to local hotspot");
                return Ok(false);
            }
        };

        let conn_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut tcp = loop {
            match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect((gw, port as u16)),
            )
            .await
            {
                Ok(Ok(s)) => break s,
                _ if tokio::time::Instant::now() < conn_deadline => {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
                _ => {
                    warn!("BWU: couldn't reach phone at {gw}:{port} on '{ssid}'; falling back");
                    return Ok(false);
                }
            }
        };
        let _ = tcp.set_nodelay(true);
        info!("BWU: connected outbound to phone at {gw}:{port} over '{ssid}'");

        let intro = Self::bwu_frame(
            EventType::ClientIntroduction,
            None,
            Some(ClientIntroduction {
                endpoint_id: Some(String::from_utf8_lossy(&local_eid).to_string()),
                supports_disabling_encryption: Some(offer_disables_enc),
            }),
        );
        send_frame_on(&mut tcp, &intro.encode_to_vec()).await?;
        if wants_ack {
            let _ = tokio::time::timeout(Duration::from_secs(3), read_frame_from(&mut tcp)).await;
        }

        // Drain the BLE channel while it's still encrypted, then close & swap.
        self.drain_prior_channel().await?;
        self.close_prior_channel().await;

        self.join_guard = Some(guard);
        self.rx_buf.clear();
        self.socket = crate::hdl::MigratableStream::Tcp(tcp);
        if offer_disables_enc {
            self.plaintext_channel = true;
            info!("BWU: new channel is unencrypted (phone's choice; the link is WPA2)");
        }
        info!("BWU: upgraded via phone-hosted {medium:?} ({freq} MHz); payload continues over TCP");
        let _ = self.send_keepalive(false).await;
        Ok(true)
    }

    /// Host a hotspot and offer it to the sender (no shared LAN): tries
    /// dynamic role switch first so the phone hosts 5 GHz Wi-Fi Direct, and
    /// falls back to hosting our own 2.4 GHz hotspot if declined.
    async fn do_bwu_hotspot(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo;
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::{
            Medium as UpMedium, WifiHotspotCredentials,
        };

        match self.try_role_switch_join().await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => warn!("BWU: role switch error ({e}); falling back to local hotspot"),
        }

        let guard = match crate::hdl::start_hotspot().await {
            Ok(g) => g,
            Err(e) => {
                warn!("BWU: couldn't host a hotspot ({e}); staying on BLE");
                // Only fall back to the LAN offer if we actually have a LAN.
                self.bwu_try_hotspot = crate::utils::listen_ipv4().is_none();
                self.schedule_bwu_retry();
                return Ok(());
            }
        };
        let listener =
            tokio::net::TcpListener::bind((guard.gateway, crate::hdl::HOTSPOT_TCP_PORT)).await?;
        let port = listener.local_addr()?.port();
        info!(
            "BWU: hosting hotspot '{}' (gateway {}:{port}) for the sender to join",
            guard.ssid, guard.gateway
        );

        let info = UpgradePathInfo {
            medium: Some(UpMedium::WifiHotspot.into()),
            wifi_hotspot_credentials: Some(WifiHotspotCredentials {
                ssid: Some(guard.ssid.clone()),
                password: Some(guard.password.clone()),
                port: Some(port as i32),
                gateway: Some(guard.gateway.to_string()),
                frequency: Some(guard.frequency),
            }),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        };
        self.encrypt_and_send(&Self::bwu_frame(
            EventType::UpgradePathAvailable,
            Some(info),
            None,
        ))
        .await?;

        // The phone must enable its radio, join our network and get DHCP —
        // allow generously, while keeping the BLE channel read.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let mut tcp = loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((s, peer)) => {
                        info!("BWU: sender joined our hotspot and connected from {peer}");
                        break s;
                    }
                    Err(e) => {
                        warn!("BWU: accept on the hotspot failed ({e}); staying on BLE");
                        self.bwu_try_hotspot = crate::utils::listen_ipv4().is_none();
                        self.schedule_bwu_retry();
                        return Ok(());
                    }
                },
                frame = self.read_encrypted_offline_frame() => {
                    let offline = match frame {
                        Ok(f) => f,
                        Err(e) => {
                            self.bwu_try_hotspot = crate::utils::listen_ipv4().is_none();
                            self.schedule_bwu_retry();
                            return Err(e);
                        }
                    };
                    let is_upgrade_failure = offline
                        .v1
                        .as_ref()
                        .filter(|v| {
                            v.r#type()
                                == location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        })
                        .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
                        .map(|b| b.event_type() == EventType::UpgradeFailure)
                        .unwrap_or(false);
                    if is_upgrade_failure {
                        warn!("BWU: sender couldn't join our hotspot (UPGRADE_FAILURE); staying on BLE");
                        self.bwu_try_hotspot = crate::utils::listen_ipv4().is_none();
                        self.schedule_bwu_retry();
                        return Ok(());
                    }
                    if let Err(e) = self.process_offline_frame(offline).await {
                        debug!("BWU hotspot wait: error processing frame: {e}");
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    warn!("BWU: sender never joined our hotspot; staying on BLE");
                    self.bwu_try_hotspot = crate::utils::listen_ipv4().is_none();
                    self.schedule_bwu_retry();
                    return Ok(());
                }
            }
        };

        // Plaintext CLIENT_INTRODUCTION → CLIENT_INTRODUCTION_ACK on the new socket.
        let intro = read_frame_from(&mut tcp).await?;
        if let Ok(f) = OfflineFrame::decode(&*intro) {
            debug!(
                "BWU: hotspot intro frame type={:?}",
                f.v1.as_ref().map(|v| v.r#type())
            );
        }
        send_frame_on(&mut tcp, &Self::bwu_ack_frame().encode_to_vec()).await?;

        let _ = tcp.set_nodelay(true);
        // Drain the BLE channel completely, then close & swap.
        self.drain_prior_channel().await?;
        self.close_prior_channel().await;

        self.hotspot_guard = Some(guard);
        self.rx_buf.clear();
        self.socket = crate::hdl::MigratableStream::Tcp(tcp);
        info!("BWU: upgraded to our hosted hotspot; payload continues over TCP");
        // Announce ourselves on the new channel (both sides restart keep-alives
        // after a channel switch); also un-sticks a sender waiting to see the
        // receiver's traffic before resuming the payload.
        let _ = self.send_keepalive(false).await;
        Ok(())
    }
}

/// Listen for the peer's Wi-Fi upgrade connection on a well-known port, so one
/// firewall rule covers it. Falls back to any free port when it is taken (e.g.
/// by a second transfer).
#[cfg(all(feature = "experimental", target_os = "linux"))]
async fn bind_upgrade_listener(
    ip: std::net::Ipv4Addr,
    port: u16,
) -> std::io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind((ip, port)).await {
        Ok(l) => Ok(l),
        Err(e) => {
            warn!("BWU: port {port} is unavailable ({e}); using a random one");
            tokio::net::TcpListener::bind((ip, 0)).await
        }
    }
}

/// A keep-alive the phone sent before switching to encryption may only be read
/// after we switched. It carries nothing, so it is safe to drop. Any other
/// plaintext frame stays an error.
fn is_plaintext_keepalive(data: &[u8]) -> bool {
    plaintext_frame_type(data) == Some(location_nearby_connections::v1_frame::FrameType::KeepAlive)
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
fn is_plaintext_disconnection(data: &[u8]) -> bool {
    plaintext_frame_type(data)
        == Some(location_nearby_connections::v1_frame::FrameType::Disconnection)
}

/// The type of an unencrypted `OfflineFrame`, `None` for a `SecureMessage`: that
/// one can't parse as an `OfflineFrame`, whose first field is a varint while its
/// own is length-delimited.
fn plaintext_frame_type(data: &[u8]) -> Option<location_nearby_connections::v1_frame::FrameType> {
    OfflineFrame::decode(data).ok()?.v1.map(|v| v.r#type())
}

#[cfg(test)]
mod upgrade_tests {
    use super::*;

    fn frame(t: location_nearby_connections::v1_frame::FrameType) -> Vec<u8> {
        OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(t.into()),
                ..Default::default()
            }),
        }
        .encode_to_vec()
    }

    #[test]
    fn only_plaintext_keepalives_are_dropped() {
        use location_nearby_connections::v1_frame::FrameType;
        let keepalive = frame(FrameType::KeepAlive);
        // The error seen on the wire: a plaintext frame read as a SecureMessage.
        assert!(SecureMessage::decode(&*keepalive).is_err());
        assert!(is_plaintext_keepalive(&keepalive));
        assert!(!is_plaintext_keepalive(&frame(FrameType::PayloadTransfer)));
        assert!(!is_plaintext_keepalive(&frame(FrameType::Disconnection)));
        let secure = SecureMessage {
            header_and_body: keepalive,
            signature: vec![0; 32],
        };
        assert!(!is_plaintext_keepalive(&secure.encode_to_vec()));
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        assert!(is_plaintext_disconnection(&frame(FrameType::Disconnection)));
    }

    #[cfg(all(feature = "experimental", target_os = "linux"))]
    #[tokio::test]
    async fn a_taken_upgrade_port_falls_back_to_a_free_one() {
        let ip = std::net::Ipv4Addr::LOCALHOST;
        let first = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let taken = first.local_addr().unwrap().port();
        let second = bind_upgrade_listener(ip, taken).await.unwrap();
        assert_ne!(second.local_addr().unwrap().port(), taken);
        drop(first);
        let third = bind_upgrade_listener(ip, taken).await.unwrap();
        assert_eq!(third.local_addr().unwrap().port(), taken);
    }
}

#[cfg(test)]
mod interrupted_tests {
    use super::*;

    /// A transfer of a 10-byte file with 4 bytes already written.
    fn half_received(
        name: &str,
    ) -> (
        InboundRequest<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        Sender<ChannelMessage>,
        PathBuf,
    ) {
        let path = std::env::temp_dir().join(format!("oqs-{}-{name}", std::process::id()));
        std::fs::write(&path, b"half").unwrap();
        let (ours, theirs) = tokio::io::duplex(1024);
        let (sender, _) = tokio::sync::broadcast::channel(16);
        let mut request = InboundRequest::new(ours, "test-1".into(), sender.clone());
        request.state.state = TransferState::ReceivingFiles;
        request.state.transferred_files.insert(
            7,
            InternalFileInfo {
                payload_id: 7,
                file_url: path.clone(),
                bytes_transferred: 4,
                total_size: 10,
                file: Some(File::options().write(true).open(&path).unwrap()),
            },
        );
        (request, theirs, sender, path)
    }

    #[tokio::test]
    async fn a_second_accept_does_not_truncate_the_file() {
        let (mut request, _peer, sender, path) = half_received("accept");
        sender
            .send(ChannelMessage {
                id: "test-1".into(),
                msg: channel::Message::Lib {
                    action: TransferAction::ConsentAccept,
                },
            })
            .unwrap();
        request.handle().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"half");
    }

    #[tokio::test]
    async fn only_incomplete_files_are_removed() {
        let (request, _peer, _sender, path) = half_received("cut");
        drop(request);
        assert!(!path.exists());

        let (mut request, _peer, _sender, path) = half_received("done");
        let info = request.state.transferred_files.get_mut(&7).unwrap();
        info.bytes_transferred = info.total_size;
        drop(request);
        assert!(path.exists());
        std::fs::remove_file(path).unwrap();

        // Never accepted: whatever is at that path isn't ours.
        let (mut request, _peer, _sender, path) = half_received("unaccepted");
        let info = request.state.transferred_files.get_mut(&7).unwrap();
        info.file = None;
        drop(request);
        assert!(path.exists());
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_silent_sender_is_given_up_on_but_a_slow_one_is_not() {
        use tokio::io::AsyncWriteExt;
        let (mut request, mut peer, _sender, _path) = half_received("silent");
        request.silence_limit = Duration::from_millis(50);
        // Part of a frame arrives within the limit: slow, not gone.
        peer.write_all(&[0, 0, 1, 0, 42]).await.unwrap();
        request.handle().await.unwrap();
        // Then nothing at all.
        assert!(request.handle().await.is_err());

        // Waiting for the user is not the sender's silence.
        request.state.state = TransferState::WaitingForUserConsent;
        let waited = tokio::time::timeout(Duration::from_millis(200), request.handle()).await;
        assert!(waited.is_err());
    }

    #[cfg(all(feature = "experimental", target_os = "linux"))]
    #[tokio::test]
    async fn a_lost_connection_is_reported_once_and_only_if_unfinished() {
        let (mut request, _peer, sender, _path) = half_received("lost");
        let mut ui = sender.subscribe();
        request.report_connection_lost().await;
        request.report_connection_lost().await;
        let channel::Message::Client(c) = ui.try_recv().unwrap().msg else {
            panic!("not a client message");
        };
        assert_eq!(c.state, Some(TransferState::Disconnected));
        assert!(ui.try_recv().is_err());

        request.state.state = TransferState::Finished;
        request.report_connection_lost().await;
        assert!(ui.try_recv().is_err());
    }
}

#[cfg(test)]
mod read_frame_tests {
    use tokio::io::AsyncWriteExt;

    use super::read_frame_resumable;

    #[tokio::test]
    async fn a_cancelled_read_resumes_the_same_frame() {
        let (mut tx, mut rx) = tokio::io::duplex(64);
        let mut buf = Vec::new();

        // Half a header, then give up waiting.
        tx.write_all(&[0, 0]).await.unwrap();
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            read_frame_resumable(&mut rx, &mut buf),
        )
        .await;
        assert!(timed_out.is_err());

        // Rest of the header and half the body, give up again.
        tx.write_all(&[0, 5, b'h', b'e']).await.unwrap();
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            read_frame_resumable(&mut rx, &mut buf),
        )
        .await;
        assert!(timed_out.is_err());

        // The rest, with the next frame right behind it.
        tx.write_all(b"llo\x00\x00\x00\x02ok").await.unwrap();
        assert_eq!(
            read_frame_resumable(&mut rx, &mut buf).await.unwrap(),
            b"hello"
        );
        // Nothing of the next frame was swallowed.
        assert!(buf.is_empty());
        assert_eq!(
            read_frame_resumable(&mut rx, &mut buf).await.unwrap(),
            b"ok"
        );

        drop(tx);
        assert!(read_frame_resumable(&mut rx, &mut buf).await.is_err());
    }
}
