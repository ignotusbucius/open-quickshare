use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::anyhow;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use libaes::{AES_256_KEY_LEN, Cipher};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use prost::Message;
use rand::RngExt;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast::Sender;

use super::info::{InternalFileInfo, TransferMetadata, TransferPayload, TransferPayloadKind};
use super::{
    Commands, GOODBYE_LIMIT, InnerState, SessionLost, TransferState, UpgradeTimes, WRITE_LIMIT,
    ends_session, introduce_ourselves, introduction_acknowledged, keepalive_ticks, peer_closed,
    progress_due,
};
#[cfg(all(feature = "experimental", target_os = "linux"))]
use super::{Radio, accept_introduction, connect_to_host};
use crate::channel::{self, ChannelMessage, MessageClient, TransferKind};
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium;
use crate::location_nearby_connections::connection_response_frame::ResponseStatus;
use crate::location_nearby_connections::payload_transfer_frame::{
    PacketType, PayloadChunk, PayloadHeader, payload_header,
};
use crate::location_nearby_connections::{
    BandwidthUpgradeNegotiationFrame, KeepAliveFrame, OfflineFrame, PayloadTransferFrame,
};
use crate::securegcm::ukey2_alert::AlertType;
use crate::securegcm::ukey2_client_init::CipherCommitment;
use crate::securegcm::{
    DeviceToDeviceMessage, GcmMetadata, Type, Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit,
    Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit, ukey2_message,
};
use crate::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use crate::sharing_nearby::{
    FileMetadata, IntroductionFrame, file_metadata, paired_key_result_frame,
};
use crate::utils::{
    DeviceType, RemoteDeviceInfo, SANE_FRAME_LENGTH, encode_point, gen_ecdsa_keypair, gen_random,
    hkdf_extract_expand, p256_public_key, read_frame_resumable, to_four_digit_string,
};
use crate::{DEVICE_NAME, location_nearby_connections, sharing_nearby};

type HmacSha256 = Hmac<Sha256>;

const SANITY_DURATION: Duration = Duration::from_micros(10);

/// Classifies a transport as low-bandwidth (BLE) or not, and lets a BLE link be
/// swapped to a fresh TCP socket during a Wi-Fi bandwidth upgrade. `TcpStream`
/// (the Wi-Fi send path) is never low-bandwidth and never swaps.
pub(crate) trait WifiUpgradable {
    fn is_low_bandwidth(&self) -> bool;
    /// Replace the underlying transport with `tcp`; returns false if unsupported.
    fn upgrade_to_tcp(&mut self, tcp: TcpStream) -> bool;
    /// Bytes written but not yet acknowledged by the peer's TCP stack, when
    /// the transport can tell (TCP on Linux); None otherwise.
    fn unsent_bytes(&self) -> Option<usize> {
        None
    }
}

/// Bytes in a TCP socket's send queue not yet ACKed by the peer (TIOCOUTQ).
#[cfg(target_os = "linux")]
pub(crate) fn tcp_unsent_bytes(tcp: &TcpStream) -> Option<usize> {
    use std::os::fd::AsRawFd;
    let mut n: libc::c_int = 0;
    // SAFETY: TIOCOUTQ writes one c_int into `n`; the fd is valid for the
    // lifetime of `tcp`.
    let rc = unsafe { libc::ioctl(tcp.as_raw_fd(), libc::TIOCOUTQ, &mut n) };
    (rc == 0 && n >= 0).then_some(n as usize)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn tcp_unsent_bytes(_tcp: &TcpStream) -> Option<usize> {
    None
}

impl WifiUpgradable for TcpStream {
    fn is_low_bandwidth(&self) -> bool {
        false
    }
    fn upgrade_to_tcp(&mut self, _tcp: TcpStream) -> bool {
        false
    }
    fn unsent_bytes(&self) -> Option<usize> {
        tcp_unsent_bytes(self)
    }
}

/// Largest payload we'll attempt over a pure-BLE link when no Wi-Fi upgrade
/// happened. Above this the phone gives up, so we fail fast with guidance.
const BLE_SEND_MAX_BYTES: i64 = 1024 * 1024;
/// How long to wait, after consent, for the phone (advertiser) to offer a Wi-Fi
/// upgrade path before falling back to sending over BLE. When it comes, the
/// offer arrives within a few hundred ms, so this only bounds the give-up time.
const BWU_OFFER_TIMEOUT: Duration = Duration::from_secs(6);
/// How long to wait for the phone's retry offer after declining an unusable or
/// unreachable offer (Nearby's BWU manager steps immediately to the next medium
/// on `UPGRADE_FAILURE`, or retries after a short backoff).
const BWU_RETRY_WAIT: Duration = Duration::from_secs(15);
/// The same for a peer that hosts instead of us and reports Windows, as Open
/// QuickShare does: it makes its offer only once its hotspot is up.
#[cfg(all(feature = "experimental", target_os = "linux"))]
const BWU_HOSTING_WAIT: Duration = Duration::from_secs(45);
/// Connect timeout for a `WIFI_LAN` upgrade offer on a matching local subnet:
/// real LAN connects in <100 ms, while 3 s covers ARP + phone Wi-Fi wakeup
/// without stalling 8 s when two separate routers reuse e.g. `192.168.1.0/24`.
const BWU_LAN_SAME_SUBNET_TIMEOUT: Duration = Duration::from_secs(3);
/// Shorter connect timeout when a `WIFI_LAN` offer's IP is outside our local
/// subnets: still allows routed VLANs (<50 ms) while failing fast when the
/// phone is on a completely different Wi-Fi network.
const BWU_LAN_OFF_SUBNET_TIMEOUT: Duration = Duration::from_millis(1500);
/// Cap `UPGRADE_FAILURE` fallback rounds in one negotiation so a looping peer
/// cannot keep us spinning indefinitely.
const BWU_MAX_FALLBACKS: u8 = 4;
/// How long the receiver gets to finish and hang up after the last file.
const CLOSE_GRACE: Duration = Duration::from_secs(15);
/// Payload chunk size over a pure-BLE link. Each file chunk becomes one
/// length-prefixed frame on the L2CAP socket; a frame larger than the BLE MTU
/// (~4 KB here) is never delivered/parsed by the phone — it accepts the
/// transfer, waits for bytes that never arrive, then fails with "Can't
/// transfer files". Keeping each chunk comfortably under the MTU (leaving room
/// for the socket tag, protobuf and encryption overhead) lets big files stream
/// over pure Bluetooth as a sequence of small frames, the way the protocol
/// intends. Over a high-bandwidth (Wi-Fi/TCP) link we use a big buffer instead.
const BLE_PAYLOAD_CHUNK: usize = 3 * 1024;
/// 64 KiB matches Google Nearby Connections / Android / Windows over Wi-Fi;
/// larger 512 KiB chunks force stop-and-wait decryption stalls on Android.
const WIFI_PAYLOAD_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum OutboundPayload {
    Files(Vec<String>),
}

/// How an attempt to host the upgraded medium ourselves ended.
#[cfg(all(feature = "experimental", target_os = "linux"))]
enum Hosted {
    Upgraded,
    /// Our hotspot didn't start; the peer may host instead.
    NotStarted,
    Failed,
}

#[derive(Debug)]
pub struct OutboundRequest<S = TcpStream> {
    endpoint_id: [u8; 4],
    socket: S,
    /// The frame currently being read off `socket` (see `read_frame`).
    rx_buf: Vec<u8>,
    /// Set while a frame is being written. Still set afterwards, the frame was
    /// cut off, and nothing may follow it.
    writing: bool,
    pub state: InnerState,
    sender: Sender<ChannelMessage>,
    commands: Commands,
    payload: OutboundPayload,
    /// Mediums advertised to the peer in the ConnectionRequest. Defaults to
    /// Wi-Fi-LAN (the mDNS/TCP send path); a BLE send sets `[Ble, WifiLan]` so
    /// the phone knows the link is BLE and may offer a Wi-Fi upgrade.
    mediums: Vec<i32>,
    /// A BandwidthUpgradeNegotiation frame that arrived while the state machine
    /// was mid-handshake; consumed by the upgrade wait after consent.
    pending_bwu: Option<OfflineFrame>,
    /// The peer's OS as reported in its ConnectionResponse. Windows receivers
    /// require the payload over a bandwidth-upgraded channel even when the
    /// initial connection is already TCP, so the upgrade wait runs for them.
    peer_os: Option<i32>,
    /// Take a direct link only: leave the LAN out of what we offer, and decline
    /// it if the peer offers it all the same.
    force_direct: bool,
    /// Whether the session started over Bluetooth.
    pub(crate) over_bluetooth: bool,
    /// Set once a Wi-Fi Direct/hotspot offer has been declined to nudge the
    /// phone into re-evaluating (the LAN-preference dance in
    /// [`Self::try_wifi_upgrade_client`]); the next offer is taken as-is.
    bwu_declined_direct: bool,
    /// The Wi-Fi radio, shared with all other transfers.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    radio: std::sync::Arc<Radio>,
    /// Keeps a hotspot we host for a bandwidth upgrade alive for the length of
    /// the transfer; torn down (and Wi-Fi restored) on drop.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    hotspot_guard: Option<crate::hdl::HotspotGuard>,
    /// Keeps our membership of a phone-hosted Wi-Fi Direct group/hotspot alive
    /// for the length of the transfer; leaves it (and restores Wi-Fi) on drop.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    join_guard: Option<crate::hdl::JoinGuard>,
    /// The upgrade offer we're answering asked for an unencrypted new channel
    /// (UpgradePathInfo.supports_disabling_encryption).
    bwu_offer_disables_encryption: bool,
    /// After such an upgrade the new channel carries plain OfflineFrames: the
    /// phone turns UKEY2 framing off on its WPA2 hotspot whatever we answer
    /// ("ignoring wire CLIENT_INTRODUCTION.supportsDisablingEncryption=false
    /// ... using true"), so we must match or it discards every frame.
    plaintext_channel: bool,
    /// Last time a file-progress `ChannelMessage` was broadcast, throttling
    /// UI updates to ~20 Hz instead of broadcasting + sleeping on every chunk.
    last_progress_emit: Option<tokio::time::Instant>,
}

#[allow(private_bounds)]
impl<S: AsyncRead + AsyncWrite + Unpin + WifiUpgradable> OutboundRequest<S> {
    pub fn new(
        endpoint_id: [u8; 4],
        socket: S,
        id: String,
        sender: Sender<ChannelMessage>,
        payload: OutboundPayload,
        rdi: RemoteDeviceInfo,
    ) -> Self {
        let commands = Commands::subscribe(&sender, id.clone());
        let OutboundPayload::Files(files) = &payload;
        let over_bluetooth = socket.is_low_bandwidth();

        Self {
            endpoint_id,
            socket,
            rx_buf: Vec::new(),
            writing: false,
            state: InnerState {
                id,
                server_seq: 0,
                client_seq: 0,
                state: TransferState::Initial,
                encryption_done: true,
                transfer_metadata: Some(TransferMetadata {
                    source: Some(rdi),
                    destination: None,
                    saved_paths: None,
                    payload_kind: TransferPayloadKind::Files,
                    payload: Some(TransferPayload::Files(files.to_vec())),
                    id: Default::default(),
                    pin_code: Default::default(),
                    payload_preview: Default::default(),
                    total_bytes: Default::default(),
                    ack_bytes: Default::default(),
                }),
                ..Default::default()
            },
            sender,
            commands,
            payload,
            mediums: vec![Medium::WifiLan.into()],
            pending_bwu: None,
            peer_os: None,
            force_direct: false,
            over_bluetooth,
            bwu_declined_direct: false,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            radio: Radio::shared(),
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            hotspot_guard: None,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            join_guard: None,
            bwu_offer_disables_encryption: false,
            plaintext_channel: false,
            last_progress_emit: None,
        }
    }

    /// Override the mediums advertised in the ConnectionRequest. Call before
    /// [`Self::send_connection_request`]. Used by the BLE send path.
    pub fn set_mediums(&mut self, mediums: Vec<i32>) {
        self.mediums = mediums;
    }

    /// Move the files over a direct link, or not at all, even if both devices
    /// share a network. Only for a send over Bluetooth that is too large to stay
    /// there. Call before [`Self::send_connection_request`].
    pub fn set_force_direct(&mut self, force: bool) {
        self.force_direct = force;
    }

    /// Our address, for the peer to see whether we share a network.
    fn shared_ip(&self) -> Option<Vec<u8>> {
        crate::utils::local_ipv4()
            .filter(|_| !self.force_direct)
            .map(|ip| ip.to_vec())
    }

    /// The medium of an offer to move to the LAN, if we don't want that.
    fn unwanted_lan(&self, bwu: &BandwidthUpgradeNegotiationFrame) -> Option<i32> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        let lan = Medium::WifiLan as i32;
        let offered = bwu.upgrade_path_info.as_ref().and_then(|u| u.medium);
        let unwanted = self.force_direct
            && bwu.event_type() == EventType::UpgradePathAvailable
            && offered == Some(lan);
        unwanted.then_some(lan)
    }

    pub async fn handle(&mut self) -> Result<(), anyhow::Error> {
        tokio::select! {
            biased;
            _ = self.commands.cancel.cancelled() => {
                Err(self.end_session(TransferState::Cancelled).await)
            },
            frame = read_frame_resumable(&mut self.socket, &mut self.rx_buf) => {
                self._handle(frame?).await
            }
        }
    }

    pub async fn _handle(&mut self, frame_data: Vec<u8>) -> Result<(), anyhow::Error> {
        let current_state = &self.state;
        // Now determine what will be the request type based on current state
        match current_state.state {
            TransferState::SentUkeyClientInit => {
                debug!("Handling State::SentUkeyClientInit frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.update_state(
                    |e| {
                        e.server_init_data = Some(frame_data);
                    },
                    false,
                )
                .await;
                self.process_ukey2_server_init(&msg).await?;

                // Advance current state
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentUkeyClientFinish;
                        e.encryption_done = true;
                    },
                    false,
                )
                .await;
            }
            TransferState::SentUkeyClientFinish => {
                debug!("Handling State::SentUkeyClientFinish frame");
                let frame = location_nearby_connections::OfflineFrame::decode(&*frame_data)?;
                self.process_connection_response(&frame).await?;

                // Advance current state
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentPairedKeyEncryption;
                        e.server_init_data = Some(frame_data);
                        e.encryption_done = true;
                    },
                    false,
                )
                .await;
            }
            _ => {
                if self.plaintext_channel {
                    debug!("Handling plaintext OfflineFrame");
                    let offline = OfflineFrame::decode(&*frame_data)?;
                    self.process_offline_frame(&offline).await?;
                } else {
                    debug!("Handling SecureMessage frame");
                    let smsg = SecureMessage::decode(&*frame_data)?;
                    self.decrypt_and_process_secure_message(&smsg).await?;
                }
            }
        }

        Ok(())
    }

    pub async fn send_connection_request(&mut self) -> Result<(), anyhow::Error> {
        let device_name = DEVICE_NAME.read().unwrap().clone();
        // Experiment knob for the paired-key-disconnect hunt: `PACKET_SEND_META`
        // = `plain` (no medium_metadata at all), `norole` (metadata without the
        // host-role/auth fields), `linux` (full metadata; only the os_info shim
        // is dropped, see send of the connection response). Unset = default.
        let meta_exp = std::env::var("PACKET_SEND_META")
            .ok()
            .map(|v| v.to_ascii_lowercase());
        let medium_metadata = match meta_exp.as_deref() {
            Some("plain") => None,
            Some("norole") => Some(location_nearby_connections::MediumMetadata {
                supports_5_ghz: Some(true),
                ip_address: self.shared_ip(),
                ap_frequency: Some(-1),
                ..Default::default()
            }),
            _ => Some(location_nearby_connections::MediumMetadata {
                supports_5_ghz: Some(true),
                ip_address: self.shared_ip(),
                ap_frequency: Some(-1),
                medium_role: Some(location_nearby_connections::MediumRole {
                    support_wifi_direct_group_owner: Some(true),
                    support_wifi_direct_group_client: Some(true),
                    support_wifi_hotspot_host: Some(true),
                    support_wifi_hotspot_client: Some(true),
                    ..Default::default()
                }),
                supported_wifi_direct_auth_types: vec![
                    location_nearby_connections::medium_metadata::WifiDirectAuthType::WifiDirectWithPassword.into(),
                ],
                ..Default::default()
            }),
        };
        let mut mediums = self.mediums.clone();
        if self.force_direct {
            mediums.retain(|m| *m != Medium::WifiLan as i32);
        }
        let request = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::ConnectionRequest.into(),
                ),
                connection_request: Some(location_nearby_connections::ConnectionRequestFrame {
                    endpoint_id: Some(String::from_utf8_lossy(&self.endpoint_id).to_string()),
                    endpoint_name: Some(device_name.clone().into()),
                    endpoint_info: Some(
                        RemoteDeviceInfo {
                            name: device_name.clone().into(),
                            device_type: DeviceType::Laptop,
                        }
                        .serialize(),
                    ),
                    mediums,
                    // Tell the phone how we can carry the upgraded medium: our
                    // LAN address (so it can offer WIFI_LAN for us to connect
                    // to), and that we can HOST a Wi-Fi Direct group / hotspot
                    // ourselves (the dynamic role switch it uses when there is
                    // no shared LAN — the Quick Share for Windows path).
                    medium_metadata,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_frame(request.encode_to_vec()).await?;

        Ok(())
    }

    pub async fn send_ukey2_client_init(&mut self) -> Result<(), anyhow::Error> {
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

        let finish_frame = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientFinish.into()),
            message_data: Some(
                Ukey2ClientFinished {
                    public_key: Some(pkey.encode_to_vec()),
                }
                .encode_to_vec(),
            ),
        };

        let sha512 = Sha512::digest(finish_frame.encode_to_vec());
        let frame = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientInit.into()),
            message_data: Some(
                Ukey2ClientInit {
                    version: Some(1),
                    random: Some(gen_random(32)),
                    next_protocol: Some(String::from("AES_256_CBC-HMAC_SHA256")),
                    cipher_commitments: vec![CipherCommitment {
                        handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512.into()),
                        commitment: Some(sha512.to_vec()),
                    }],
                }
                .encode_to_vec(),
            ),
        };

        self.send_frame(frame.encode_to_vec()).await?;

        self.update_state(
            |e| {
                e.state = TransferState::SentUkeyClientInit;
                e.private_key = Some(secret_key);
                e.public_key = Some(public_key);
                e.client_init_msg_data = Some(frame.encode_to_vec());
                e.ukey_client_finish_msg_data = Some(finish_frame.encode_to_vec());
            },
            false,
        )
        .await;

        Ok(())
    }

    async fn process_ukey2_server_init(&mut self, msg: &Ukey2Message) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ServerInit {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ServerInit",
                msg.message_type
            ));
        }

        let server_init = match Ukey2ServerInit::decode(msg.message_data()) {
            Ok(uk2si) => uk2si,
            Err(e) => {
                return Err(anyhow!("UKey2: Ukey2ClientFinished::decode: {}", e));
            }
        };

        if server_init.version() != 1 {
            self.send_ukey2_alert(AlertType::BadVersion).await?;
            return Err(anyhow!("UKey2: server_init.version != 1"));
        }

        if server_init.random().len() != 32 {
            self.send_ukey2_alert(AlertType::BadRandom).await?;
            return Err(anyhow!("UKey2: server_init.random.len != 32"));
        }

        if server_init.handshake_cipher() != Ukey2HandshakeCipher::P256Sha512 {
            self.send_ukey2_alert(AlertType::BadHandshakeCipher).await?;
            return Err(anyhow!("UKey2: handshake_cipher != P256Sha512"));
        }

        let server_public_key = match GenericPublicKey::decode(server_init.public_key()) {
            Ok(spk) => spk,
            Err(e) => {
                return Err(anyhow!("UKey2: GenericPublicKey::decode: {}", e));
            }
        };

        self.finalize_key_exchange(server_public_key).await?;
        self.send_frame(self.state.ukey_client_finish_msg_data.clone().unwrap())
            .await?;

        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::ConnectionResponse.into(),
                ),
                connection_response: Some(location_nearby_connections::ConnectionResponseFrame {
                    response: Some(
                        location_nearby_connections::connection_response_frame::ResponseStatus::Accept.into(),
                    ),
                    // Present as WINDOWS: GmsCore's dynamic role switch (the phone
                    // asking US to host the Wi-Fi Direct/hotspot link when there is
                    // no shared LAN) only fires for an Android⇄Windows pair — it has
                    // no rule for LINUX. Same interop shim as Quick Share for
                    // Windows; the protocol is identical from here on.
                    // `PACKET_SEND_META=plain|linux` drops the shim (paired-key
                    // disconnect experiment).
                    os_info: match std::env::var("PACKET_SEND_META")
                        .ok()
                        .map(|v| v.to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("plain") | Some("linux") => None,
                        _ => Some(location_nearby_connections::OsInfo {
                            r#type: Some(
                                location_nearby_connections::os_info::OsType::Windows.into(),
                            ),
                        }),
                    },
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_frame(frame.encode_to_vec()).await?;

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

        if v1_frame.connection_response.is_none() {
            return Err(anyhow!(format!("Unexpected None connection_response",)));
        }

        // Remember who we're talking to: Windows receivers need the payload
        // over an upgraded channel (see try_wifi_upgrade_client).
        self.peer_os = v1_frame
            .connection_response
            .as_ref()
            .unwrap()
            .os_info
            .as_ref()
            .and_then(|o| o.r#type);
        info!("peer os_info: {:?}", self.peer_os);

        if v1_frame.connection_response.as_ref().unwrap().response() != ResponseStatus::Accept {
            return Err(anyhow!(format!("Connection rejected by third party",)));
        }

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
        self.process_offline_frame(&offline).await
    }

    async fn process_offline_frame(&mut self, offline: &OfflineFrame) -> Result<(), anyhow::Error> {
        let v1_frame = offline
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;
        debug!(
            "outbound recv offline frame: type={:?} (state={:?})",
            v1_frame.r#type(),
            self.state.state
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

                if let Some(inner_frame) = self.collect_sharing_frame(header, chunk)? {
                    self.process_transfer_setup(&inner_frame).await?;
                }
            }
            location_nearby_connections::v1_frame::FrameType::KeepAlive => {
                self.answer_keepalive(v1_frame).await?;
            }
            location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation => {
                let bwu = v1_frame.bandwidth_upgrade_negotiation.as_ref();
                if let Some(lan) = bwu.and_then(|b| self.unwanted_lan(b)) {
                    // Right away: an Open QuickShare receiver doesn't get to its
                    // user's answer while it waits for ours. These don't count,
                    // as it offers again until the user has decided.
                    info!("BWU(send): declining WIFI_LAN, a direct link is wanted");
                    // It took the place of whatever was offered before.
                    self.pending_bwu = None;
                    return self.send_bwu_failure(Some(lan)).await;
                }
                // The phone can start the upgrade negotiation while our state
                // machine is still mid-handshake; stash it for the upgrade wait.
                debug!("Stashing a BWU frame that arrived mid-handshake");
                self.pending_bwu = Some(offline.clone());
            }
            _ => {
                error!("Unhandled offline frame encrypted: {:?}", offline);
            }
        }

        Ok(())
    }

    /// Add a chunk to the sharing frame it belongs to. Returns the frame once
    /// it is complete.
    fn collect_sharing_frame(
        &mut self,
        header: &PayloadHeader,
        chunk: &PayloadChunk,
    ) -> Result<Option<sharing_nearby::Frame>, anyhow::Error> {
        match header.r#type() {
            payload_header::PayloadType::Bytes => {
                info!("Processing PayloadType::Bytes");
                let payload_id = header.id();

                if header.total_size() > SANE_FRAME_LENGTH.into() {
                    self.state.payload_buffers.remove(&payload_id);
                    return Err(anyhow!("Payload too large: {} bytes", header.total_size()));
                }

                let buffer = self
                    .state
                    .payload_buffers
                    .entry(payload_id)
                    .or_insert_with(|| Vec::with_capacity(header.total_size() as usize));

                let buffer_len = buffer.len();
                if chunk.offset() != buffer_len as i64 {
                    self.state.payload_buffers.remove(&payload_id);
                    return Err(anyhow!(
                        "Unexpected chunk offset: {}, expected: {}",
                        chunk.offset(),
                        buffer_len
                    ));
                }

                if let Some(body) = &chunk.body {
                    buffer.extend(body);
                }

                if (chunk.flags() & 1) == 1 {
                    debug!("Chunk flags & 1 == 1 ?? End of data ??");

                    return Ok(Some(sharing_nearby::Frame::decode(buffer.as_slice())?));
                }
            }
            payload_header::PayloadType::File => {
                error!("Unhandled PayloadType::File: {:?}", header.r#type())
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

        Ok(None)
    }

    /// Look at a frame that arrives while an upgrade is under way. Only what
    /// ends the session is acted on. Returns the frame's upgrade event, if it
    /// is one. `answer` is false once we have written our last to the channel.
    async fn during_upgrade(
        &mut self,
        offline: OfflineFrame,
        answer: bool,
    ) -> Result<Option<BandwidthUpgradeNegotiationFrame>, anyhow::Error> {
        use location_nearby_connections::v1_frame::FrameType;

        let Some(v1_frame) = offline.v1 else {
            return Ok(None);
        };
        match v1_frame.r#type() {
            FrameType::BandwidthUpgradeNegotiation => {
                return Ok(v1_frame.bandwidth_upgrade_negotiation);
            }
            // Ack pings so the peer's keepalive timer doesn't kill the session.
            FrameType::KeepAlive if answer => self.answer_keepalive(&v1_frame).await?,
            FrameType::Disconnection => {
                // The channel's normal end after a switch is not encrypted and
                // doesn't get here: this is the peer hanging up.
                info!("The receiver hung up during the upgrade");
                self.update_state(|e| e.state = TransferState::Disconnected, true)
                    .await;
                return Err(anyhow!(crate::errors::AppError::NotAnError));
            }
            FrameType::PayloadTransfer => {
                let transfer = v1_frame.payload_transfer.unwrap_or_default();
                let header = transfer.payload_header.unwrap_or_default();
                let chunk = transfer.payload_chunk.unwrap_or_default();
                match self.collect_sharing_frame(&header, &chunk) {
                    Ok(Some(frame)) if is_cancel(&frame) => {
                        info!("Transfer canceled");
                        return Err(self.end_session(TransferState::Cancelled).await);
                    }
                    Ok(_) => {}
                    Err(e) => debug!("BWU(send): error processing frame: {e}"),
                }
            }
            other => debug!("BWU(send): ignoring {other:?} frame"),
        }
        Ok(None)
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
            "outbound recv sharing frame: type={:?} (state={:?})",
            v1_frame.r#type(),
            self.state.state
        );

        if is_cancel(frame) {
            info!("Transfer canceled");
            return Err(self.end_session(TransferState::Cancelled).await);
        }

        match self.state.state {
            TransferState::SentPairedKeyEncryption => {
                debug!("Processing State::SentPairedKeyEncryption");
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
                        e.state = TransferState::SentIntroduction;
                    },
                    true,
                )
                .await;
            }
            TransferState::SentIntroduction => {
                debug!("Processing State::SentIntroduction");
                self.process_consent(v1_frame).await?;
            }
            TransferState::SendingFiles => {}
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
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_result.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        let mut file_metadata: Vec<FileMetadata> = vec![];
        let mut transferred_files: HashMap<i64, InternalFileInfo> = HashMap::new();
        let mut total_to_send = 0;
        // TODO - Handle sending Text
        match &self.payload {
            OutboundPayload::Files(files) => {
                for f in files {
                    let path = Path::new(f);
                    if !path.is_file() {
                        warn!("Path is not a file: {}", f);
                        continue;
                    }

                    let file = match File::open(f) {
                        Ok(_f) => _f,
                        Err(e) => {
                            error!("Failed to open file: {f}: {:?}", e);
                            continue;
                        }
                    };
                    let fmetadata = match file.metadata() {
                        Ok(_fm) => _fm,
                        Err(e) => {
                            error!("Failed to get metadata for: {f}: {:?}", e);
                            continue;
                        }
                    };

                    let ftype = mime_guess::from_path(path)
                        .first_or_octet_stream()
                        .to_string();

                    let meta_type = if ftype.starts_with("image/") {
                        file_metadata::Type::Image
                    } else if ftype.starts_with("video/") {
                        file_metadata::Type::Video
                    } else if ftype.starts_with("audio/") {
                        file_metadata::Type::Audio
                    } else if path.extension().unwrap_or_default() == "apk" {
                        file_metadata::Type::App
                    } else {
                        file_metadata::Type::Unknown
                    };

                    info!("File type to send: {}", ftype);
                    let fname = path
                        .file_name()
                        .ok_or_else(|| anyhow!("Failed to get file_name for {f}"))?;
                    let fmeta = FileMetadata {
                        // Positive like Google's own implementations generate —
                        // a strict receiver (Windows) may discard payloads with
                        // a negative id as invalid.
                        payload_id: Some(
                            rand::rng().random::<i64>().unsigned_abs() as i64 & i64::MAX,
                        ),
                        name: Some(fname.to_os_string().into_string().unwrap()),
                        size: Some(fmetadata.size() as i64),
                        mime_type: Some(ftype),
                        r#type: Some(meta_type.into()),
                        // The attachment uuid ("Should be unique across all
                        // attachments"). Receivers key their transfer
                        // bookkeeping on it — Android tolerates its absence,
                        // Windows sits at "Connecting…" without it while the
                        // payload still saves.
                        id: Some(rand::rng().random::<i64>().unsigned_abs() as i64 & i64::MAX),
                        ..Default::default()
                    };
                    info!(
                        "introduction attachment: id={:?} payload_id={:?} name={:?} size={:?} mime={:?}",
                        fmeta.id, fmeta.payload_id, fmeta.name, fmeta.size, fmeta.mime_type
                    );
                    transferred_files.insert(
                        fmeta.payload_id(),
                        InternalFileInfo {
                            payload_id: fmeta.payload_id(),
                            file_url: path.to_path_buf(),
                            bytes_transferred: 0,
                            total_size: fmeta.size(),
                            file: Some(file),
                        },
                    );
                    file_metadata.push(fmeta);
                    total_to_send += fmetadata.size();
                }
            }
        }

        self.update_state(
            |e| {
                if let Some(tmd) = e.transfer_metadata.as_mut() {
                    tmd.total_bytes = total_to_send;
                }
                e.transferred_files = transferred_files;
            },
            false,
        )
        .await;

        let introduction = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Introduction.into()),
                introduction: Some(IntroductionFrame {
                    file_metadata,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&introduction).await?;

        // Consent is mutual in the sharing layer: real senders (Android and
        // Windows alike) follow the INTRODUCTION with their own
        // Response(ACCEPT). Android receivers don't miss it, but Windows
        // waits for the sender's accept before leaving "Connecting…" — and
        // reports "Can't complete transfer" without it even after saving the
        // whole payload.
        let sender_accept = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(sharing_nearby::connection_response_frame::Status::Accept.into()),
                }),
                ..Default::default()
            }),
        };
        self.send_encrypted_frame(&sender_accept).await?;

        Ok(())
    }

    /// Build a BandwidthUpgradeNegotiation OfflineFrame.
    fn bwu_frame(
        event_type: location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType,
        upgrade_path_info: Option<
            location_nearby_connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo,
        >,
        client_introduction: Option<
            location_nearby_connections::bandwidth_upgrade_negotiation_frame::ClientIntroduction,
        >,
    ) -> OfflineFrame {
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

    /// Plaintext CLIENT_INTRODUCTION_ACK, sent over the newly-established
    /// upgrade channel.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    fn bwu_ack_frame() -> OfflineFrame {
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

    /// Read one encrypted frame from the current channel, decrypt it (advancing
    /// client_seq), and return the OfflineFrame without dispatching to the
    /// payload state machine. Cancel-safe: a frame that is only partly there
    /// stays in `rx_buf`.
    async fn read_encrypted_offline_frame(&mut self) -> Result<OfflineFrame, anyhow::Error> {
        let data = read_frame_resumable(&mut self.socket, &mut self.rx_buf)
            .await
            .map_err(|e| e.context(SessionLost))?;
        if data.is_empty() {
            return Err(anyhow!("bad frame length 0"));
        }
        if self.plaintext_channel {
            return Ok(OfflineFrame::decode(&*data)?);
        }

        let smsg = match SecureMessage::decode(&*data) {
            Ok(m) => m,
            Err(e) => {
                // Not an encrypted frame. Say what it was: a plaintext
                // OfflineFrame here means the peer no longer treats this
                // channel as encrypted (e.g. it is tearing the session down).
                match OfflineFrame::decode(&*data) {
                    Ok(f) => warn!(
                        "peer sent a PLAINTEXT frame on the encrypted channel ({} bytes): {:?}",
                        data.len(),
                        f
                    ),
                    Err(_) => warn!(
                        "peer sent an undecodable frame ({} bytes): {}",
                        data.len(),
                        hex::encode(&data[..data.len().min(64)])
                    ),
                }
                return Err(e.into());
            }
        };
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

    /// Tell the peer its offered upgrade medium failed so its BWU manager
    /// immediately steps to the next available medium (e.g. `WIFI_LAN` →
    /// `WIFI_DIRECT` / `WIFI_HOTSPOT`).
    async fn send_bwu_failure(&mut self, medium: Option<i32>) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            EventType, UpgradePathInfo,
        };
        let failure = UpgradePathInfo {
            medium,
            ..Default::default()
        };
        self.encrypt_and_send(&Self::bwu_frame(
            EventType::UpgradeFailure,
            Some(failure),
            None,
        ))
        .await
    }

    /// As the SENDER (the *discoverer*), take the Wi-Fi upgrade the phone (the
    /// *advertiser*) offers: the phone hosts and sends UPGRADE_PATH_AVAILABLE
    /// with its own ip:port; we connect out to it, introduce ourselves, drain the
    /// BLE channel, and swap the socket to TCP. This is the correct role — Google's
    /// bwu_manager drops a discoverer-hosted offer as "ignored by Advertiser", so
    /// we must be the client, not the host. `Ok(true)` if upgraded.
    async fn try_wifi_upgrade_client(&mut self) -> Result<bool, anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium as UpMedium;

        let peer_is_windows =
            self.peer_os == Some(location_nearby_connections::os_info::OsType::Windows as i32);
        if !self.socket.is_low_bandwidth() && !peer_is_windows {
            return Ok(false); // already on Wi-Fi/TCP and the peer is fine with it.
        }
        if !self.socket.is_low_bandwidth() {
            // Windows accepts the transfer but never consumes the payload on
            // the initial connection — it offers an upgraded channel and spins
            // "Connecting…" until the sender joins it. Take the offer.
            info!("BWU(send): peer is Windows; waiting for its upgrade offer");
        }

        // Wait for the phone's move: an UPGRADE_PATH_AVAILABLE (WIFI_LAN — same
        // LAN, we connect to it; if unreachable on another Wi-Fi network, send
        // UPGRADE_FAILURE so the phone falls back to WIFI_HOTSPOT/WIFI_DIRECT)
        // or an UPGRADE_PATH_REQUEST (no shared LAN — the phone asks US to host).
        let mut deadline = tokio::time::Instant::now() + BWU_OFFER_TIMEOUT;
        let mut fallbacks: u8 = 0;
        let mut failed_lan: Option<(std::net::Ipv4Addr, u16)> = None;
        let mut keepalive = keepalive_ticks();
        loop {
            let offline = if let Some(stashed) = self.pending_bwu.take() {
                stashed
            } else {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        info!("BWU(send): phone offered no Wi-Fi upgrade within timeout; staying on BLE");
                        return Ok(false);
                    }
                    _ = keepalive.tick() => {
                        self.send_keepalive(false).await?;
                        continue;
                    }
                    frame = self.read_encrypted_offline_frame() => frame?,
                }
            };
            let Some(bwu) = self.during_upgrade(offline, true).await? else {
                continue;
            };
            if let Some(lan) = self.unwanted_lan(&bwu) {
                if fallbacks >= BWU_MAX_FALLBACKS {
                    info!("BWU(send): the peer only offers WIFI_LAN; staying on BLE");
                    return Ok(false);
                }
                fallbacks += 1;
                info!("BWU(send): declining WIFI_LAN, a direct link is wanted");
                self.send_bwu_failure(Some(lan)).await?;
                deadline = tokio::time::Instant::now() + BWU_RETRY_WAIT;
                continue;
            }
            match bwu.event_type() {
                EventType::UpgradePathAvailable => {
                    let upi = bwu.upgrade_path_info.as_ref();
                    self.bwu_offer_disables_encryption =
                        upi.and_then(|u| u.supports_disabling_encryption) == Some(true);
                    let wants_ack =
                        upi.and_then(|u| u.supports_client_introduction_ack) == Some(true);
                    let medium = upi.map(|u| u.medium());
                    match medium {
                        Some(UpMedium::WifiLan) => {
                            let lan_target =
                                upi.and_then(|u| u.wifi_lan_socket.as_ref()).and_then(|w| {
                                    let ipb = w.ip_address();
                                    let port = w.wifi_port();
                                    if ipb.len() == 4 && port > 0 && port <= u16::MAX as i32 {
                                        Some((
                                            std::net::Ipv4Addr::new(ipb[0], ipb[1], ipb[2], ipb[3]),
                                            port as u16,
                                        ))
                                    } else {
                                        None
                                    }
                                });
                            let Some((ip, port)) = lan_target else {
                                if self.socket.is_low_bandwidth() && fallbacks < BWU_MAX_FALLBACKS {
                                    fallbacks += 1;
                                    self.bwu_declined_direct = true;
                                    info!(
                                        "BWU(send): WIFI_LAN offer had no usable socket; reporting UPGRADE_FAILURE for fallback"
                                    );
                                    self.send_bwu_failure(upi.and_then(|u| u.medium)).await?;
                                    deadline = tokio::time::Instant::now() + BWU_RETRY_WAIT;
                                    continue;
                                }
                                info!(
                                    "BWU(send): WIFI_LAN offer had no usable socket; staying on BLE"
                                );
                                return Ok(false);
                            };

                            let skip_reason = if failed_lan == Some((ip, port)) {
                                Some("already tried this endpoint")
                            } else if self.socket.is_low_bandwidth()
                                && crate::utils::local_ipv4().is_none()
                            {
                                Some("no local IPv4 network")
                            } else if self.socket.is_low_bandwidth()
                                && !crate::utils::is_not_self_ip(&ip)
                            {
                                Some("address matches our own local IP")
                            } else {
                                None
                            };

                            let mut times = UpgradeTimes::start();
                            let connect_res = if let Some(reason) = skip_reason {
                                Err(reason.to_string())
                            } else {
                                let same_net = crate::utils::same_subnet_any(ip.octets());
                                let timeout =
                                    lan_connect_timeout(self.socket.is_low_bandwidth(), same_net);
                                info!(
                                    "BWU(send): phone offered WIFI_LAN at {ip}:{port} (same_subnet={same_net}, timeout={}ms); connecting",
                                    timeout.as_millis()
                                );
                                match tokio::time::timeout(
                                    timeout,
                                    tokio::net::TcpStream::connect((ip, port)),
                                )
                                .await
                                {
                                    Ok(Ok(mut s)) => {
                                        introduce_ourselves(&mut s, &self.introduction())
                                            .await
                                            .map(|()| s)
                                            .map_err(|e| e.to_string())
                                    }
                                    Ok(Err(e)) => Err(e.to_string()),
                                    Err(_) => {
                                        Err(format!("timed out after {}ms", timeout.as_millis()))
                                    }
                                }
                            };

                            match connect_res {
                                Ok(tcp) => {
                                    times.connect = times.lap();
                                    return self.finish_upgrade_over(tcp, wants_ack, times).await;
                                }
                                Err(reason) => {
                                    failed_lan = Some((ip, port));
                                    if self.socket.is_low_bandwidth()
                                        && fallbacks < BWU_MAX_FALLBACKS
                                    {
                                        fallbacks += 1;
                                        // LAN already failed, so don't decline the phone's
                                        // follow-up hotspot/direct offer for the LAN-pref dance.
                                        self.bwu_declined_direct = true;
                                        info!(
                                            "BWU(send): WIFI_LAN {ip}:{port} unreachable ({reason}); sending UPGRADE_FAILURE so phone can try hotspot/direct"
                                        );
                                        self.send_bwu_failure(upi.and_then(|u| u.medium)).await?;
                                        deadline = tokio::time::Instant::now() + BWU_RETRY_WAIT;
                                        continue;
                                    }
                                    warn!(
                                        "BWU(send): couldn't reach {ip}:{port} ({reason}); staying on BLE"
                                    );
                                    return Ok(false);
                                }
                            }
                        }
                        Some(UpMedium::WifiDirect) | Some(UpMedium::WifiHotspot) => {
                            // LAN-preference dance: a phone sitting on its
                            // receive screen drops off Wi-Fi for discovery and
                            // only rejoins after the connection lands, so its
                            // FIRST offer says Wi-Fi Direct even when both
                            // devices share a network. Declining one offer
                            // makes the phone's BWU manager retry a few
                            // seconds later with Wi-Fi back up: same LAN → the
                            // retry offers WIFI_LAN (no need to drop this
                            // machine off its own network); genuinely no
                            // shared network → Direct again, taken as-is.
                            // `PACKET_BWU_LAN_PREF=off` disables the dance.
                            if !self.bwu_declined_direct
                                && !self.force_direct
                                && crate::utils::local_ipv4().is_some()
                                && !std::env::var("PACKET_BWU_LAN_PREF")
                                    .map(|v| v.eq_ignore_ascii_case("off"))
                                    .unwrap_or(false)
                            {
                                self.bwu_declined_direct = true;
                                info!(
                                    "BWU(send): declining the first {medium:?} offer in case the phone re-offers WIFI_LAN now that its Wi-Fi is back"
                                );
                                self.send_bwu_failure(upi.and_then(|u| u.medium)).await?;
                                deadline = tokio::time::Instant::now() + BWU_RETRY_WAIT;
                                continue;
                            }
                            // The phone hosts its own Wi-Fi Direct group /
                            // hotspot (the no-shared-LAN path): join it and
                            // connect to its gateway.
                            let Some((ssid, password, gateway, port, freq)) =
                                upi.and_then(extract_ap_credentials)
                            else {
                                if self.socket.is_low_bandwidth() && fallbacks < BWU_MAX_FALLBACKS {
                                    fallbacks += 1;
                                    self.bwu_declined_direct = true;
                                    info!(
                                        "BWU(send): {medium:?} offer carried no usable Wi-Fi credentials; sending UPGRADE_FAILURE to try next medium"
                                    );
                                    self.send_bwu_failure(upi.and_then(|u| u.medium)).await?;
                                    deadline = tokio::time::Instant::now() + BWU_RETRY_WAIT;
                                    continue;
                                }
                                info!(
                                    "BWU(send): {medium:?} offer carried no credentials; staying on BLE"
                                );
                                return Ok(false);
                            };
                            info!(
                                "BWU(send): phone hosts {medium:?} '{ssid}' (gateway {gateway}:{port}, freq {freq}); joining"
                            );
                            #[cfg(all(feature = "experimental", target_os = "linux"))]
                            {
                                let upgraded = self
                                    .join_and_upgrade(&ssid, &password, &gateway, port, wants_ack)
                                    .await?;
                                if !upgraded {
                                    self.send_bwu_failure(upi.and_then(|u| u.medium)).await?;
                                }
                                return Ok(upgraded);
                            }
                            #[cfg(not(all(feature = "experimental", target_os = "linux")))]
                            return Ok(false);
                        }
                        other => {
                            info!(
                                "BWU(send): phone offered unsupported medium {other:?}; staying on BLE"
                            );
                            return Ok(false);
                        }
                    }
                }
                EventType::UpgradeFailure => {
                    warn!("BWU(send): phone reported UPGRADE_FAILURE; staying on BLE");
                    return Ok(false);
                }
                EventType::UpgradePathRequest => {
                    // Dynamic role switch: no shared LAN, so the phone asks US
                    // to host the upgraded medium.
                    let request = bwu
                        .upgrade_path_info
                        .as_ref()
                        .and_then(|u| u.upgrade_path_request.as_ref());
                    let has_wifi_direct = request
                        .map(|r| r.mediums.iter().any(|m| *m == UpMedium::WifiDirect as i32))
                        .unwrap_or(false);
                    let phone_role = request
                        .and_then(|r| r.medium_meta_data.as_ref())
                        .and_then(|m| m.medium_role.as_ref());
                    info!(
                        "BWU(send): phone requested a role switch (we host); wifi_direct={has_wifi_direct} phone_role={phone_role:?}"
                    );
                    #[cfg(all(feature = "experimental", target_os = "linux"))]
                    match self.host_wifi_upgrade(has_wifi_direct).await? {
                        Hosted::Upgraded => return Ok(true),
                        // An Open QuickShare receiver takes our failure as
                        // "host your own" and offers its hotspot next.
                        Hosted::NotStarted if fallbacks < BWU_MAX_FALLBACKS => {
                            fallbacks += 1;
                            self.bwu_declined_direct = true;
                            let wait = if peer_is_windows {
                                BWU_HOSTING_WAIT
                            } else {
                                BWU_RETRY_WAIT
                            };
                            deadline = tokio::time::Instant::now() + wait;
                        }
                        Hosted::NotStarted | Hosted::Failed => return Ok(false),
                    }
                    #[cfg(not(all(feature = "experimental", target_os = "linux")))]
                    return Ok(false);
                }
                other => {
                    debug!("BWU(send): awaiting offer, got event {other:?}");
                }
            }
        }
    }

    /// Wait for `work`, which has nothing to do with the session's channel,
    /// without neglecting that channel: the peer keeps hearing from us, and what
    /// it sends doesn't pile up in the Bluetooth bridge, which would then no
    /// longer pass on our keep-alives either.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn while_serving<T>(
        &mut self,
        work: impl Future<Output = T>,
    ) -> Result<T, anyhow::Error> {
        let mut work = std::pin::pin!(work);
        let mut keepalive = keepalive_ticks();
        loop {
            tokio::select! {
                done = &mut work => return Ok(done),
                _ = keepalive.tick() => self.send_keepalive(false).await?,
                frame = self.read_encrypted_offline_frame() => {
                    let bwu = self.during_upgrade(frame?, true).await?;
                    if let Some(bwu) = bwu {
                        debug!("BWU(send): busy, ignoring event {:?}", bwu.event_type());
                    }
                }
            }
        }
    }

    /// Wait until the radio can be used again after a link of ours failed.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn wait_for_clean_up(&mut self) -> Result<(), anyhow::Error> {
        let radio = self.radio.clone();
        self.while_serving(radio.clean_up_done()).await
    }

    /// Join the phone-hosted Wi-Fi network, connect to its gateway and run the
    /// upgrade over that link. The network membership lives until the transfer
    /// ends (`join_guard`); the previous Wi-Fi connection is then restored.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn join_and_upgrade(
        &mut self,
        ssid: &str,
        password: &str,
        gateway: &str,
        port: u16,
        wants_ack: bool,
    ) -> Result<bool, anyhow::Error> {
        let gw: std::net::Ipv4Addr = match gateway.parse() {
            Ok(ip) => ip,
            Err(_) => {
                warn!("BWU(send): unusable gateway '{gateway}'; staying on BLE");
                return Ok(false);
            }
        };
        let Some(lease) = self.radio.lease() else {
            warn!("BWU(send): another transfer is using the Wi-Fi; staying on BLE");
            return Ok(false);
        };
        let mut times = UpgradeTimes::start();
        let intro = self.introduction();
        let connect = async {
            let guard = crate::hdl::join_wifi(lease, ssid, password).await?;
            times.join = times.lap();
            let mut tcp = connect_to_host(gw, port, &guard.ifname).await?;
            times.connect = times.lap();
            introduce_ourselves(&mut tcp, &intro).await?;
            Ok::<_, anyhow::Error>((guard, tcp))
        };
        let (guard, tcp) = match self.while_serving(connect).await? {
            Ok(link) => link,
            Err(e) => {
                warn!("BWU(send): couldn't connect over '{ssid}' ({e}); staying on BLE");
                self.wait_for_clean_up().await?;
                return Ok(false);
            }
        };
        info!("BWU(send): connected to the phone at {gw}:{port} over '{ssid}'");
        self.join_guard = Some(guard);
        self.finish_upgrade_over(tcp, wants_ack, times).await
    }

    /// Close out the prior (BLE) channel before swapping sockets: send our
    /// LAST_WRITE, then keep reading until we have seen BOTH the phone's
    /// SAFE_TO_CLOSE (its answer to our LAST_WRITE) and its own LAST_WRITE —
    /// which we answer with SAFE_TO_CLOSE. The phone may send SAFE_TO_CLOSE
    /// first; stopping there (as this used to) closed BLE before the phone's
    /// LAST_WRITE was answered, so the phone never finished its side of the
    /// switch and failed the transfer while we reported success. Mirrors
    /// InboundRequest::drain_prior_channel.
    async fn drain_prior_channel(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        self.encrypt_and_send(&Self::bwu_frame(
            EventType::LastWriteToPriorChannel,
            None,
            None,
        ))
        .await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let (mut peer_last_write, mut peer_safe_to_close) = (false, false);
        while !(peer_last_write && peer_safe_to_close) {
            let offline = match tokio::time::timeout_at(
                deadline,
                self.read_encrypted_offline_frame(),
            )
            .await
            {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    debug!("BWU(send) drain: prior channel ended ({e})");
                    break;
                }
                Err(_) => {
                    warn!(
                        "BWU(send) drain: deadline reached (last_write={peer_last_write}, \
                             safe_to_close={peer_safe_to_close}); proceeding with the swap"
                    );
                    break;
                }
            };
            // Never answer pings on a channel we already LAST_WRITE'd.
            let Some(bwu) = self.during_upgrade(offline, false).await? else {
                continue;
            };
            match bwu.event_type() {
                EventType::LastWriteToPriorChannel => {
                    debug!("BWU(send) drain: phone LAST_WRITE → sending SAFE_TO_CLOSE");
                    peer_last_write = true;
                    let safe = Self::bwu_frame(EventType::SafeToClosePriorChannel, None, None);
                    match self.encrypt_and_send(&safe).await {
                        Err(e) if !peer_closed(&e) => return Err(e),
                        _ => {}
                    }
                }
                EventType::SafeToClosePriorChannel => {
                    debug!("BWU(send) drain: phone SAFE_TO_CLOSE");
                    peer_safe_to_close = true;
                }
                other => debug!("BWU(send) drain: event {other:?}"),
            }
        }
        Ok(())
    }

    /// What we introduce ourselves with on a new channel (plaintext).
    fn introduction(&self) -> OfflineFrame {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            ClientIntroduction, EventType,
        };
        Self::bwu_frame(
            EventType::ClientIntroduction,
            None,
            Some(ClientIntroduction {
                endpoint_id: Some(String::from_utf8_lossy(&self.endpoint_id).to_string()),
                supports_disabling_encryption: Some(self.bwu_offer_disables_encryption),
            }),
        )
    }

    /// Common tail of a client-role upgrade, once we have introduced ourselves
    /// on the new TCP channel: drain the BLE channel, and swap the socket.
    async fn finish_upgrade_over(
        &mut self,
        mut tcp: tokio::net::TcpStream,
        wants_ack: bool,
        mut times: UpgradeTimes,
    ) -> Result<bool, anyhow::Error> {
        let _ = tcp.set_nodelay(true);
        if wants_ack {
            introduction_acknowledged(&mut tcp).await?;
        }
        times.introduction = times.lap();

        // Drain the BLE channel: our LAST_WRITE, then respond to the phone's
        // control frames until it is safe to close the prior channel.
        self.drain_prior_channel().await?;
        times.drain = times.lap();

        if self.switch_to(tcp) {
            if self.bwu_offer_disables_encryption {
                self.plaintext_channel = true;
                info!("BWU(send): new channel is unencrypted (phone's choice; the link is WPA2)");
            }
            info!("BWU(send): upgraded to Wi-Fi ({times}); payload continues over TCP");
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Swap the socket; nothing of the old channel carries over.
    fn switch_to(&mut self, tcp: tokio::net::TcpStream) -> bool {
        let switched = self.socket.upgrade_to_tcp(tcp);
        if switched {
            self.rx_buf.clear();
            self.writing = false;
        }
        switched
    }

    /// Host the upgraded medium ourselves (the dynamic role switch): bring up a
    /// hotspot, offer its credentials over the BLE channel, wait for the phone
    /// to join our network and connect, introduce, drain the BLE channel and
    /// swap the socket. Mirror of Quick Share for Windows when sender and
    /// receiver share no LAN. The hotspot lives until the transfer ends.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn host_wifi_upgrade(&mut self, wifi_direct: bool) -> Result<Hosted, anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::{
            Medium as UpMedium, WifiDirectCredentials, WifiHotspotCredentials,
        };
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            EventType, UpgradePathInfo,
        };

        let medium = if wifi_direct {
            UpMedium::WifiDirect
        } else {
            UpMedium::WifiHotspot
        };
        let Some(lease) = self.radio.lease() else {
            // Another transfer has the Wi-Fi, so we couldn't join either.
            warn!("BWU(send): another transfer is using the Wi-Fi; staying on BLE");
            self.send_bwu_failure(Some(medium.into())).await?;
            return Ok(Hosted::Failed);
        };
        let mut times = UpgradeTimes::start();
        let start = async {
            let guard = crate::hdl::start_hotspot(lease).await?;
            let address = (guard.gateway, crate::hdl::HOTSPOT_TCP_PORT);
            let listener = tokio::net::TcpListener::bind(address).await?;
            Ok::<_, anyhow::Error>((guard, listener))
        };
        let (guard, listener) = match self.while_serving(start).await? {
            Ok(hotspot) => hotspot,
            Err(e) => {
                warn!("BWU(send): couldn't host a hotspot ({e})");
                // First: the peer's own offer may follow at once, and joining
                // that takes the radio.
                self.wait_for_clean_up().await?;
                self.send_bwu_failure(Some(medium.into())).await?;
                return Ok(Hosted::NotStarted);
            }
        };
        times.join = times.lap();
        let port = listener.local_addr()?.port();
        info!(
            "BWU(send): hosting '{}' as {:?} (gateway {}:{port}); waiting for the phone to join",
            guard.ssid, medium, guard.gateway
        );

        let mut info = UpgradePathInfo {
            medium: Some(medium.into()),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        };
        if wifi_direct {
            info.wifi_direct_credentials = Some(WifiDirectCredentials {
                ssid: Some(guard.ssid.clone()),
                password: Some(guard.password.clone()),
                port: Some(port as i32),
                frequency: Some(guard.frequency),
                gateway: Some(guard.gateway.to_string()),
            });
        } else {
            info.wifi_hotspot_credentials = Some(WifiHotspotCredentials {
                ssid: Some(guard.ssid.clone()),
                password: Some(guard.password.clone()),
                port: Some(port as i32),
                gateway: Some(guard.gateway.to_string()),
                frequency: Some(guard.frequency),
            });
        }
        self.encrypt_and_send(&Self::bwu_frame(
            EventType::UpgradePathAvailable,
            Some(info),
            None,
        ))
        .await?;

        // The phone enables its Wi-Fi radio, joins our network, gets DHCP, then
        // connects — allow generously, while staying responsive on BLE.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let mut keepalive = keepalive_ticks();
        let joined = loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((s, peer)) => {
                        info!("BWU(send): phone joined our network and connected from {peer}");
                        break Some(s);
                    }
                    Err(e) => {
                        warn!("BWU(send): accept on the hosted network failed ({e}); staying on BLE");
                        break None;
                    }
                },
                _ = keepalive.tick() => self.send_keepalive(false).await?,
                frame = self.read_encrypted_offline_frame() => {
                    let event = self
                        .during_upgrade(frame?, true)
                        .await?
                        .map(|b| b.event_type());
                    if event == Some(EventType::UpgradeFailure) {
                        warn!("BWU(send): phone couldn't join our network (UPGRADE_FAILURE); staying on BLE");
                        break None;
                    }
                    debug!("BWU(send): while hosting, got event {event:?}");
                }
                _ = tokio::time::sleep_until(deadline) => {
                    warn!("BWU(send): phone never joined our hosted network; staying on BLE");
                    break None;
                }
            }
        };
        times.connect = times.lap();

        // Plaintext CLIENT_INTRODUCTION from the phone → our ACK.
        let introduced = match joined {
            Some(mut tcp) => accept_introduction(&mut tcp, &Self::bwu_ack_frame())
                .await?
                .then_some(tcp),
            None => None,
        };
        let Some(tcp) = introduced else {
            drop(guard);
            self.wait_for_clean_up().await?;
            return Ok(Hosted::Failed);
        };
        times.introduction = times.lap();

        // Drain the BLE channel, then swap the socket to the hosted TCP link.
        self.drain_prior_channel().await?;
        times.drain = times.lap();

        if self.switch_to(tcp) {
            self.hotspot_guard = Some(guard);
            info!("BWU(send): upgraded to our hosted Wi-Fi ({times}); payload continues over TCP");
            Ok(Hosted::Upgraded)
        } else {
            Ok(Hosted::Failed)
        }
    }

    async fn process_consent(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.r#type() != sharing_nearby::v1_frame::FrameType::Response
            || v1_frame.connection_response.is_none()
        {
            return Err(anyhow!("Missing required fields"));
        }

        match v1_frame.connection_response.as_ref().unwrap().status() {
            sharing_nearby::connection_response_frame::Status::Accept => {
                info!("State is now State::SendingFiles");
                self.update_state(
                    |e| {
                        e.state = TransferState::SendingFiles;
                    },
                    true,
                )
                .await;

                let total: i64 = self
                    .state
                    .transferred_files
                    .values()
                    .map(|f| f.total_size)
                    .sum();

                // Take the phone's Wi-Fi upgrade if it offers one (we connect out
                // to it — the phone, as advertiser, hosts). No-op on a Wi-Fi/TCP
                // send. If it upgrades, the transfer streams fast over Wi-Fi.
                // A payload that fits over BLE skips the upgrade outright: a
                // multi-second Wi-Fi Direct join (which also drops this machine
                // off its own network) is never worth it for a few bytes.
                let upgraded = if self.socket.is_low_bandwidth() && total <= BLE_SEND_MAX_BYTES {
                    info!("BWU(send): {total}-byte payload stays on BLE; skipping Wi-Fi upgrade");
                    false
                } else {
                    let cancel = self.commands.cancel.clone();
                    let attempt = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        r = self.try_wifi_upgrade_client() => Some(r),
                    };
                    match attempt {
                        None => return Err(self.end_session(TransferState::Cancelled).await),
                        Some(Ok(v)) => v,
                        Some(Err(e)) if ends_session(&e) => return Err(e),
                        Some(Err(e)) => {
                            warn!("BWU(send): upgrade attempt errored ({e}); staying on BLE");
                            false
                        }
                    }
                };

                // If we're still on a pure-BLE link, a large payload would stall
                // then get dropped by the phone. Refuse it up front with guidance.
                if !upgraded && self.socket.is_low_bandwidth() {
                    if total > BLE_SEND_MAX_BYTES {
                        warn!(
                            "Payload {total} bytes is too large to send over Bluetooth; \
                             put both devices on the same Wi-Fi and send over Wi-Fi instead"
                        );
                        return Err(self.end_session(TransferState::Cancelled).await);
                    }
                }

                // TODO - Handle sending Text
                let ids: Vec<i64> = self.state.transferred_files.keys().cloned().collect();
                info!("We are sending: {:?}", ids);
                let mut ids_iter = ids.into_iter();

                // Over pure BLE the socket MTU caps how big a single frame can be
                // delivered, so stream the payload in small chunks; over Wi-Fi a
                // large buffer keeps throughput high.
                let peer_is_windows = self.peer_os
                    == Some(location_nearby_connections::os_info::OsType::Windows as i32);
                let payload_buf_len = if self.socket.is_low_bandwidth() {
                    BLE_PAYLOAD_CHUNK
                } else if peer_is_windows {
                    // Mirror Windows' own chunking (its sender uses 64 KB).
                    64 * 1024
                } else {
                    WIFI_PAYLOAD_CHUNK
                };

                // Loop through all files
                loop {
                    let current = match ids_iter.next() {
                        Some(i) => i,
                        None => {
                            info!("All files have been transferred");
                            let confirmed = self.close_finished_send(peer_is_windows).await;
                            if !confirmed {
                                warn!(
                                    "receiver never confirmed the transfer; reporting it as failed"
                                );
                            }
                            self.update_state(
                                |e| {
                                    e.state = if confirmed {
                                        TransferState::Finished
                                    } else {
                                        TransferState::Disconnected
                                    };
                                },
                                true,
                            )
                            .await;
                            // Reading on would keep the Wi-Fi link up, and other
                            // sends waiting, for as long as the peer likes.
                            return Err(anyhow!(crate::errors::AppError::NotAnError));
                        }
                    };

                    // Loop until we reached end of file
                    loop {
                        // Since this task's runtime is blocked with the outer loop,
                        // OutboundRequest::handle() will not be called again.
                        // Thus, we need to check for cancellation here.
                        if self.commands.cancel.is_cancelled() {
                            return Err(self.end_session(TransferState::Cancelled).await);
                        }

                        // Workaround to limit scope of the immutable borrow on self
                        let (curr_state, buffer, bytes_read) = {
                            let curr_state = match self.state.transferred_files.get(&current) {
                                Some(s) => s,
                                None => break,
                            };

                            trace!("> Currently sending {:?}", curr_state.file_url);
                            if curr_state.bytes_transferred == curr_state.total_size {
                                debug!("File {current} finished");
                                self.update_state(
                                    |e| {
                                        e.transferred_files.remove(&current);
                                    },
                                    false,
                                )
                                .await;
                                break;
                            }

                            if curr_state.file.is_none() {
                                warn!("File {current} is none");
                                break;
                            }

                            let mut buffer = vec![0u8; payload_buf_len];
                            let bytes_read = curr_state.file.as_ref().unwrap().read(&mut buffer)?;

                            (
                                InternalFileInfo {
                                    payload_id: curr_state.payload_id,
                                    file_url: curr_state.file_url.clone(),
                                    bytes_transferred: curr_state.bytes_transferred,
                                    total_size: curr_state.total_size,
                                    file: None,
                                },
                                buffer,
                                bytes_read,
                            )
                        };

                        trace!(
                            "> File ready: {bytes_read} bytes, left to send: {} at offset: {}",
                            curr_state.total_size - curr_state.bytes_transferred,
                            curr_state.bytes_transferred
                        );

                        let payload_header = PayloadHeader {
                            id: Some(current),
                            r#type: Some(payload_header::PayloadType::File.into()),
                            total_size: Some(curr_state.total_size),
                            is_sensitive: Some(false),
                            file_name: curr_state
                                .file_url
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned()),
                            // Present-but-empty, matching Windows' own frames.
                            parent_folder: Some(String::new()),
                            ..Default::default()
                        };

                        let mut body = buffer;
                        body.truncate(bytes_read);
                        let wrapper = location_nearby_connections::OfflineFrame {
							version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
							v1: Some(location_nearby_connections::V1Frame {
								r#type: Some(
									location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
								),
								payload_transfer: Some(PayloadTransferFrame {
									packet_type: Some(PacketType::Data.into()),
									payload_chunk: Some(PayloadChunk {
										offset: Some(curr_state.bytes_transferred),
										flags: Some(0),
										body: Some(body),
										// Sequential chunk index — some receivers
										// (Windows) reassemble by index, not offset.
										index: Some((curr_state.bytes_transferred
											/ payload_buf_len as i64) as i32),
										..Default::default()
									}),
									payload_header: Some(payload_header.clone()),
									..Default::default()
								}),
								..Default::default()
							}),
						};

                        self.encrypt_and_send(&wrapper).await?;
                        let complete = self
                            .state
                            .transfer_metadata
                            .as_ref()
                            .is_some_and(|t| t.ack_bytes + bytes_read as u64 >= t.total_bytes);
                        let should_emit = progress_due(&mut self.last_progress_emit, complete);
                        self.update_state(
                            |e| {
                                if let Some(mu) = e.transferred_files.get_mut(&current) {
                                    mu.bytes_transferred += bytes_read as i64;
                                }

                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                    tmd.ack_bytes += bytes_read as u64;
                                }
                            },
                            should_emit,
                        )
                        .await;

                        // If we just sent the last bytes of the file, mark it as finished
                        if curr_state.bytes_transferred + bytes_read as i64 == curr_state.total_size
                        {
                            debug!(
                                "File {current} finished, curr offset: {} over total: {}",
                                curr_state.bytes_transferred + bytes_read as i64,
                                curr_state.total_size
                            );

                            let wrapper = location_nearby_connections::OfflineFrame {
								version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
								v1: Some(location_nearby_connections::V1Frame {
									r#type: Some(
										location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
									),
									payload_transfer: Some(PayloadTransferFrame {
										packet_type: Some(PacketType::Data.into()),
										payload_chunk: Some(PayloadChunk {
											offset: Some(curr_state.total_size),
											flags: Some(1), // lastChunk
											body: Some(vec![]),
											index: Some(((curr_state.total_size
												+ payload_buf_len as i64
												- 1) / payload_buf_len as i64)
												as i32),
											..Default::default()
										}),
										payload_header: Some(payload_header),
										..Default::default()
									}),
									..Default::default()
								}),
							};

                            self.encrypt_and_send(&wrapper).await?;
                            break;
                        }
                    }
                }
            }
            sharing_nearby::connection_response_frame::Status::Reject
            | sharing_nearby::connection_response_frame::Status::NotEnoughSpace
            | sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType
            | sharing_nearby::connection_response_frame::Status::TimedOut => {
                // An explicit answer from the peer (declined, out of space, or
                // its accept prompt timed out — Windows expires the prompt
                // after ~60s) — surface it as Rejected, not "unexpected
                // disconnection".
                warn!(
                    "Cannot process: consent denied: {:?}",
                    v1_frame.connection_response.as_ref().unwrap().status()
                );
                Err(self.end_session(TransferState::Rejected).await)
            }
            sharing_nearby::connection_response_frame::Status::Unknown => {
                error!("Unknown consent type: aborting");
                Err(self.end_session(TransferState::Disconnected).await)
            }
        }
    }

    /// End the session in `state` and tell the peer. The peer may be gone
    /// already or no longer read, which must not change how the session ends.
    /// Nor does a Cancel that interrupts the end: the first state stays.
    async fn end_session(&mut self, state: TransferState) -> anyhow::Error {
        if !self.state.state.is_final() {
            self.update_state(|e| e.state = state, true).await;
        }
        let _ = tokio::time::timeout(GOODBYE_LIMIT, self.disconnection()).await;
        anyhow!(crate::errors::AppError::NotAnError)
    }

    async fn disconnection(&mut self) -> Result<(), anyhow::Error> {
        // The peer expects a handshake message until the keys exist.
        if self.state.encrypt_key.is_none() {
            return Ok(());
        }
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

    /// After the last payload chunk, give the receiver time to finish writing
    /// the file and close the connection on its own, then hang up. Returns
    /// whether it has everything.
    async fn close_finished_send(&mut self, peer_is_windows: bool) -> bool {
        // Let the RECEIVER hang up first. Windows finalizes the share
        // after the payload completes, and a DISCONNECTION frame from
        // us in that window makes it abort with "Can't complete
        // transfer" (observed: it slams the socket shut the same
        // second ours lands). Android receivers close / send their own
        // disconnection within ~1s of the last chunk, so waiting first
        // costs nothing there. Only if the peer holds the socket open
        // past the grace period do we announce our own disconnection
        // (the previous behavior) so nobody waits on us forever.
        // "Written" isn't "received": over Wi-Fi megabytes can
        // still sit in our socket's send queue. Start the grace
        // only once the phone's TCP stack has everything.
        let mut sent = self.wait_until_sent().await;
        if self.wait_for_peer_close(CLOSE_GRACE, &mut sent).await {
            return true;
        }
        // Windows never sends a DISCONNECTION frame as a
        // sender and treats receiving one as a broken
        // transfer ("Can't complete") even with the file
        // already saved — mirror its etiquette: linger,
        // then hang up silently. Hanging up takes the link down as well, so
        // the file must have arrived by then.
        if peer_is_windows {
            debug!("windows peer: closing quietly, no disconnection frame");
            // Other systems have neither a view of the queue nor direct links.
            return sent || cfg!(not(target_os = "linux"));
        }
        // Android peers keep the announced disconnection (proven behavior).
        // They confirm by hanging up within a second or two of the last byte.
        // One that never did, did not complete the share — don't claim success.
        debug!("peer still connected after grace; sending disconnection");
        let goodbye = tokio::time::timeout(GOODBYE_LIMIT, self.disconnection()).await;
        if matches!(goodbye, Ok(Ok(()))) {
            self.wait_for_peer_close(GOODBYE_LIMIT, &mut sent).await;
        }
        false
    }

    /// Wait (bounded) until the transport's send queue is empty, i.e. the peer's
    /// TCP stack has acknowledged every byte. Returns `false` if the queue stops
    /// shrinking for 10 s, and at once where the transport can't tell (BLE).
    async fn wait_until_sent(&mut self) -> bool {
        let mut last = usize::MAX;
        let mut last_progress = tokio::time::Instant::now();
        while let Some(now) = self.socket.unsent_bytes() {
            if now == 0 {
                debug!("send queue drained");
                return true;
            }
            if now < last {
                last = now;
                last_progress = tokio::time::Instant::now();
            } else if last_progress.elapsed() > Duration::from_secs(10) {
                warn!("send queue stuck at {last} unsent bytes; continuing");
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    /// Whether the peer's TCP stack is known to have all we wrote.
    fn all_sent(&self) -> bool {
        self.socket.unsent_bytes() == Some(0)
    }

    /// Drain incoming frames until the peer closes the connection or `grace`
    /// elapses, ACKING ITS KEEPALIVES along the way — a receiver that pings
    /// every 5s (Windows) tears the session down if the pings go unanswered
    /// while it finalizes. Returns `true` if the peer closed (EOF or an
    /// explicit DISCONNECTION frame). `sent` is set once the send queue is seen
    /// empty; our own answers go through that queue too, so it stays set.
    async fn wait_for_peer_close(&mut self, grace: Duration, sent: &mut bool) -> bool {
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            *sent = *sent || self.all_sent();
            let frame = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    *sent = *sent || self.all_sent();
                    return false; // grace elapsed, peer still connected
                }
                _ = tokio::time::sleep(Duration::from_millis(100)), if !*sent => continue,
                frame = self.read_encrypted_offline_frame() => frame,
            };
            match frame {
                Err(e) => {
                    // A clean close (EOF/reset) is how a receiver that finished
                    // hangs up. Anything else (garbage, a bad MAC, a plaintext
                    // teardown) is not a confirmation.
                    let closed = e.chain().any(|c| {
                        c.downcast_ref::<std::io::Error>().is_some_and(|io| {
                            matches!(
                                io.kind(),
                                std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::BrokenPipe
                            )
                        })
                    });
                    if !closed {
                        warn!("close-wait: peer sent something other than a hang-up: {e}");
                    }
                    return closed;
                }
                Ok(frame) => {
                    if let Some(v1) = frame.v1.as_ref() {
                        match v1.r#type() {
                            location_nearby_connections::v1_frame::FrameType::KeepAlive => {
                                *sent = *sent || self.all_sent();
                                // A peer that no longer reads can block this.
                                let answer = self.answer_keepalive(v1);
                                if tokio::time::timeout_at(deadline, answer).await.is_err() {
                                    return false;
                                }
                            }
                            location_nearby_connections::v1_frame::FrameType::Disconnection => {
                                debug!("peer sent DISCONNECTION during close-wait");
                                return true;
                            }
                            _ => {} // drained and ignored
                        }
                    }
                }
            }
        }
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
                e.decrypt_key = Some(server_key);
                e.recv_hmac_key = Some(server_hmac_key);
                e.encrypt_key = Some(client_key);
                e.send_hmac_key = Some(client_hmac_key);
                e.pin_code = Some(to_four_digit_string(&auth_string));
                e.encryption_done = true;

                if let Some(ref mut tm) = e.transfer_metadata {
                    tm.pin_code = Some(to_four_digit_string(&auth_string));
                }
            },
            true,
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
                index: Some(0),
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
                index: Some(1),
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

        let hb_bytes = hb.encode_to_vec();
        let mut hmac = HmacSha256::new_from_slice(self.state.send_hmac_key.as_ref().unwrap())?;
        hmac.update(&hb_bytes);
        let result = hmac.finalize();

        let smsg = SecureMessage {
            header_and_body: hb_bytes,
            signature: result.into_bytes().to_vec(),
        };

        let sent = self.send_frame(smsg.encode_to_vec()).await;
        if sent.is_err() {
            // The peer counts what it gets, and goes on counting on the next
            // channel.
            self.state.server_seq -= 1;
        }
        sent
    }

    /// Answer a ping, but not the answer to one of ours: two sides doing that
    /// would never stop.
    async fn answer_keepalive(
        &mut self,
        ping: &location_nearby_connections::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if ping.keep_alive.as_ref().is_some_and(|k| k.ack()) {
            return Ok(());
        }
        trace!("Sending keepalive");
        self.send_keepalive(true).await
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

        // The peer would read whatever follows a frame that was cut off, by a
        // time limit or a cancelled upgrade, as the rest of it.
        if std::mem::replace(&mut self.writing, true) {
            return Err(anyhow!("an earlier frame was cut off").context(SessionLost));
        }
        let write = async {
            self.socket.write_all(&prefixed_length).await?;
            self.socket.flush().await
        };
        match tokio::time::timeout(WRITE_LIMIT, write).await {
            Ok(r) => r.map_err(|e| anyhow::Error::from(e).context(SessionLost))?,
            Err(_) => return Err(anyhow!("the peer stopped reading").context(SessionLost)),
        }
        self.writing = false;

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

        let _ = self.sender.send(ChannelMessage {
            id: self.state.id.clone(),
            msg: channel::Message::Client(MessageClient {
                kind: TransferKind::Outbound,
                state: Some(self.state.state.clone()),
                metadata: self.state.transfer_metadata.clone(),
                over_bluetooth: self.over_bluetooth,
            }),
        });
        // Add a small sleep timer to allow the Tokio runtime to have
        // some spare time to process channel's message. Otherwise it
        // get spammed by new requests. Currently set to 10 micro secs.
        tokio::time::sleep(SANITY_DURATION).await;
    }
}

/// Whether a sharing frame is the other user's Cancel.
fn is_cancel(frame: &sharing_nearby::Frame) -> bool {
    frame
        .v1
        .as_ref()
        .is_some_and(|v| v.r#type() == sharing_nearby::v1_frame::FrameType::Cancel)
}

/// Choose the TCP connect timeout for a `WIFI_LAN` bandwidth-upgrade offer:
/// - Already-TCP links (Windows receivers): keep the generous 8 s window.
/// - Bluetooth links on a matching local subnet: 3 s (covers ARP + phone Wi-Fi
///   wakeup while failing fast if two routers reuse the same private subnet).
/// - Bluetooth links on an off-subnet IP: 1.5 s (still allows routed VLANs
///   while avoiding a long stall when the phone is on a different Wi-Fi).
fn lan_connect_timeout(is_low_bandwidth: bool, same_subnet: bool) -> Duration {
    if !is_low_bandwidth {
        Duration::from_secs(8)
    } else if same_subnet {
        BWU_LAN_SAME_SUBNET_TIMEOUT
    } else {
        BWU_LAN_OFF_SUBNET_TIMEOUT
    }
}

/// Extract usable AP credentials `(ssid, password, gateway, port, frequency)`
/// from a `WIFI_DIRECT` or `WIFI_HOTSPOT` `UpgradePathInfo`. Rejects empty
/// fields (e.g. Windows-targeted `WIFI_DIRECT` offers that omit SSID/password)
/// so the caller can report `UPGRADE_FAILURE` and let the phone step to the
/// next medium.
fn extract_ap_credentials(
    upi: &location_nearby_connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo,
) -> Option<(String, String, String, u16, i32)> {
    let raw = upi
        .wifi_direct_credentials
        .as_ref()
        .map(|c| (c.ssid(), c.password(), c.gateway(), c.port(), c.frequency()))
        .or_else(|| {
            upi.wifi_hotspot_credentials
                .as_ref()
                .map(|c| (c.ssid(), c.password(), c.gateway(), c.port(), c.frequency()))
        })?;
    let (ssid, password, gateway, port, freq) = raw;
    if ssid.is_empty()
        || password.is_empty()
        || gateway.is_empty()
        || port <= 0
        || port > u16::MAX as i32
    {
        return None;
    }
    Some((
        ssid.to_owned(),
        password.to_owned(),
        gateway.to_owned(),
        port as u16,
        freq,
    ))
}

#[cfg(all(test, feature = "experimental", target_os = "linux"))]
mod direct_link_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo;
    use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::{
        WifiDirectCredentials, WifiHotspotCredentials,
    };

    #[test]
    fn lan_timeout_tiers() {
        assert_eq!(lan_connect_timeout(false, false), Duration::from_secs(8));
        assert_eq!(lan_connect_timeout(false, true), Duration::from_secs(8));
        assert_eq!(lan_connect_timeout(true, true), BWU_LAN_SAME_SUBNET_TIMEOUT);
        assert_eq!(lan_connect_timeout(true, false), BWU_LAN_OFF_SUBNET_TIMEOUT);
    }

    #[test]
    fn rejects_empty_wifi_direct_credentials_and_accepts_hotspot() {
        let empty_direct = UpgradePathInfo {
            wifi_direct_credentials: Some(WifiDirectCredentials {
                ssid: Some(String::new()),
                password: Some(String::new()),
                gateway: Some("192.168.49.1".into()),
                port: Some(39409),
                frequency: Some(5745),
            }),
            ..Default::default()
        };
        assert!(extract_ap_credentials(&empty_direct).is_none());

        let valid_hotspot = UpgradePathInfo {
            wifi_hotspot_credentials: Some(WifiHotspotCredentials {
                ssid: Some("DIRECT-6F-6530F5".into()),
                password: Some("secret123".into()),
                gateway: Some("192.168.49.1".into()),
                port: Some(39409),
                frequency: Some(5745),
            }),
            ..Default::default()
        };
        assert_eq!(
            extract_ap_credentials(&valid_hotspot),
            Some((
                "DIRECT-6F-6530F5".into(),
                "secret123".into(),
                "192.168.49.1".into(),
                39409,
                5745,
            ))
        );
    }
}
