use std::collections::HashMap;

use info::{InternalFileInfo, TransferMetadata};
use p256::{PublicKey, SecretKey};

use crate::securegcm::ukey2_client_init::CipherCommitment;
use crate::sharing_nearby::wifi_credentials_metadata::SecurityType;
use crate::utils::RemoteDeviceInfo;

#[cfg(feature = "experimental")]
mod ble;
#[cfg(feature = "experimental")]
pub use ble::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod blea;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use blea::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod gatt;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use gatt::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod l2cap;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use l2cap::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod migratable;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use migratable::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod ble_client;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use ble_client::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod hotspot;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use hotspot::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod radio;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use radio::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod reach;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use reach::*;
mod inbound;
pub use inbound::*;
pub mod info;
mod mdns_discovery;
pub use mdns_discovery::*;
mod mdns;
pub use mdns::*;
mod outbound;
pub use outbound::*;
mod session;
pub(crate) use session::*;
#[cfg(all(test, feature = "experimental", target_os = "linux"))]
pub(crate) mod testing;
#[cfg(all(test, feature = "experimental", target_os = "linux"))]
pub(crate) use radio::testing::FakeNm;

/// An id for a transfer arriving over BLE, which has no address to name it.
/// Unique, so that answering an old request can't accept a newer one.
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub(crate) fn ble_session_id(kind: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{kind}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// What the Bluetooth servers need to turn a connection into a receive.
#[cfg(all(feature = "experimental", target_os = "linux"))]
#[derive(Debug, Clone)]
pub struct BleReceives {
    pub sender: tokio::sync::broadcast::Sender<crate::channel::ChannelMessage>,
    pub tcp_port: u16,
    /// The service's: it waits for the receives, which may have to take a
    /// direct link down, and tells them to stop.
    pub tracker: tokio_util::task::TaskTracker,
    pub ctk: tokio_util::sync::CancellationToken,
    /// Hears about each connection.
    pub reach: std::sync::Arc<BleReach>,
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
impl BleReceives {
    /// Run the transport-generic inbound handshake over `socket`.
    pub(crate) fn start(
        &self,
        socket: MigratableStream,
        id: String,
        local_eid: Option<[u8; 4]>,
    ) -> tokio::task::JoinHandle<()> {
        let mut ir = InboundRequest::new(socket, id, self.sender.clone());
        ir.set_bwu_tcp_port(self.tcp_port);
        if let Some(eid) = local_eid {
            ir.set_local_endpoint_id(eid);
        }
        self.tracker.spawn(ir.run(self.ctk.clone()))
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum TransferState {
    #[default]
    Initial,
    ReceivedConnectionRequest,
    SentUkeyServerInit,
    SentUkeyClientInit,
    SentUkeyClientFinish,
    SentPairedKeyEncryption,
    ReceivedUkeyClientFinish,
    SentConnectionResponse,
    SentPairedKeyResult,
    SentIntroduction,
    ReceivedPairedKeyResult,
    WaitingForUserConsent,
    ReceivingFiles,
    SendingFiles,
    Disconnected,
    Rejected,
    Cancelled,
    Finished,
}

impl TransferState {
    /// Whether the transfer is over. A session reports one such state only.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            Self::Disconnected | Self::Rejected | Self::Cancelled | Self::Finished
        )
    }
}

#[derive(Debug, Default)]
pub struct InnerState {
    pub id: String,
    pub server_seq: i32,
    pub client_seq: i32,
    pub encryption_done: bool,

    // Subject to be used-facing for progress, ...
    pub state: TransferState,
    pub remote_device_info: Option<RemoteDeviceInfo>,
    pub pin_code: Option<String>,
    pub transfer_metadata: Option<TransferMetadata>,
    pub transferred_files: HashMap<i64, InternalFileInfo>,

    // Everything needed for encryption/decryption/verif
    pub cipher_commitment: Option<CipherCommitment>,
    pub private_key: Option<SecretKey>,
    pub public_key: Option<PublicKey>,
    pub server_init_data: Option<Vec<u8>>,
    pub client_init_msg_data: Option<Vec<u8>>,
    pub ukey_client_finish_msg_data: Option<Vec<u8>>,
    pub decrypt_key: Option<Vec<u8>>,
    pub recv_hmac_key: Option<Vec<u8>>,
    pub encrypt_key: Option<Vec<u8>>,
    pub send_hmac_key: Option<Vec<u8>>,

    // Used to handle/track ingress transfer
    pub text_payload: Option<TextPayloadInfo>,
    /// Data chunks received per payload id — answers the sender's
    /// AUTO_RESUME (payload resume) question after a mid-transfer channel switch.
    pub payload_chunk_counts: HashMap<i64, i32>,
    // pub text_payload_id: i64,
    // pub text_is_url: bool,
    // pub wifi_ssid: Option<String>,
    pub payload_buffers: HashMap<i64, Vec<u8>>,
}

#[derive(Debug, Clone)]
pub enum TextPayloadInfo {
    Url(i64),
    Text(i64),
    Wifi((i64, String, SecurityType)), // id, ssid, security type
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum TextPayloadType {
    Url,
    Text,
    Wifi,
}

impl TextPayloadInfo {
    fn get_i64_value(&self) -> i64 {
        match self {
            TextPayloadInfo::Url(value)
            | TextPayloadInfo::Text(value)
            | TextPayloadInfo::Wifi((value, _, _)) => value.to_owned(),
        }
    }
}
