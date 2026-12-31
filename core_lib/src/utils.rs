use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::anyhow;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use get_if_addrs::{IfAddr, get_if_addrs};
use hkdf::Hkdf;
use num_bigint::{BigUint, ToBigInt};
use p256::elliptic_curve::Generate;
use p256::{PublicKey, SecretKey};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::CUSTOM_DOWNLOAD;

pub(crate) const SANE_FRAME_LENGTH: i32 = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(dead_code)]
pub enum DeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

#[allow(dead_code)]
impl DeviceType {
    pub fn from_raw_value(value: u8) -> Self {
        match value {
            0 => DeviceType::Unknown,
            1 => DeviceType::Phone,
            2 => DeviceType::Tablet,
            3 => DeviceType::Laptop,
            _ => DeviceType::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDeviceInfo {
    pub name: String,
    pub device_type: DeviceType,
}

impl RemoteDeviceInfo {
    pub fn serialize(&self) -> Vec<u8> {
        // 1 byte: Version(3 bits)|Visibility(1 bit)|Device Type(3 bits)|Reserved(1 bit)
        let mut endpoint_info: Vec<u8> = vec![((self.device_type.clone() as u8) << 1) & 0b111];

        // 16 bytes: unknown random bytes
        endpoint_info.extend((0..16).map(|_| rand::rng().random_range(0..=255)));

        // Device name in UTF-8 prefixed with 1-byte length
        let mut name_chars = self.name.as_bytes().to_vec();
        if name_chars.len() > 255 {
            name_chars.truncate(255);
        }
        endpoint_info.push(name_chars.len() as u8);
        endpoint_info.extend(name_chars);

        endpoint_info
    }
}

pub fn gen_mdns_name(endpoint_id: [u8; 4]) -> String {
    let mut name_b = Vec::new();

    let pcp: [u8; 1] = [0x23];
    name_b.extend_from_slice(&pcp);

    name_b.extend_from_slice(&endpoint_id);

    let service_id: [u8; 3] = [0xFC, 0x9F, 0x5E];
    name_b.extend_from_slice(&service_id);

    let unknown_bytes: [u8; 2] = [0x00, 0x00];
    name_b.extend_from_slice(&unknown_bytes);

    URL_SAFE_NO_PAD.encode(&name_b)
}

/// The endpoint id in an mDNS name, as [`gen_mdns_name`] makes them. A device
/// has the same one in its Bluetooth advertisement.
pub fn parse_mdns_name(fullname: &str) -> Option<[u8; 4]> {
    let name = URL_SAFE_NO_PAD.decode(fullname.split('.').next()?).ok()?;
    // The top three bits are the version, and what follows is optional.
    if name.first()? >> 5 != 1 || name.get(5..8)? != [0xFC, 0x9F, 0x5E] {
        return None;
    }
    name[1..5].try_into().ok()
}

/// The 16 identity bytes (2-byte salt + 14-byte metadata-key hash) this run
/// presents in every advertisement. Random per run, but the *same* over mDNS
/// and BLE: the phone can't tell that two advertisements with different
/// identity bytes are the same device, and lists it twice.
pub static ENDPOINT_IDENTITY: once_cell::sync::Lazy<[u8; 16]> =
    once_cell::sync::Lazy::new(|| rand::rng().random());

pub fn gen_mdns_endpoint_info(device_type: u8, device_name: &str) -> String {
    let mut record = Vec::new();

    // 1 byte: Version(3 bits)|Visibility(1 bit)|Device Type(3 bits)|Reserved(1 bits)
    // Device types: unknown=0, phone=1, tablet=2, laptop=3
    record.push(device_type << 1);

    record.extend_from_slice(ENDPOINT_IDENTITY.as_slice());

    let device_name = device_name.as_bytes();
    let length = device_name.len() as u8;
    record.push(length);
    record.extend_from_slice(device_name);

    URL_SAFE_NO_PAD.encode(&record)
}

pub fn parse_mdns_endpoint_info(encoded_str: &str) -> Result<(DeviceType, String), anyhow::Error> {
    let decoded_bytes = URL_SAFE_NO_PAD.decode(encoded_str)?;
    if decoded_bytes.len() < 19 {
        return Err(anyhow!("Invalid data length"));
    }

    let device_type = (decoded_bytes[0] >> 1) & 0x7;
    let name_length = decoded_bytes[17] as usize;
    if 18 + name_length > decoded_bytes.len() {
        return Err(anyhow!("Invalid name length"));
    }

    let device_name_bytes = &decoded_bytes[18..18 + name_length];
    let device_name = String::from_utf8(device_name_bytes.to_vec())?;

    Ok((DeviceType::from_raw_value(device_type), device_name))
}

/// Read one `[u32 BE len][frame]` off `socket`, accumulating in `rx_buf`.
///
/// Cancel-safe: a partly received frame stays in `rx_buf`, so dropping this
/// future (a `select!` branch losing, a timeout firing) and calling it again
/// later resumes the same frame. The bandwidth-upgrade waits rely on that --
/// they time out and then carry on over the same channel.
pub(crate) async fn read_frame_resumable<S: AsyncRead + Unpin>(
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

pub fn gen_ecdsa_keypair() -> (SecretKey, PublicKey) {
    // OS RNG (getrandom); panics only if the OS has no entropy source.
    let secret_key = SecretKey::generate();
    let public_key = secret_key.public_key();

    (secret_key, public_key)
}

/// Left-pads / strips one UKEY2 P-256 coordinate to exactly 32 bytes. Peers
/// send them as minimal two's-complement big-endian integers: 33 bytes when
/// the top bit is set (sign byte), and 31 or fewer when the value has leading
/// zero bytes.
fn p256_coordinate(c: &[u8]) -> Result<[u8; 32], anyhow::Error> {
    let significant = match c.iter().position(|&b| b != 0) {
        Some(i) => &c[i..],
        None => &[][..],
    };
    if significant.len() > 32 {
        return Err(anyhow!("P-256 coordinate too long ({} bytes)", c.len()));
    }
    let mut out = [0u8; 32];
    out[32 - significant.len()..].copy_from_slice(significant);
    Ok(out)
}

/// The peer's UKEY2 public key from its x/y coordinates. Rejects points that
/// aren't on the curve (an error, not a panic: this is remote input).
pub fn p256_public_key(x: &[u8], y: &[u8]) -> Result<PublicKey, anyhow::Error> {
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&p256_coordinate(x)?);
    sec1.extend_from_slice(&p256_coordinate(y)?);
    PublicKey::from_sec1_bytes(&sec1).map_err(|_| anyhow!("Peer sent an invalid P-256 public key"))
}

pub fn encode_point(unsigned: Bytes) -> Result<Vec<u8>, anyhow::Error> {
    let big_int = BigUint::from_bytes_be(&unsigned)
        .to_bigint()
        .ok_or_else(|| anyhow!("Failed to convert to bigint"))?;

    Ok(big_int.to_signed_bytes_be())
}

pub fn hkdf_extract_expand(
    salt: &[u8],
    input: &[u8],
    info: &[u8],
    output_len: usize,
) -> Result<Vec<u8>, anyhow::Error> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input);
    let mut okm = vec![0u8; output_len];
    hkdf.expand(info, &mut okm)
        .map_err(|e| anyhow!("HKDF expand failed: {}", e))?;
    Ok(okm)
}

pub fn to_four_digit_string(bytes: &Vec<u8>) -> String {
    let k_hash_modulo = 9973;
    let k_hash_base_multiplier = 31;

    let mut hash = 0;
    let mut multiplier = 1;
    for &byte in bytes {
        let byte = byte as i8 as i32;
        hash = (hash + byte * multiplier) % k_hash_modulo;
        multiplier = (multiplier * k_hash_base_multiplier) % k_hash_modulo;
    }

    format!("{:04}", hash.abs())
}

pub fn gen_random(size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    rand::rng().fill_bytes(&mut data);

    data
}

pub fn get_download_dir() -> PathBuf {
    let cdown = CUSTOM_DOWNLOAD.read();
    match cdown {
        Ok(mg) => {
            if mg.is_some() {
                return mg.as_ref().unwrap().to_path_buf();
            }
        }
        Err(_) => {
            // TODO
        }
    }

    if let Some(user_dirs) = directories::UserDirs::new() {
        if let Some(dd) = user_dirs.download_dir() {
            return dd.to_path_buf();
        }

        return user_dirs.home_dir().to_path_buf();
    }

    Path::new("/").to_path_buf()
}

/// First non-loopback IPv4 address of this host (used to advertise our Wi-Fi-LAN
/// endpoint in a bandwidth-upgrade). Prefers private LAN ranges when several exist.
pub fn local_ipv4() -> Option<[u8; 4]> {
    pick_ipv4(None)
}

/// Like `local_ipv4`, but only among the addresses the receiver listens on
/// (see `listen`): the one to hand a peer that should connect *to us*.
pub fn listen_ipv4() -> Option<[u8; 4]> {
    pick_ipv4(crate::listen::listen_addrs().as_deref())
}

fn pick_ipv4(scope: Option<&[Ipv4Addr]>) -> Option<[u8; 4]> {
    let addrs = get_if_addrs().ok()?;
    let mut fallback: Option<[u8; 4]> = None;
    for ia in addrs {
        if let std::net::IpAddr::V4(v4) = ia.ip() {
            if v4.is_loopback() || v4.is_link_local() {
                continue;
            }
            if scope.is_some_and(|s| !s.contains(&v4)) {
                continue;
            }
            if v4.is_private() {
                return Some(v4.octets());
            }
            fallback.get_or_insert(v4.octets());
        }
    }
    fallback
}

/// Whether `remote` falls inside the subnet of any of our non-loopback IPv4
/// interfaces that the receiver listens on — i.e. whether a peer at that
/// address can reach us over the local network (used to pick the
/// bandwidth-upgrade path).
pub fn same_subnet(remote: [u8; 4]) -> bool {
    same_subnet_in(remote, crate::listen::listen_addrs().as_deref())
}

/// Like [`same_subnet`], but checks all non-loopback, non-link-local IPv4
/// interfaces regardless of the receiver's `--bind` filter (for outbound TCP
/// connections, which aren't bound to the listener's address set).
pub fn same_subnet_any(remote: [u8; 4]) -> bool {
    same_subnet_in(remote, None)
}

fn same_subnet_in(remote: [u8; 4], scope: Option<&[Ipv4Addr]>) -> bool {
    let Ok(addrs) = get_if_addrs() else {
        return false;
    };
    let r = u32::from(Ipv4Addr::from(remote));
    for ia in addrs {
        if let IfAddr::V4(v4) = &ia.addr {
            if v4.ip.is_loopback() || v4.ip.is_link_local() {
                continue;
            }
            if scope.is_some_and(|s| !s.contains(&v4.ip)) {
                continue;
            }
            let ip = u32::from(v4.ip);
            let mask = u32::from(v4.netmask);
            if mask != 0 && (ip & mask) == (r & mask) {
                return true;
            }
        }
    }
    false
}

pub fn is_not_self_ip(ip_address: &Ipv4Addr) -> bool {
    if let Ok(if_addrs) = get_if_addrs() {
        for if_addr in if_addrs {
            if if_addr.ip() == *ip_address {
                return false;
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gen_and_parse_mdns_info() {
        let device_name = "a_device_name";
        let device_type = DeviceType::Laptop;

        dbg!(&device_type);
        dbg!(device_type.clone() as u8);

        let info = gen_mdns_endpoint_info(device_type.clone() as u8, device_name);
        let parse_info = parse_mdns_endpoint_info(&info).unwrap();

        assert_eq!(parse_info.1, device_name);
        assert_eq!(parse_info.0, device_type);
    }

    #[test]
    fn finds_the_endpoint_id_in_an_mdns_name() {
        let name = gen_mdns_name(*b"HFMo");
        assert_eq!(parse_mdns_name(&name), Some(*b"HFMo"));
        let fullname = format!("{name}._FC9F5ED42C8A._tcp.local.");
        assert_eq!(parse_mdns_name(&fullname), Some(*b"HFMo"));

        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        for malformed in [
            String::new(),
            // As a second device of that name would be called.
            format!("{name} (2)._FC9F5ED42C8A._tcp.local."),
            encode(b"\x23HFMo\xFC\x9F"),
            encode(b"\x23HFMo\xFC\x9F\x5F\0\0"),
            encode(b"\x43HFMo\xFC\x9F\x5E\0\0"),
        ] {
            assert_eq!(parse_mdns_name(&malformed), None, "{malformed:?}");
        }
    }

    // --- UKEY2 crypto: guards for the RustCrypto upgrades -------------------

    #[test]
    fn hkdf_sha256_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_extract_expand(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case2() {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let tag = hex::decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
            .unwrap();
        assert!(mac.clone().verify_slice(&tag).is_ok());
        let mut bad = tag.clone();
        bad[31] ^= 1;
        assert!(mac.verify_slice(&bad).is_err());
    }

    /// Our key, encoded exactly as it goes on the wire (`encode_point` of the
    /// SEC1 x/y), must parse back via `p256_public_key` and agree on the ECDH
    /// secret — including coordinates with leading zero bytes, which arrive
    /// shorter than 32 bytes.
    #[test]
    fn p256_wire_roundtrip_and_ecdh() {
        use p256::ecdh::diffie_hellman;
        use p256::elliptic_curve::sec1::ToSec1Point;

        let (mut short_x, mut short_y, mut n) = (false, false, 0);
        while n < 64 || !(short_x && short_y) {
            assert!(n < 200_000, "no leading-zero coordinates generated");
            n += 1;
            let (sk_a, pk_a) = gen_ecdsa_keypair();
            let (sk_b, pk_b) = gen_ecdsa_keypair();
            let point = pk_a.to_sec1_point(false);
            let (x, y) = (point.x().unwrap(), point.y().unwrap());
            if x[0] == 0 {
                short_x = true;
            } else if y[0] == 0 {
                short_y = true;
            } else if n > 64 {
                continue;
            }
            let wire_x = encode_point(Bytes::from(x.to_vec())).unwrap();
            let wire_y = encode_point(Bytes::from(y.to_vec())).unwrap();
            let parsed = p256_public_key(&wire_x, &wire_y).unwrap();
            assert_eq!(parsed, pk_a);

            let ab = diffie_hellman(sk_b.to_nonzero_scalar(), parsed.as_affine());
            let ba = diffie_hellman(sk_a.to_nonzero_scalar(), pk_b.as_affine());
            assert_eq!(ab.raw_secret_bytes(), ba.raw_secret_bytes());
        }
    }

    #[test]
    fn p256_rejects_bad_points() {
        // Not on the curve.
        assert!(p256_public_key(&[1u8; 32], &[2u8; 32]).is_err());
        // Coordinate too long even after stripping sign/leading zeros.
        assert!(p256_public_key(&[0xffu8; 33], &[1u8; 32]).is_err());
        // Empty input must not panic.
        assert!(p256_public_key(&[], &[]).is_err());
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
