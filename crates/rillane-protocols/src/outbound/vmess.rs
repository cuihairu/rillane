//! VMess outbound connector (VMess AEAD auth header + AES-128-GCM /
//! ChaCha20-Poly1305 data plane; tcp (optionally over TLS) / ws (optionally over
//! TLS) / gRPC (always over TLS) transports)
//!
//! Field-by-field port of the Xray-core reference implementation
//! (proxy/vmess/aead/{kdf,authid,encrypt}.go, proxy/vmess/encoding/client.go,
//! common/crypto/auth.go; byte-for-byte comparison of the main and v1.8.24
//! versions matched):
//!
//! - **cmdKey** = MD5(uuid bytes || `c48619fe-8f02-49e0-b9e9-edf763e17e21`)
//!   (the classic constant shared by v2ray/xray `NewID`, derived client-side)
//! - **KDF** (`vmess_kdf`): xray kdf.go builds an object chain via the
//!   `hash2{prev}` alias view + Go 1.27 crypto/hmac Sum semantics (outer Reset
//!   chaining before each Sum, New only writes ipad); the expanded closed form
//!   is in the function comment - unit tests pin it with **truth vectors generated
//!   by xray kdf.go itself** (V0-V11, run locally on Go 1.27.1)
//! - **Auth header**: authID = AES-128-ECB(KDF16(cmdKey, "AES Auth ID Encryption"),
//!   unix seconds || random 4B || CRC32-IEEE(first 12B)); the server decrypts and
//!   checks CRC + time window (±120s) + replay protection; the request header
//!   (plaintext form in `build_request_header_bytes`) is wrapped in two stages of
//!   AES-128-GCM: KDF path order is **[salt string, authID, connNonce] (three
//!   paths)**, AAD for both Seal calls is authID (encrypt.go original; the payload
//!   block's AAD is not the length block), wire form authID(16) ||
//!   sealedLen(18) || connNonce(8) || sealedHeader
//! - **Response header**: respKey/respIV = first 16B of SHA256(reqKey/reqIV);
//!   the 18B length block and payload block are both AES-128-GCM (empty AAD,
//!   single KDF path), and the first byte must echo the client's shuffle byte
//! - **Data plane**: chunk stream (option 0x0D = chunk-stream|chunk-masking|
//!   global-padding, always all three bits set by the xray client under AEAD
//!   security); each chunk = [masked 2B length][AEAD(plaintext)][random plaintext
//!   padding] (padding is random and its content is unchecked by the server, to
//!   prevent SHAKE internal-state leakage); chunk nonce = [2B BE counter ||
//!   IV[2..12]] incrementing (GenerateChunkNonce original); the length mask and
//!   padding length come from SHAKE128(direction IV), **padding is drawn before
//!   the mask for each chunk** (same order in AuthenticationWriter.seal and
//!   AuthenticationReader.readSize); an empty payload chunk is the half-close
//!   terminator (size == 16+padding)
//!
//! Scope: AEAD headers only (legacy auth with `alter_id > 0` is rejected at build
//! time); security is only auto/aes-128-gcm/chacha20-poly1305 (same as xray at
//! this version, legacy/none removed); TCP forwarding only (UDP is rejected by
//! the runtime build-time scan).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use md5::Md5;
use rand::{rngs::OsRng, RngCore};
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    BoxedIo, EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use rillane_config::GrpcReuseConfig;

use super::grpc::{grpc_tunnel, GunClient};
use super::h2::h2_tunnel;
use super::httpupgrade::httpupgrade_client_handshake;
use super::ws::{ws_client_handshake, WsReader, WsWriter};
use crate::fingerprint::TlsFingerprint;
use crate::pool::{TransportKey, TransportPool};
use crate::tls::{create_tls_connector_with_profile, TlsConnectorFactory};

// ---------------------------------------------------------------------------
// Constants (Xray proxy/vmess/aead/consts.go + common/protocol/id.go)
// ---------------------------------------------------------------------------

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
/// cmdKey salt for `NewID` (classic constant shared by v2ray/xray)
const UUID_CMDKEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const S_AUTH_ID_KEY: &[u8] = b"AES Auth ID Encryption";
const S_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const S_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const S_HDR_PAY_KEY: &[u8] = b"VMess Header AEAD Key";
const S_HDR_PAY_IV: &[u8] = b"VMess Header AEAD Nonce";
const S_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const S_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const S_RESP_PAY_KEY: &[u8] = b"AEAD Resp Header Key";
const S_RESP_PAY_IV: &[u8] = b"AEAD Resp Header IV";

/// Request option (ChunkStream|ChunkMasking|GlobalPadding = 0x01|0x04|0x08):
/// the xray client always sets all three bits under AEAD security
/// (shouldEnablePadding is always true)
pub(crate) const REQUEST_OPTION: u8 = 0x01 | 0x04 | 0x08;

/// Fixed overhead of an AEAD block/header (GCM tag)
pub(crate) const AEAD_OVERHEAD: usize = 16;

// ---------------------------------------------------------------------------
// KDF (closed-form expansion of xray proxy/vmess/aead/kdf.go)
// ---------------------------------------------------------------------------

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let ipad = pad_block(key, 0x36);
    let opad = pad_block(key, 0x5c);
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// xray `KDF(key, paths...)`: the closed form after expanding the Go object
/// chain (`hash2{prev}` alias + Go 1.27 fips140/hmac semantics where "New only
/// writes ipad and Sum performs an outer.Reset() cascade") -
///
/// ```text
/// H(M) = HMAC-SHA256("VMess AEAD KDF", M)
/// sumk(k, M) = let d  = (k==1 ? H(M) : sumk(k-1, M))
///                  M2 = ipad(v1..k-1) || opad(vk) || d
///              k==1 ? H(M2) : sumk(k-1, M2)
/// KDF(key, v1..vn) = sumk(n, ipad(v1) || ... || ipad(vn) || key)
/// ```
///
/// Counterintuitive detail: only each path's **ipad** appears in the message -
/// opad(vk) is written back through the alias and enters the next layer's
/// message at the outer stage of each Sum (the `opad(vk)` term of `M2`).
/// Correctness is pinned by truth vectors generated by running xray kdf.go
/// itself (V0-V11, full n=1..5 coverage).
fn vmess_kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    let n = paths.len();
    if n == 0 {
        return hmac_sha256(KDF_SALT, key);
    }
    let ipads: Vec<[u8; 64]> = paths.iter().map(|p| pad_block(p, 0x36)).collect();
    let opads: Vec<[u8; 64]> = paths.iter().map(|p| pad_block(p, 0x5c)).collect();

    fn sumk(k: usize, msg: &[u8], ipads: &[[u8; 64]], opads: &[[u8; 64]]) -> [u8; 32] {
        let d = if k == 1 {
            hmac_sha256(KDF_SALT, msg)
        } else {
            sumk(k - 1, msg, ipads, opads)
        };
        let mut m2 = Vec::with_capacity(64 * k + d.len());
        for p in &ipads[..k - 1] {
            m2.extend_from_slice(p);
        }
        m2.extend_from_slice(&opads[k - 1]);
        m2.extend_from_slice(&d);
        if k == 1 {
            hmac_sha256(KDF_SALT, &m2)
        } else {
            sumk(k - 1, &m2, ipads, opads)
        }
    }

    let mut m = Vec::with_capacity(64 * n + key.len());
    for p in &ipads {
        m.extend_from_slice(p);
    }
    m.extend_from_slice(key);
    sumk(n, &m, &ipads, &opads)
}

fn vmess_kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, paths);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn kdf_nonce12(key: &[u8], paths: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, paths);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// HMAC block padding (all call sites pass short salts / 16B derived values; the
/// >64B branch is purely defensive)
fn pad_block(key: &[u8], pad: u8) -> [u8; 64] {
    let mut block = [pad; 64];
    let k: &[u8] = if key.len() > 64 {
        &Sha256::digest(key)
    } else {
        key
    };
    for (i, b) in k.iter().enumerate() {
        block[i] ^= b;
    }
    block
}

// ---------------------------------------------------------------------------
// Auth header (aead/authid.go + aead/encrypt.go)
// ---------------------------------------------------------------------------

/// `NewID`: cmdKey = MD5(uuid bytes || salt)
pub(crate) fn cmd_key_from_uuid(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid_bytes);
    h.update(UUID_CMDKEY_SALT);
    h.finalize().into()
}

/// `CreateAuthID`: AES-128-ECB single-block encryption of (unix seconds || random
/// 4B || CRC32-IEEE(first 12B))
fn build_auth_id(auth_id_key: &[u8; 16], unix_ts: i64, rand4: [u8; 4]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&unix_ts.to_be_bytes());
    block[8..12].copy_from_slice(&rand4);
    let crc = crc32fast::hash(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new(auth_id_key.into());
    let mut b = Block::from(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

/// `SealVMessAEADHeader` (deterministic core with injected randomness; returns
/// (full sealed header, authID)):
/// authID(16) || length-block AEAD(18, AAD=authID) || connNonce(8) || header-block
/// AEAD (AAD=authID, same as the length block - encrypt.go uses authID as AAD in
/// both Seal calls; KDF path order [salt string, authID, connNonce])
fn seal_vmess_aead_header_det(
    cmd_key: &[u8; 16],
    data: &[u8],
    unix_ts: i64,
    rand4: [u8; 4],
    conn_nonce: [u8; 8],
) -> Result<(Vec<u8>, [u8; 16])> {
    if data.len() > u16::MAX as usize {
        return Err(anyhow!("VMess request header too large (>65535)"));
    }
    let auth_id_key = vmess_kdf16(cmd_key, &[S_AUTH_ID_KEY]);
    let auth_id = build_auth_id(&auth_id_key, unix_ts, rand4);

    // Length block: AAD = authID
    let len_key = vmess_kdf16(cmd_key, &[S_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_nonce = kdf_nonce12(cmd_key, &[S_HDR_LEN_IV, &auth_id, &conn_nonce]);
    let len_aead = Aes128Gcm::new_from_slice(&len_key)
        .map_err(|_| anyhow!("VMess length-block key init failed"))?;
    let len_sealed = len_aead
        .encrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: &(data.len() as u16).to_be_bytes(),
                aad: &auth_id,
            },
        )
        .map_err(|_| anyhow!("VMess length-block encryption failed"))?;

    // Header block: AAD = authID (same as the length block; encrypt.go uses
    // authID in both places)
    let pay_key = vmess_kdf16(cmd_key, &[S_HDR_PAY_KEY, &auth_id, &conn_nonce]);
    let pay_nonce = kdf_nonce12(cmd_key, &[S_HDR_PAY_IV, &auth_id, &conn_nonce]);
    let pay_aead = Aes128Gcm::new_from_slice(&pay_key)
        .map_err(|_| anyhow!("VMess header-block key init failed"))?;
    let pay_sealed = pay_aead
        .encrypt(
            Nonce::from_slice(&pay_nonce),
            Payload {
                msg: data,
                aad: &auth_id,
            },
        )
        .map_err(|_| anyhow!("VMess header-block encryption failed"))?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + pay_sealed.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_sealed);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&pay_sealed);
    Ok((out, auth_id))
}

/// `SealVMessAEADHeader`: draws time/randomness on the spot
fn seal_vmess_aead_header(cmd_key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let ts = unix_now()?;
    let mut rand4 = [0u8; 4];
    let mut conn_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut rand4);
    OsRng.fill_bytes(&mut conn_nonce);
    Ok(seal_vmess_aead_header_det(cmd_key, data, ts, rand4, conn_nonce)?.0)
}

// ---------------------------------------------------------------------------
// Server-side mirror (RIL-137, reused by inbound/vmess.rs - KDF/header sealing
// shares a single source with the client)
// ---------------------------------------------------------------------------

/// authID timestamp opening: AES-128-ECB single-block decrypt -> CRC32-IEEE check
/// -> unix seconds (a CRC mismatch means the authID was not derived from this
/// cmdKey - a fast pre-filter before GCM opening can fail)
pub(crate) fn auth_id_timestamp(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Result<i64> {
    let auth_id_key = vmess_kdf16(cmd_key, &[S_AUTH_ID_KEY]);
    let cipher = Aes128::new((&auth_id_key).into());
    let mut b = Block::clone_from_slice(auth_id);
    cipher.decrypt_block(&mut b);
    let block: [u8; 16] = b.into();
    let crc = u32::from_be_bytes(block[12..].try_into().expect("CRC segment"));
    if crc32fast::hash(&block[..12]) != crc {
        return Err(anyhow!(
            "VMess authID CRC check failed (not derived from this credential)"
        ));
    }
    Ok(i64::from_be_bytes(
        block[..8].try_into().expect("timestamp segment"),
    ))
}

/// `OpenVMessAEADHeader` server-side streaming first stage: open the length block
/// (AAD = authID), returning (header-block plaintext length, authID, connNonce) -
/// the caller reads the full header block before opening it
pub(crate) fn open_vmess_header_len_block(
    cmd_key: &[u8; 16],
    sealed_head: &[u8],
) -> Result<(usize, [u8; 16], [u8; 8])> {
    if sealed_head.len() < 16 + 18 + 8 {
        return Err(anyhow!("VMess AEAD sealed header too short"));
    }
    let auth_id: [u8; 16] = sealed_head[..16].try_into().expect("authID segment");
    let conn_nonce: [u8; 8] = sealed_head[16 + 18..16 + 18 + 8]
        .try_into()
        .expect("connNonce segment");
    let len_key = vmess_kdf16(cmd_key, &[S_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_nonce = kdf_nonce12(cmd_key, &[S_HDR_LEN_IV, &auth_id, &conn_nonce]);
    let len_aead = Aes128Gcm::new_from_slice(&len_key)
        .map_err(|_| anyhow!("VMess length-block key init failed"))?;
    let len_plain = len_aead
        .decrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: &sealed_head[16..16 + 18],
                aad: &auth_id,
            },
        )
        .map_err(|_| {
            anyhow!("VMess sealed-header length block failed to decrypt (credential mismatch)")
        })?;
    if len_plain.len() != 2 {
        return Err(anyhow!(
            "VMess sealed-header length block plaintext length is invalid"
        ));
    }
    let pay_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    Ok((pay_len, auth_id, conn_nonce))
}

/// `OpenVMessAEADHeader` server-side streaming second stage: open the header
/// block (AAD = authID, same as the length block) - `pay_sealed` = the full
/// header-block AEAD (ciphertext || tag)
pub(crate) fn open_vmess_header_pay_block(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    conn_nonce: &[u8; 8],
    pay_sealed: &[u8],
) -> Result<Vec<u8>> {
    if pay_sealed.len() < AEAD_OVERHEAD {
        return Err(anyhow!("VMess header-block ciphertext too short"));
    }
    let pay_key = vmess_kdf16(cmd_key, &[S_HDR_PAY_KEY, auth_id, conn_nonce]);
    let pay_nonce = kdf_nonce12(cmd_key, &[S_HDR_PAY_IV, auth_id, conn_nonce]);
    let pay_aead = Aes128Gcm::new_from_slice(&pay_key)
        .map_err(|_| anyhow!("VMess header-block key init failed"))?;
    pay_aead
        .decrypt(
            Nonce::from_slice(&pay_nonce),
            Payload {
                msg: pay_sealed,
                aad: auth_id,
            },
        )
        .map_err(|_| {
            anyhow!("VMess sealed-header header block failed to decrypt (credential mismatch)")
        })
}

/// Server-side response header seal shape (mirror of the client's
/// `read_response_header`): length block AEAD([2B BE 4]) + payload block
/// AEAD([V][0x00][0x00][0x00]) - the payload's first byte echoes the request V
/// (response auth byte), always 4 bytes
pub(crate) fn seal_response_header(keys: &RespHeaderKeys, expect_v: u8) -> Result<Vec<u8>> {
    let len_aead = Aes128Gcm::new_from_slice(&keys.len_key)
        .map_err(|_| anyhow!("VMess response length-block key init failed"))?;
    let len_msg = [0u8, 4];
    let len_sealed = len_aead
        .encrypt(Nonce::from_slice(&keys.len_nonce), &len_msg[..])
        .map_err(|_| anyhow!("VMess response length-block encryption failed"))?;
    let pay_aead = Aes128Gcm::new_from_slice(&keys.pay_key)
        .map_err(|_| anyhow!("VMess response payload-block key init failed"))?;
    let pay_msg = [expect_v, 0, 0, 0];
    let pay_sealed = pay_aead
        .encrypt(Nonce::from_slice(&keys.pay_nonce), &pay_msg[..])
        .map_err(|_| anyhow!("VMess response payload-block encryption failed"))?;
    let mut out = Vec::with_capacity(len_sealed.len() + pay_sealed.len());
    out.extend_from_slice(&len_sealed);
    out.extend_from_slice(&pay_sealed);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Data plane (AuthenticationWriter/Reader of encoding/client.go + common/crypto/auth.go)
// ---------------------------------------------------------------------------

/// Data-plane security type (SecurityType values 3/4; `auto` picks AES-128-GCM,
/// matching xray's AES-hardware branch)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm,
    Chacha20Poly1305,
}

impl VmessSecurity {
    /// Config string -> enum
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "aes-128-gcm" | "aes128-gcm" => Ok(VmessSecurity::Aes128Gcm),
            "chacha20-poly1305" | "chacha20poly1305" => Ok(VmessSecurity::Chacha20Poly1305),
            other => Err(anyhow!(
                "VMess security only supports auto/aes-128-gcm/chacha20-poly1305 (xray AEAD scope), got `{other}`"
            )),
        }
    }

    fn header_byte(self) -> u8 {
        match self {
            VmessSecurity::Aes128Gcm => 0x03,
            VmessSecurity::Chacha20Poly1305 => 0x04,
        }
    }

    /// security header byte -> enum (server-side parsing; unknown bytes are
    /// rejected by name)
    pub(crate) fn from_header_byte(b: u8) -> Result<Self> {
        match b {
            0x03 => Ok(VmessSecurity::Aes128Gcm),
            0x04 => Ok(VmessSecurity::Chacha20Poly1305),
            other => Err(anyhow!(
                "vmess security byte not supported (AEAD only, 0x03/0x04; legacy surface not delivered): {other}"
            )),
        }
    }
}

pub(crate) fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn unix_now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)?)
}

/// Request header plaintext (EncodeRequestHeader, pure function):
/// [0x01][reqIV 16][reqKey 16][V][option][(pad<<4)|security][0x00][command]
/// [port BE16][address][padding][FNV1a32 BE]
///
/// `command`: RequestCommand byte (0x01 TCP / 0x02 UDP, as in xray headers.go)
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_request_header_bytes(
    req_iv: &[u8; 16],
    req_key: &[u8; 16],
    expect_v: u8,
    padding: &[u8],
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
    command: u8,
) -> Result<Vec<u8>> {
    if padding.len() > 15 {
        return Err(anyhow!(
            "VMess request-header padding too long (>15, 4-bit field)"
        ));
    }
    let mut buf = Vec::with_capacity(128);
    buf.push(0x01); // Version
    buf.extend_from_slice(req_iv);
    buf.extend_from_slice(req_key);
    buf.push(expect_v);
    buf.push(REQUEST_OPTION);
    buf.push((padding.len() as u8) << 4 | security.header_byte());
    buf.push(0x00); // Reserved
    buf.push(command); // Command: 0x01 TCP / 0x02 UDP
    buf.extend_from_slice(&target_port.to_be_bytes());

    // Address (AddressType: 1=IPv4 2=domain name 3=IPv6)
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            buf.push(0x03);
            buf.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host = target_host.as_bytes();
            if host.is_empty() || host.len() > 255 {
                return Err(anyhow!("VMess target domain is empty or too long (>255)"));
            }
            buf.push(0x02);
            buf.push(host.len() as u8);
            buf.extend_from_slice(host);
        }
    }

    if !padding.is_empty() {
        buf.extend_from_slice(padding);
    }

    let checksum = fnv1a32(&buf);
    buf.extend_from_slice(&checksum.to_be_bytes());
    Ok(buf)
}

/// Response-header AEAD key set (DecodeResponseHeader; single KDF path)
#[derive(Clone)]
pub(crate) struct RespHeaderKeys {
    len_key: [u8; 16],
    len_nonce: [u8; 12],
    pay_key: [u8; 16],
    pay_nonce: [u8; 12],
}

impl RespHeaderKeys {
    /// Derived from reqKey/reqIV (NewClientSession: first 16B of SHA256, not
    /// legacy MD5)
    pub(crate) fn derive(req_key: &[u8; 16], req_iv: &[u8; 16]) -> Self {
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16]
            .try_into()
            .expect("SHA256 truncation");
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16]
            .try_into()
            .expect("SHA256 truncation");
        RespHeaderKeys {
            len_key: vmess_kdf16(&resp_key, &[S_RESP_LEN_KEY]),
            len_nonce: kdf_nonce12(&resp_iv, &[S_RESP_LEN_IV]),
            pay_key: vmess_kdf16(&resp_key, &[S_RESP_PAY_KEY]),
            pay_nonce: kdf_nonce12(&resp_iv, &[S_RESP_PAY_IV]),
        }
    }
}

struct VmessSession {
    sealed_header: Vec<u8>,
    expect_v: u8,
    req_crypt: ChunkCrypt,
    resp_crypt: ChunkCrypt,
    resp_header_keys: RespHeaderKeys,
}

/// Per-session request header + bidirectional chunk state (randomness drawn on
/// the spot)
///
/// `command`: 0x01 TCP / 0x02 UDP (G0-4; one chunk per UDP datagram in the UDP
/// data plane, see `VmessUdpRelay`)
fn build_session(
    cmd_key: &[u8; 16],
    security: VmessSecurity,
    host: &str,
    port: u16,
    command: u8,
) -> Result<VmessSession> {
    let mut req_iv = [0u8; 16];
    let mut req_key = [0u8; 16];
    OsRng.fill_bytes(&mut req_iv);
    OsRng.fill_bytes(&mut req_key);
    let expect_v = OsRng.next_u32() as u8;
    // padding comes from crypto/rand (plaintext travels with the stream; prevents
    // SHAKE mask-stream internal-state leakage; same source as xray)
    let pad_len = (OsRng.next_u32() % 16) as usize;
    let mut pad = vec![0u8; pad_len];
    OsRng.fill_bytes(&mut pad);

    let plain = build_request_header_bytes(
        &req_iv, &req_key, expect_v, &pad, security, host, port, command,
    )?;
    let sealed_header = seal_vmess_aead_header(cmd_key, &plain)?;

    Ok(VmessSession {
        sealed_header,
        expect_v,
        req_crypt: ChunkCrypt::new(security, &req_key, &req_iv)?,
        resp_crypt: ChunkCrypt::derive_response(security, &req_key, &req_iv)?,
        resp_header_keys: RespHeaderKeys::derive(&req_key, &req_iv),
    })
}

/// Per-chunk AEAD instance + chunk nonce/mask/padding sequence state
pub(crate) struct ChunkCrypt {
    aead: DataAead,
    iv: [u8; 16],
    shake: sha3::Shake128Reader,
    counter: u16,
}

enum DataAead {
    Aes(Box<Aes128Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
}

impl DataAead {
    fn new(security: VmessSecurity, key: &[u8; 16]) -> Result<Self> {
        match security {
            VmessSecurity::Aes128Gcm => Ok(DataAead::Aes(Box::new(
                Aes128Gcm::new_from_slice(key).map_err(|_| anyhow!("VMess AEAD key invalid"))?,
            ))),
            VmessSecurity::Chacha20Poly1305 => {
                // GenerateChacha20Poly1305Key: md5(k) || md5(md5(k))
                let k1 = Md5::digest(key);
                let k2 = Md5::digest(k1);
                let mut k32 = [0u8; 32];
                k32[..16].copy_from_slice(&k1);
                k32[16..].copy_from_slice(&k2);
                Ok(DataAead::Chacha(Box::new(
                    ChaCha20Poly1305::new_from_slice(&k32)
                        .map_err(|_| anyhow!("VMess AEAD key invalid"))?,
                )))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
        let res = match self {
            DataAead::Aes(a) => a.encrypt(Nonce::from_slice(nonce), plain),
            DataAead::Chacha(a) => a.encrypt(Nonce::from_slice(nonce), plain),
        };
        res.map_err(|_| anyhow!("VMess data chunk encryption failed"))
    }

    fn open(&self, nonce: &[u8; 12], sealed: &[u8]) -> Result<Vec<u8>> {
        let res = match self {
            DataAead::Aes(a) => a.decrypt(Nonce::from_slice(nonce), sealed),
            DataAead::Chacha(a) => a.decrypt(Nonce::from_slice(nonce), sealed),
        };
        res.map_err(|_| {
            anyhow!("VMess data chunk decryption failed (auth mismatch or corrupted stream)")
        })
    }
}

impl ChunkCrypt {
    pub(crate) fn new(security: VmessSecurity, key: &[u8; 16], iv: &[u8; 16]) -> Result<Self> {
        Ok(ChunkCrypt {
            aead: DataAead::new(security, key)?,
            iv: *iv,
            shake: {
                // XOF has no Digest::new face; the update goes through the
                // Update UFCS (the trait is not in scope here - it would collide
                // with the sha2::Digest update candidates)
                let mut shake = sha3::Shake128::default();
                sha3::digest::Update::update(&mut shake, iv);
                shake.finalize_xof()
            },
            counter: 0,
        })
    }

    /// Response direction: respKey/respIV = SHA256(reqKey/reqIV)[:16] (NewClientSession)
    pub(crate) fn derive_response(
        security: VmessSecurity,
        req_key: &[u8; 16],
        req_iv: &[u8; 16],
    ) -> Result<Self> {
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16]
            .try_into()
            .expect("SHA256 truncation");
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16]
            .try_into()
            .expect("SHA256 truncation");
        Self::new(security, &resp_key, &resp_iv)
    }

    /// Chunk nonce = [2B BE counter || IV[2..12]] (GenerateChunkNonce: counter
    /// written into the first 2 bytes of the 16B IV copy, then take the first 12B),
    /// incremented after each draw
    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.counter.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        self.counter = self.counter.wrapping_add(1);
        nonce
    }

    /// ShakeSizeParser.next(): raw 2B BE draw
    fn shake_next(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.shake.read(&mut buf);
        u16::from_be_bytes(buf)
    }

    /// Length mask (the `next()` of Encode/Decode is the full 16 bits - the
    /// source has no `& 0x3FFF` truncation, confirmed by packet captures of the
    /// official client decoding; the old `& 0x3FFF` caused silent interop stalls)
    fn next_mask(&mut self) -> u16 {
        self.shake_next()
    }

    /// Padding length (NextPaddingLen, `next() % 64`) - **this is drawn before the
    /// mask for each chunk**
    fn next_padding(&mut self) -> u16 {
        self.shake_next() % 64
    }
}

// ---------------------------------------------------------------------------
// Chunk-stream byte face (unified for tcp half-streams / ws readers and writers)
// ---------------------------------------------------------------------------

#[async_trait]
pub(crate) trait ChunkRead: Send {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()>;
}

/// gRPC message stream -> byte stream adapter: cross-message assembly semantics
/// are in GrpcReader::read_exact (message boundaries and vmess chunk boundaries
/// have no alignment guarantee, same as ws)
#[async_trait]
impl ChunkRead for super::grpc::GrpcReader {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        super::grpc::GrpcReader::read_exact(self, out).await
    }
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send> ChunkRead for tokio::io::ReadHalf<R> {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        self.read_exact(out).await?;
        Ok(())
    }
}

/// ws binary message stream -> byte stream adapter: message boundaries and vmess
/// chunk boundaries have no alignment guarantee, cross-message leftovers are
/// stitched via the stash (isomorphic to vless `WsClient::read_exact`).
///
/// Note: `ChunkRead` cannot be implemented directly on `WsReader`: its inherent
/// `read_exact` is a frame-level primitive (consumes handshake leftovers and then
/// reads the raw stream), correct only within `read_frame`; byte-stream message
/// reassembly must go through `read_binary` (a looping hang was caused by this).
struct WsMsgReader<'a, R: AsyncRead + Unpin + Send> {
    inner: &'a mut WsReader<R>,
    stash: Vec<u8>,
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send> ChunkRead for WsMsgReader<'_, R> {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        if !self.stash.is_empty() {
            let n = out.len().min(self.stash.len());
            out[..n].copy_from_slice(&self.stash[..n]);
            self.stash.drain(..n);
            filled = n;
        }
        while filled < out.len() {
            let Some(msg) = self.inner.read_binary().await? else {
                return Err(anyhow!("WebSocket connection closed"));
            };
            if msg.is_empty() {
                continue;
            }
            let n = (out.len() - filled).min(msg.len());
            out[filled..filled + n].copy_from_slice(&msg[..n]);
            filled += n;
            if n < msg.len() {
                self.stash.extend_from_slice(&msg[n..]);
            }
        }
        Ok(())
    }
}

/// `&mut S` (S: AsyncRead) ChunkRead face - reused by the test loopback server
/// (production read faces are the two impls ReadHalf/WsMsgReader)
#[cfg(test)]
struct StreamSrc<'a, S: ?Sized>(&'a mut S);

#[cfg(test)]
#[async_trait]
impl<S: AsyncRead + Unpin + Send + ?Sized> ChunkRead for StreamSrc<'_, S> {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        self.0.read_exact(out).await?;
        Ok(())
    }
}

#[async_trait]
pub(crate) trait ChunkWrite: Send {
    async fn put(&mut self, data: &[u8]) -> Result<()>;
    async fn finish(&mut self) -> Result<()>;
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send> ChunkWrite for tokio::io::WriteHalf<W> {
    async fn put(&mut self, data: &[u8]) -> Result<()> {
        self.write_all(data).await?;
        self.flush().await?;
        Ok(())
    }

    async fn finish(&mut self) -> Result<()> {
        Ok(self.shutdown().await?)
    }
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send> ChunkWrite for WsWriter<W> {
    async fn put(&mut self, data: &[u8]) -> Result<()> {
        WsWriter::write_binary(self, data).await
    }

    /// ws has no half-close face: the terminator chunk is the signal; the
    /// channel closes when the lease is released
    async fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl ChunkWrite for super::grpc::GrpcWriter {
    async fn put(&mut self, data: &[u8]) -> Result<()> {
        super::grpc::GrpcWriter::message(self, data).await
    }

    /// The terminator chunk is the chunk-stream signal; END_STREAM is propagated
    /// explicitly at the upstream EOF cleanup point
    async fn finish(&mut self) -> Result<()> {
        super::grpc::GrpcWriter::finish(self).await
    }
}

/// `&mut S` (S: AsyncWrite) ChunkWrite face - direct-write reuse for the test
/// loopback server (production write faces are WriteHalf/WsWriter/GrpcWriter)
#[cfg(test)]
struct StreamSink<'a, S: ?Sized>(&'a mut S);

#[cfg(test)]
#[async_trait]
impl<S: AsyncWrite + Unpin + Send + ?Sized> ChunkWrite for StreamSink<'_, S> {
    async fn put(&mut self, data: &[u8]) -> Result<()> {
        self.0.write_all(data).await?;
        self.0.flush().await?;
        Ok(())
    }

    async fn finish(&mut self) -> Result<()> {
        Ok(self.0.shutdown().await?)
    }
}

/// Write one chunk: [masked length 2B][AEAD(plaintext)][random plaintext padding];
/// empty data = terminator chunk. Padding is drawn before mask for each chunk
/// (same order as AuthenticationWriter.seal).
pub(crate) async fn write_chunk<W: ChunkWrite + ?Sized>(
    c: &mut ChunkCrypt,
    w: &mut W,
    data: &[u8],
) -> Result<()> {
    let mut out = Vec::with_capacity(2 + data.len() + AEAD_OVERHEAD + 64);
    append_chunk(c, data, &mut out)?;
    w.put(&out).await
}

/// Pure in-memory chunk construction (appends the result to out) - reused for
/// coalescing the first ws message with the request header. Padding is drawn
/// before mask for each chunk (same order as AuthenticationWriter.seal).
pub(crate) fn append_chunk(c: &mut ChunkCrypt, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let padding = c.next_padding();
    let mask = c.next_mask();
    if data.len() + AEAD_OVERHEAD > u16::MAX as usize {
        return Err(anyhow!("VMess data chunk too large (>65535-64)"));
    }
    let len_val = (data.len() + AEAD_OVERHEAD) as u16 + padding;
    let masked = len_val ^ mask;
    let nonce = c.next_nonce();
    let sealed = c.aead.seal(&nonce, data)?;

    out.extend_from_slice(&masked.to_be_bytes());
    out.extend_from_slice(&sealed);
    if padding > 0 {
        // Random plaintext padding (prevents SHAKE internal-state leakage;
        // xray uses crypto/rand)
        let mut pad = vec![0u8; padding as usize];
        OsRng.fill_bytes(&mut pad);
        out.extend_from_slice(&pad);
    }
    Ok(())
}

/// Read one chunk (returns plaintext separately; empty Vec = terminator /
/// half-close). Same draw order as writing: padding first, then mask (matching
/// AuthenticationReader.readSize).
pub(crate) async fn read_chunk<R: ChunkRead + ?Sized>(
    c: &mut ChunkCrypt,
    r: &mut R,
) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    r.exact(&mut hdr).await?;
    let padding = c.next_padding();
    let mask = c.next_mask();
    let size = u16::from_be_bytes(hdr) ^ mask;
    if size == AEAD_OVERHEAD as u16 + padding {
        return Ok(Vec::new());
    }
    if (size as usize) < padding as usize + AEAD_OVERHEAD {
        return Err(anyhow!("VMess data chunk length invalid: {size}"));
    }
    let mut body = vec![0u8; size as usize];
    r.exact(&mut body).await?;
    let plain_len = size as usize - padding as usize - AEAD_OVERHEAD;
    let nonce = c.next_nonce();
    c.aead.open(&nonce, &body[..plain_len + AEAD_OVERHEAD])
}

// ---------------------------------------------------------------------------
// Response header (DecodeResponseHeader)
// ---------------------------------------------------------------------------

/// 18B length block (empty AAD) + payload block; the first byte must echo the
/// client's shuffle byte
async fn read_response_header<R: ChunkRead + ?Sized>(
    r: &mut R,
    expect_v: u8,
    keys: &RespHeaderKeys,
) -> Result<()> {
    let mut len_sealed = [0u8; 18];
    r.exact(&mut len_sealed)
        .await
        .context("failed to read VMess response header length block")?;

    let len_aead = Aes128Gcm::new_from_slice(&keys.len_key)
        .map_err(|_| anyhow!("VMess response length-block key init failed"))?;
    let len_plain = len_aead
        .decrypt(Nonce::from_slice(&keys.len_nonce), &len_sealed[..])
        .map_err(|_| {
            anyhow!("VMess response header length block failed to decrypt (auth mismatch)")
        })?;
    if len_plain.len() != 2 {
        return Err(anyhow!("VMess response header length block length invalid"));
    }
    let pay_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    let mut pay_sealed = vec![0u8; pay_len + AEAD_OVERHEAD];
    r.exact(&mut pay_sealed)
        .await
        .context("failed to read VMess response header payload")?;
    let pay_aead = Aes128Gcm::new_from_slice(&keys.pay_key)
        .map_err(|_| anyhow!("VMess response header key init failed"))?;
    let payload = pay_aead
        .decrypt(Nonce::from_slice(&keys.pay_nonce), &pay_sealed[..])
        .map_err(|_| anyhow!("VMess response header payload failed to decrypt (auth mismatch)"))?;
    if payload.len() < 4 {
        return Err(anyhow!("VMess response header too short"));
    }
    if payload[0] != expect_v {
        return Err(anyhow!(
            "VMess response auth byte mismatch: expected {}, got {}",
            expect_v,
            payload[0]
        ));
    }
    // payload[1] = option, payload[2..] = response command (neither is consumed
    // currently)
    Ok(())
}

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

pub struct VmessConnector {
    server: String,
    port: u16,
    uuid: String,
    alter_id: u16,
    security: VmessSecurity,
    network: String,
    path: Option<String>,
    host: Option<Vec<String>>,
    grpc_service_name: Option<String>,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    /// Client TLS fingerprint shape (P2-5; None = rustls default shape; only
    /// active when tls=true)
    fingerprint: TlsFingerprint,
    /// Outbound connection pool (P1-5 §4.2; None = legacy inline path, D-9)
    pool: Option<Arc<TransportPool>>,
    /// Shared ClientConfig factory: when pool=None and tls, TLS session
    /// resumption works independently of the pool
    factory: Option<Arc<TlsConnectorFactory>>,
    /// gun client (RIL-130): node-level h2 connection reuse surface (pool
    /// surface; the inline path still tunnels per-stream, same as mihomo's gun
    /// client)
    gun: Arc<GunClient>,
}

impl VmessConnector {
    /// `security` is pre-parsed by the caller (invalid values error at build time);
    /// legacy auth with `alter_id != 0` is not supported
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        uuid: String,
        alter_id: u16,
        security: VmessSecurity,
        network: String,
        path: Option<String>,
        host: Option<Vec<String>>,
        grpc_service_name: Option<String>,
        grpc_reuse: Option<GrpcReuseConfig>,
        tls: bool,
        skip_cert_verify: bool,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        fingerprint: TlsFingerprint,
        pool: Option<Arc<TransportPool>>,
        factory: Option<Arc<TlsConnectorFactory>>,
    ) -> Self {
        // gun client (RIL-130, same as mihomo gun.NewClient): default knobs =
        // full reuse on a single connection; authority = sni || server (same
        // fallback chain as the grpc branch)
        let gun_authority = sni.clone().unwrap_or_else(|| server.clone());
        let gun_service = grpc_service_name.clone().unwrap_or_default();
        let (mc, ms, mx) = match &grpc_reuse {
            Some(r) => (
                r.max_connections.unwrap_or(0),
                r.min_streams.unwrap_or(0),
                r.max_streams.unwrap_or(0),
            ),
            None => (0, 0, 0),
        };
        let gun = Arc::new(GunClient::new(gun_authority, gun_service, mc, ms, mx));
        Self {
            server,
            port,
            uuid,
            alter_id,
            security,
            network,
            path,
            host,
            grpc_service_name,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            fingerprint,
            pool,
            factory,
            gun,
        }
    }

    fn server_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Transport key (§4.2): TLS uses a five-tuple key (actual SNI: tcp = sni ||
    /// server, ws = sni || first host value || server); plaintext uses the plain
    /// key
    fn transport_key(&self, actual_sni: &str) -> TransportKey {
        if self.tls {
            TransportKey::tls(
                &self.server,
                self.port,
                Some(actual_sni),
                self.skip_cert_verify,
                self.alpn.as_deref().unwrap_or(&[]),
                self.fingerprint,
            )
        } else {
            TransportKey::plain(&self.server, self.port)
        }
    }

    fn ws_host_header(&self) -> String {
        self.host
            .as_ref()
            .and_then(|v| v.first())
            .cloned()
            .or_else(|| self.sni.clone())
            .unwrap_or_else(|| self.server.clone())
    }

    fn ws_path(&self) -> String {
        let path = self.path.clone().unwrap_or_else(|| "/".to_string());
        if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        }
    }

    /// gRPC service name (required when network=grpc; missing/empty is checked
    /// at build time by runtime_builder, this is the runtime fallback)
    fn grpc_service_name(&self) -> Result<String> {
        self.grpc_service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("VMess gRPC missing grpc_service_name"))
    }

    fn session(&self, target_host: &str, target_port: u16) -> Result<VmessSession> {
        self.session_command(target_host, target_port, 0x01)
    }

    fn session_command(
        &self,
        target_host: &str,
        target_port: u16,
        command: u8,
    ) -> Result<VmessSession> {
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VMess uuid")?;
        let cmd_key = cmd_key_from_uuid(id.as_bytes());
        build_session(&cmd_key, self.security, target_host, target_port, command)
    }
}

#[async_trait]
impl EgressConnector for VmessConnector {
    fn name(&self) -> &'static str {
        "vmess"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match &self.pool {
            Some(pool) => self.forward_pooled(flow, pool).await,
            None => self.forward_inline(flow).await,
        }
    }
}

impl VmessConnector {
    /// Pool lease path (§4.2): acquire -> protocol binding (tcp = request-header
    /// round-trip; ws = upgrade after lease) -> bidirectional relay; on binding
    /// failure -> one-shot stale redial (D-11).
    async fn forward_pooled(&self, flow: Flow, pool: &Arc<TransportPool>) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VMess currently only supports TCP forwarding")),
        }
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();
        tracing::debug!(
            target: "rillane::vmess",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            security = ?self.security,
            pooled = true,
            "connecting over VMess"
        );

        match self.network.as_str() {
            "tcp" => {
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let key = self.transport_key(&sni_actual);
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                let sealed = session.sealed_header.clone();
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                let (stream, _lease) = pool
                    .acquire_bound(&key, move |io| {
                        let sealed = sealed.clone();
                        Box::pin(async move {
                            io.write_all(&sealed).await?;
                            io.flush().await?;
                            Ok(())
                        })
                    })
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;

                let (rr, ww) = tokio::io::split(stream);
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                let key = self.transport_key(&sni_actual);

                // Lease the transport (TLS already established pool-side); ws
                // upgrade happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let handshake = ws_client_handshake(boxed, &ws_host, &ws_path).await;
                let (ws, _lease) = match handshake {
                    Ok(ws) => (ws, first_lease),
                    Err(_) => {
                        // First upgrade write/read failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let ws = ws_client_handshake(boxed, &ws_host, &ws_path).await?;
                        (ws, lease)
                    }
                };
                self.relay_session_over_ws(flow, ws).await
            }
            "httpupgrade" => {
                // Upgrade headers share ws semantics; after 101 the raw stream is
                // read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| host_hdr.clone());
                let key = self.transport_key(&sni_actual);

                // Lease the transport (TLS already established pool-side); upgrade
                // handshake happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let handshake = httpupgrade_client_handshake(boxed, &host_hdr, &path).await;
                let (stream, _lease) = match handshake {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // First handshake write/read failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = httpupgrade_client_handshake(boxed, &host_hdr, &path).await?;
                        (s, lease)
                    }
                };

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp/h2
                self.relay_session_over_httpupgrade(flow, stream).await
            }
            "grpc" => {
                // Runtime fallback check of the service name (the gun surface
                // holds it from client construction)
                self.grpc_service_name()?;
                // grpc always wraps TLS + ALPN h2 (gRPC over TLS semantics); SNI
                // falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=grpc requires TLS (gRPC over TLS semantics)"
                    ));
                }
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let alpn_h2 = vec!["h2".to_string()];
                let key = TransportKey::tls(
                    &self.server,
                    self.port,
                    Some(&sni_actual),
                    self.skip_cert_verify,
                    &alpn_h2,
                    self.fingerprint,
                );
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                // gun stream-reuse surface (RIL-130): stream-level reuse of live
                // h2 connections (each stream is still POST /{service}/Tun); only
                // when no reusable surface exists does it lease a fresh dial from
                // the pool - lease accounting is held for the connection's
                // lifetime (§4.2 multiplexing = shared resource). The pool-surface
                // one-shot stale redial (D-11) behavior is retained: client
                // handshake failure -> note_stale + acquire_fresh retry once.
                let tunnel = match self
                    .gun
                    .connect({
                        let pool = pool.clone();
                        let key = key.clone();
                        let server_addr = server_addr.clone();
                        move || {
                            let pool = pool.clone();
                            let key = key.clone();
                            let server_addr = server_addr.clone();
                            async move {
                                pool.acquire(&key).await.with_context(|| {
                                    format!("failed to connect to VMess server: {server_addr}")
                                })
                            }
                        }
                    })
                    .await
                {
                    Ok(t) => t,
                    Err(_) => {
                        pool.note_stale(&key);
                        self.gun
                            .connect({
                                let pool = pool.clone();
                                move || {
                                    let pool = pool.clone();
                                    let key = key.clone();
                                    async move { pool.acquire_fresh(&key).await }
                                }
                            })
                            .await
                            .with_context(|| "VMess over gRPC tunnel handshake failed")?
                    }
                };
                self.relay_session_over_grpc(flow, tunnel, &mut session)
                    .await
            }
            "h2" => {
                // h2 always wraps TLS + ALPN h2 (in mihomo h2 is TLS-only;
                // authority/SNI fallback chain is the same as ws: first host
                // value -> sni -> server)
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=h2 requires TLS (h2 over TLS semantics)"
                    ));
                }
                let h2_host = self.ws_host_header();
                let sni_actual = self.sni.clone().unwrap_or_else(|| h2_host.clone());
                let alpn_h2 = vec!["h2".to_string()];
                let key = TransportKey::tls(
                    &self.server,
                    self.port,
                    Some(&sni_actual),
                    self.skip_cert_verify,
                    &alpn_h2,
                    self.fingerprint,
                );
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                // Lease the transport (TLS already established pool-side); h2
                // tunnel happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let tunnel = h2_tunnel(boxed, &h2_host, &self.ws_path()).await;
                let (stream, _lease) = match tunnel {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // Tunnel handshake failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = h2_tunnel(boxed, &h2_host, &self.ws_path())
                            .await
                            .with_context(|| "VMess over h2 tunnel handshake failed")?;
                        (s, lease)
                    }
                };

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp
                let mut stream = stream;
                stream.write_all(&session.sealed_header).await?;
                stream.flush().await?;
                let (rr, ww) = tokio::io::split(stream);
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            other => Err(anyhow!("unsupported VMess network: {other}")),
        }
    }

    /// Inline path (pool=None): IO-sequence-isomorphic with the existing
    /// implementation (D-9); when factory=Some and tls, the TLS connector uses
    /// a shared ClientConfig instead (tls_resumption works independently of the
    /// pool).
    async fn forward_inline(&self, flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VMess currently only supports TCP forwarding")),
        }
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();
        tracing::debug!(
            target: "rillane::vmess",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            security = ?self.security,
            "connecting over VMess"
        );

        // net_mark unified dialing (SO_MARK escape path, networking.md §2;
        // default 0 is a no-op)
        let mut tcp = rillane_core::net_mark::connect_tcp(server_addr.clone())
            .await
            .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
        let _ = tcp.set_nodelay(true);

        match self.network.as_str() {
            "tcp" => {
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let mut stream = connector.connect(server_name, tcp).await?;
                    stream.write_all(&session.sealed_header).await?;
                    stream.flush().await?;

                    let (rr, ww) = tokio::io::split(stream);
                    relay_vmess_stream(
                        flow,
                        rr,
                        ww,
                        &mut session.req_crypt,
                        &mut session.resp_crypt,
                        session.expect_v,
                        &session.resp_header_keys,
                    )
                    .await
                } else {
                    tcp.write_all(&session.sealed_header).await?;
                    tcp.flush().await?;

                    let (rr, ww) = tokio::io::split(tcp);
                    relay_vmess_stream(
                        flow,
                        rr,
                        ww,
                        &mut session.req_crypt,
                        &mut session.resp_crypt,
                        session.expect_v,
                        &session.resp_header_keys,
                    )
                    .await
                }
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let tls_stream = connector.connect(server_name, tcp).await?;
                    let ws = ws_client_handshake(tls_stream, &ws_host, &ws_path).await?;
                    self.relay_session_over_ws_with(flow, ws, &mut session)
                        .await
                } else {
                    let ws = ws_client_handshake(tcp, &ws_host, &ws_path).await?;
                    self.relay_session_over_ws_with(flow, ws, &mut session)
                        .await
                }
            }
            "httpupgrade" => {
                // Upgrade headers share ws semantics; after 101 the raw stream is
                // read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| host_hdr.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let tls_stream = connector.connect(server_name, tcp).await?;
                    let stream = httpupgrade_client_handshake(tls_stream, &host_hdr, &path).await?;
                    self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
                        .await
                } else {
                    let stream = httpupgrade_client_handshake(tcp, &host_hdr, &path).await?;
                    self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
                        .await
                }
            }
            "grpc" => {
                let service = self.grpc_service_name()?;
                // grpc always wraps TLS + ALPN h2 (gRPC over TLS semantics); SNI
                // falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=grpc requires TLS (gRPC over TLS semantics)"
                    ));
                }
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                let connector = match &self.factory {
                    Some(factory) => factory.connector(
                        self.skip_cert_verify,
                        &["h2".to_string()],
                        self.fingerprint,
                    )?,
                    None => create_tls_connector_with_profile(
                        self.skip_cert_verify,
                        Some(&["h2".to_string()]),
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni.clone()).context("invalid SNI")?;
                let tls_stream = connector.connect(server_name, tcp).await?;
                let tunnel = grpc_tunnel(tls_stream, &sni, &service)
                    .await
                    .with_context(|| "VMess over gRPC tunnel handshake failed")?;
                self.relay_session_over_grpc(flow, tunnel, &mut session)
                    .await
            }
            "h2" => {
                // h2 always wraps TLS + ALPN h2 (in mihomo h2 is TLS-only)
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=h2 requires TLS (h2 over TLS semantics)"
                    ));
                }
                let h2_host = self.ws_host_header();
                let sni = self.sni.clone().unwrap_or_else(|| h2_host.clone());
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                let connector = match &self.factory {
                    Some(factory) => factory.connector(
                        self.skip_cert_verify,
                        &["h2".to_string()],
                        self.fingerprint,
                    )?,
                    None => create_tls_connector_with_profile(
                        self.skip_cert_verify,
                        Some(&["h2".to_string()]),
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let tls_stream = connector.connect(server_name, tcp).await?;
                let mut stream = h2_tunnel(tls_stream, &h2_host, &self.ws_path())
                    .await
                    .with_context(|| "VMess over h2 tunnel handshake failed")?;

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp
                stream.write_all(&session.sealed_header).await?;
                stream.flush().await?;
                let (rr, ww) = tokio::io::split(stream);
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            other => Err(anyhow!("unsupported VMess network: {other}")),
        }
    }

    /// ws transport (protocol stage after upgrade completes; reused by the pool
    /// path) - the session is built from the flow on the spot
    async fn relay_session_over_ws<R, W>(
        &self,
        flow: Flow,
        ws: super::ws::WsClient<R, W>,
    ) -> Result<FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mut session = self.session(&flow.target.host, flow.target.port)?;
        self.relay_session_over_ws_with(flow, ws, &mut session)
            .await
    }

    /// VMess over WS: the header goes up in the first binary message; the
    /// response header is read from the ws byte stream inside the downstream
    /// task (the xray server sends its response header along the downstream
    /// path; blocking on it first would deadlock with the server waiting for
    /// upstream - verified on Xray 1.8.24); then the chunk stream relays in both
    /// directions (ping->pong is in the same select as upstream)
    async fn relay_session_over_ws_with<R, W>(
        &self,
        flow: Flow,
        ws: super::ws::WsClient<R, W>,
        session: &mut VmessSession,
    ) -> Result<FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let super::ws::WsClient { reader, writer } = ws;
        let mut ws_r = reader;
        let mut ws_w = writer;

        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        ws_r.set_pong_sender(pong_tx);
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();

        let io = flow.io;
        let (mut client_r, mut client_w) = tokio::io::split(io);

        let req_crypt = &mut session.req_crypt;
        let resp_crypt = &mut session.resp_crypt;
        let sealed_header = std::mem::take(&mut session.sealed_header);

        // The request header and the first data chunk are coalesced into one
        // binary message (same as the xray client, whose ws write side coalesces
        // on flush; tested against Xray 1.8.24: with a header-only message the
        // server produces no downstream data and discards upstream chunks;
        // coalescing header || first chunk restores it)
        let up = async {
            let mut up: u64 = 0;
            let mut buf = vec![0u8; 16 * 1024];
            let mut first = Some(sealed_header);
            loop {
                tokio::select! {
                    biased;
                    Some(payload) = pong_rx.recv() => {
                        ws_w.write_pong(&payload).await?;
                    }
                    n = client_r.read(&mut buf) => {
                        let n = n?;
                        if n == 0 {
                            let mut msg = first.take().unwrap_or_default();
                            append_chunk(req_crypt, &[], &mut msg)?;
                            ws_w.write_binary(&msg).await?;
                            break;
                        }
                        match first.take() {
                            Some(header) => {
                                let mut msg = header;
                                append_chunk(req_crypt, &buf[..n], &mut msg)?;
                                ws_w.write_binary(&msg).await?;
                            }
                            None => {
                                write_chunk(req_crypt, &mut ws_w, &buf[..n]).await?;
                            }
                        }
                        up += n as u64;
                    }
                }
            }
            Ok::<u64, anyhow::Error>(up)
        };

        let down = async {
            let mut msg_r = WsMsgReader {
                inner: &mut ws_r,
                stash: Vec::new(),
            };
            read_response_header(&mut msg_r, expect_v, &resp_keys).await?;
            let mut down: u64 = 0;
            loop {
                let plain = read_chunk(resp_crypt, &mut msg_r).await?;
                if plain.is_empty() {
                    let _ = client_w.shutdown().await;
                    break;
                }
                client_w.write_all(&plain).await?;
                down += plain.len() as u64;
            }
            Ok::<u64, anyhow::Error>(down)
        };

        let (up, down) = tokio::try_join!(up, down)?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }

    /// HTTPUpgrade transport (raw-stream protocol stage after 101; reused by the
    /// pool path) - the session is built from the flow on the spot
    async fn relay_session_over_httpupgrade<S>(&self, flow: Flow, stream: S) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut session = self.session(&flow.target.host, flow.target.port)?;
        self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
            .await
    }

    /// VMess over HTTPUpgrade: raw byte-stream protocol stage - write the
    /// request header directly, then split halves; chunk-stream reads/writes are
    /// isomorphic to tcp/h2 (no WS frame exchange)
    async fn relay_session_over_httpupgrade_with<S>(
        &self,
        flow: Flow,
        mut stream: S,
        session: &mut VmessSession,
    ) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stream.write_all(&session.sealed_header).await?;
        stream.flush().await?;
        let (rr, ww) = tokio::io::split(stream);
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();
        relay_vmess_stream(
            flow,
            rr,
            ww,
            &mut session.req_crypt,
            &mut session.resp_crypt,
            expect_v,
            &resp_keys,
        )
        .await
    }

    /// gRPC transport (protocol stage after tunnel setup; shared by pool/inline
    /// paths) - the session is built by the caller
    async fn relay_session_over_grpc(
        &self,
        flow: Flow,
        tunnel: super::grpc::GrpcTunnel,
        session: &mut VmessSession,
    ) -> Result<FlowReport> {
        self.relay_session_over_grpc_with(flow, tunnel, session)
            .await
    }

    /// VMess over gRPC: header || first chunk are coalesced into the first gRPC
    /// message (same semantics as xray ws - a header-only message makes the
    /// server produce no downstream data, see the note in
    /// relay_session_over_ws_with); the response header is extracted in the
    /// downstream task via cross-message read_exact, then the chunk stream relays
    /// in both directions; upstream EOF -> terminator chunk + END_STREAM cleanup,
    /// downstream terminator chunk closes the client write side.
    async fn relay_session_over_grpc_with(
        &self,
        flow: Flow,
        tunnel: super::grpc::GrpcTunnel,
        session: &mut VmessSession,
    ) -> Result<FlowReport> {
        let (mut grpc_r, mut grpc_w) = tunnel.split();
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();
        let (mut client_r, mut client_w) = tokio::io::split(flow.io);

        let req_crypt = &mut session.req_crypt;
        let resp_crypt = &mut session.resp_crypt;
        let sealed_header = std::mem::take(&mut session.sealed_header);

        let up = async {
            let mut up: u64 = 0;
            let mut buf = vec![0u8; 16 * 1024];
            let mut first = Some(sealed_header);
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    // Terminator chunk: coalesce header || terminator into one
                    // message when there is no data, otherwise send it alone
                    match first.take() {
                        Some(header) => {
                            let mut msg = header;
                            append_chunk(req_crypt, &[], &mut msg)?;
                            grpc_w.message(&msg).await?;
                        }
                        None => {
                            write_chunk(req_crypt, &mut grpc_w, &[]).await?;
                        }
                    }
                    grpc_w.finish().await?;
                    break;
                }
                match first.take() {
                    Some(header) => {
                        let mut msg = header;
                        append_chunk(req_crypt, &buf[..n], &mut msg)?;
                        grpc_w.message(&msg).await?;
                    }
                    None => {
                        write_chunk(req_crypt, &mut grpc_w, &buf[..n]).await?;
                    }
                }
                up += n as u64;
            }
            Ok::<u64, anyhow::Error>(up)
        };

        let down = async {
            read_response_header(&mut grpc_r, expect_v, &resp_keys).await?;
            let mut down: u64 = 0;
            loop {
                let plain = read_chunk(resp_crypt, &mut grpc_r).await?;
                if plain.is_empty() {
                    let _ = client_w.shutdown().await;
                    break;
                }
                client_w.write_all(&plain).await?;
                down += plain.len() as u64;
            }
            Ok::<u64, anyhow::Error>(down)
        };

        let (up, down) = tokio::try_join!(up, down)?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// UDP data plane (G0-4): command 0x02 + one chunk per datagram
// ---------------------------------------------------------------------------

/// UDP outbound connector over VMess plaintext/TLS on tcp (extends the
/// udp-relay-path.md §3.1 capability table). Data plane = xray vmess
/// `TransferTypePacket`: each UDP datagram is sealed independently via
/// `AuthenticationWriter.writePacket` ([masked 2B len][AEAD][pad]), reusing the
/// `write_chunk`/`read_chunk` chunk-stream primitives - the only differences from
/// TCP are command=0x02 and the "one chunk per datagram" semantics.
///
/// Registered only for network=tcp (the UDP face of ws/grpc/h2 is rejected at
/// build time by scan_udp_capability).
pub struct VmessUdpConnector {
    server: String,
    port: u16,
    uuid: String,
    alter_id: u16,
    security: VmessSecurity,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    fingerprint: TlsFingerprint,
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl VmessUdpConnector {
    /// Reuse node settings from an already-validated TCP connector (guarantees the
    /// UDP face uses the same settings as the TCP face)
    pub fn from_connector(conn: &VmessConnector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            uuid: conn.uuid.clone(),
            alter_id: conn.alter_id,
            security: conn.security,
            tls: conn.tls,
            skip_cert_verify: conn.skip_cert_verify,
            sni: conn.sni.clone(),
            alpn: conn.alpn.clone(),
            fingerprint: conn.fingerprint,
            factory: conn.factory.clone(),
        }
    }

    fn server_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Establish a boxed transport over plaintext/TLS on tcp (long-lived UDP
    /// connection, does not use the connection pool)
    async fn open_transport(&self) -> Result<BoxedIo> {
        let tcp = rillane_core::net_mark::connect_tcp(self.server_addr())
            .await
            .with_context(|| {
                format!("failed to connect to VMess server: {}", self.server_addr())
            })?;
        let _ = tcp.set_nodelay(true);
        if !self.tls {
            return Ok(Box::new(tcp));
        }
        let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
        let connector = match &self.factory {
            Some(f) => f.connector(
                self.skip_cert_verify,
                self.alpn.as_deref().unwrap_or(&[]),
                self.fingerprint,
            )?,
            None => create_tls_connector_with_profile(
                self.skip_cert_verify,
                self.alpn.as_deref(),
                self.fingerprint,
            )?,
        };
        let server_name = rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
        Ok(Box::new(connector.connect(server_name, tcp).await?))
    }
}

#[async_trait]
impl EgressUdpConnector for VmessUdpConnector {
    fn name(&self) -> &str {
        "vmess"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }
        let mut stream = self.open_transport().await?;
        let session = self.session_udp_for(&ctx.target.host, ctx.target.port)?;
        stream.write_all(&session.sealed_header).await?;
        stream.flush().await?;
        // Split before reading the response header: ReadHalf<BoxedIo> has a
        // ChunkRead impl (BoxedIo itself does not - avoids adding another impl
        // layer for the box)
        let (mut rr, ww) = tokio::io::split(stream);
        read_response_header(&mut rr, session.expect_v, &session.resp_header_keys).await?;
        Ok(Arc::new(VmessUdpRelay {
            reader: AsyncMutex::new(rr),
            writer: AsyncMutex::new(ww),
            req_crypt: AsyncMutex::new(session.req_crypt),
            resp_crypt: AsyncMutex::new(session.resp_crypt),
            target: ctx.target,
        }))
    }
}

impl VmessUdpConnector {
    fn session_udp_for(&self, host: &str, port: u16) -> Result<VmessSession> {
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VMess uuid")?;
        let cmd_key = cmd_key_from_uuid(id.as_bytes());
        build_session(&cmd_key, self.security, host, port, 0x02)
    }
}

/// Byte-level VMess UDP relay (G0-4): one chunk per datagram
/// (write_chunk/read_chunk). send/recv belong to two tasks, forward_up and
/// forwarder; the read/write halves and chunk state each hold a tokio Mutex
/// (a std MutexGuard must not be held across await under async_trait's Send
/// future bound).
struct VmessUdpRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedIo>>,
    req_crypt: AsyncMutex<ChunkCrypt>,
    resp_crypt: AsyncMutex<ChunkCrypt>,
    /// Session-bound target (VMess plaintext UDP has a single target per
    /// connection, so the mapped target is this one)
    target: FlowTarget,
}

#[async_trait]
impl UdpRelay for VmessUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let mut c = self.req_crypt.lock().await;
        let mut w = self.writer.lock().await;
        write_chunk(&mut c, &mut *w, buf).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut c = self.resp_crypt.lock().await;
        let mut r = self.reader.lock().await;
        let data = read_chunk(&mut c, &mut *r).await?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((self.target.clone(), n))
    }
}

impl fmt::Debug for VmessUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessUdpRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// Bidirectional chunk-stream relay (tcp/tls stream path): upstream sends the
/// terminator chunk at client EOF; downstream closes the client write side at the
/// terminator chunk. The response header is read in the downstream task before the
/// first chunk - it must not be waited on separately before upstream starts: the
/// xray server sends its response header through the write buffer along the
/// downstream path (inbound.Process's transferResponse), and reading before
/// sending would deadlock with the server waiting for upstream (verified on
/// Xray 1.8.24 vmess+ws+tls).
async fn relay_vmess_stream<R, W>(
    flow: Flow,
    mut rr: R,
    mut ww: W,
    req_crypt: &mut ChunkCrypt,
    resp_crypt: &mut ChunkCrypt,
    expect_v: u8,
    resp_keys: &RespHeaderKeys,
) -> Result<FlowReport>
where
    R: AsyncRead + Unpin + Send + ChunkRead,
    W: AsyncWrite + Unpin + Send + ChunkWrite,
{
    let (mut client_r, mut client_w) = tokio::io::split(flow.io);

    let up = async {
        let mut up: u64 = 0;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = client_r.read(&mut buf).await?;
            if n == 0 {
                write_chunk(req_crypt, &mut ww, &[]).await?;
                ww.finish().await?;
                break;
            }
            write_chunk(req_crypt, &mut ww, &buf[..n]).await?;
            up += n as u64;
        }
        Ok::<u64, anyhow::Error>(up)
    };

    let down = async {
        read_response_header(&mut rr, expect_v, resp_keys).await?;
        let mut down: u64 = 0;
        loop {
            let plain = read_chunk(resp_crypt, &mut rr).await?;
            if plain.is_empty() {
                let _ = client_w.shutdown().await;
                break;
            }
            client_w.write_all(&plain).await?;
            down += plain.len() as u64;
        }
        Ok::<u64, anyhow::Error>(down)
    };

    let (up, down) = tokio::try_join!(up, down)?;
    Ok(FlowReport {
        upstream: up,
        downstream: down,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto};
    use sha1::{Digest as Sha1Digest, Sha1};
    use std::time::Duration;
    use tokio::{io::duplex, net::TcpListener};

    // ---- Go truth vectors (/tmp/vmessvec/main.go: xray kdf.go original +
    //      deterministic seal, run locally on Go 1.27.1; path order is the real
    //      protocol call shape) ----

    const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
    const KEY16: &[u8; 16] = b"0123456789abcdef";
    const IV16_HEX: &str = "00112233445566778899aabbccddeeff";

    fn hx(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn test_cmd_key() -> [u8; 16] {
        let id = Uuid::parse_str(TEST_UUID).unwrap();
        cmd_key_from_uuid(id.as_bytes())
    }

    #[test]
    fn kdf_vectors_match_go_truth() {
        let cmd_key = test_cmd_key();
        // V0 cmdKey = MD5(uuid || salt)
        assert_eq!(hex(&cmd_key), "9c91b4f8b72c6adcc5e0009f2c2ffd2d");
        // V1 authID key (single path)
        assert_eq!(
            hex(&vmess_kdf16(&cmd_key, &[S_AUTH_ID_KEY])),
            "9bc3d3b73e7b437cfd2ff43ba71d1e13"
        );

        // V2-V5 header three-path (salt string, authID, connNonce - real call order)
        let auth_id = hx("0102030405060708090a0b0c0d0e0f10");
        let nonce = hx("f1f2f3f4f5f6f7f8");
        assert_eq!(
            hex(&vmess_kdf16(&cmd_key, &[S_HDR_LEN_KEY, &auth_id, &nonce])),
            "953c19fbf01d75d8d1d4a7354145ca67"
        );
        assert_eq!(
            hex(&kdf_nonce12(&cmd_key, &[S_HDR_LEN_IV, &auth_id, &nonce])),
            "d665efbffe173eff0c0f64a4"
        );
        assert_eq!(
            hex(&vmess_kdf16(&cmd_key, &[S_HDR_PAY_KEY, &auth_id, &nonce])),
            "c4edec1fe5d49286d64cee4727cae12e"
        );
        assert_eq!(
            hex(&kdf_nonce12(&cmd_key, &[S_HDR_PAY_IV, &auth_id, &nonce])),
            "aaa977f0dd59af5f1ae636fa"
        );

        // V6-V9 response header single path (respKey/respIV = SHA256-derived)
        let rk: [u8; 16] = Sha256::digest(KEY16)[..16].try_into().unwrap();
        let riv_full = Sha256::digest(hx(IV16_HEX));
        let riv: [u8; 16] = riv_full[..16].try_into().unwrap();
        assert_eq!(
            hex(&vmess_kdf16(&rk, &[S_RESP_LEN_KEY])),
            "9d8993dc0569c30ce5278827b18b4766"
        );
        assert_eq!(
            hex(&kdf_nonce12(&riv, &[S_RESP_LEN_IV])),
            "c4b361911422861107652f3c"
        );
        assert_eq!(
            hex(&vmess_kdf16(&rk, &[S_RESP_PAY_KEY])),
            "aca173f6e74c780644a299782a672f79"
        );
        assert_eq!(
            hex(&kdf_nonce12(&riv, &[S_RESP_PAY_IV])),
            "d2ad5f9c9b1c978a01e96640"
        );

        // V10 deep recursion (n=5), all 32 bytes
        let out = vmess_kdf(KEY16, &[b"p1", b"p2", b"p3", b"p4", b"p5"]);
        assert_eq!(
            hex(&out),
            "d200d58c162a0d668e7aa63a1c621280affb70f0f61ad6534664ca09e3fe7914"
        );
    }

    #[test]
    fn chacha_key_derivation_matches_go_truth() {
        // V11 GenerateChacha20Poly1305Key: md5(k) || md5(md5(k))
        let k1 = Md5::digest(KEY16);
        let k2 = Md5::digest(k1);
        let mut k32 = [0u8; 32];
        k32[..16].copy_from_slice(&k1);
        k32[16..].copy_from_slice(&k2);
        assert_eq!(
            hex(&k32),
            "4032af8d61035123906e58e067140cc567304ba676a616064c4340059e1b6370"
        );
    }

    #[test]
    fn shake_draws_match_go_truth() {
        // V16 first 16B raw draws of SHAKE128(direction IV) (2B BE x 8; xray's
        // NewShakeSizeParser is fed the bodyIV - the old vector was invalidated
        // for mistakenly feeding the key)
        let iv16 = hx(IV16_HEX);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv16);
        let mut c = ChunkCrypt::new(VmessSecurity::Aes128Gcm, KEY16, &iv).unwrap();
        let expected = hx("20c2be80a64105b3481d90a6910e11f5");
        for pair in expected.chunks(2) {
            assert_eq!(c.shake_next(), u16::from_be_bytes([pair[0], pair[1]]));
        }
        // Draw order: padding (%64) comes before the mask (full 16 bits, no truncation)
        let mut c2 = ChunkCrypt::new(VmessSecurity::Aes128Gcm, KEY16, &iv).unwrap();
        assert_eq!(c2.next_padding(), 0x20c2 % 64);
        assert_eq!(c2.next_mask(), 0xbe80);
    }

    #[test]
    fn request_header_bytes_match_go_truth() {
        // V12 deterministic request header plaintext (domain form) + V13 FNV1a32
        let req_iv = hx("101112131415161718191a1b1c1d1e1f");
        let req_key = hx("202122232425262728292a2b2c2d2e2f");
        let iv: [u8; 16] = req_iv.clone().try_into().unwrap();
        let key: [u8; 16] = req_key.clone().try_into().unwrap();
        let bytes = build_request_header_bytes(
            &iv,
            &key,
            0x42,
            &[0x77; 5],
            VmessSecurity::Aes128Gcm,
            "example.com",
            443,
            0x01,
        )
        .unwrap();
        assert_eq!(
            hex(&bytes),
            "01101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f420d53000101bb020b6578616d706c652e636f6d777777777719e40474"
        );
        assert_eq!(
            format!("{:08x}", fnv1a32(&bytes[..bytes.len() - 4])),
            "19e40474"
        );

        // IPv4 address form (offset-based structural check: [40]=type [41..45]=octets)
        let v4 = build_request_header_bytes(
            &iv,
            &key,
            1,
            &[],
            VmessSecurity::Aes128Gcm,
            "127.0.0.1",
            80,
            0x01,
        )
        .unwrap();
        assert_eq!(&v4[40..45], &[0x01, 127, 0, 0, 1]);
    }

    #[test]
    fn sealed_header_matches_go_truth() {
        // V14/V15: deterministic authID + full seal (pins authID construction +
        // KDF path order + the AAD face of both GCM stages - payload block
        // AAD=authID; truth is the output of a Go program ported from encrypt.go,
        // the old `aad=lenSealed` vectors are invalid)
        let req_iv = hx("101112131415161718191a1b1c1d1e1f");
        let req_key = hx("202122232425262728292a2b2c2d2e2f");
        let iv: [u8; 16] = req_iv.try_into().unwrap();
        let key: [u8; 16] = req_key.try_into().unwrap();
        let data = build_request_header_bytes(
            &iv,
            &key,
            0x42,
            &[0x77; 5],
            VmessSecurity::Aes128Gcm,
            "example.com",
            443,
            0x01,
        )
        .unwrap();
        let (sealed, auth_id) = seal_vmess_aead_header_det(
            &test_cmd_key(),
            &data,
            1_700_000_000,
            [0x01, 0x02, 0x03, 0x04],
            [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8],
        )
        .unwrap();
        assert_eq!(hex(&auth_id), "17fda34cc3f9a1049d54cc2877f42512");
        assert_eq!(
            hex(&sealed),
            "17fda34cc3f9a1049d54cc2877f425121e72cb76023105bb6069c9ea8660a46e212da1a2a3a4a5a6a7a873793ede7b9aabf66bf4a9e51b25d7b6874a66a21f0550111ebce1aeeedd6f84008903bcd2628f6cfa29ef4f11799ff00dd1bc04d6cae41d40e2871af16f22e7bdb57c9853fb1558bdef0829078d"
        );
    }

    #[test]
    fn security_parse_matrix() {
        assert_eq!(
            VmessSecurity::parse("auto").unwrap(),
            VmessSecurity::Aes128Gcm
        );
        assert_eq!(
            VmessSecurity::parse("aes-128-gcm").unwrap(),
            VmessSecurity::Aes128Gcm
        );
        assert_eq!(
            VmessSecurity::parse("chacha20-poly1305").unwrap(),
            VmessSecurity::Chacha20Poly1305
        );
        assert!(VmessSecurity::parse("none").is_err());
        assert!(VmessSecurity::parse("zero").is_err());
        assert!(VmessSecurity::parse("").is_err());
    }

    #[tokio::test]
    async fn chunk_duplex_roundtrip() {
        // Chunk codec round-trip (terminator semantics and >16KiB large chunks;
        // both directions share the same IV with independent state)
        let (x, y) = duplex(256 * 1024);
        let (xr, mut xw) = tokio::io::split(x);
        let (mut yr, yw) = tokio::io::split(y);
        drop((xr, yw));

        let mut ca = ChunkCrypt::new(VmessSecurity::Chacha20Poly1305, KEY16, &[7u8; 16]).unwrap();
        let mut cb = ChunkCrypt::new(VmessSecurity::Chacha20Poly1305, KEY16, &[7u8; 16]).unwrap();

        let payload: Vec<Vec<u8>> = vec![
            b"h".to_vec(),
            vec![9u8; 100],
            vec![7u8; 16 * 1024],
            vec![3u8; 40 * 1024],
        ];
        let payload_cloned = payload.clone();
        let writer = tokio::spawn(async move {
            for p in &payload_cloned {
                write_chunk(&mut ca, &mut xw, p).await.unwrap();
            }
            write_chunk(&mut ca, &mut xw, &[]).await.unwrap();
        });
        for p in &payload {
            let plain = read_chunk(&mut cb, &mut yr).await.unwrap();
            assert_eq!(plain, *p);
        }
        // Terminator chunk
        let plain = read_chunk(&mut cb, &mut yr).await.unwrap();
        assert!(plain.is_empty());
        writer.await.unwrap();
    }

    // ---- Loopback echo tests (test-side standalone implementation of the xray
    // server semantics) ----

    struct TestReqHeader {
        req_iv: [u8; 16],
        req_key: [u8; 16],
        expect_v: u8,
        option: u8,
        /// Request command (0x01 TCP / 0x02 UDP; asserted in G0-4 UDP tests)
        command: u8,
        security: VmessSecurity,
    }

    fn parse_request_plain(plain: &[u8]) -> Result<TestReqHeader> {
        if plain.len() < 44 || plain[0] != 0x01 {
            return Err(anyhow!("request header plaintext form invalid"));
        }
        // FNV check (last 4B)
        let n = plain.len();
        let expect = u32::from_be_bytes([plain[n - 4], plain[n - 3], plain[n - 2], plain[n - 1]]);
        assert_eq!(fnv1a32(&plain[..n - 4]), expect, "FNV check failed");

        let mut req_iv = [0u8; 16];
        let mut req_key = [0u8; 16];
        req_iv.copy_from_slice(&plain[1..17]);
        req_key.copy_from_slice(&plain[17..33]);
        let sec_byte = plain[35];
        let pad_len = (sec_byte >> 4) as usize;
        let security = match sec_byte & 0x0f {
            0x03 => VmessSecurity::Aes128Gcm,
            0x04 => VmessSecurity::Chacha20Poly1305,
            other => return Err(anyhow!("unknown security byte: {other}")),
        };
        // Skip the address segment ([37]=cmd [38..40]=port [40]=addr type)
        let mut off = 40;
        match plain[off] {
            0x01 => off += 5,
            0x03 => off += 17,
            0x02 => off += 2 + plain[off + 1] as usize,
            other => return Err(anyhow!("unknown address type: {other}")),
        }
        off += pad_len;
        assert_eq!(off, n - 4, "padding segment length mismatch");
        Ok(TestReqHeader {
            req_iv,
            req_key,
            expect_v: plain[33],
            option: plain[34],
            command: plain[37],
            security,
        })
    }

    /// Server response header: [V echo][option][cmd echo][cmdLen=0], two-stage
    /// GCM (empty AAD)
    fn build_response_header(req: &TestReqHeader) -> Result<Vec<u8>> {
        let keys = RespHeaderKeys::derive(&req.req_key, &req.req_iv);
        let payload = [req.expect_v, req.option, req.command, 0x00];
        let len_aead = Aes128Gcm::new_from_slice(&keys.len_key).unwrap();
        let pay_aead = Aes128Gcm::new_from_slice(&keys.pay_key).unwrap();
        let sealed_len = len_aead
            .encrypt(Nonce::from_slice(&keys.len_nonce), &[0u8, 4][..])
            .unwrap();
        let sealed_pay = pay_aead
            .encrypt(Nonce::from_slice(&keys.pay_nonce), &payload[..])
            .unwrap();
        let mut out = Vec::with_capacity(18 + sealed_pay.len());
        out.extend_from_slice(&sealed_len);
        out.extend_from_slice(&sealed_pay);
        Ok(out)
    }

    async fn open_request_header_stream<S>(
        stream: &mut S,
        cmd_key: &[u8; 16],
    ) -> Result<TestReqHeader>
    where
        S: AsyncRead + Unpin,
    {
        let mut auth_id = [0u8; 16];
        let mut len_sealed = [0u8; 18];
        let mut conn_nonce = [0u8; 8];
        stream.read_exact(&mut auth_id).await?;
        stream.read_exact(&mut len_sealed).await?;
        stream.read_exact(&mut conn_nonce).await?;

        let len_key = vmess_kdf16(cmd_key, &[S_HDR_LEN_KEY, &auth_id, &conn_nonce]);
        let len_nonce = kdf_nonce12(cmd_key, &[S_HDR_LEN_IV, &auth_id, &conn_nonce]);
        let len_aead = Aes128Gcm::new_from_slice(&len_key)?;
        let len_plain = len_aead
            .decrypt(
                Nonce::from_slice(&len_nonce),
                Payload {
                    msg: &len_sealed,
                    aad: &auth_id,
                },
            )
            .map_err(|_| anyhow!("length block open failed"))?;
        let pay_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

        let mut pay_sealed = vec![0u8; pay_len + 16];
        stream.read_exact(&mut pay_sealed).await?;
        let pay_key = vmess_kdf16(cmd_key, &[S_HDR_PAY_KEY, &auth_id, &conn_nonce]);
        let pay_nonce = kdf_nonce12(cmd_key, &[S_HDR_PAY_IV, &auth_id, &conn_nonce]);
        let pay_aead = Aes128Gcm::new_from_slice(&pay_key)?;
        let plain = pay_aead
            .decrypt(
                Nonce::from_slice(&pay_nonce),
                Payload {
                    msg: &pay_sealed,
                    aad: &auth_id,
                },
            )
            .map_err(|_| anyhow!("header block open failed"))?;
        parse_request_plain(&plain)
    }

    async fn serve_vmess_tcp<S>(mut stream: S, cmd_key: [u8; 16]) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let req = open_request_header_stream(&mut stream, &cmd_key).await?;
        stream.write_all(&build_response_header(&req)?).await?;
        stream.flush().await?;

        // Chunk echo (upstream decrypt state -> downstream encrypt state)
        let mut up = ChunkCrypt::new(req.security, &req.req_key, &req.req_iv)?;
        let mut down = ChunkCrypt::derive_response(req.security, &req.req_key, &req.req_iv)?;
        loop {
            let plain = read_chunk(&mut up, &mut StreamSrc(&mut stream)).await?;
            if plain.is_empty() {
                break;
            }
            write_chunk(&mut down, &mut StreamSink(&mut stream), &plain).await?;
        }
        write_chunk(&mut down, &mut StreamSink(&mut stream), &[]).await?;
        Ok(())
    }

    /// UDP loopback server (G0-4): asserts the request command is 0x02 and echoes
    /// chunk by chunk (one chunk per datagram; no terminator semantics). rounds
    /// is the echo count, matching the server/client agreement.
    async fn serve_vmess_udp<S>(mut stream: S, cmd_key: [u8; 16], rounds: usize) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let req = open_request_header_stream(&mut stream, &cmd_key).await?;
        assert_eq!(req.command, 0x02, "VMess UDP request command must be 0x02");
        stream.write_all(&build_response_header(&req)?).await?;
        stream.flush().await?;

        let mut up = ChunkCrypt::new(req.security, &req.req_key, &req.req_iv)?;
        let mut down = ChunkCrypt::derive_response(req.security, &req.req_key, &req.req_iv)?;
        for _ in 0..rounds {
            let plain = read_chunk(&mut up, &mut StreamSrc(&mut stream)).await?;
            write_chunk(&mut down, &mut StreamSink(&mut stream), &plain).await?;
        }
        Ok(())
    }

    fn test_connector(port: u16, network: &str) -> VmessConnector {
        VmessConnector::new(
            "127.0.0.1".to_string(),
            port,
            TEST_UUID.to_string(),
            0,
            VmessSecurity::Aes128Gcm,
            network.to_string(),
            Some("/ws".to_string()),
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        )
    }

    fn test_flow(io: tokio::io::DuplexStream) -> Flow {
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(io),
            metadata: FlowMetadata::default(),
        }
    }

    /// Driver side: two write/read rounds (small + >16KiB) then EOF; runs
    /// concurrently with forward
    async fn drive_echo(mut io: tokio::io::DuplexStream) {
        io.write_all(b"hello vmess").await.unwrap();
        let mut buf = [0u8; 11];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello vmess");

        let big = vec![7u8; 40 * 1024];
        io.write_all(&big).await.unwrap();
        let mut rb = vec![0u8; big.len()];
        io.read_exact(&mut rb).await.unwrap();
        assert_eq!(rb, big);
    }

    async fn run_echo_test(network: &str) -> FlowReport {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cmd_key = test_cmd_key();
        let is_ws = network == "ws";
        let is_httpupgrade = network == "httpupgrade";
        tokio::spawn(async move {
            while let Ok((st, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let res = if is_httpupgrade {
                        serve_vmess_httpupgrade(st, cmd_key).await
                    } else if is_ws {
                        serve_vmess_ws(st, cmd_key).await
                    } else {
                        serve_vmess_tcp(st, cmd_key).await
                    };
                    if let Err(e) = res {
                        eprintln!("test server error: {e:#}");
                    }
                });
            }
        });

        let (client_io, test_end) = duplex(256 * 1024);
        let connector = test_connector(port, network);
        let fwd = connector.forward(test_flow(client_io));
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(fwd, drive_echo(test_end))
        })
        .await
        .expect("loopback timed out");
        let (report, ()) = outcome;
        report.expect("forward failed")
    }

    #[tokio::test]
    async fn echo_loopback_tcp() {
        let report = run_echo_test("tcp").await;
        assert!(report.upstream >= 40 * 1024 + 11);
        assert!(report.downstream >= 40 * 1024 + 11);
    }

    #[tokio::test]
    async fn echo_loopback_ws() {
        let report = run_echo_test("ws").await;
        assert!(report.upstream >= 40 * 1024 + 11);
        assert!(report.downstream >= 40 * 1024 + 11);
    }

    /// httpupgrade transport loopback server: upgrade handshake (replicating
    /// xray httpupgrade semantics - request headers shaped like ws, reusing the
    /// 101+accept form of ws_srv_handshake), then straight into the raw-stream
    /// TCP protocol stage (101 hands over the channel, no frames)
    async fn serve_vmess_httpupgrade<S>(stream: S, cmd_key: [u8; 16]) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let raw = ws_srv_handshake(stream).await?;
        serve_vmess_tcp(raw, cmd_key).await
    }

    #[tokio::test]
    async fn echo_loopback_httpupgrade() {
        let report = run_echo_test("httpupgrade").await;
        assert!(report.upstream >= 40 * 1024 + 11);
        assert!(report.downstream >= 40 * 1024 + 11);
    }

    #[tokio::test]
    async fn echo_loopback_h2() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cmd_key = test_cmd_key();
        tokio::spawn(async move {
            while let Ok((st, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Err(e) = serve_vmess_h2(st, cmd_key).await {
                        eprintln!("test server error: {e:#}");
                    }
                });
            }
        });

        let (client_io, test_end) = duplex(256 * 1024);
        // Client side replicates the post-tunnel sequence of the h2 arm (the TLS
        // face is covered by the pool_tls integration tests; here bare h2
        // exercises the chunk-stream read/write semantics)
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut stream = h2_tunnel(tcp, "localhost", "/").await.unwrap();
        let connector = test_connector(port, "h2");
        let mut session = connector.session("example.com", 443).unwrap();
        stream.write_all(&session.sealed_header).await.unwrap();
        stream.flush().await.unwrap();
        let (rr, ww) = tokio::io::split(stream);
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();
        let fwd = relay_vmess_stream(
            test_flow(client_io),
            rr,
            ww,
            &mut session.req_crypt,
            &mut session.resp_crypt,
            expect_v,
            &resp_keys,
        );
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(fwd, drive_echo(test_end))
        })
        .await
        .expect("loopback timed out");
        let (report, ()) = outcome;
        let report = report.expect("forward failed");
        assert!(report.upstream >= 40 * 1024 + 11);
        assert!(report.downstream >= 40 * 1024 + 11);
    }

    /// G0-4: VMess plaintext UDP loopback (command 0x02, one chunk per datagram,
    /// no terminator chunk). The server replicates xray's
    /// `AuthenticationWriter.writePacket`: single target per connection, one
    /// chunk per datagram; client `VmessUdpConnector::associate` +
    /// send_to/recv_from.
    #[tokio::test]
    async fn udp_loopback_command_02() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cmd_key = test_cmd_key();
        const ROUNDS: usize = 2;
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            if let Err(e) = serve_vmess_udp(st, cmd_key, ROUNDS).await {
                eprintln!("test server error: {e:#}");
            }
        });

        let connector = VmessUdpConnector::from_connector(&test_connector(port, "tcp"));
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Udp,
            },
            metadata: FlowMetadata::default(),
        };
        let decision = RouteDecision::direct("test".to_string());
        let relay = connector.associate(ctx.clone(), &decision).await.unwrap();

        // Small datagram + >16KiB large chunk (crossing chunk length
        // mask/padding boundaries)
        let msgs: Vec<Vec<u8>> = vec![b"hello udp vmess".to_vec(), vec![9u8; 40 * 1024]];
        for m in &msgs {
            relay.send_to(&ctx.target, m).await.unwrap();
            let mut buf = vec![0u8; m.len() + 64];
            let (tgt, n) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &m[..], "UDP loopback payload mismatch");
            assert_eq!(tgt.host, "example.com");
            assert_eq!(tgt.port, 443);
            assert_eq!(tgt.proto, TargetProto::Udp);
        }
    }

    #[tokio::test]
    async fn wrong_uuid_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // The server holds the cmdKey of a different uuid - the client's response
        // header open must fail; server decrypt failure disconnects -> client bind
        // fails -> stale redial -> second failure is Err
        let other = cmd_key_from_uuid(&[0xffu8; 16]);
        tokio::spawn(async move {
            while let Ok((st, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = serve_vmess_tcp(st, other).await;
                });
            }
        });

        let (client_io, test_end) = duplex(64 * 1024);
        drop(test_end);
        let connector = test_connector(port, "tcp");
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            connector.forward(test_flow(client_io)),
        )
        .await
        .expect("loopback timed out");
        assert!(res.is_err(), "wrong uuid must be rejected");
    }

    #[test]
    fn connector_rejects_alter_id() {
        let c = VmessConnector::new(
            "127.0.0.1".to_string(),
            1,
            TEST_UUID.to_string(),
            64,
            VmessSecurity::Aes128Gcm,
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        assert!(c.session("example.com", 443).is_err());
    }

    // ---- Test-side ws server (server frames are unmasked; parses into its own
    // message buffer) ----

    async fn ws_srv_handshake<S>(mut s: S) -> Result<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("connection closed during ws handshake");
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .ok_or_else(|| anyhow!("ws handshake missing Sec-WebSocket-Key"))?;
        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(super::super::ws::WS_MAGIC.as_bytes());
        let accept = BASE64.encode(hasher.finalize());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s.write_all(resp.as_bytes()).await?;
        s.flush().await?;
        Ok(s)
    }

    async fn ws_srv_read_frame<S>(s: &mut S) -> Result<Option<(bool, u8, Vec<u8>)>>
    where
        S: AsyncRead + Unpin,
    {
        let mut h = [0u8; 2];
        match s.read_exact(&mut h).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let fin = h[0] & 0x80 != 0;
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut e = [0u8; 2];
            s.read_exact(&mut e).await?;
            len = u16::from_be_bytes(e) as usize;
        } else if len == 127 {
            let mut e = [0u8; 8];
            s.read_exact(&mut e).await?;
            len = u64::from_be_bytes(e) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            s.read_exact(&mut mask).await?;
        }
        let mut p = vec![0u8; len];
        s.read_exact(&mut p).await?;
        if masked {
            for (i, b) in p.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok(Some((fin, opcode, p)))
    }

    /// One full binary message (continuation frames stitched); None = close
    async fn ws_srv_read_message<S>(s: &mut S) -> Result<Option<Vec<u8>>>
    where
        S: AsyncRead + Unpin,
    {
        let mut acc = Vec::new();
        loop {
            let Some((fin, op, p)) = ws_srv_read_frame(s).await? else {
                return Ok(None);
            };
            match op {
                0x8 => return Ok(None),
                0x2 | 0x0 => {
                    acc.extend_from_slice(&p);
                    if fin {
                        return Ok(Some(acc));
                    }
                }
                _ => {}
            }
        }
    }

    async fn ws_srv_write_frame<S>(s: &mut S, opcode: u8, p: &[u8]) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let mut out = Vec::with_capacity(p.len() + 10);
        out.push(0x80 | opcode);
        if p.len() <= 125 {
            out.push(p.len() as u8);
        } else if p.len() <= 65535 {
            out.push(126);
            out.extend_from_slice(&(p.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(p.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(p);
        s.write_all(&out).await?;
        s.flush().await?;
        Ok(())
    }

    struct WsSrvWriter<'a, S>(&'a mut S);

    #[async_trait]
    impl<S: AsyncWrite + Unpin + Send> ChunkWrite for WsSrvWriter<'_, S> {
        async fn put(&mut self, data: &[u8]) -> Result<()> {
            ws_srv_write_frame(self.0, 0x2, data).await
        }

        async fn finish(&mut self) -> Result<()> {
            Ok(())
        }
    }

    async fn serve_vmess_ws<S>(stream: S, cmd_key: [u8; 16]) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut s = ws_srv_handshake(stream).await?;
        let mut buf: Vec<u8> = Vec::new();

        async fn ensure<S>(s: &mut S, buf: &mut Vec<u8>, n: usize) -> Result<()>
        where
            S: AsyncRead + Unpin,
        {
            while buf.len() < n {
                match ws_srv_read_message(s).await? {
                    Some(m) => buf.extend_from_slice(&m),
                    None => anyhow::bail!("ws closed"),
                }
            }
            Ok(())
        }

        // Open the sealed request header envelope (16+18+8) from the message buffer
        ensure(&mut s, &mut buf, 42).await?;
        let auth_id: [u8; 16] = buf[..16].try_into().unwrap();
        let len_sealed: [u8; 18] = buf[16..34].try_into().unwrap();
        let conn_nonce: [u8; 8] = buf[34..42].try_into().unwrap();
        buf.drain(..42);
        let len_key = vmess_kdf16(&cmd_key, &[S_HDR_LEN_KEY, &auth_id, &conn_nonce]);
        let len_nonce = kdf_nonce12(&cmd_key, &[S_HDR_LEN_IV, &auth_id, &conn_nonce]);
        let len_aead = Aes128Gcm::new_from_slice(&len_key)?;
        let len_plain = len_aead
            .decrypt(
                Nonce::from_slice(&len_nonce),
                Payload {
                    msg: &len_sealed,
                    aad: &auth_id,
                },
            )
            .map_err(|_| anyhow!("length block open failed"))?;
        let pay_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        ensure(&mut s, &mut buf, pay_len + 16).await?;
        let pay_sealed: Vec<u8> = buf.drain(..pay_len + 16).collect();
        let pay_key = vmess_kdf16(&cmd_key, &[S_HDR_PAY_KEY, &auth_id, &conn_nonce]);
        let pay_nonce = kdf_nonce12(&cmd_key, &[S_HDR_PAY_IV, &auth_id, &conn_nonce]);
        let pay_aead = Aes128Gcm::new_from_slice(&pay_key)?;
        let plain = pay_aead
            .decrypt(
                Nonce::from_slice(&pay_nonce),
                Payload {
                    msg: &pay_sealed,
                    aad: &auth_id,
                },
            )
            .map_err(|_| anyhow!("header block open failed"))?;
        let req = parse_request_plain(&plain)?;

        // Write the response header back in one frame
        ws_srv_write_frame(&mut s, 0x2, &build_response_header(&req)?).await?;

        // Chunk echo (parsed independently from the message buffer - cross-checked
        // against the client's draw order)
        let mut up = ChunkCrypt::new(req.security, &req.req_key, &req.req_iv)?;
        let mut down = ChunkCrypt::derive_response(req.security, &req.req_key, &req.req_iv)?;
        loop {
            ensure(&mut s, &mut buf, 2).await?;
            let padding = up.next_padding();
            let mask = up.next_mask();
            let size = u16::from_be_bytes([buf[0], buf[1]]) ^ mask;
            buf.drain(..2);
            if size == 16 + padding {
                break;
            }
            ensure(&mut s, &mut buf, size as usize).await?;
            let body: Vec<u8> = buf.drain(..size as usize).collect();
            let plain_len = size as usize - padding as usize - 16;
            let nonce = up.next_nonce();
            let chunk_plain = up.aead.open(&nonce, &body[..plain_len + 16])?;
            write_chunk(&mut down, &mut WsSrvWriter(&mut s), &chunk_plain).await?;
        }
        write_chunk(&mut down, &mut WsSrvWriter(&mut s), &[]).await?;
        Ok(())
    }

    // ---- Test-side h2 server (bare TCP loopback; after responding 200 it reuses
    //      the serve_vmess_tcp protocol stage via the H2Stream face - the same
    //      raw byte-stream read order as the production h2 arm) ----
    use crate::outbound::h2::H2Stream;

    async fn serve_vmess_h2<S>(stream: S, cmd_key: [u8; 16]) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut conn = h2::server::handshake(stream).await?;
        // The h2 connection driver must stay in the accept loop's task (while
        // awaiting body.data() someone must keep advancing the connection,
        // otherwise the socket stops being read and both directions hang);
        // per-stream independent spawn, stream ops woken by the connection task
        while let Some(req) = conn.accept().await {
            let (req, mut respond) = req?;
            assert_eq!(req.method(), http::Method::POST);
            tokio::spawn(async move {
                let response = http::Response::builder().status(200).body(()).unwrap();
                let send = respond.send_response(response, false).unwrap();
                let mut h2 = H2Stream::from_parts(send, req.into_body());
                let res = serve_vmess_tcp(&mut h2, cmd_key).await;
                // The protocol stage only writes the terminator chunk without
                // shutdown (in the TCP context the socket closes when the task
                // ends); in the h2 context a dropped stream missing END_STREAM
                // would RST the client's read/write halves - send it after finishing
                let _ = h2.shutdown().await;
                if let Err(e) = res {
                    eprintln!("h2 vmess protocol stage error: {e:#}");
                }
            });
        }
        Ok(())
    }

    // ---------- Server-side mirror primitives (RIL-137, reused by
    // inbound/vmess.rs) ----------

    /// Sealed-header open round-trip: det seal -> streaming two-stage open
    /// (length block -> header block) matches byte for byte; authID timestamp
    /// opens and reads back in-window
    #[test]
    fn server_open_roundtrip_and_authid_timestamp() {
        let cmd_key = test_cmd_key();
        let plain = b"ril137 server open roundtrip header";
        let (sealed, auth_id) =
            seal_vmess_aead_header_det(&cmd_key, plain, 1_700_000_000, [1, 2, 3, 4], [5u8; 8])
                .expect("det seal");

        // Streaming two stages: 42-byte header -> length -> header block
        let (pay_len, opened_auth_id, conn_nonce) =
            open_vmess_header_len_block(&cmd_key, &sealed).expect("length block open");
        assert_eq!(opened_auth_id, auth_id, "authID match");
        assert_eq!(conn_nonce, [5u8; 8], "connNonce match");
        assert_eq!(
            sealed.len(),
            42 + pay_len + AEAD_OVERHEAD,
            "sealed header total length"
        );
        let plain2 =
            open_vmess_header_pay_block(&cmd_key, &opened_auth_id, &conn_nonce, &sealed[42..])
                .expect("header block open");
        assert_eq!(plain2, plain, "plaintext header matches byte for byte");

        // authID content face: timestamp open-read + CRC pass
        let ts = auth_id_timestamp(&cmd_key, &auth_id).expect("authID open");
        assert_eq!(ts, 1_700_000_000, "timestamp read back");
    }

    /// Foreign-credential authID rejection: fails the CRC fast filter (an authID
    /// derived from another cmdKey cannot be opened)
    #[test]
    fn authid_timestamp_refuses_foreign_key() {
        let auth_id = {
            let cmd_key = test_cmd_key();
            let (_, id) =
                seal_vmess_aead_header_det(&cmd_key, b"x", 1_700_000_000, [0u8; 4], [0u8; 8])
                    .expect("det seal");
            id
        };
        let foreign: [u8; 16] = *b"foreign-key-16B!";
        let err =
            auth_id_timestamp(&foreign, &auth_id).expect_err("foreign credential must be rejected");
        assert!(format!("{err:#}").contains("CRC"), "{err:#}");
    }

    /// Response-header seal shape is consumable by the client read face: correct
    /// V passes, wrong V is named in the rejection
    #[tokio::test]
    async fn response_header_seals_client_readable() {
        let req_key = *KEY16;
        let req_iv: [u8; 16] = hx(IV16_HEX).try_into().expect("IV16");
        let keys = RespHeaderKeys::derive(&req_key, &req_iv);
        let sealed = seal_response_header(&keys, 0x2a).expect("response header seal");

        // Client read face (StreamSrc test source) - correct V passes
        let mut src = std::io::Cursor::new(sealed.clone());
        read_response_header(&mut StreamSrc(&mut src), 0x2a, &keys)
            .await
            .expect("correct V echo passes");
        // Wrong V named rejection
        let mut src = std::io::Cursor::new(sealed);
        let err = read_response_header(&mut StreamSrc(&mut src), 0x2b, &keys)
            .await
            .expect_err("wrong V must be rejected");
        assert!(format!("{err:#}").contains("response auth byte"), "{err:#}");
    }
}
