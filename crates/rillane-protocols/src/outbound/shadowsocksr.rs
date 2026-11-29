//! ShadowsocksR (SSR) egress connector implementation (RIL-115, first segment: TCP client side)
//!
//! Source of truth = breakwa11's own manyuser branch (Apache-2.0 reference implementation, evidence
//! chain in `protocol-backends.md#shadowsocksr`):
//! `shadowsocks/encrypt.py` (EVP_BytesToKey-MD5 stream ciphers + streamed IV emission/consumption),
//! the `auth_aes128_sha1` class in `obfsplugin/auth.py` (`auth_aes128_md5` /
//! `auth_aes128_sha1` — both methods share this class, differing only in salt/hash function),
//! `obfsplugin/http_simple.py` (GET disguise).
//!
//! This file is an original implementation, mirroring the references byte for byte; the GPL C source was
//! not read and nothing is derived from it.
//! Peer acceptance = local GPL ssr-server process (out-of-process black box, mieru/mita precedent).
//!
//! First-segment scope (see todo.md RIL-115):
//! - Stream ciphers: aes-128/192/256-cfb, aes-128/192/256-ctr, chacha20-ietf, rc4-md5
//! - Protocol: auth_aes128_md5 / auth_aes128_sha1 (auth_aes128_sha1 class)
//! - Obfuscation: plain, http_simple
//! - Not delivered (later segments): tls1.2_ticket_auth, auth_chain_a/b, auth_sha1_v4,
//!   UDP side, server side.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use md5::Digest as _;
use rand::{Rng, RngCore};
use rillane_core::{EgressConnector, Flow, FlowReport};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

// ---------------------------------------------------------------------------
// Common utilities: EVP_BytesToKey (count=1, MD5 chain) and HMAC
// ---------------------------------------------------------------------------

/// `EVP_BytesToKey` (OpenSSL count=1 semantics, per `encrypt.py::EVP_BytesToKey`):
/// m[0]=MD5(pw), m[i]=MD5(m[i-1]+pw), until `key_len+iv_len` bytes;
/// key=ms[..key_len]，iv=ms[key_len..key_len+iv_len]。
pub fn evp_bytes_to_key_md5(password: &[u8], key_len: usize, iv_len: usize) -> (Vec<u8>, Vec<u8>) {
    let need = key_len + iv_len;
    let mut ms: Vec<u8> = Vec::with_capacity(need);
    let mut prev: Option<Vec<u8>> = None;
    let mut i: usize = 0;
    while ms.len() < need {
        let mut data: Vec<u8> = Vec::new();
        if i > 0 {
            data.extend_from_slice(prev.as_ref().expect("first block always set"));
        }
        data.extend_from_slice(password);
        let digest = md5::Md5::digest(&data);
        ms.extend_from_slice(&digest);
        prev = Some(digest.to_vec());
        i += 1;
    }
    let key = ms[..key_len].to_vec();
    let iv = ms[key_len..key_len + iv_len].to_vec();
    (key, iv)
}

/// Protocol hash function kind (determines the salt and HMAC surface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    Md5,
    Sha1,
}

impl HashKind {
    /// Protocol salt (`auth_aes128_md5` → `b"auth_aes128_md5"`, 14B;
    /// `auth_aes128_sha1` → `b"auth_aes128_sha1"`, 15B).
    pub fn salt(self) -> &'static [u8] {
        match self {
            HashKind::Md5 => b"auth_aes128_md5",
            HashKind::Sha1 => b"auth_aes128_sha1",
        }
    }

    /// HMAC (`hmac` 0.12; HMAC accepts keys of any length, construction cannot fail).
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        use hmac::Mac as _;
        match self {
            HashKind::Md5 => {
                use md5::Md5;
                let mut mac = hmac::Hmac::<Md5>::new_from_slice(key).expect("hmac md5 key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            HashKind::Sha1 => {
                use sha1::Sha1;
                let mut mac = hmac::Hmac::<Sha1>::new_from_slice(key).expect("hmac sha1 key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }

    /// Message digest (for the rc4-md5 RC4 key and auth user_key derivation).
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashKind::Md5 => md5::Md5::digest(data).to_vec(),
            HashKind::Sha1 => sha1::Sha1::digest(data).to_vec(),
        }
    }
}

// ---------------------------------------------------------------------------
// Stream ciphers (legacy, EVP_BytesToKey-MD5 key derivation; per encrypt.py + crypto/)
// ---------------------------------------------------------------------------

/// Stream cipher kind (first-segment scope; the ciphers table from `encrypt.py` + `crypto/` implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrCipher {
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Chacha20Ietf,
    Rc4Md5,
}

impl SsrCipher {
    /// Parse by method name (config surface convention).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "aes-128-cfb" => SsrCipher::Aes128Cfb,
            "aes-192-cfb" => SsrCipher::Aes192Cfb,
            "aes-256-cfb" => SsrCipher::Aes256Cfb,
            "aes-128-ctr" => SsrCipher::Aes128Ctr,
            "aes-192-ctr" => SsrCipher::Aes192Ctr,
            "aes-256-ctr" => SsrCipher::Aes256Ctr,
            "chacha20-ietf" => SsrCipher::Chacha20Ietf,
            "rc4-md5" => SsrCipher::Rc4Md5,
            _ => return None,
        })
    }

    pub fn key_len(self) -> usize {
        match self {
            SsrCipher::Aes128Cfb | SsrCipher::Aes128Ctr | SsrCipher::Rc4Md5 => 16,
            SsrCipher::Aes192Cfb | SsrCipher::Aes192Ctr => 24,
            SsrCipher::Aes256Cfb | SsrCipher::Aes256Ctr | SsrCipher::Chacha20Ietf => 32,
        }
    }

    pub fn iv_len(self) -> usize {
        match self {
            SsrCipher::Chacha20Ietf => 12,
            _ => 16,
        }
    }
}

/// Symmetric stream ciphers (the three non-CFB kinds; encryption and decryption share apply_keystream).
enum SymCipher {
    Ctr128(ctr::Ctr128BE<aes::Aes128>),
    Ctr192(ctr::Ctr128BE<aes::Aes192>),
    Ctr256(ctr::Ctr128BE<aes::Aes256>),
    ChaCha20(chacha20::ChaCha20),
    Rc4(rc4::Rc4<rc4::consts::U16>),
}

impl SymCipher {
    fn apply_keystream(&mut self, buf: &mut [u8]) {
        use cfb_mode::cipher::StreamCipher as _;
        match self {
            SymCipher::Ctr128(c) => c.apply_keystream(buf),
            SymCipher::Ctr192(c) => c.apply_keystream(buf),
            SymCipher::Ctr256(c) => c.apply_keystream(buf),
            SymCipher::ChaCha20(c) => c.apply_keystream(buf),
            SymCipher::Rc4(c) => c.apply_keystream(buf),
        }
    }
}

/// Encryption direction state.
enum CipherEnc {
    Aes128Cfb(cfb_mode::BufEncryptor<aes::Aes128>),
    Aes192Cfb(cfb_mode::BufEncryptor<aes::Aes192>),
    Aes256Cfb(cfb_mode::BufEncryptor<aes::Aes256>),
    Sym(SymCipher),
}

impl CipherEnc {
    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            CipherEnc::Aes128Cfb(c) => c.encrypt(buf),
            CipherEnc::Aes192Cfb(c) => c.encrypt(buf),
            CipherEnc::Aes256Cfb(c) => c.encrypt(buf),
            CipherEnc::Sym(s) => s.apply_keystream(buf),
        }
    }
}

/// Decryption direction state.
enum CipherDec {
    Aes128Cfb(cfb_mode::BufDecryptor<aes::Aes128>),
    Aes192Cfb(cfb_mode::BufDecryptor<aes::Aes192>),
    Aes256Cfb(cfb_mode::BufDecryptor<aes::Aes256>),
    Sym(SymCipher),
}

impl CipherDec {
    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            CipherDec::Aes128Cfb(c) => c.decrypt(buf),
            CipherDec::Aes192Cfb(c) => c.decrypt(buf),
            CipherDec::Aes256Cfb(c) => c.decrypt(buf),
            CipherDec::Sym(s) => s.apply_keystream(buf),
        }
    }
}

/// Build the encryption direction (per `Encryptor.__init__`: rc4-md5's RC4 key=MD5(key+iv)).
fn build_enc(kind: SsrCipher, key: &[u8], iv: &[u8]) -> Result<CipherEnc> {
    use aes::cipher::KeyIvInit as _;
    use rc4::KeyInit as _;
    let k = |t: &str| anyhow!("SSR cipher stream cipher init failed: {t}");
    Ok(match kind {
        SsrCipher::Aes128Cfb => CipherEnc::Aes128Cfb(
            cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(|_| k("aes-128-cfb"))?,
        ),
        SsrCipher::Aes192Cfb => CipherEnc::Aes192Cfb(
            cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(|_| k("aes-192-cfb"))?,
        ),
        SsrCipher::Aes256Cfb => CipherEnc::Aes256Cfb(
            cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(|_| k("aes-256-cfb"))?,
        ),
        SsrCipher::Aes128Ctr => CipherEnc::Sym(SymCipher::Ctr128(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-128-ctr"))?,
        )),
        SsrCipher::Aes192Ctr => CipherEnc::Sym(SymCipher::Ctr192(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-192-ctr"))?,
        )),
        SsrCipher::Aes256Ctr => CipherEnc::Sym(SymCipher::Ctr256(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-256-ctr"))?,
        )),
        SsrCipher::Chacha20Ietf => CipherEnc::Sym(SymCipher::ChaCha20(
            chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| k("chacha20-ietf"))?,
        )),
        SsrCipher::Rc4Md5 => {
            let rc4key = md5::Md5::digest([key, iv].concat());
            CipherEnc::Sym(SymCipher::Rc4(
                rc4::Rc4::new_from_slice(&rc4key).map_err(|_| k("rc4-md5"))?,
            ))
        }
    })
}

/// Build the decryption direction (rc4-md5's RC4 key=MD5(key+iv), iv=the cipher_iv consumed from the wire head).
fn build_dec(kind: SsrCipher, key: &[u8], iv: &[u8]) -> Result<CipherDec> {
    use aes::cipher::KeyIvInit as _;
    use rc4::KeyInit as _;
    let k = |t: &str| anyhow!("SSR cipher stream cipher init failed: {t}");
    Ok(match kind {
        SsrCipher::Aes128Cfb => CipherDec::Aes128Cfb(
            cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(|_| k("aes-128-cfb"))?,
        ),
        SsrCipher::Aes192Cfb => CipherDec::Aes192Cfb(
            cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(|_| k("aes-192-cfb"))?,
        ),
        SsrCipher::Aes256Cfb => CipherDec::Aes256Cfb(
            cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(|_| k("aes-256-cfb"))?,
        ),
        SsrCipher::Aes128Ctr => CipherDec::Sym(SymCipher::Ctr128(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-128-ctr"))?,
        )),
        SsrCipher::Aes192Ctr => CipherDec::Sym(SymCipher::Ctr192(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-192-ctr"))?,
        )),
        SsrCipher::Aes256Ctr => CipherDec::Sym(SymCipher::Ctr256(
            ctr::Ctr128BE::new_from_slices(key, iv).map_err(|_| k("aes-256-ctr"))?,
        )),
        SsrCipher::Chacha20Ietf => CipherDec::Sym(SymCipher::ChaCha20(
            chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| k("chacha20-ietf"))?,
        )),
        SsrCipher::Rc4Md5 => {
            let rc4key = md5::Md5::digest([key, iv].concat());
            CipherDec::Sym(SymCipher::Rc4(
                rc4::Rc4::new_from_slice(&rc4key).map_err(|_| k("rc4-md5"))?,
            ))
        }
    })
}

/// Bidirectional stream cipher state (per `Encryptor`: encrypt emits a per-connection random cipher_iv on the first call;
/// decrypt consumes the peer's cipher_iv at the head of the stream before initializing the decipher).
pub struct SsrCipherState {
    kind: SsrCipher,
    key: Vec<u8>,
    iv: Vec<u8>,
    enc: Option<CipherEnc>,
    dec: Option<CipherDec>,
    iv_sent: bool,
    /// Decrypt-side IV consumption buffer (per `Encryptor.iv_buf`).
    dec_buf: Vec<u8>,
}

impl SsrCipherState {
    pub fn new(kind: SsrCipher, key: Vec<u8>, iv: Vec<u8>) -> Self {
        let enc = Some(build_enc(kind, &key, &iv).expect("build enc"));
        Self {
            kind,
            key,
            iv,
            enc,
            dec: None,
            iv_sent: false,
            dec_buf: Vec::new(),
        }
    }

    /// Encrypt: on the first call emits the `cipher_iv` before the plaintext/ciphertext (random per connection, see `SsrEngine::new`).
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(data.len() + 16);
        if !self.iv_sent {
            out.extend_from_slice(&self.iv);
            self.iv_sent = true;
        }
        let mut ct = data.to_vec();
        self.enc.as_mut().expect("enc").apply(&mut ct);
        out.extend(ct);
        Ok(out)
    }

    /// Decrypt: consumes the first `iv_len` bytes of the stream as the decipher IV, then decrypts in streaming fashion.
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if self.dec.is_none() {
            self.dec_buf.extend_from_slice(data);
            let iv_len = self.kind.iv_len();
            if self.dec_buf.len() <= iv_len {
                return Ok(Vec::new());
            }
            let iv: Vec<u8> = self.dec_buf[..iv_len].to_vec();
            self.dec_buf.drain(..iv_len);
            self.dec = Some(build_dec(self.kind, &self.key, &iv)?);
            // First segment decrypts only the remainder after the iv; data must not be appended again (the iv has been stripped from it)
            let mut pt = std::mem::take(&mut self.dec_buf);
            self.dec.as_mut().expect("dec").apply(&mut pt);
            return Ok(pt);
        }
        let mut pt = data.to_vec();
        self.dec.as_mut().expect("dec").apply(&mut pt);
        Ok(pt)
    }
}

// ---------------------------------------------------------------------------
// Protocol: auth_aes128_md5 / auth_aes128_sha1 (auth.py's auth_aes128_sha1 class)
// ---------------------------------------------------------------------------

/// SSR target address header length (`plain.py::get_head_size` convention).
pub fn get_head_size(buf: &[u8], def: usize) -> usize {
    if buf.len() < 2 {
        return def;
    }
    match buf[0] & 0x7 {
        1 => 7,
        4 => 19,
        3 => 4 + buf[1] as usize,
        _ => def,
    }
}

/// Build the SSR target address header (ATYP+ADDR+PORT, per the tcprelay client's `parse_header`).
pub fn build_ssr_head(host: &str, port: u16) -> Result<Vec<u8>> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let mut h = vec![1u8];
        h.extend_from_slice(&ip.octets());
        h.extend_from_slice(&port.to_be_bytes());
        return Ok(h);
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        let mut h = vec![4u8];
        h.extend_from_slice(&ip.octets());
        h.extend_from_slice(&port.to_be_bytes());
        return Ok(h);
    }
    let d = host.as_bytes();
    if d.is_empty() || d.len() > 255 {
        bail!("SSR target domain length invalid: {host}");
    }
    let mut h = vec![3u8, d.len() as u8];
    h.extend_from_slice(d);
    h.extend_from_slice(&port.to_be_bytes());
    Ok(h)
}

/// Per `tcprelay.TCP_MSS`: NETWORK_MTU-40 = 1460 (client default).
const TCP_MSS: usize = 1460;
/// Per `tcprelay.BUF_SIZE - overhead`: 32768-9 (auth_aes128 surface overhead=9).
const RECV_BUFFER_SIZE: usize = 32759;

/// auth_aes128_sha1-class client state (per auth.py lines 440-626).
pub struct AuthClient {
    hash: HashKind,
    salt: &'static [u8],
    unit_len: usize,
    has_sent_header: bool,
    pack_id: u32,
    recv_id: u32,
    /// User key (set on the first pack_auth_data call; falls back to cipher_key if unset).
    user_key: Option<Vec<u8>>,
    /// client_post_decrypt frame buffer.
    recv_buf: Vec<u8>,
    local_client_id: Vec<u8>,
    connection_id: u32,
    /// server_info surface: cipher_iv + cipher_key (the mac_key for pack_auth_data).
    iv: Vec<u8>,
    key: Vec<u8>,
    protocol_param: Vec<u8>,
}

impl AuthClient {
    pub fn new(hash: HashKind, iv: Vec<u8>, key: Vec<u8>, protocol_param: Vec<u8>) -> Self {
        Self {
            hash,
            salt: hash.salt(),
            unit_len: 8100,
            has_sent_header: false,
            pack_id: 1,
            recv_id: 1,
            user_key: None,
            recv_buf: Vec::new(),
            local_client_id: Vec::new(),
            connection_id: 0,
            iv,
            key,
            protocol_param,
        }
    }

    /// trapezoid_random_float (per auth.py 490-495).
    fn trapezoid_random_float(&self, rng: &mut dyn RngCore, d: f64) -> f64 {
        if d == 0.0 {
            return rng.gen::<f64>();
        }
        let s: f64 = rng.gen::<f64>();
        let a = 1.0 - d;
        ((a * a + 4.0 * d * s).sqrt() - a) / (2.0 * d)
    }

    fn trapezoid_random_int(&self, rng: &mut dyn RngCore, max_val: i64, d: f64) -> i64 {
        let v = self.trapezoid_random_float(rng, d);
        (v * max_val as f64) as i64
    }

    /// rnd_data_len (per auth.py 501-514; endianness and endpoints checked line by line).
    fn rnd_data_len(&self, rng: &mut dyn RngCore, buf_size: usize, full_buf_size: usize) -> i64 {
        if full_buf_size >= RECV_BUFFER_SIZE {
            return 0;
        }
        let rev_len = TCP_MSS as i64 - buf_size as i64 - 9;
        if rev_len == 0 {
            return 0;
        }
        if rev_len < 0 {
            if rev_len > -(TCP_MSS as i64) {
                return self.trapezoid_random_int(rng, rev_len + TCP_MSS as i64, -0.3);
            }
            return (rng.gen::<u8>() as i64) % 32;
        }
        if buf_size > 900 {
            let mut b = [0u8; 2];
            rng.fill_bytes(&mut b);
            return (u16::from_be_bytes(b) as i64) % rev_len;
        }
        self.trapezoid_random_int(rng, rev_len, -0.3)
    }

    /// rnd_data (per auth.py 516-522).
    fn rnd_data(&self, rng: &mut dyn RngCore, buf_size: usize, full_buf_size: usize) -> Vec<u8> {
        let data_len = self.rnd_data_len(rng, buf_size, full_buf_size);
        if data_len < 128 {
            let mut out = vec![(data_len + 1) as u8];
            let mut rnd = vec![0u8; data_len as usize];
            rng.fill_bytes(&mut rnd);
            out.extend(rnd);
            return out;
        }
        let mut out = vec![255u8];
        out.extend_from_slice(&((data_len + 1) as u16).to_le_bytes());
        let mut rnd = vec![0u8; (data_len - 2) as usize];
        rng.fill_bytes(&mut rnd);
        out.extend(rnd);
        out
    }

    /// pack_data (per auth.py 524-532; deterministic core, padding is the caller-injected
    /// rnd_data output, to enable byte-level vector tests).
    fn pack_data_inner(&self, buf: &[u8], padding: &[u8]) -> Vec<u8> {
        let mut data: Vec<u8> = padding.to_vec();
        data.extend_from_slice(buf);
        let data_len = (data.len() + 8) as u16;
        let mut mac_key: Vec<u8> = self.user_key.clone().expect("user_key set").to_vec();
        mac_key.extend_from_slice(&self.pack_id.to_le_bytes());
        let mac = self.hash.hmac(&mac_key, &data_len.to_le_bytes());
        let mut frame: Vec<u8> = data_len.to_le_bytes().to_vec();
        frame.extend_from_slice(&mac[..2]);
        frame.extend(data);
        let trailer = self.hash.hmac(&mac_key, &frame);
        frame.extend_from_slice(&trailer[..4]);
        frame
    }

    fn pack_data(&mut self, rng: &mut dyn RngCore, buf: &[u8], full_buf_size: usize) -> Vec<u8> {
        let padding = self.rnd_data(rng, buf.len(), full_buf_size);
        let frame = self.pack_data_inner(buf, &padding);
        self.pack_id = self.pack_id.wrapping_add(1);
        frame
    }

    /// pack_auth_data deterministic core (per auth.py 534-562; random values: rnd_len, uid,
    /// check_head first byte, rnd padding — all injected by the caller).
    fn pack_auth_data_inner(
        &self,
        auth_data: &[u8],
        buf: &[u8],
        rnd_len: usize,
        uid: &[u8],
        check_head_byte: u8,
        rnd_pad: &[u8],
    ) -> Vec<u8> {
        // data = auth_data(12) + data_len(2) + rnd_len(2) = 16B
        let data_len = (7 + 4 + 16 + 4 + buf.len() + rnd_len + 4) as u16;
        let mut data = auth_data.to_vec();
        data.extend_from_slice(&data_len.to_le_bytes());
        data.extend_from_slice(&(rnd_len as u16).to_le_bytes());

        // AES-128-CBC single block (streaming without padding, EVP_CipherUpdate-only):
        // key = EVP_BytesToKey(b64(user_key)+salt, 16, 16).key = MD5(b64+salt);
        // iv = 16 zero bytes (the zeros iv explicitly passed by Encryptor)
        let user_key = self.user_key.clone().expect("user_key set");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&user_key);
        let mut pw = b64.into_bytes();
        pw.extend_from_slice(self.salt);
        let aes_key = md5::Md5::digest(&pw);
        let block = aes_cbc_encrypt_block(&data[..16], &aes_key);

        // mid = uid + enc_block(16) + HMAC(iv+key, mid)[:4]
        let mut mac_key = self.iv.clone();
        mac_key.extend_from_slice(&self.key);
        let mut mid = uid.to_vec();
        mid.extend_from_slice(&block);
        let mac = self.hash.hmac(&mac_key, &mid);
        mid.extend_from_slice(&mac[..4]);

        // check_head = byte(1) + HMAC(mac_key, byte)[:6]
        let mut check_head = vec![check_head_byte];
        let ch_mac = self.hash.hmac(&mac_key, &check_head);
        check_head.extend_from_slice(&ch_mac[..6]);

        // out = check_head + mid + rnd_pad + buf + HMAC(user_key, out)[:4]
        let mut out = check_head;
        out.extend_from_slice(&mid);
        out.extend_from_slice(rnd_pad);
        out.extend_from_slice(buf);
        let trailer = self.hash.hmac(&user_key, &out);
        out.extend_from_slice(&trailer[..4]);
        out
    }

    fn pack_auth_data(&mut self, rng: &mut dyn RngCore, auth_data: &[u8], buf: &[u8]) -> Vec<u8> {
        if buf.is_empty() {
            return Vec::new();
        }
        let rnd_len = if buf.len() > 400 {
            let mut b = [0u8; 2];
            rng.fill_bytes(&mut b);
            u16::from_le_bytes(b) as usize % 512
        } else {
            let mut b = [0u8; 2];
            rng.fill_bytes(&mut b);
            u16::from_le_bytes(b) as usize % 1024
        };
        // uid / user_key: customized when protocol_param is `uid:password`, otherwise random 4B
        let (uid, user_key) = match parse_protocol_param(&self.protocol_param) {
            Some((uid_int, pw)) => {
                let uk = self.hash.digest(pw.as_bytes());
                (uid_int.to_le_bytes().to_vec(), uk)
            }
            None => {
                let mut uid = [0u8; 4];
                rng.fill_bytes(&mut uid);
                (uid.to_vec(), self.key.clone())
            }
        };
        self.user_key = Some(user_key.clone());
        let check_head_byte = rng.gen::<u8>();
        let mut rnd_pad = vec![0u8; rnd_len];
        rng.fill_bytes(&mut rnd_pad);
        self.pack_auth_data_inner(auth_data, buf, rnd_len, &uid, check_head_byte, &rnd_pad)
    }

    /// auth_data (per auth.py 564-575).
    fn auth_data(&mut self, rng: &mut dyn RngCore) -> Vec<u8> {
        let utc_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        if self.connection_id > 0xFF000000 {
            self.local_client_id.clear();
        }
        if self.local_client_id.is_empty() {
            self.local_client_id = vec![0u8; 4];
            rng.fill_bytes(&mut self.local_client_id);
            let mut id4 = [0u8; 4];
            rng.fill_bytes(&mut id4);
            self.connection_id = u32::from_le_bytes(id4) & 0x00FF_FFFF;
        }
        self.connection_id = self.connection_id.wrapping_add(1);
        let mut out = utc_time.to_le_bytes().to_vec();
        out.extend_from_slice(&self.local_client_id);
        out.extend_from_slice(&self.connection_id.to_le_bytes());
        out
    }

    /// client_pre_encrypt (per auth.py 577-592).
    pub fn client_pre_encrypt(&mut self, rng: &mut dyn RngCore, buf: &[u8]) -> Vec<u8> {
        let mut ret: Vec<u8> = Vec::new();
        let ogn_data_len = buf.len();
        let mut rest = buf;
        if !self.has_sent_header {
            let head_size = get_head_size(rest, 30);
            let datalen = rest.len().min(rng.gen_range(0usize..=31) + head_size);
            let auth = self.auth_data(rng);
            ret.extend(self.pack_auth_data(rng, &auth, &rest[..datalen]));
            rest = &rest[datalen..];
            self.has_sent_header = true;
        }
        while rest.len() > self.unit_len {
            ret.extend(self.pack_data(rng, &rest[..self.unit_len], ogn_data_len));
            rest = &rest[self.unit_len..];
        }
        ret.extend(self.pack_data(rng, rest, ogn_data_len));
        ret
    }

    /// client_post_decrypt (per auth.py 593-626; HMAC failure breaks the link — client-side
    /// raw_trans semantics are server-only; a client error is fatal).
    pub fn client_post_decrypt(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        self.recv_buf.extend_from_slice(buf);
        let mut out: Vec<u8> = Vec::new();
        while self.recv_buf.len() > 4 {
            let mut mac_key = self.user_key.clone().expect("user_key set").to_vec();
            mac_key.extend_from_slice(&self.recv_id.to_le_bytes());
            let mac = self.hash.hmac(&mac_key, &self.recv_buf[..2]);
            if mac[..2] != self.recv_buf[2..4] {
                bail!("SSR client_post_decrypt MAC mismatch");
            }
            let length = u16::from_le_bytes([self.recv_buf[0], self.recv_buf[1]]) as usize;
            if !(7..8192).contains(&length) {
                bail!("SSR client_post_decrypt frame length invalid: {length}");
            }
            if length > self.recv_buf.len() {
                break;
            }
            let trailer = self.hash.hmac(&mac_key, &self.recv_buf[..length - 4]);
            if trailer[..4] != self.recv_buf[length - 4..length] {
                bail!("SSR client_post_decrypt checksum mismatch");
            }
            self.recv_id = self.recv_id.wrapping_add(1);
            let mut pos = self.recv_buf[4] as usize;
            if pos < 255 {
                pos += 4;
            } else {
                pos = u16::from_le_bytes([self.recv_buf[5], self.recv_buf[6]]) as usize + 4;
            }
            out.extend_from_slice(&self.recv_buf[pos..length - 4]);
            self.recv_buf.drain(..length);
        }
        Ok(out)
    }
}

/// AES-128-CBC single-block encryption (streaming without padding convention; with iv=16 zero bytes CBC is exactly
/// single-block codebook encryption).
fn aes_cbc_encrypt_block(data: &[u8], key: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes128::new_from_slice(key).expect("aes-128 key 16B");
    let mut block = aes::cipher::Block::<aes::Aes128>::clone_from_slice(data);
    cipher.encrypt_block(&mut block);
    block.to_vec()
}

/// `protocol_param` parsing (`uid:password` form; per auth.py 545-553).
fn parse_protocol_param(param: &[u8]) -> Option<(u32, String)> {
    if !param.contains(&b':') {
        return None;
    }
    let idx = param.iter().position(|&b| b == b':')?;
    let uid_str = std::str::from_utf8(&param[..idx]).ok()?;
    let uid: u32 = uid_str.parse().ok()?;
    let pw = String::from_utf8_lossy(&param[idx + 1..]).into_owned();
    Some((uid, pw))
}

// ---------------------------------------------------------------------------
// Obfuscation: plain + http_simple (per obfsplugin/plain.py, http_simple.py)
// ---------------------------------------------------------------------------

/// Obfuscation kind (first-segment scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsKind {
    Plain,
    HttpSimple,
}

impl ObfsKind {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "plain" => ObfsKind::Plain,
            "http_simple" | "http_simple_compatible" => ObfsKind::HttpSimple,
            _ => return None,
        })
    }
}

/// http_simple client obfuscation state (per http_simple.py 57-145).
pub struct HttpSimpleObfs {
    has_sent_header: bool,
    has_recv_header: bool,
    obfs_param: Vec<u8>,
    host: String,
    port: u16,
}

/// Per `http_simple.user_agent` (fixed list, pick one at random).
const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:40.0) Gecko/20100101 Firefox/40.0",
    "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:40.0) Gecko/20100101 Firefox/44.0",
    "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/41.0.2228.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/535.11 (KHTML, like Gecko) Ubuntu/11.10 Chromium/27.0.1453.93 Chrome/27.0.1453.93 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0",
    "Mozilla/5.0 (compatible; WOW64; MSIE 10.0; Windows NT 6.2)",
    "Mozilla/5.0 (Windows; U; Windows NT 6.1; en-US) AppleWebKit/533.20.25 (KHTML, like Gecko) Version/5.0.4 Safari/533.20.27",
    "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.3; Trident/7.0; .NET4.0E; .NET4.0C)",
    "Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko",
    "Mozilla/5.0 (Linux; Android 4.4; Nexus 5 Build/BuildID) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/30.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPad; CPU OS 5_0 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.0 Mobile/9A334 Safari/7534.48.3",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 5_0 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.0 Mobile/9A334 Safari/7534.48.3",
];

/// Percent encoding (per http_simple.encode_head: hexlify byte by byte → lowercase `%HH`).
fn percent_encode(buf: &[u8]) -> String {
    buf.iter().map(|b| format!("%{b:02x}")).collect()
}

impl HttpSimpleObfs {
    pub fn new(obfs_param: Vec<u8>, host: String, port: u16) -> Self {
        Self {
            has_sent_header: false,
            has_recv_header: false,
            obfs_param,
            host,
            port,
        }
    }

    /// client_encode (per http_simple.py 82-107; GET variant).
    pub fn client_encode(
        &mut self,
        rng: &mut dyn RngCore,
        buf: &[u8],
        iv_len: usize,
        head_len: usize,
    ) -> Vec<u8> {
        if self.has_sent_header {
            return buf.to_vec();
        }
        let head_size = iv_len + head_len;
        let headlen = if buf.len() > head_size + 64 {
            head_size + rng.gen_range(0usize..=64)
        } else {
            buf.len()
        };
        let headdata = &buf[..headlen];
        let rest = &buf[headlen..];

        // obfs_param looks like `host1,host2#body...`; everything after `#` is the body (replacing the standard headers)
        let hosts_raw = if self.obfs_param.is_empty() {
            self.host.clone()
        } else {
            String::from_utf8_lossy(&self.obfs_param).into_owned()
        };
        let (hosts_str, body) = match hosts_raw.find('#') {
            Some(p) => {
                let b = hosts_raw[p + 1..]
                    .replace("\n", "\r\n")
                    .replace("\\n", "\r\n");
                (hosts_raw[..p].to_string(), Some(b))
            }
            None => (hosts_raw, None),
        };
        let hosts: Vec<&str> = hosts_str.split(',').collect();
        let host = hosts[rng.gen_range(0..hosts.len())];
        let port_str = if self.port != 80 {
            format!(":{}", self.port)
        } else {
            String::new()
        };

        let mut http_head = format!("GET /{} HTTP/1.1\r\n", percent_encode(headdata));
        http_head.push_str(&format!("Host: {}{port_str}\r\n", host));
        match body {
            Some(b) => {
                http_head.push_str(&b);
                http_head.push_str("\r\n\r\n");
            }
            None => {
                let ua = USER_AGENTS[rng.gen_range(0..USER_AGENTS.len())];
                http_head.push_str(&format!("User-Agent: {ua}\r\n"));
                http_head.push_str("Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\nDNT: 1\r\nConnection: keep-alive\r\n\r\n");
            }
        }
        self.has_sent_header = true;
        let mut out = http_head.into_bytes();
        out.extend_from_slice(rest);
        out
    }

    /// client_decode (per http_simple.py 109-118; strips the HTTP header from the first response.
    /// The reference drops fragments when the header is incomplete — this implementation buffers internally, which is stricter and more robust.)
    pub fn client_decode(&mut self, buf: &[u8], recv_buf: &mut Vec<u8>) -> Vec<u8> {
        if self.has_recv_header {
            return buf.to_vec();
        }
        recv_buf.extend_from_slice(buf);
        if let Some(pos) = find_subslice(recv_buf, b"\r\n\r\n") {
            self.has_recv_header = true;
            recv_buf.drain(..pos + 4);
            std::mem::take(recv_buf)
        } else {
            Vec::new()
        }
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Obfuscation client state.
pub enum SsrObfs {
    Plain,
    HttpSimple(HttpSimpleObfs),
}

impl SsrObfs {
    pub fn new(kind: ObfsKind, obfs_param: Vec<u8>, host: String, port: u16) -> Self {
        match kind {
            ObfsKind::Plain => SsrObfs::Plain,
            ObfsKind::HttpSimple => {
                SsrObfs::HttpSimple(HttpSimpleObfs::new(obfs_param, host, port))
            }
        }
    }

    pub fn client_encode(
        &mut self,
        rng: &mut dyn RngCore,
        buf: &[u8],
        iv_len: usize,
        head_len: usize,
    ) -> Vec<u8> {
        match self {
            SsrObfs::Plain => buf.to_vec(),
            SsrObfs::HttpSimple(o) => o.client_encode(rng, buf, iv_len, head_len),
        }
    }

    pub fn client_decode(&mut self, buf: &[u8], recv_buf: &mut Vec<u8>) -> Vec<u8> {
        match self {
            SsrObfs::Plain => buf.to_vec(),
            SsrObfs::HttpSimple(o) => o.client_decode(buf, recv_buf),
        }
    }
}

// ---------------------------------------------------------------------------
// Engine: write side protocol→cipher→obfs; read side obfs→cipher→protocol
// ---------------------------------------------------------------------------

/// SSR client-side config (frozen after connector build-time validation).
#[derive(Debug)]
pub struct SsrConfig {
    pub password: Vec<u8>,
    pub cipher: SsrCipher,
    pub protocol: HashKind,
    pub obfs: ObfsKind,
    pub obfs_param: Vec<u8>,
    pub protocol_param: Vec<u8>,
    pub host: String,
    pub port: u16,
}

/// SSR client-side engine (holds all state across poll_write/poll_read).
pub struct SsrEngine {
    cipher: SsrCipherState,
    auth: AuthClient,
    obfs: SsrObfs,
    rng: Box<dyn RngCore + Send>,
    head: Vec<u8>,
    head_len: usize,
    iv_len: usize,
    first_write: bool,
    /// obfs header buffer (http_simple first response with \r\n\r\n spanning segments).
    obfs_recv: Vec<u8>,
}

impl SsrEngine {
    pub fn new(config: &SsrConfig, head: Vec<u8>) -> Result<Self> {
        // Per auth.py/Encryptor: cipher_key is derived via EVP_BytesToKey,
        // cipher_iv is a per-connection random random_string(iv_len) — the server keeps a global
        // IV replay cache (encrypt.c iv_cache) and silently drops a second connection with a fixed iv,
        // so it must be random per connection.
        let (key, _derived_iv) = evp_bytes_to_key_md5(
            &config.password,
            config.cipher.key_len(),
            config.cipher.iv_len(),
        );
        let head_len = get_head_size(&head, 30);
        let iv_len = config.cipher.iv_len();
        // OsRng (Send; thread_rng is a !Send Rc thread-local in rand 0.8)
        let mut rng = Box::new(rand::rngs::OsRng);
        let mut iv = vec![0u8; iv_len];
        rng.fill_bytes(&mut iv);
        let auth = AuthClient::new(
            config.protocol,
            iv.clone(),
            key.clone(),
            config.protocol_param.clone(),
        );
        let obfs = SsrObfs::new(
            config.obfs,
            config.obfs_param.clone(),
            config.host.clone(),
            config.port,
        );
        Ok(Self {
            cipher: SsrCipherState::new(config.cipher, key, iv),
            auth,
            obfs,
            rng,
            head,
            head_len,
            iv_len,
            first_write: true,
            obfs_recv: Vec::new(),
        })
    }

    /// Write side: the first call merges the SSR target header into the first plaintext frame; protocol→cipher→obfs three-stage transform.
    pub fn apply_write(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        let data: Vec<u8> = if self.first_write {
            let mut d = self.head.clone();
            d.extend_from_slice(buf);
            self.first_write = false;
            d
        } else {
            buf.to_vec()
        };
        let framed = self.auth.client_pre_encrypt(&mut *self.rng, &data);
        let enc = self.cipher.encrypt(&framed)?;
        let out = self
            .obfs
            .client_encode(&mut *self.rng, &enc, self.iv_len, self.head_len);
        Ok(out)
    }

    /// Read side: obfs→cipher→protocol three-stage decoding (each layer buffers internally, returns usable plaintext).
    pub fn apply_read(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        let ct = self.obfs.client_decode(raw, &mut self.obfs_recv);
        if ct.is_empty() {
            return Ok(Vec::new());
        }
        let pt = self.cipher.decrypt(&ct)?;
        self.auth.client_post_decrypt(&pt)
    }
}

// ---------------------------------------------------------------------------
// AsyncRead/AsyncWrite adapter: write-side transform → buffered write to kernel; read-side kernel → transform → egress
// ---------------------------------------------------------------------------

const RELAY_BUF: usize = 16384;

/// SSR wire-format bidirectional stream (kernel stream IO ↔ SSR transform engine).
pub struct SsrStream<S> {
    inner: S,
    engine: SsrEngine,
    /// Transformed bytes pending write to the kernel (write fragmentation / full buffer).
    pending_write: Vec<u8>,
    /// Transformed plaintext pending return to the reader.
    out_buf: Vec<u8>,
}

impl<S> SsrStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(inner: S, engine: SsrEngine) -> Self {
        Self {
            inner,
            engine,
            pending_write: Vec::new(),
            out_buf: Vec::new(),
        }
    }
}

impl<S> AsyncRead for SsrStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.out_buf.is_empty() {
                let n = buf.remaining().min(this.out_buf.len());
                buf.put_slice(&this.out_buf[..n]);
                this.out_buf.drain(..n);
                return std::task::Poll::Ready(Ok(()));
            }
            let mut scratch = [0u8; RELAY_BUF];
            let mut rb = ReadBuf::new(&mut scratch);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return std::task::Poll::Ready(Ok(())); // EOF
                    }
                    let out = this
                        .engine
                        .apply_read(rb.filled())
                        .map_err(std::io::Error::other)?;
                    this.out_buf.extend(out);
                }
            }
        }
    }
}

impl<S> AsyncWrite for SsrStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // Phase 1: drain the remainder of the previous transform first (preserves ordering)
        while !this.pending_write.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.pending_write) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(n)) => {
                    this.pending_write.drain(..n);
                }
            }
        }
        // Phase 2: transform the current input and write it (buffer the remainder if not fully written; input is treated as fully consumed)
        let out = match this.engine.apply_write(buf) {
            Ok(o) => o,
            Err(e) => {
                return std::task::Poll::Ready(Err(std::io::Error::other(e)));
            }
        };
        let mut remaining: Vec<u8> = out;
        while !remaining.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &remaining) {
                std::task::Poll::Pending => {
                    this.pending_write.extend_from_slice(&remaining);
                    return std::task::Poll::Ready(Ok(buf.len()));
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => {
                    this.pending_write.extend_from_slice(&remaining);
                    return std::task::Poll::Ready(Ok(buf.len()));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    remaining.drain(..n);
                }
            }
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.pending_write.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.pending_write) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(n)) => {
                    this.pending_write.drain(..n);
                }
            }
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.pending_write.is_empty() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.pending_write) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(n)) => {
                    this.pending_write.drain(..n);
                }
            }
        }
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Egress connector (EgressConnector)
// ---------------------------------------------------------------------------

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// ShadowsocksR egress connector (first segment: TCP client side).
#[derive(Debug)]
pub struct ShadowsocksrConnector {
    config: SsrConfig,
    server: String,
    port: u16,
}

impl ShadowsocksrConnector {
    /// Build the connector; method/protocol/obfs names and the empty password are validated at build time (config errors
    /// surface at startup, not at the first connection).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        method: String,
        password: String,
        protocol: String,
        obfs: String,
        obfs_param: Option<String>,
        protocol_param: Option<String>,
    ) -> Result<Self> {
        if password.is_empty() {
            bail!("SSR password must not be empty");
        }
        let cipher = SsrCipher::from_name(&method)
            .ok_or_else(|| anyhow!("unsupported SSR cipher method: {method}"))?;
        let hash = match protocol.as_str() {
            "auth_aes128_md5" => HashKind::Md5,
            "auth_aes128_sha1" => HashKind::Sha1,
            _ => bail!("unsupported SSR protocol: {protocol} (first segment supports auth_aes128_md5/sha1 only)"),
        };
        let obfs_kind = ObfsKind::from_name(&obfs)
            .ok_or_else(|| anyhow!("unsupported SSR obfuscation: {obfs} (first segment supports plain/http_simple only)"))?;
        let host = if server.is_empty() {
            bail!("SSR server address must not be empty");
        } else {
            server.clone()
        };
        Ok(Self {
            config: SsrConfig {
                password: password.into_bytes(),
                cipher,
                protocol: hash,
                obfs: obfs_kind,
                obfs_param: obfs_param.unwrap_or_default().into_bytes(),
                protocol_param: protocol_param.unwrap_or_default().into_bytes(),
                host,
                port,
            },
            server,
            port,
        })
    }
}

#[async_trait]
impl EgressConnector for ShadowsocksrConnector {
    fn name(&self) -> &'static str {
        "shadowsocksr"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("SSR connection timeout")?
            .with_context(|| format!("SSR server connection failed: {addr}"))?;

        let head = build_ssr_head(&flow.target.host, flow.target.port).with_context(|| {
            format!(
                "SSR target invalid: {}:{}",
                flow.target.host, flow.target.port
            )
        })?;
        let engine = SsrEngine::new(&self.config, head)?;
        let mut stream = SsrStream::new(tcp, engine);

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("SSR bidirectional relay failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests: byte-level vectors pinning KDF/header/frame structure (deterministic core; random surface covered by the interop peer)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// EVP_BytesToKey-MD5 vs. the Python reference (`encrypt.py::EVP_BytesToKey`):
    /// password="pass", key_len=16, iv_len=16 → key/iv match the reference.
    /// Reference convention: m[0]=MD5("pass"); key=ms[0:16].
    #[test]
    fn evp_bytes_to_key_md5_matches_reference() {
        let pw = b"pass";
        let (key, iv) = evp_bytes_to_key_md5(pw, 16, 16);
        // MD5("pass") = 5f4dcc3b5aa765d61d8327deb882cf99
        let expect_key = md5::Md5::digest(pw);
        assert_eq!(key, expect_key.as_slice(), "key segment must be MD5(pw)");
        // iv segment = ms[16:32] = MD5(m[0]+pw) = MD5(MD5(pw)+pw)
        let expect_iv = md5::Md5::digest([expect_key.as_slice(), pw].concat());
        assert_eq!(iv, expect_iv.as_slice(), "iv segment must be MD5(m0+pw)");
        // 24/32-byte key lengths follow the same convention
        let (k24, iv24) = evp_bytes_to_key_md5(pw, 24, 16);
        assert_eq!(k24.len(), 24);
        assert_eq!(iv24.len(), 16);
        let (k32, _) = evp_bytes_to_key_md5(pw, 32, 16);
        assert_eq!(k32.len(), 32);
    }

    /// The three shapes of the SSR target address header.
    #[test]
    fn build_ssr_head_shapes() {
        // IPv4: 1 + 4B + 2B = 7B
        assert_eq!(
            build_ssr_head("1.2.3.4", 80).unwrap(),
            vec![0x01, 1, 2, 3, 4, 0, 80]
        );
        // Domain: 3 + 1B len + domain + 2B = 6+len
        assert_eq!(
            build_ssr_head("example.com", 443).unwrap(),
            vec![
                0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x01,
                0xbb
            ]
        );
        // IPv6: 4 + 16B + 2B = 19B
        let h6 = build_ssr_head("::1", 80).unwrap();
        assert_eq!(h6.len(), 19);
        assert_eq!(h6[0], 4);
    }

    /// get_head_size (plain.py convention: type 1→7, 4→19, 3→4+len, default).
    #[test]
    fn get_head_size_cases() {
        assert_eq!(get_head_size(&[0x01, 1, 2, 3, 4, 0, 80], 30), 7);
        assert_eq!(get_head_size(&[0x03, 3, b'a', b'b', b'c', 0, 80], 30), 7);
        assert_eq!(get_head_size(&[0x04; 19], 30), 19);
        assert_eq!(get_head_size(&[0x09], 30), 30);
    }

    /// pack_data_inner frame structure (fixed padding and key): data_len/u16, MAC[:2],
    /// trailer HMAC[:4] — all three present, with MAC using key+pack_id(=1) as mac_key.
    #[test]
    fn pack_data_inner_frame_structure() {
        let mut auth = AuthClient::new(HashKind::Md5, vec![0u8; 16], vec![1u8; 16], Vec::new());
        auth.user_key = Some(vec![0xAA; 16]);
        let payload = b"hello";
        let padding = vec![0x03, 0x00, 0x11]; // assumed rnd_data output: len byte 3, 2B random
        let frame = auth.pack_data_inner(payload, &padding);

        // Structure: data_len(2) + mac[:2] + padding + payload + trailer[:4]
        assert_eq!(frame.len(), 2 + 2 + padding.len() + payload.len() + 4);
        let data_len = u16::from_le_bytes([frame[0], frame[1]]) as usize;
        assert_eq!(data_len, 2 + 2 + padding.len() + payload.len() + 4);
        // mac_key = user_key + pack_id(1, u32 LE)
        let mut mac_key = vec![0xAA; 16];
        mac_key.extend_from_slice(&1u32.to_le_bytes());
        let mac = HashKind::Md5.hmac(&mac_key, &frame[..2]);
        assert_eq!(
            &frame[2..4],
            &mac[..2],
            "front MAC must equal HMAC(mac_key, data_len)[:2]"
        );
        let trailer = HashKind::Md5.hmac(&mac_key, &frame[..frame.len() - 4]);
        assert_eq!(
            &frame[frame.len() - 4..],
            &trailer[..4],
            "trailer must equal HMAC(mac_key, front)[:4]"
        );
        // Plaintext region = padding + payload
        let mut expect = padding.clone();
        expect.extend_from_slice(payload);
        assert_eq!(&frame[4..frame.len() - 4], &expect[..]);
    }

    /// client_post_decrypt frame parsing (construct a fixed frame containing padding and payload).
    #[test]
    fn client_post_decrypt_parses_frame() {
        let mut auth = AuthClient::new(HashKind::Md5, vec![0u8; 16], vec![1u8; 16], Vec::new());
        auth.user_key = Some(vec![0xAA; 16]);
        let payload = b"resp-data";
        // padding = chr(len+1) + random (the len<128 path)
        let mut padding = vec![(payload.len() + 1) as u8];
        padding.extend(std::iter::repeat_n(0x55u8, payload.len()));
        // Frame = data_len(2) + mac[:2] + padding + payload + trailer[:4]
        let mut mac_key = vec![0xAA; 16];
        mac_key.extend_from_slice(&1u32.to_le_bytes());
        // data_len = (data.len() + 8), data = padding + payload (pack_data_inner convention)
        let body_len = padding.len() + payload.len() + 8;
        let data_len = body_len as u16;
        let mac = HashKind::Md5.hmac(&mac_key, &data_len.to_le_bytes());
        let mut frame = data_len.to_le_bytes().to_vec();
        frame.extend_from_slice(&mac[..2]);
        frame.extend_from_slice(&padding);
        frame.extend_from_slice(payload);
        let trailer = HashKind::Md5.hmac(&mac_key, &frame);
        frame.extend_from_slice(&trailer[..4]);

        let out = auth.client_post_decrypt(&frame).expect("frame valid");
        assert_eq!(out, payload);
        assert_eq!(auth.recv_buf.len(), 0, "buffer empty after consumption");
        assert_eq!(auth.recv_id, 2, "frame counter incremented");
    }

    /// http_simple GET encoding skeleton: percent-encoded head + Host + standard headers + tail passed through.
    #[test]
    fn http_simple_encode_skeleton() {
        let mut o = HttpSimpleObfs::new(Vec::new(), "1.2.3.4".into(), 8388);
        let mut rng = rand::thread_rng();
        // Wire bytes: 16B IV + 7B header + data (> head_size+64 takes the headlen branch)
        let wire: Vec<u8> = (0..200u8).collect();
        let out = o.client_encode(&mut rng, &wire, 16, 7);
        let head = String::from_utf8_lossy(&out);
        assert!(head.starts_with("GET /%"), "starts with GET /%HH");
        assert!(head.contains(" HTTP/1.1\r\nHost: 1.2.3.4:8388\r\n"));
        // UA is picked randomly from USER_AGENTS (includes one Mozilla/4.0) — assert that "a UA
        // from the fixed list" was picked, without pinning a specific version, otherwise 1/12 chance of flakiness.
        assert!(USER_AGENTS
            .iter()
            .any(|ua| head.contains(&format!("User-Agent: {ua}\r\n"))));
        // Find \r\n\r\n; everything after it is the original remaining bytes
        let pos = find_subslice(&out, b"\r\n\r\n").expect("header complete");
        assert_eq!(&out[pos + 4..], &wire[headlen_of(&out, &wire, 16, 7)..]);
        // Second call passes through
        let again = o.client_encode(&mut rng, &wire, 16, 7);
        assert_eq!(again, wire);
    }

    fn headlen_of(out: &[u8], wire: &[u8], iv_len: usize, head_len: usize) -> usize {
        // Same convention as client_encode: under the head_size+64 branch, headlen ∈ [head_size, head_size+64]
        let head_size = iv_len + head_len;
        assert!(wire.len() > head_size + 64, "must take the headlen branch");
        // Decode the percent-encoded head from the URL to get the byte count
        let s = String::from_utf8_lossy(out);
        let path_start = s.find("GET /").map(|i| i + 5).expect("GET /");
        let path_end = s.find(" HTTP/1.1").expect("path end");
        let path = &s[path_start..path_end];
        let encoded = path.len();
        assert_eq!(encoded % 3, 0, "percent encoding per byte %HH");
        encoded / 3
    }

    /// AES-128-CBC single block (iv=0) = single-block codebook encryption.
    #[test]
    fn aes_cbc_single_block_zero_iv_is_block_cipher() {
        let key = md5::Md5::digest(b"key");
        let data = [0x11u8; 16];
        let block = aes_cbc_encrypt_block(&data, &key);
        assert_eq!(block.len(), 16);
        // With iv=0 a single CBC block is equivalent to a single AES-ECB block; round-trip check
        use aes::cipher::{BlockDecrypt, KeyInit};
        let c = aes::Aes128::new_from_slice(&key).expect("aes key");
        let mut b = aes::cipher::Block::<aes::Aes128>::clone_from_slice(&block);
        c.decrypt_block(&mut b);
        assert_eq!(&b[..], &data[..]);
    }

    /// Engine write side: first frame = IV + transform; http_simple includes the GET header.
    #[test]
    fn engine_write_first_frame_has_iv_and_get() {
        let cfg = SsrConfig {
            password: b"pw".to_vec(),
            cipher: SsrCipher::Aes128Ctr,
            protocol: HashKind::Md5,
            obfs: ObfsKind::HttpSimple,
            obfs_param: Vec::new(),
            protocol_param: Vec::new(),
            host: "1.2.3.4".into(),
            port: 8388,
        };
        let head = build_ssr_head("9.9.9.9", 80).unwrap();
        let mut e = SsrEngine::new(&cfg, head).expect("engine");
        let out = e.apply_write(b"GET /data").expect("write");
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("GET /%"),
            "obfs GET header on the outermost layer"
        );
    }

    /// Connector build-time name validation (RIL-115): undelivered method/protocol/obfs names are explicitly
    /// rejected, empty password/address rejected — config errors surface at startup, not at the first connection.
    #[test]
    fn connector_new_rejects_unsupported_names() {
        let ok = |m: &str, p: &str, o: &str| {
            ShadowsocksrConnector::new(
                "1.2.3.4".into(),
                8388,
                m.into(),
                "pw".into(),
                p.into(),
                o.into(),
                None,
                None,
            )
        };
        // Undelivered cipher (SS method name family but not the SSR family)
        let err = ok("chacha20-ietf-poly1305", "auth_aes128_sha1", "http_simple")
            .expect_err("undelivered cipher must be rejected");
        assert!(err.to_string().contains("chacha20-ietf-poly1305"), "{err}");
        // origin protocol (no authentication surface) undelivered
        let err = ok("aes-128-ctr", "origin", "http_simple").expect_err("origin must be rejected");
        assert!(err.to_string().contains("origin"), "{err}");
        // Undelivered obfuscation
        let err = ok("aes-128-ctr", "auth_aes128_sha1", "plain_http")
            .expect_err("undelivered obfuscation must be rejected");
        assert!(err.to_string().contains("plain_http"), "{err}");
        // Empty password
        let err = ShadowsocksrConnector::new(
            "1.2.3.4".into(),
            8388,
            "aes-128-ctr".into(),
            String::new(),
            "auth_aes128_sha1".into(),
            "http_simple".into(),
            None,
            None,
        )
        .expect_err("empty password must be rejected");
        assert!(err.to_string().contains("password"), "{err}");
        // Empty address
        let err = ShadowsocksrConnector::new(
            String::new(),
            8388,
            "aes-128-ctr".into(),
            "pw".into(),
            "auth_aes128_sha1".into(),
            "http_simple".into(),
            None,
            None,
        )
        .expect_err("empty address must be rejected");
        assert!(err.to_string().contains("address"), "{err}");
    }
}
