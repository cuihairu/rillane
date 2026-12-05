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

mod client;
mod crypto;
mod link;
#[cfg(test)]
mod tests;

pub use client::*;
pub use crypto::*;
pub(crate) use link::*;
