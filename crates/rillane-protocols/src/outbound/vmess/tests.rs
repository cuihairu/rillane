//! Split from outbound/vmess.rs (>2000-line redline batch 2026-12-05): the tests
//! module body, moved verbatim (mod wrapper now lives in mod.rs).

use super::client::relay_vmess_stream;
use super::crypto::{
    kdf_nonce12, seal_vmess_aead_header_det, vmess_kdf, vmess_kdf16, S_AUTH_ID_KEY, S_HDR_LEN_IV,
    S_HDR_LEN_KEY, S_HDR_PAY_IV, S_HDR_PAY_KEY, S_RESP_LEN_IV, S_RESP_LEN_KEY, S_RESP_PAY_IV,
    S_RESP_PAY_KEY,
};
use super::link::{StreamSink, StreamSrc};
use super::*;
use crate::fingerprint::TlsFingerprint;
use crate::outbound::h2::h2_tunnel;
use aes::cipher::KeyInit;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use md5::Md5;
use rillane_core::udp::EgressUdpConnector;
use rillane_core::{EgressConnector, Flow, FlowReport};
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{io::duplex, net::TcpListener};
use uuid::Uuid;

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

async fn open_request_header_stream<S>(stream: &mut S, cmd_key: &[u8; 16]) -> Result<TestReqHeader>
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
        while let Ok((mut st, _)) = listener.accept().await {
            tokio::spawn(async move {
                let res = if is_httpupgrade {
                    serve_vmess_httpupgrade(&mut st, cmd_key).await
                } else if is_ws {
                    serve_vmess_ws(&mut st, cmd_key).await
                } else {
                    serve_vmess_tcp(&mut st, cmd_key).await
                };
                if let Err(e) = res {
                    eprintln!("test server error: {e:#}");
                }
                // Half-close rather than dropping the stream: the client may
                // still have the final chunk in flight, and an abrupt close
                // makes it see RST (WSAECONNRESET) instead of a clean EOF.
                let _ = st.shutdown().await;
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
    hasher.update(crate::outbound::ws::WS_MAGIC.as_bytes());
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
    let plain2 = open_vmess_header_pay_block(&cmd_key, &opened_auth_id, &conn_nonce, &sealed[42..])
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
        let (_, id) = seal_vmess_aead_header_det(&cmd_key, b"x", 1_700_000_000, [0u8; 4], [0u8; 8])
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
