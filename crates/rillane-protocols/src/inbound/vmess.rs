//! VMess ingress protocol implementation (RIL-137)
//!
//! Hand-written server side (see the bilingual protocol-backends.md vmess server-face section
//! for evaluation — vmess-rs 0.0.0 is an 869-byte zero-dependency empty shell; tobira is
//! AGPL-3.0 with a binary-only path dependency dragging in the whole application kernel;
//! xray-rs/shoes/corduit/jets/meow-proxy all follow prior rulings). Frame primitives mirror the
//! crate's already-accepted client face (outbound/vmess.rs): the header
//! `authID(16) ‖ length block AEAD(18) ‖ connNonce(8) ‖ header block AEAD` is opened in two
//! streaming stages; authID = AES-128-ECB([8B unix BE][4B rand][4B CRC32]), with a CRC quick
//! filter + ±120s time window + replay cache (a second hit on the same authID closes the
//! connection — the client refreshes rand4 on every connection, so normal traffic is unaffected).
//! The plaintext request header is
//! `[0x01][reqIV][reqKey][V][opt][sec][rsv][cmd][port BE][ATYP addr]
//! [padding][FNV1a32 BE]`: option is always 0x0D (AEAD chunking face), security only AEAD
//! 0x03/0x04 (client's choice, server opens accordingly), command 0x01 TCP / 0x02 UDP.
//! Bare TCP transport (no TLS — the VMess AEAD header is the auth face); TCP bridges to Flow
//! through a plaintext duplex (chunked cipher face ↔ plaintext face, terminal chunk/half-close
//! same as the client relay); UDP is one connection, one target, one chunk per datagram in both
//! directions, with no terminal-chunk semantics. Session lifetime is owned by `UdpSessionTable`
//! (same mechanism as vless/socks5: sticky decisions, idle reclaim; control stream = the bare
//! TCP stream itself, EOF revokes this association key).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Once,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget,
    IngressEndpoint, TargetProto,
};

use crate::outbound::vmess::{
    append_chunk, auth_id_timestamp, cmd_key_from_uuid, fnv1a32, open_vmess_header_len_block,
    open_vmess_header_pay_block, read_chunk, seal_response_header, write_chunk, ChunkCrypt,
    RespHeaderKeys, VmessSecurity, AEAD_OVERHEAD, REQUEST_OPTION,
};

/// authID time window (xray ±120s; replay cache pruned on the same window)
const AUTH_WINDOW_SECS: i64 = 120;

/// VMess UDP association assembly: process-wide session table + egress connector family
/// (shared with vless/socks5 ASSOCIATE, extracted from UdpAssociateService by RuntimeBuilder)
#[derive(Clone)]
pub struct VmessUdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// VMess ingress service
#[derive(Clone)]
pub struct VmessIngress {
    name: String,
    bind: String,
    /// Auth baseline: cmdKey = MD5(uuid ‖ "c48619fe-8f02-49e0-b9e9-edf763e17e21")
    /// (mirrors the client cmd_key_from_uuid)
    cmd_key: [u8; 16],
    /// UDP association side (None = udp disabled — CMD 0x02 closes the connection)
    udp: Option<VmessUdpParts>,
    /// fake-ip pool table (G1-10; None = disabled, target routed as-is; shared by TCP/UDP)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Replay cache: authID → first-seen timestamp (a second hit on the same authID closes the
    /// connection; out-of-window entries pruned per connection, capacity bounded by the
    /// in-window connection rate)
    replay: Arc<StdMutex<HashMap<[u8; 16], i64>>>,
    /// Periodic reclaimer started when the UDP side is enabled (separate Once from the associate
    /// service — at most two sweeps when multiple UDP sides coexist, idempotent)
    reclaimer_once: Arc<Once>,
}

impl VmessIngress {
    pub fn new(
        name: String,
        bind: String,
        uuid: &str,
        udp: Option<VmessUdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        let id = Uuid::parse_str(uuid.trim())
            .context("vmess ingress uuid invalid (must be a standard UUID)")?;
        bind.parse::<SocketAddr>()
            .with_context(|| format!("vmess ingress bind invalid: {bind}"))?;
        Ok(Self {
            name,
            bind,
            cmd_key: cmd_key_from_uuid(id.as_bytes()),
            udp,
            fake_ip,
            replay: Arc::new(StdMutex::new(HashMap::new())),
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// Replay check: after pruning out-of-window entries, a second hit on the same authID is
    /// explicitly rejected
    fn check_replay(&self, auth_id: [u8; 16], ts: i64) -> Result<()> {
        let now = unix_now_secs()?;
        let mut cache = self
            .replay
            .lock()
            .expect("vmess replay cache lock poisoned");
        cache.retain(|_, t| now - *t <= AUTH_WINDOW_SECS);
        if cache.contains_key(&auth_id) {
            bail!("vmess authID replay (replay cache hit), connection closed");
        }
        cache.insert(auth_id, ts);
        Ok(())
    }

    /// TCP command (0x01): response header first → plaintext duplex bridge to Flow (chunked
    /// cipher face ↔ plaintext face). Uplink empty chunk = client half-close → shutdown the
    /// bridge write side (flow face sees EOF, upstream close propagates); downlink upstream
    /// EOF = terminal chunk sent back to the client.
    async fn forward_tcp(
        ingress_node_name: &str,
        client_addr: SocketAddr,
        tcp: TcpStream,
        req: VmessReqHeader,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<()> {
        // Response header precedes the relay (client forward reads the header before relaying);
        // resp keys derived = SHA256(reqKey/reqIV)[:16] (NewClientSession mirror)
        let keys = RespHeaderKeys::derive(&req.req_key, &req.req_iv);
        let sealed_resp = seal_response_header(&keys, req.expect_v)?;
        let (mut rr, mut ww) = tokio::io::split(tcp);
        ww.write_all(&sealed_resp).await?;
        ww.flush().await?;

        // Plaintext bridge: flow side goes into Flow.io (must be plaintext), vmess side feeds
        // the two local pumps
        let (vmess_side, flow_side) = tokio::io::duplex(64 * 1024);
        let (mut vs_r, mut vs_w) = tokio::io::split(vmess_side);

        let mut host = req.host;
        let port = req.port;
        let mut metadata = FlowMetadata {
            tags: vec![
                "ingress:vmess".into(),
                format!("node:{}", ingress_node_name),
            ],
            ..Default::default()
        };
        metadata
            .annotations
            .insert("client.addr".into(), client_addr.to_string());
        metadata
            .annotations
            .insert("ingress.node".into(), ingress_node_name.to_string());

        // fake-ip backfill (G1-10): when target is a pool fake IPv4, reverse-resolve to the
        // original domain
        if let Some(table) = fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(table, &host) {
                metadata
                    .annotations
                    .insert("dns.fakeip".into(), domain.clone());
                host = domain;
            }
        }

        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host,
                port,
                proto: TargetProto::Tcp,
            },
            io: Box::new(flow_side) as BoxedIo,
            metadata,
        };

        let ctx = flow.context();
        let decision = router
            .route(ctx)
            .await
            .context("route computation failed")?;
        let out_task = tokio::spawn(async move { output.forward(decision, flow).await });

        // Extract data-plane key params first (Copy fields; each pump keeps its own copy)
        let sec = req.security;
        let req_key = req.req_key;
        let req_iv = req.req_iv;

        // Uplink pump: chunked cipher face → plaintext. On exit, unconditionally close the bridge
        // write side (whether normal half-close or cipher-face error) so the flow face sees EOF
        // and the downstream never hangs.
        let up = async move {
            let mut req_crypt = ChunkCrypt::new(sec, &req_key, &req_iv)?;
            let res: Result<()> = loop {
                match read_chunk(&mut req_crypt, &mut rr).await {
                    Ok(plain) => {
                        if plain.is_empty() {
                            break Ok(()); // terminal chunk: client half-close
                        }
                        if vs_w.write_all(&plain).await.is_err() {
                            break Ok(()); // flow side already closed, exit silently
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            let _ = vs_w.shutdown().await;
            // Drain to the peer's FIN before the socket closes. Closing a Windows socket
            // whose receive buffer still holds unread bytes makes the stack emit RST, and
            // the client then loses the response it is still reading (WSAECONNRESET).
            let mut scratch = [0u8; 4096];
            while let Ok(n) = rr.read(&mut scratch).await {
                if n == 0 {
                    break;
                }
            }
            res
        };

        // Downlink pump: plaintext → chunked cipher face. Upstream EOF → terminal chunk
        // (client-side read_chunk treats empty plaintext as half-close); writer death closes the
        // connection (further chunks are meaningless).
        let down = async move {
            let mut resp_crypt = ChunkCrypt::derive_response(sec, &req_key, &req_iv)?;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match vs_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if write_chunk(&mut resp_crypt, &mut ww, &buf[..n])
                    .await
                    .is_err()
                {
                    break; // client write side dead: association closed
                }
            }
            let _ = write_chunk(&mut resp_crypt, &mut ww, &[]).await;
            // Flush the terminal chunk before the socket goes away. Without this the last
            // chunk can still be sitting in the writer's buffer when both split halves drop,
            // and on Windows closing a socket with unsent data makes the peer see RST
            // (WSAECONNRESET) instead of the clean EOF its `read_chunk` expects.
            let _ = ww.flush().await;
            Ok::<(), anyhow::Error>(())
        };

        let (up_res, down_res) = tokio::join!(up, down);
        out_task
            .await
            .context("outbound task aborted")?
            .context("outbound forward failed")?;
        up_res?;
        down_res?;
        Ok(())
    }

    /// UDP association (CMD 0x02): after writing the response header (dual AEAD blocks), enter
    /// the chunked frame loop. One connection, one target — the request target is this
    /// association's only target, one chunk per datagram in both directions (no terminal-chunk
    /// semantics). Control stream = the bare TCP stream itself, EOF revokes this association key
    /// (same semantics as socks5 §2.5).
    async fn serve_association(
        &self,
        tcp: TcpStream,
        peer: SocketAddr,
        req: VmessReqHeader,
    ) -> Result<()> {
        let Some(parts) = self.udp.as_ref() else {
            bail!("vmess UDP association face not enabled (udp gate closed), connection closed");
        };
        // fake-ip backfill (G1-10 UDP face): when the request target is a pool fake IPv4,
        // reverse-resolve to the original domain
        let mut host = req.host.clone();
        if let Some(t) = self.fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(t, &host) {
                host = domain;
            }
        }
        let target = FlowTarget {
            host,
            port: req.port,
            proto: TargetProto::Udp,
        };

        // Response header before the frame loop (the client associate also reads the header
        // before entering chunk parsing on the UDP path); key face same as TCP (reqKey/reqIV
        // derivation)
        let keys = RespHeaderKeys::derive(&req.req_key, &req.req_iv);
        let sealed_resp = seal_response_header(&keys, req.expect_v)?;
        let (mut rr, mut ww) = tokio::io::split(tcp);
        ww.write_all(&sealed_resp).await?;
        ww.flush().await?;
        let writer = Arc::new(tokio::sync::Mutex::new(ww));
        let metrics = Arc::new(UdpIngressMetrics::default());
        let key = UdpSessionKey::new(peer);

        let uplink = uplink_loop(parts, &mut rr, &writer, peer, &target, &metrics, req).await;

        // Control stream ended → revoke this association key (close downlink → unbind mapping →
        // counting happens table-side)
        let revoked = parts.table.force_revoke(&key);
        tracing::debug!(
            target: "rillane::vmess_udp",
            client = %peer,
            revoked,
            "vmess UDP association closed"
        );
        uplink
    }

    async fn handle_conn(
        self: Arc<Self>,
        mut tcp: TcpStream,
        peer: SocketAddr,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let _ = tcp.set_nodelay(true);

        // Header first stage: authID(16) ‖ length block AEAD(18) ‖ connNonce(8) = 42B
        let mut head = [0u8; 42];
        tcp.read_exact(&mut head)
            .await
            .context("vmess header read")?;
        let (pay_len, auth_id, conn_nonce) = open_vmess_header_len_block(&self.cmd_key, &head)
            .context(
                "vmess header length block open failed (credential mismatch or illegal wire shape)",
            )?;

        // authID triple gate: CRC quick filter (not derived from this credential → reject) →
        // ±120s window → replay check
        let ts = auth_id_timestamp(&self.cmd_key, &auth_id)
            .context("vmess authID quick filter failed")?;
        let now = unix_now_secs()?;
        if (now - ts).abs() > AUTH_WINDOW_SECS {
            bail!(
                "vmess authID timestamp out of window (±{}s), connection closed",
                AUTH_WINDOW_SECS
            );
        }
        self.check_replay(auth_id, ts)?;

        // Header second stage: header block AEAD (ciphertext ‖ tag)
        let mut pay_sealed = vec![0u8; pay_len + AEAD_OVERHEAD];
        tcp.read_exact(&mut pay_sealed)
            .await
            .context("vmess header pay block read")?;
        let plain = open_vmess_header_pay_block(&self.cmd_key, &auth_id, &conn_nonce, &pay_sealed)
            .context("vmess header pay block open failed (credential mismatch)")?;
        let req = parse_request_header(&plain)?;

        match req.command {
            0x01 => {
                Self::forward_tcp(
                    self.name.as_str(),
                    peer,
                    tcp,
                    req,
                    router,
                    output,
                    self.fake_ip.clone(),
                )
                .await
            }
            0x02 => self.serve_association(tcp, peer, req).await,
            other => bail!("vmess unknown command: {other}"),
        }
    }
}

/// Parsed plaintext request header (produced by parse_request_header; data-plane key/IV/V are
/// shared by the TCP/UDP paths)
#[derive(Clone, Debug)]
struct VmessReqHeader {
    req_iv: [u8; 16],
    req_key: [u8; 16],
    /// Response auth byte (client shuffle byte; the response header must echo it unchanged)
    expect_v: u8,
    security: VmessSecurity,
    host: String,
    port: u16,
    /// Command after the triple gate (0x01 TCP / 0x02 UDP)
    command: u8,
}

/// Plaintext request header parsing (strict shape): 40B fixed segment + ATYP address segment +
/// padding + FNV1a32. Any out-of-range/unsupported combination is explicitly rejected
/// (RIL-137 acceptance: unsupported combinations are clearly refused).
fn parse_request_header(plain: &[u8]) -> Result<VmessReqHeader> {
    // Minimal shape: 40B fixed header + ATYP(1) + v4 address(4) + FNV(4) (padding may be 0)
    if plain.len() < 49 {
        bail!("vmess request header too short: {} bytes", plain.len());
    }
    if plain[0] != 0x01 {
        bail!(
            "vmess protocol version unsupported (only 0x01, legacy face not delivered): {}",
            plain[0]
        );
    }
    let n = plain.len();
    let checksum = u32::from_be_bytes([plain[n - 4], plain[n - 3], plain[n - 2], plain[n - 1]]);
    if fnv1a32(&plain[..n - 4]) != checksum {
        bail!("vmess request header FNV1a32 check failed");
    }
    let option = plain[34];
    if option != REQUEST_OPTION {
        bail!(
            "vmess ingress only delivers the AEAD chunking face option=0x0D (ChunkStream|ChunkMasking|\
             GlobalPadding), got 0x{option:02X}"
        );
    }
    // sec byte: low 4 bits security, high 4 bits padding length
    let security = VmessSecurity::from_header_byte(plain[35] & 0x0F)?;
    let pad_len = (plain[35] >> 4) as usize;
    let command = plain[37];
    if command != 0x01 && command != 0x02 {
        bail!("vmess command unsupported (0x01 TCP / 0x02 UDP): {command}");
    }
    let port = u16::from_be_bytes([plain[38], plain[39]]);
    let body_end = n - 4; // before the FNV tail

    let mut off = 40;
    let host = match plain[off] {
        0x01 => {
            off += 1;
            if off + 4 > body_end {
                bail!("vmess request header address segment out of bounds");
            }
            let host = std::net::Ipv4Addr::from([
                plain[off],
                plain[off + 1],
                plain[off + 2],
                plain[off + 3],
            ])
            .to_string();
            off += 4;
            host
        }
        0x02 => {
            let l = *plain
                .get(off + 1)
                .ok_or_else(|| anyhow!("vmess request header address segment out of bounds"))?
                as usize;
            off += 2;
            if off + l > body_end {
                bail!("vmess request header address segment out of bounds");
            }
            let host = String::from_utf8_lossy(&plain[off..off + l]).into_owned();
            off += l;
            host
        }
        0x03 => {
            off += 1;
            if off + 16 > body_end {
                bail!("vmess request header address segment out of bounds");
            }
            let seg: [u8; 16] = plain[off..off + 16].try_into().expect("v6 segment");
            let host = std::net::Ipv6Addr::from(seg).to_string();
            off += 16;
            host
        }
        other => bail!("vmess request address type unknown: {other}"),
    };
    if off + pad_len != body_end {
        bail!(
            "vmess request header padding segment length mismatch (declared {pad_len}, {remaining} remaining)",
            remaining = body_end - off
        );
    }

    Ok(VmessReqHeader {
        req_iv: plain[1..17].try_into().expect("reqIV segment"),
        req_key: plain[17..33].try_into().expect("reqKey segment"),
        expect_v: plain[33],
        security,
        host,
        port,
        command,
    })
}

fn unix_now_secs() -> Result<i64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}

/// Search the anyhow chain for an io UnexpectedEof (frame-boundary close from read_exact)
fn is_eof(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::UnexpectedEof {
                return true;
            }
        }
    }
    false
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

#[async_trait]
impl IngressEndpoint for VmessIngress {
    fn name(&self) -> &'static str {
        "vmess"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // The session reclaimer task starts as soon as the UDP face is enabled (a pure VMess
        // ingress has no ASSOCIATE caller to pull it in on demand; repeated sweeps are idempotent)
        if let Some(parts) = self.udp.as_ref() {
            let table = Arc::clone(&parts.table);
            let once = Arc::clone(&self.reclaimer_once);
            once.call_once(move || {
                table.spawn_reclaimer();
            });
        }

        let listener = TcpListener::bind(&self.bind)
            .await
            .with_context(|| format!("cannot listen on {}", self.bind))?;
        tracing::info!(
            target: "rillane::vmess",
            bind = %self.bind,
            "VMess ingress started"
        );

        loop {
            let Ok((tcp, peer)) = listener.accept().await else {
                break;
            };
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_conn(tcp, peer, router, output).await {
                    tracing::warn!(
                        target: "rillane::vmess",
                        client = %peer,
                        error = %err,
                        "VMess connection handling failed"
                    );
                }
            });
        }
        Ok(())
    }
}

/// Uplink loop: one chunk per datagram (chunked cipher face → plaintext) → session-table
/// fast/slow path (same shape as the vless uplink; the target is always the single target
/// bound at association time). Control-flow EOF means frame-boundary close.
async fn uplink_loop(
    parts: &VmessUdpParts,
    rr: &mut tokio::io::ReadHalf<TcpStream>,
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TcpStream>>>,
    peer: SocketAddr,
    target: &FlowTarget,
    metrics: &Arc<UdpIngressMetrics>,
    req: VmessReqHeader,
) -> Result<()> {
    let key = UdpSessionKey::new(peer);
    let mut req_crypt = ChunkCrypt::new(req.security, &req.req_key, &req.req_iv)?;
    loop {
        let plain = match read_chunk(&mut req_crypt, rr).await {
            Ok(p) => p,
            Err(e) if is_eof(&e) => return Ok(()), // clean EOF: frame-boundary close
            Err(e) => return Err(e),
        };
        if plain.is_empty() {
            continue; // the UDP face has no terminating-chunk semantics: empty chunks are tolerated and skipped
        }
        bump(&metrics.uplink_packets);
        let data = Bytes::copy_from_slice(&plain);

        // Fast path: mapping hit → send directly
        match parts.table.forward_up(&key, target, data.clone()).await {
            UpResult::Sent => continue,
            UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            } => bail!("session table closing, vmess UDP association terminated"),
            _ => {}
        }
        // Slow path: resolve (capacity/routing gate) → associate → bind → downlink task → send
        if let Err(e) = slow_path(
            parts,
            writer,
            metrics,
            &key,
            target,
            peer,
            data,
            req.clone(),
        )
        .await
        {
            bump(&metrics.associate_errors);
            tracing::debug!(
                target: "rillane::vmess_udp",
                client = %peer,
                target = %target.host,
                error = %e,
                "UDP slow path failed, datagram dropped"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn slow_path(
    parts: &VmessUdpParts,
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TcpStream>>>,
    metrics: &Arc<UdpIngressMetrics>,
    key: &UdpSessionKey,
    target: &FlowTarget,
    peer: SocketAddr,
    data: Bytes,
    req: VmessReqHeader,
) -> Result<()> {
    let sref = parts.table.resolve(key, target).await?;
    if !sref.has_mapping(target) {
        // Association timing: after the first packet's routing decision is produced, at mapping
        // creation (relay-path §4.1)
        let ctx = FlowContext {
            id: *sref.id(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = sref.decision().ok_or_else(|| {
            anyhow!("session lacks a routing decision (resolve should have produced one)")
        })?;
        let relay = parts
            .connector
            .associate(ctx, &decision)
            .await
            .context("outbound UDP association failed")?;
        sref.bind_mapping(target, relay).await?;
        // Take the session's downlink channel → vmess chunks are echoed to the client over the raw TCP stream
        if let Some(rx) = sref.take_downlink_rx().await {
            let writer = Arc::clone(writer);
            let metrics = Arc::clone(metrics);
            tokio::spawn(downlink_loop(writer, rx, peer, metrics, req));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: the mapping was just revoked by policy — drop this packet, re-associate on the next
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // already counted on the table side; UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel → one chunk per datagram (append_chunk framing)
/// echoed to the client over the raw TCP stream (single-target association: chunks carry no
/// address segment, the client aligns on the association-time target; the UDP face has no
/// terminating-chunk semantics — channel close is stream close)
async fn downlink_loop(
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TcpStream>>>,
    mut rx: tokio::sync::mpsc::Receiver<DownlinkPacket>,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
    req: VmessReqHeader,
) {
    // The resp key face continues along the connection (counter/SHAKE state advances per chunk,
    // mirroring the client read side's derive_response)
    let mut resp_crypt = match ChunkCrypt::derive_response(req.security, &req.req_key, &req.req_iv)
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(
                target: "rillane::vmess_udp",
                client = %client,
                error = %e,
                "response key face construction failed, downlink closing"
            );
            return;
        }
    };
    while let Some(pkt) = rx.recv().await {
        let mut frame = Vec::with_capacity(pkt.data.len() + 2 + 64);
        let outcome = match append_chunk(&mut resp_crypt, &pkt.data, &mut frame) {
            Err(e) => Err(e),
            Ok(_) => {
                let mut w = writer.lock().await;
                async {
                    w.write_all(&frame).await?;
                    w.flush().await?;
                    Ok::<(), anyhow::Error>(())
                }
                .await
            }
        };
        match outcome {
            Ok(_) => bump(&metrics.downlink_packets),
            Err(e) => {
                tracing::debug!(
                    target: "rillane::vmess_udp",
                    client = %client,
                    error = %e,
                    "downlink send failed"
                );
                break; // write side died: association closes, further frames are pointless
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::outbound::vmess::build_request_header_bytes;

    /// UUID/bind assembly-time validation: illegal shapes explicitly rejected; legal shapes admitted
    #[test]
    fn uuid_and_bind_validated_at_assembly() {
        let Err(err) =
            VmessIngress::new("t".into(), "127.0.0.1:0".into(), "not-a-uuid", None, None)
        else {
            panic!("illegal uuid must be rejected");
        };
        assert!(err.to_string().contains("uuid"), "{err}");

        let Err(err) = VmessIngress::new(
            "t".into(),
            "bad-bind".into(),
            "b831381d-6324-4d2a-b1e7-1bf75a1db7b3",
            None,
            None,
        ) else {
            panic!("illegal bind must be rejected");
        };
        assert!(err.to_string().contains("bind"), "{err}");

        let ing = VmessIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "b831381d-6324-4d2a-b1e7-1bf75a1db7b3",
            None,
            None,
        )
        .expect("legal assembly");
        // cmdKey mirrors the client's cmd_key_from_uuid (same uuid → same key)
        let id = Uuid::parse_str("b831381d-6324-4d2a-b1e7-1bf75a1db7b3").expect("sample uuid");
        assert_eq!(ing.cmd_key, cmd_key_from_uuid(id.as_bytes()));
    }

    /// Anti-replay cache: a second hit on the same authID inside the window is rejected;
    /// out-of-window entries are pruned and then admitted
    #[test]
    fn replay_cache_refuses_duplicates_and_prunes_window() {
        let ing = VmessIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "b831381d-6324-4d2a-b1e7-1bf75a1db7b3",
            None,
            None,
        )
        .expect("assembly");
        let now = unix_now_secs().expect("clock");
        let a = [7u8; 16];
        let b = [9u8; 16];

        ing.check_replay(a, now).expect("first sight admitted");
        let err = ing
            .check_replay(a, now)
            .expect_err("replay must be rejected");
        assert!(err.to_string().contains("replay"), "{err}");

        // A different authID is admitted within the same window
        ing.check_replay(b, now).expect("different authID admitted");

        // Out-of-window pruning: a, admitted under an old timestamp, is swept out on the next
        // prune and then admitted again
        let old = now - AUTH_WINDOW_SECS - 1;
        let c = [11u8; 16];
        ing.check_replay(c, old)
            .expect("admitted under old timestamp (window check lives in the handle_conn layer)");
        ing.check_replay(c, now)
            .expect("out-of-window entry pruned, admitted");
    }

    /// FNV recomputation (tests craft a deformed header: after mutating a byte the checksum must
    /// be recomputed in lockstep to pass the FNV gate)
    fn fix_fnv(plain: &mut [u8]) {
        let n = plain.len();
        let c = fnv1a32(&plain[..n - 4]);
        plain[n - 4..].copy_from_slice(&c.to_be_bytes());
    }

    /// Request-header decoding of the three address forms (v4/domain/v6) + field read-back
    /// (mirrors the client's build_request_header_bytes encoder)
    #[test]
    fn request_header_decode_three_addr_forms() {
        let req_iv = *b"0011223344556677";
        let req_key = *b"8899aabbccddeeff";

        // v4
        let plain = build_request_header_bytes(
            &req_iv,
            &req_key,
            0x5A,
            b"",
            VmessSecurity::Aes128Gcm,
            "203.0.113.9",
            8080,
            0x01,
        )
        .expect("encode");
        let req = parse_request_header(&plain).expect("v4 decode");
        assert_eq!(req.host, "203.0.113.9");
        assert_eq!(req.port, 8080);
        assert_eq!(req.expect_v, 0x5A);
        assert_eq!(req.security, VmessSecurity::Aes128Gcm);
        assert_eq!(req.command, 0x01);
        assert_eq!(req.req_iv, req_iv);
        assert_eq!(req.req_key, req_key);

        // domain + padding + ChaCha
        let plain = build_request_header_bytes(
            &req_iv,
            &req_key,
            0x11,
            b"\x01\x02\x03",
            VmessSecurity::Chacha20Poly1305,
            "echo.test",
            53,
            0x02,
        )
        .expect("encode");
        let req = parse_request_header(&plain).expect("domain decode");
        assert_eq!(req.host, "echo.test");
        assert_eq!(req.port, 53);
        assert_eq!(req.expect_v, 0x11);
        assert_eq!(req.security, VmessSecurity::Chacha20Poly1305);
        assert_eq!(req.command, 0x02);

        // v6
        let plain = build_request_header_bytes(
            &req_iv,
            &req_key,
            0x00,
            b"",
            VmessSecurity::Aes128Gcm,
            "2001:db8::9",
            443,
            0x01,
        )
        .expect("encode");
        let req = parse_request_header(&plain).expect("v6 decode");
        assert_eq!(req.host, "2001:db8::9");
        assert_eq!(req.port, 443);
    }

    /// Unsupported combinations explicitly refused: version/FNV/option/security/command/ATYP/
    /// out-of-bounds/padding
    #[test]
    fn request_header_named_refusals() {
        let req_iv = *b"0011223344556677";
        let req_key = *b"8899aabbccddeeff";
        let base = |security| {
            build_request_header_bytes(
                &req_iv,
                &req_key,
                0x01,
                b"",
                security,
                "echo.test",
                443,
                0x01,
            )
            .expect("encode")
        };

        // too short
        let err = parse_request_header(&[0u8; 10]).expect_err("too short must be refused");
        assert!(err.to_string().contains("too short"), "{err}");

        // version
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[0] = 0x02;
        let err = parse_request_header(&plain).expect_err("version must be refused");
        assert!(err.to_string().contains("protocol version"), "{err}");

        // FNV (mutate payload without recomputing the checksum)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        let n = plain.len();
        plain[10] ^= 0xFF;
        let err = parse_request_header(&plain).expect_err("FNV must be refused");
        assert!(err.to_string().contains("FNV1a32"), "{err}");
        let _ = n;

        // option (not 0x0D, recompute FNV to pass the FNV gate)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[34] = 0x05;
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("option must be refused");
        assert!(err.to_string().contains("0x0D"), "{err}");

        // security (legacy 0x02, recompute FNV)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[35] = (plain[35] & 0xF0) | 0x02;
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("security must be refused");
        assert!(err.to_string().contains("security"), "{err}");

        // command (0x03, recompute FNV)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[37] = 0x03;
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("command must be refused");
        assert!(err.to_string().contains("command"), "{err}");

        // ATYP unknown (recompute FNV)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[40] = 0x09;
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("ATYP must be refused");
        assert!(err.to_string().contains("address type unknown"), "{err}");

        // address segment out of bounds (domain length declared past the tail, recompute FNV)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain[41] = 0x7F;
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("out of bounds must be refused");
        assert!(err.to_string().contains("out of bounds"), "{err}");

        // padding segment length mismatch (append a dirty byte, recompute FNV)
        let mut plain = base(VmessSecurity::Aes128Gcm);
        plain.insert(plain.len() - 4, 0xAA);
        fix_fnv(&mut plain);
        let err = parse_request_header(&plain).expect_err("padding must be refused");
        assert!(err.to_string().contains("padding"), "{err}");
    }
}
