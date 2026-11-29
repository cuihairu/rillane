//! gRPC client transport face (shared by trojan/vless/vmess)
//!
//! h2 client handshake + single-stream tunnel: POST `/{service}/Tun`
//! (content-type: application/grpc); the data face is gRPC message frames —
//! 5-byte prefix (1B compression flag + 4B BE length), identical in both
//! directions. This is the wire format shared by xray / mihomo / trojan-go's
//! gRPC transport.
//!
//! Frame boundaries are reconstructed by buffering messages (one DATA frame
//! can contain multiple messages, and one message can span multiple frames);
//! max 16MiB (aligned with the ws frame cap), compression flag 0x01 is
//! rejected (grpc-encoding was not negotiated).

use anyhow::{anyhow, Context, Result};
use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

pub(crate) const MAX_GRPC_MSG: usize = 16 * 1024 * 1024;

/// An established gRPC tunnel single stream (the h2 connection driver task
/// owns the underlying IO; the read and write halves are just stream handles —
/// after `split()` they can belong to two separate pump tasks)
pub(crate) struct GrpcTunnel {
    send: SendStream<Bytes>,
    recv: RecvStream,
    /// gun multiplexing stream-count guards (None = non-multiplexed path) —
    /// when either the read or write half finishes, the connection's active
    /// stream count is decremented
    close: Option<(StreamCloseGuard, StreamCloseGuard)>,
}

impl GrpcTunnel {
    pub(crate) fn set_close_guard(&mut self, count: Arc<AtomicUsize>) {
        self.close = Some(StreamCloseGuard::new(count));
    }

    pub(crate) fn split(self) -> (GrpcReader, GrpcWriter) {
        let (r_guard, w_guard) = match self.close {
            Some((a, b)) => (Some(a), Some(b)),
            None => (None, None),
        };
        (
            GrpcReader {
                recv: self.recv,
                buf: BytesMut::new(),
                close: r_guard,
            },
            GrpcWriter {
                send: self.send,
                close: w_guard,
            },
        )
    }
}

/// Initiate a gRPC tunnel: h2 handshake → POST /{service}/Tun → validate
/// response headers (200 + content-type application/grpc). `authority` uses the
/// actual SNI value (same convention as ws Host); service is the
/// grpc-service-name from the subscription/config face.
pub(crate) async fn grpc_tunnel<S>(io: S, authority: &str, service: &str) -> Result<GrpcTunnel>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client = grpc_client(io).await?;
    grpc_post(client, authority, service).await
}

/// h2 handshake: returns a cloneable stream-initiation handle (the core of the
/// gun multiplexing face — one per connection, shared by multiple streams); the
/// connection driver task is spawned with the handshake (it exits naturally
/// when all streams finish or the peer closes).
pub(crate) async fn grpc_client<S>(io: S) -> Result<h2::client::SendRequest<Bytes>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client, conn) = h2::client::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

/// Open a gun stream on an existing h2 connection (POST /{service}/Tun →
/// validate 200 + application/grpc).
pub(crate) async fn grpc_post(
    client: h2::client::SendRequest<Bytes>,
    authority: &str,
    service: &str,
) -> Result<GrpcTunnel> {
    let service = service.trim_matches('/');
    let path = format!("/{service}/Tun");
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()?;
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| anyhow!("gRPC request construction failed: {e}"))?;

    let (response, send) = client.ready().await?.send_request(req, false)?;
    let resp = response.await?;
    if resp.status() != http::StatusCode::OK {
        return Err(anyhow!(
            "gRPC tunnel handshake failed: HTTP {}",
            resp.status()
        ));
    }
    let content_type_ok = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/grpc"));
    if !content_type_ok {
        return Err(anyhow!(
            "gRPC tunnel handshake failed: content-type is not application/grpc"
        ));
    }
    Ok(GrpcTunnel {
        send,
        recv: resp.into_body(),
        close: None,
    })
}

// ---------------------------------------------------------------------------
// gRPC gun stream multiplexing (RIL-130)
// ---------------------------------------------------------------------------

/// gRPC gun client (mirrors mihomo transport/gun gun.go `Client`, checked
/// against the real source on 2026-11-16): one per node — multiple streams share
/// an h2 connection (gun wire format is unchanged, each stream is still
/// POST /{service}/Tun). Knobs (subscription grpc-opts keys) follow mihomo
/// semantics:
///
/// - all three keys absent (0/0/0) → `max_connections = 1`: full reuse on a
///   single connection (NewClient default);
/// - `max_connections > 0`: connection count cap. Pick the connection with the
///   fewest active streams: stream count `< min_streams` or connection count at
///   the cap → reuse; otherwise open a new connection (mihomo convention: fill
///   up connections first, then fill each to min_streams);
/// - `max_connections == 0` (unlimited connections): constrained by
///   `max_streams` (>0 means open a new one when a connection reaches the
///   stream cap).
///
/// Selection always picks the connection with the fewest active streams (same
/// as getTransport). Stream close decrements the count (CloseOnce guard,
/// triggered when either read or write half finishes) — min/max streams
/// semantics roll with the stream lifecycle. Send failure on a reused stream
/// (peer already shut down) → evict that connection and redial once.
pub(crate) struct GunClient {
    conns: AsyncMutex<Vec<GunConn>>,
    max_connections: u32,
    min_streams: u32,
    max_streams: u32,
    authority: String,
    service: String,
    next_id: AtomicU64,
}

struct GunConn {
    id: u64,
    client: h2::client::SendRequest<Bytes>,
    /// Active stream count (decremented on stream close via CloseOnce)
    streams: Arc<AtomicUsize>,
    /// Pool lease held for the connection's lifetime (multiplexing = shared
    /// resource, not returned to the pool — per resources.rs: "TLS resumption
    /// takes exclusive checkout, connection reuse shares")
    _lease: crate::pool::LeaseGuard,
}

/// Reuse criterion (mihomo getTransport pure-logic extraction): `num_streams`
/// = stream count of the connection with the fewest active streams,
/// `conn_count` = total active connection count. Stream count 0 always
/// reuses; otherwise, when `max_connections > 0`, a connection count at the
/// cap or stream count below min_streams → reuse; when `max_connections ==
/// 0`, only `max_streams > 0` and stream count below cap → reuse.
fn should_reuse(
    num_streams: usize,
    conn_count: usize,
    max_connections: u32,
    min_streams: u32,
    max_streams: u32,
) -> bool {
    if num_streams == 0 {
        return true;
    }
    if max_connections > 0 {
        conn_count >= max_connections as usize || num_streams < min_streams as usize
    } else {
        max_streams > 0 && num_streams < max_streams as usize
    }
}

impl GunClient {
    pub(crate) fn new(
        authority: String,
        service: String,
        max_connections: u32,
        min_streams: u32,
        max_streams: u32,
    ) -> Self {
        // All three keys absent → full reuse on a single connection (mihomo NewClient default)
        let max_connections = if max_connections == 0 && min_streams == 0 && max_streams == 0 {
            1
        } else {
            max_connections
        };
        Self {
            conns: AsyncMutex::new(Vec::new()),
            max_connections,
            min_streams,
            max_streams,
            authority,
            service,
            next_id: AtomicU64::new(0),
        }
    }

    /// Take a gun stream: prefer reusing an active connection (same selection
    /// as mihomo getTransport); when nothing is reusable, create one via `dial`
    /// (dialing holds the connection-table lock — same as mihomo, acceptable to
    /// serialize cold starts; the lock is a tokio Mutex and does not block
    /// threads). Reuse-path ready/send failure (peer already shut down) → evict
    /// that connection and redial once (same policy as D-11).
    pub(crate) async fn connect<F, Fut>(&self, mut dial: F) -> Result<GrpcTunnel>
    where
        F: FnMut() -> Fut,
        Fut:
            std::future::Future<Output = anyhow::Result<(crate::BoxedIo, crate::pool::LeaseGuard)>>,
    {
        // Reuse-path selection (pure computation + handle clones under the lock, no IO across it)
        let reuse = {
            let mut conns = self.conns.lock().await;
            let conn_count = conns.len();
            let best = conns
                .iter_mut()
                .min_by_key(|c| c.streams.load(Ordering::SeqCst));
            match best {
                None => None,
                Some(c) => {
                    let num = c.streams.load(Ordering::SeqCst);
                    if should_reuse(
                        num,
                        conn_count,
                        self.max_connections,
                        self.min_streams,
                        self.max_streams,
                    ) {
                        c.streams.fetch_add(1, Ordering::SeqCst);
                        Some((c.id, c.client.clone(), Arc::clone(&c.streams)))
                    } else {
                        None
                    }
                }
            }
        };
        if let Some((id, client, streams)) = reuse {
            match grpc_post(client, &self.authority, &self.service).await {
                Ok(mut t) => {
                    t.set_close_guard(Arc::clone(&streams));
                    return Ok(t);
                }
                Err(_) => {
                    // Peer has shut down (stale connection) → return the stream
                    // count and evict, fall through to the dial path
                    streams.fetch_sub(1, Ordering::SeqCst);
                    let mut conns = self.conns.lock().await;
                    conns.retain(|c| c.id != id);
                }
            }
        }
        // Dial path: io (including pool lease, accounted for over the
        // connection's lifecycle) → h2 handshake → first-stream POST
        let (io, lease) = dial().await?;
        let client = grpc_client(io).await?;
        let mut tunnel = grpc_post(client.clone(), &self.authority, &self.service)
            .await
            .with_context(|| "gRPC gun tunnel handshake failed")?;
        let mut conns = self.conns.lock().await;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let streams = Arc::new(AtomicUsize::new(1));
        tunnel.set_close_guard(Arc::clone(&streams));
        conns.push(GunConn {
            id,
            client,
            streams,
            _lease: lease,
        });
        Ok(tunnel)
    }
}

/// Stream-close count guard: after GrpcTunnel split, each read/write half holds
/// a clone, and when either half finishes (Drop) the connection's active stream
/// count is decremented by one — min/max streams semantics roll with the stream
/// lifecycle (same as mihomo Transport.count).
#[derive(Clone)]
struct StreamCloseGuard(Arc<AtomicBool>, Arc<AtomicUsize>);

impl StreamCloseGuard {
    fn new(count: Arc<AtomicUsize>) -> (Self, Self) {
        let closed = Arc::new(AtomicBool::new(false));
        (
            Self(Arc::clone(&closed), Arc::clone(&count)),
            Self(closed, count),
        )
    }
}

impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
        if !self.0.swap(true, Ordering::SeqCst) {
            self.1.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

pub(crate) struct GrpcReader {
    recv: RecvStream,
    buf: BytesMut,
    /// gun multiplexing stream-count guard (decrements once on half-close);
    /// no read face — held only for its Drop effect
    #[allow(dead_code)]
    close: Option<StreamCloseGuard>,
}

impl GrpcReader {
    /// Next gRPC message payload; None = server stream has ended (DATA
    /// exhausted + trailers/close)
    pub(crate) async fn message(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(msg) = self.try_parse()? {
                return Ok(Some(msg));
            }
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let len = chunk.len();
                    self.recv.flow_control().release_capacity(len)?;
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return Err(e.into()),
                None => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(anyhow!("gRPC stream terminated in the middle of a message"));
                }
            }
        }
    }

    /// read_exact over the message stream (spans message boundaries; used for
    /// vless/vmess gRPC response header reads). `buf` always stays in
    /// "with-frame-header" form: message payloads never land in `buf`; the
    /// remainder of a message beyond `out`'s length is pushed back as one
    /// complete framed message, keeping FIFO order for subsequent reads.
    pub(crate) async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            let Some(msg) = self.message().await? else {
                return Err(anyhow!("gRPC stream has terminated"));
            };
            let take = msg.len().min(out.len() - filled);
            out[filled..filled + take].copy_from_slice(&msg[..take]);
            filled += take;
            if take < msg.len() {
                let rest = &msg[take..];
                let mut framed = BytesMut::with_capacity(5 + rest.len() + self.buf.len());
                framed.extend_from_slice(&[0u8]);
                framed.extend_from_slice(&(rest.len() as u32).to_be_bytes());
                framed.extend_from_slice(rest);
                framed.extend_from_slice(&self.buf);
                self.buf = framed;
            }
        }
        Ok(())
    }

    /// Parse one complete message from the buffer (wait for more DATA if incomplete)
    fn try_parse(&mut self) -> Result<Option<Vec<u8>>> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let flag = self.buf[0];
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if flag != 0 {
            return Err(anyhow!(
                "gRPC compressed messages are not supported (flag=0x01, grpc-encoding was not negotiated)"
            ));
        }
        if len > MAX_GRPC_MSG {
            return Err(anyhow!("gRPC message too large (>16MiB)"));
        }
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        let _ = self.buf.split_to(5);
        let payload = self.buf.split_to(len);
        Ok(Some(payload.to_vec()))
    }
}

pub(crate) struct GrpcWriter {
    send: SendStream<Bytes>,
    /// gun multiplexing stream-count guard (decrements once on half-close);
    /// no read face — held only for its Drop effect
    #[allow(dead_code)]
    close: Option<StreamCloseGuard>,
}

impl GrpcWriter {
    /// Send one gRPC message (loops as capacity permits — large messages are
    /// chunked by the h2-granted window)
    pub(crate) async fn message(&mut self, data: &[u8]) -> Result<()> {
        let frame_len = 5 + data.len();
        let mut frame = BytesMut::with_capacity(frame_len);
        frame.extend_from_slice(&[0u8]);
        frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
        frame.extend_from_slice(data);
        let mut remaining = frame.freeze();
        while !remaining.is_empty() {
            self.send.reserve_capacity(remaining.len());
            let granted = std::future::poll_fn(|cx| self.send.poll_capacity(cx))
                .await
                .ok_or_else(|| anyhow!("gRPC stream has closed"))??;
            if granted == 0 {
                continue;
            }
            let chunk = remaining.split_to(granted.min(remaining.len()));
            self.send.send_data(chunk, false)?;
        }
        Ok(())
    }

    /// Finish: zero-length DATA + END_STREAM (propagates client half-close;
    /// the server treats it as the end of the stream)
    pub(crate) async fn finish(&mut self) -> Result<()> {
        self.send.send_data(Bytes::new(), true)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    /// Mock gRPC server: validates request headers then echoes DATA verbatim
    /// (byte-level echo preserves the client's own frame format, so the read
    /// side's reassembly logic is actually exercised).
    /// The h2 connection driver must stay in the task running the accept loop
    /// (while awaiting body.data() someone must drive the connection, or the
    /// socket stops being read and both directions hang); per-stream echo is
    /// spawned independently, and outgoing data is split by granted capacity
    /// (matching the client's GrpcWriter flow-control policy).
    async fn spawn_echo_server(path_want: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(socket).await.unwrap();
                    while let Some(req) = conn.accept().await {
                        let (req, mut respond) = req.unwrap();
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::POST);
                            assert_eq!(req.uri().path(), path_want);
                            assert_eq!(req.headers().get("te").unwrap(), "trailers");
                            assert_eq!(
                                req.headers().get("content-type").unwrap(),
                                "application/grpc"
                            );
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            let mut body = req.into_body();
                            let mut pending: Bytes = Bytes::new();
                            loop {
                                if pending.is_empty() {
                                    match body.data().await {
                                        Some(Ok(chunk)) => {
                                            let len = chunk.len();
                                            body.flow_control().release_capacity(len).unwrap();
                                            if chunk.is_empty() {
                                                continue; // empty frame (END_STREAM payload) is not echoed
                                            }
                                            pending = chunk;
                                        }
                                        Some(Err(e)) => panic!("server failed to read data: {e}"),
                                        None => break,
                                    }
                                }
                                stream.reserve_capacity(pending.len());
                                let granted =
                                    match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await
                                    {
                                        Some(Ok(n)) => n,
                                        _ => break, // None = peer closed stream; Err = stream broken
                                    };
                                let n = granted.min(pending.len());
                                stream.send_data(pending.split_to(n), false).unwrap();
                            }
                            stream.send_data(Bytes::new(), true).unwrap();
                        });
                    }
                });
            }
        });
        addr
    }

    fn frame(msg: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(5 + msg.len());
        f.push(0u8);
        f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        f.extend_from_slice(msg);
        f
    }

    #[tokio::test]
    async fn tunnel_handshake_headers_and_echo_roundtrip() {
        let addr = spawn_echo_server("/my-svc/Tun").await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let tunnel = grpc_tunnel(tcp, "example.com", "my-svc").await.unwrap();
        let (mut reader, mut writer) = tunnel.split();

        // Three echoed messages (including an empty one)
        for msg in [b"hello".as_slice(), b"", b"rillane-grpc"] {
            writer.message(msg).await.unwrap();
        }
        writer.finish().await.unwrap();
        let mut got = Vec::new();
        while let Some(m) = reader.message().await.unwrap() {
            got.extend_from_slice(&m);
        }
        assert_eq!(got, b"hellorillane-grpc");
    }

    #[tokio::test]
    async fn large_message_reassembles_across_data_frames() {
        let addr = spawn_echo_server("/svc/Tun").await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let tunnel = grpc_tunnel(tcp, "example.com", "svc").await.unwrap();
        let (mut reader, mut writer) = tunnel.split();

        // 100KiB message: writer frames by h2 capacity grants, reader reassembles across frames
        let payload: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        writer.message(&payload).await.unwrap();
        writer.finish().await.unwrap();
        let mut got = Vec::new();
        while let Some(m) = reader.message().await.unwrap() {
            got.extend_from_slice(&m);
        }
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn read_exact_reassembles_across_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let _ = req; // headers are covered by the handshake semantics; this only tests the downlink reassembly
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut stream = respond.send_response(response, false).unwrap();
            // Two messages: the server's frame boundaries are deliberately
            // misaligned with read_exact's read boundaries
            stream.send_data(Bytes::from(frame(b"ab")), false).unwrap();
            stream
                .send_data(Bytes::from(frame(b"cdef")), false)
                .unwrap();
            stream.send_data(Bytes::new(), true).unwrap();
            // The connection driver must keep advancing until the client has
            // received everything (a direct drop would RST before the frames
            // flush, and the client would misreport broken pipe); for the
            // single-request scenario, drain accept until the connection ends
            while conn.accept().await.is_some() {}
        });

        let tcp = TcpStream::connect(&addr).await.unwrap();
        let tunnel = grpc_tunnel(tcp, "example.com", "svc").await.unwrap();
        let (mut reader, _writer) = tunnel.split();
        let mut four = [0u8; 4];
        reader.read_exact(&mut four).await.unwrap();
        assert_eq!(&four, b"abcd");
        let mut two = [0u8; 2];
        reader.read_exact(&mut two).await.unwrap();
        assert_eq!(&two, b"ef");
    }

    #[tokio::test]
    async fn non_200_response_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let _ = req;
            let response = http::Response::builder().status(404).body(()).unwrap();
            let mut stream = respond.send_response(response, false).unwrap();
            stream.send_data(Bytes::new(), true).unwrap();
            // Drive the connection until the client has read the response headers (a direct drop would RST before frame flush)
            while conn.accept().await.is_some() {}
        });

        let tcp = TcpStream::connect(&addr).await.unwrap();
        let err = match grpc_tunnel(tcp, "example.com", "svc").await {
            Err(e) => e,
            Ok(_) => panic!("expected non-200 rejection"),
        };
        assert!(err.to_string().contains("404"));
    }

    // ---------------- gun stream multiplexing face (RIL-130) ----------------

    #[test]
    fn reuse_decision_matches_mihomo_get_transport_matrix() {
        // Stream count 0 always reuses (idle connections first)
        assert!(should_reuse(0, 1, 1, 0, 0));
        // max_connections>0: connection count at the cap → reuse
        assert!(should_reuse(1, 1, 1, 0, 0));
        assert!(should_reuse(3, 5, 5, 3, 0));
        // max_connections>0: stream count below min_streams → reuse (fill first, then spread)
        assert!(should_reuse(2, 1, 5, 3, 0));
        // max_connections>0: stream count at min_streams and connection count below cap → open a new connection
        assert!(!should_reuse(3, 1, 5, 3, 0));
        // max_connections==0: max_streams constraint face
        assert!(should_reuse(1, 1, 0, 0, 2));
        assert!(!should_reuse(2, 1, 0, 0, 2));
        assert!(!should_reuse(2, 1, 0, 0, 0));
    }

    #[test]
    fn gun_client_new_defaults_to_single_connection() {
        // All three keys absent → max_connections=1 (mihomo NewClient default)
        let c = GunClient::new("gun.test".into(), "svc".into(), 0, 0, 0);
        assert_eq!(c.max_connections, 1);
        assert_eq!(c.min_streams, 0);
        assert_eq!(c.max_streams, 0);
        // Explicit knobs preserved as-is
        let c = GunClient::new("gun.test".into(), "svc".into(), 4, 2, 8);
        assert_eq!(c.max_connections, 4);
        assert_eq!(c.min_streams, 2);
        assert_eq!(c.max_streams, 8);
    }

    /// Echo server (counts TCP accepts) — used by the gun multiplexing face: a
    /// single connection with multiple streams = accepts count stays 1
    async fn spawn_echo_server_counting(_path_want: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(socket).await.unwrap();
                    while let Some(req) = conn.accept().await {
                        let (req, mut respond) = req.unwrap();
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            let mut body = req.into_body();
                            let mut pending: Bytes = Bytes::new();
                            loop {
                                if pending.is_empty() {
                                    match body.data().await {
                                        Some(Ok(chunk)) => {
                                            let len = chunk.len();
                                            body.flow_control().release_capacity(len).unwrap();
                                            if chunk.is_empty() {
                                                continue;
                                            }
                                            pending = chunk;
                                        }
                                        _ => break,
                                    }
                                }
                                stream.reserve_capacity(pending.len());
                                let granted =
                                    match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await
                                    {
                                        Some(Ok(n)) => n,
                                        _ => break,
                                    };
                                let n = granted.min(pending.len());
                                stream.send_data(pending.split_to(n), false).unwrap();
                            }
                            stream.send_data(Bytes::new(), true).unwrap();
                        });
                    }
                });
            }
        });
        (addr, accepts)
    }

    /// Dial product (io + pool lease for the h2 handshake): keeps clippy type_complexity in check
    type DialIo = anyhow::Result<(crate::BoxedIo, crate::pool::LeaseGuard)>;

    fn gun_dial(
        addr: String,
    ) -> impl FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = DialIo> + Send>> {
        move || {
            let addr = addr.clone();
            Box::pin(async move {
                let io = TcpStream::connect(&addr).await?;
                Ok((
                    Box::new(io) as crate::BoxedIo,
                    crate::pool::LeaseGuard::lease_for_tests(),
                ))
            })
        }
    }

    async fn gun_roundtrip(tunnel: GrpcTunnel, payload: &[u8]) {
        let (mut reader, mut writer) = tunnel.split();
        writer.message(payload).await.unwrap();
        writer.finish().await.unwrap();
        let mut got = Vec::new();
        while let Some(m) = reader.message().await.unwrap() {
            got.extend_from_slice(&m);
        }
        assert_eq!(&got, payload);
    }

    #[tokio::test]
    async fn gun_client_default_reuses_single_connection_across_streams() {
        let (addr, accepts) = spawn_echo_server_counting("/gun-svc/Tun").await;
        let client = GunClient::new("gun.test".into(), "gun-svc".into(), 0, 0, 0);

        let t1 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t1, b"flow-one").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "first stream dials new connection"
        );

        // Second stream reuses the active connection (no new TCP accept)
        let t2 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t2, b"flow-two").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "reuse stays on one connection"
        );
        assert_eq!(client.conns.lock().await.len(), 1);

        // Stream close decrements the count: after t1 is released, t3 still
        // reuses the same connection
        let t3 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t3, b"flow-three").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "still one connection after stream close"
        );
    }

    #[tokio::test]
    async fn gun_client_stale_connection_evicted_and_redialed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = Arc::clone(&accepts);
        // Server face: each connection serves only one stream and cuts TCP
        // right after responding (manufacturing a stale face)
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                accepts2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(socket).await.unwrap();
                    if let Some(Ok((req, mut respond))) = conn.accept().await {
                        // Echo is spawned independently: the connection driver
                        // must stay in this task (while awaiting the stream
                        // body, nobody else drives the connection and both
                        // directions hang — same as the counting server)
                        let mut echo = tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            let mut body = req.into_body();
                            let mut pending = Bytes::new();
                            loop {
                                if pending.is_empty() {
                                    match body.data().await {
                                        Some(Ok(chunk)) => {
                                            let len = chunk.len();
                                            body.flow_control().release_capacity(len).unwrap();
                                            if chunk.is_empty() {
                                                continue;
                                            }
                                            pending = chunk;
                                        }
                                        _ => break,
                                    }
                                }
                                stream.reserve_capacity(pending.len());
                                let granted =
                                    match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await
                                    {
                                        Some(Ok(n)) => n,
                                        _ => break,
                                    };
                                let n = granted.min(pending.len());
                                stream.send_data(pending.split_to(n), false).unwrap();
                            }
                            stream.send_data(Bytes::new(), true).unwrap();
                        });
                        // Connection driver runs in parallel with the first
                        // stream's echo; cut as soon as the first stream's echo
                        // finishes (stale face). Before cutting, drive the
                        // buffered trailing frames to the wire within a time
                        // limit — a direct drop would swallow buffered frames
                        // and the client would wait for the stream end forever;
                        // when the limit expires the task winds down, and only
                        // a client redial after that hits the stale face.
                        loop {
                            tokio::select! {
                                _ = &mut echo => break,
                                r = conn.accept() => {
                                    if r.is_none() { break; }
                                }
                            }
                        }
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(100),
                            conn.accept(),
                        )
                        .await;
                        drop(conn);
                    }
                });
            }
        });

        let client = GunClient::new("gun.test".into(), "gun-svc".into(), 0, 0, 0);
        let t1 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t1, b"before-stale").await;
        // Peer disconnects on the wire (server drives a 100ms window before
        // cutting; we wait past that before redialing)
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;

        // Reuse face hits a stale connection → evict + redial once (same as D-11)
        let t2 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t2, b"after-redial").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "exactly one redial after stale eviction"
        );
        assert_eq!(
            client.conns.lock().await.len(),
            1,
            "redialed connection is registered"
        );
    }

    #[tokio::test]
    async fn gun_client_max_streams_cap_opens_new_connection() {
        let (addr, accepts) = spawn_echo_server_counting("/cap-svc/Tun").await;
        // max_streams=1: the first stream is still active when the cap is hit →
        // the second stream opens a new connection
        let client = GunClient::new("gun.test".into(), "cap-svc".into(), 0, 0, 1);

        let t1 = client.connect(gun_dial(addr.clone())).await.unwrap();
        let t2 = client.connect(gun_dial(addr.clone())).await.unwrap();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "max_streams=1 and the first stream is still active when the second stream opens a new connection"
        );
        assert_eq!(client.conns.lock().await.len(), 2);
        gun_roundtrip(t1, b"cap-one").await;
        gun_roundtrip(t2, b"cap-two").await;

        // Stream-close count falls back (active stream 0 always reuses) → reuse
        // the active connection, no new dial
        let t3 = client.connect(gun_dial(addr.clone())).await.unwrap();
        gun_roundtrip(t3, b"cap-three").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "no new dial after stream close"
        );
        assert_eq!(
            client.conns.lock().await.len(),
            2,
            "connections are not reclaimed"
        );
    }
}
