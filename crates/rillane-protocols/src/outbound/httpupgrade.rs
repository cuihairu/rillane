//! HTTPUpgrade client transport (shared by vless/vmess; G2-15/G3-16)
//!
//! The handshake mimics a WebSocket upgrade (GET path, Host, Upgrade/Connection,
//! Sec-WebSocket-Key/Version); after the server replies 101, the channel is handed
//! to the protocol layer: **raw byte streams read and written directly, no WS
//! frames** — the essential difference from the ws transport (ws is framed;
//! httpupgrade only borrows upgrade semantics to pass through intermediates).
//! Sec-WebSocket-Accept is verified when present and tolerated when absent
//! (some non-WS httpupgrade servers omit it; xray only checks the 101 status line).

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::BytesMut;
use rand::{rngs::OsRng, RngCore};
use sha1::{Digest, Sha1};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::ws::WS_MAGIC;

/// Raw byte stream after 101: any response bytes over-read during the handshake
/// are replayed first (`prefix`), after which the underlying stream passes through.
pub(crate) struct HttpUpgradeStream<S> {
    inner: S,
    prefix: BytesMut,
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let taken = self.prefix.split_to(n);
            buf.put_slice(&taken);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// HTTPUpgrade handshake: send the upgrade request (same header semantics as ws),
/// verify the 101 status line, validate accept if present; returns the raw stream
/// (including replay of any over-read response header bytes).
pub(crate) async fn httpupgrade_client_handshake<S>(
    mut stream: S,
    host: &str,
    path: &str,
) -> Result<HttpUpgradeStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut key_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut key_bytes);
    let key = BASE64.encode(key_bytes);

    let mut req = String::with_capacity(512);
    req.push_str("GET ");
    req.push_str(path);
    req.push_str(" HTTP/1.1\r\n");
    req.push_str("Host: ");
    req.push_str(host);
    req.push_str("\r\n");
    req.push_str("Upgrade: websocket\r\n");
    req.push_str("Connection: Upgrade\r\n");
    req.push_str("Sec-WebSocket-Key: ");
    req.push_str(&key);
    req.push_str("\r\n");
    req.push_str("Sec-WebSocket-Version: 13\r\n");
    req.push_str("User-Agent: rillane\r\n\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(anyhow!(
                "HTTPUpgrade handshake connection closed unexpectedly"
            ));
        }
        resp.extend_from_slice(&tmp[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if resp.len() > 16 * 1024 {
            return Err(anyhow!("HTTPUpgrade handshake response too large"));
        }
    }

    let header_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| {
            anyhow!("HTTPUpgrade handshake response parse failed (no header terminator)")
        })?;
    let leftover = resp.split_off(header_end);

    let header_block = String::from_utf8_lossy(&resp);
    let status = header_block
        .lines()
        .next()
        .ok_or_else(|| anyhow!("HTTPUpgrade handshake response missing status line"))?;
    if !status.starts_with("HTTP/1.1 101") && !status.starts_with("HTTP/1.0 101") {
        return Err(anyhow!("HTTPUpgrade handshake failed: {}", status));
    }

    // Validate accept when present (per RFC 6455); tolerate absence
    // (httpupgrade is not real WS; xray server only checks 101)
    let mut accept: Option<String> = None;
    for line in header_block.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(v.trim().to_string());
            }
        }
    }
    if let Some(accept) = accept {
        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(WS_MAGIC.as_bytes());
        let expected = BASE64.encode(hasher.finalize());
        if accept != expected {
            return Err(anyhow!(
                "HTTPUpgrade handshake response Sec-WebSocket-Accept mismatch"
            ));
        }
    }

    Ok(HttpUpgradeStream {
        inner: stream,
        prefix: leftover,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::net::{TcpListener, TcpStream};

    /// Server reads the full request headers, asserts upgrade header semantics,
    /// replies 101 (accept computed from request key; omitted when
    /// `with_accept=false` — xray compatibility mode).
    async fn serve_handshake<S>(mut stream: S, with_accept: bool) -> Result<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("connection closed during handshake");
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("GET /hp HTTP/1.1"),
            "bad request line: {text}"
        );
        assert!(text.contains("Host: h.test"), "missing Host header: {text}");
        for expect in [
            "upgrade: websocket",
            "connection: upgrade",
            "sec-websocket-version: 13",
        ] {
            assert!(
                text.to_ascii_lowercase().contains(expect),
                "missing header {expect}: {text}"
            );
        }
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .ok_or_else(|| anyhow!("missing Sec-WebSocket-Key"))?;
        let mut resp = String::from(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
        );
        if with_accept {
            let mut hasher = Sha1::new();
            hasher.update(key.as_bytes());
            hasher.update(WS_MAGIC.as_bytes());
            let accept = BASE64.encode(hasher.finalize());
            resp.push_str(&format!("Sec-WebSocket-Accept: {accept}\r\n"));
        }
        resp.push_str("\r\n");
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Driver side: two write/read rounds (small + >16KiB) then finish;
    /// verifies direct raw-stream read/write semantics.
    async fn drive_raw_echo<S>(mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.write_all(b"hello httpupgrade").await.unwrap();
        let mut buf = [0u8; 17];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello httpupgrade");

        let big = vec![7u8; 40 * 1024];
        stream.write_all(&big).await.unwrap();
        let mut rb = vec![0u8; big.len()];
        stream.read_exact(&mut rb).await.unwrap();
        assert_eq!(rb, big);
    }

    async fn loopback(with_accept: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            let res = async {
                let mut st = serve_handshake(st, with_accept).await?;
                // Echo raw bytes verbatim after 101 (server-side semantics)
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = st.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    st.write_all(&buf[..n]).await?;
                    st.flush().await?;
                }
                Ok::<(), anyhow::Error>(())
            };
            if let Err(e) = res.await {
                eprintln!("test server error: {e:#}");
            }
        });

        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let stream = httpupgrade_client_handshake(tcp, "h.test", "/hp")
            .await
            .expect("handshake failed");
        drive_raw_echo(stream).await;
    }

    #[tokio::test]
    async fn handshake_with_accept_then_raw_stream_echo() {
        loopback(true).await;
    }

    #[tokio::test]
    async fn handshake_without_accept_tolerated() {
        loopback(false).await;
    }

    #[tokio::test]
    async fn handshake_rejects_non_101_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            let mut st = st;
            let _ = st
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            // Half-close instead of dropping the stream: an abrupt close with
            // unread request bytes makes the peer see RST, and on Windows the
            // client loses the 404 it was about to read (WSAECONNRESET).
            let _ = st.shutdown().await;
        });

        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = httpupgrade_client_handshake(tcp, "h.test", "/hp")
            .await
            .err()
            .expect("non-101 should be rejected");
        assert!(
            err.to_string().contains("404"),
            "error should contain status: {err}"
        );
    }

    #[tokio::test]
    async fn handshake_rejects_mismatched_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            let mut st = st;
            let _ = st
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: not-the-right-value==\r\n\r\n",
                )
                .await;
            // Same half-close reasoning as `handshake_rejects_non_101_status`.
            let _ = st.shutdown().await;
        });

        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = httpupgrade_client_handshake(tcp, "h.test", "/hp")
            .await
            .err()
            .expect("mismatched accept should be rejected");
        assert!(
            err.to_string().contains("mismatch"),
            "error should indicate accept mismatch: {err}"
        );
    }

    /// Response headers and first payload bytes arriving in one packet
    /// (`leftover` replay): the first read after the handshake must return the
    /// header remainder before the underlying stream — order and boundaries preserved.
    #[tokio::test]
    async fn stream_replays_leftover_before_inner() {
        let (client, mut server) = duplex(64 * 1024);
        server
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nEXTRA-PAYLOAD",
            )
            .await
            .unwrap();

        let mut stream = httpupgrade_client_handshake(client, "h.test", "/hp")
            .await
            .expect("handshake failed");
        let mut first = [0u8; 13];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(
            &first, b"EXTRA-PAYLOAD",
            "handshake leftovers should be replayed first"
        );

        server.write_all(b"TAIL").await.unwrap();
        let mut tail = [0u8; 4];
        stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(
            &tail, b"TAIL",
            "underlying stream should follow after leftovers drain"
        );
    }
}
