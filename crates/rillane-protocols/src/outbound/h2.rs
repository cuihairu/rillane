//! HTTP/2 raw-stream transport (shared by vmess/vless)
//!
//! h2 client handshake + single-stream tunnel: POST `{path}` (:authority =
//! first host value, falls back to SNI); request and response bodies are
//! bidirectional **raw byte streams** — no framing format (unlike gRPC's
//! 5-byte prefix frame; matches xray h2 transport semantics). Always layered
//! with TLS + ALPN h2 (mihomo treats h2 as TLS-only); after tunnel handshake
//! `H2Stream` is exposed as AsyncRead/AsyncWrite, allowing protocol segments
//! to directly reuse the tcp read/write sequence.

use anyhow::{anyhow, Result};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// An established HTTP/2 tunnel single stream (the h2 connection driver task owns
/// the underlying IO; the read/write halves are just stream handles — `H2Stream`
/// combines both halves as AsyncRead/AsyncWrite for protocol-segment reuse)
pub(crate) struct H2Stream {
    reader: H2Reader,
    writer: H2Writer,
}

impl H2Stream {
    pub(crate) fn from_parts(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            reader: H2Reader {
                recv,
                pending: None,
            },
            writer: H2Writer { send },
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// Read half: h2 response body chunks → raw byte stream; each chunk releases
/// capacity to keep the window advancing; leftovers across poll_read calls are
/// carried in `pending`.
struct H2Reader {
    recv: RecvStream,
    pending: Option<Bytes>,
}

impl AsyncRead for H2Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if let Some(mut chunk) = self.pending.take() {
                let n = chunk.len().min(buf.remaining());
                let take = chunk.split_to(n);
                buf.put_slice(&take);
                if !chunk.is_empty() {
                    self.pending = Some(chunk);
                }
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    let len = data.len();
                    self.recv
                        .flow_control()
                        .release_capacity(len)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                    self.pending = Some(data);
                }
                Some(Err(e)) => {
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)))
                }
                // Response body exhausted = server closed the stream (EOF toward the target side)
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Write half: h2 request body writes are chunked by granted capacity (h2 flow
/// control); shutdown sends a zero-length DATA + END_STREAM to propagate the
/// client half-close.
struct H2Writer {
    send: SendStream<Bytes>,
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match std::task::ready!(self.send.poll_capacity(cx)) {
            Some(Ok(granted)) => {
                if granted == 0 {
                    // Reserved nonzero capacity but none granted yet: suspend until
                    // the window is replenished (stream reset takes the None/Err
                    // branch); do not poll without reserving (lesson from grpc)
                    return Poll::Pending;
                }
                let n = granted.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                Poll::Ready(Ok(n))
            }
            Some(Err(e)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)))
            }
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // send_data is immediately queued by the connection driver task (already spawned),
        // so no explicit flush is needed
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.send
            .send_data(Bytes::new(), true)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
        Poll::Ready(Ok(()))
    }
}

/// Establish an HTTP/2 tunnel: h2 handshake → POST {path} (:authority = first
/// host value) → verify 200. `authority` uses the actual SNI/Host value (same
/// convention as ws Host); `path` is the h2-opts path (defaults to `/`,
/// normalized on the connector side).
pub(crate) async fn h2_tunnel<S>(io: S, authority: &str, path: &str) -> Result<H2Stream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client, conn) = h2::client::handshake(io).await?;
    // Connection driver: exits naturally once all streams finish or the peer closes
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()?;
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .body(())
        .map_err(|e| anyhow!("HTTP/2 request build failed: {e}"))?;

    let (response, send) = client.ready().await?.send_request(req, false)?;
    let resp = response.await?;
    if resp.status() != http::StatusCode::OK {
        return Err(anyhow!(
            "HTTP/2 tunnel handshake failed: HTTP {}",
            resp.status()
        ));
    }
    Ok(H2Stream::from_parts(send, resp.into_body()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// Mock h2 server: h2 handshake → verify POST + path → reply 200 → echo
    /// raw bytes chunk by chunk (chunked by granted capacity) until EOS, then
    /// reply with EOS.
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
                    // The h2 connection driver must stay in the same task as the accept
                    // loop (while awaiting body.data() someone must advance the connection,
                    // otherwise the socket is never read and both sides hang)
                    while let Some(req) = conn.accept().await {
                        let (req, mut respond) = req.unwrap();
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::POST);
                            assert_eq!(req.uri().path(), path_want);
                            let response = http::Response::builder().status(200).body(()).unwrap();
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
                                                continue; // empty frames are not echoed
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

    #[tokio::test]
    async fn tunnel_handshake_headers_and_echo_roundtrip() {
        let addr = spawn_echo_server("/h2-svc/echo").await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let mut stream = h2_tunnel(tcp, "example.com", "/h2-svc/echo").await.unwrap();
        stream.write_all(b"h2-up").await.unwrap();
        stream.flush().await.unwrap();
        // Half-close (END_STREAM) → server finishes echo and replies EOS; read_to_end converges
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"h2-up");
    }

    #[tokio::test]
    async fn large_stream_roundtrips_across_data_frames() {
        let addr = spawn_echo_server("/h2-svc/big").await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let stream = h2_tunnel(tcp, "example.com", "/h2-svc/big").await.unwrap();
        // 100KiB: write side frames by h2 capacity grants, read side reassembles across
        // frames; in echo mode both halves are driven concurrently (with a large payload,
        // single-threaded write-then-read would deadlock against the echoed data)
        let H2Stream { reader, writer } = stream;
        let payload: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        let payload_write = payload.clone();
        let up = tokio::spawn(async move {
            let mut w = writer;
            w.write_all(&payload_write).await.unwrap();
            w.shutdown().await.unwrap(); // END_STREAM → server finishes echo, replies EOS
        });
        let mut got = Vec::new();
        let mut r = reader;
        r.read_to_end(&mut got).await.unwrap();
        up.await.unwrap();
        assert_eq!(got, payload);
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
            let response = http::Response::builder().status(503).body(()).unwrap();
            let mut stream = respond.send_response(response, false).unwrap();
            stream.send_data(Bytes::new(), true).unwrap();
            // The connection driver must keep advancing until the client reads the response
            // headers (dropping directly would RST before frames flush, misreporting a
            // broken pipe on the client); in this single-request case, drain until the
            // connection ends
            while conn.accept().await.is_some() {}
        });

        let tcp = TcpStream::connect(&addr).await.unwrap();
        let err = match h2_tunnel(tcp, "example.com", "/svc").await {
            Err(e) => e,
            Ok(_) => panic!("expected non-200 rejection"),
        };
        assert!(err.to_string().contains("503"));
    }
}
