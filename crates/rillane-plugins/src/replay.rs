//! First-chunk peek/replay io (plugin-loader.md §2.2): peeked bytes are replayed first,
//! everything after that is passed through.
//!
//! The `IoStream` blanket impl (rillane-core lib.rs:18) applies to this type automatically —
//! no adaptation is needed to put it back into a `BoxedIo`.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use rillane_core::IoStream;

pub struct ReplayIo {
    replay: Vec<u8>,
    pos: usize,
    inner: Box<dyn IoStream>,
}

impl ReplayIo {
    pub fn new(replay: Vec<u8>, inner: Box<dyn IoStream>) -> Self {
        Self {
            replay,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for ReplayIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Replay not exhausted: copy from the peeked bytes (at most buf capacity per call),
        // then pass through once they are used up
        if self.pos < self.replay.len() {
            let n = (self.replay.len() - self.pos).min(buf.remaining());
            let end = self.pos + n;
            buf.put_slice(&self.replay[self.pos..end]);
            self.pos = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReplayIo {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Boundary between replay and pass-through: once replay is exhausted, inner must take over.
    /// DuplexStream is an IoStream via the blanket impl, so it goes straight into ReplayIo;
    /// main-path coverage is in the lib.rs §4.1 cases.
    #[tokio::test]
    async fn replay_then_delegate() {
        use tokio::io::AsyncReadExt;
        let (client, server) = tokio::io::duplex(64);
        let mut io = ReplayIo::new(b"AB".to_vec(), Box::new(client));
        let mut buf = [0u8; 4];
        let mut done = 0usize;
        while done < 2 {
            let n = io.read(&mut buf).await.unwrap();
            assert!(n > 0);
            done += n;
        }
        assert_eq!(&buf[..2], b"AB");
        // Further reads enter the pass-through surface (Pending/blocked if the peer has no
        // data — this test only verifies the replay surface winds down)
        assert_eq!(io.pos, io.replay.len());
        drop(server);
    }
}
