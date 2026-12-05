//! Split from outbound/vmess.rs (>2000-line redline batch 2026-12-05): chunk-stream
//! byte face (ChunkRead/ChunkWrite adapters + per-chunk read/write). Contents moved
//! verbatim; no behavior or API change.

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::crypto::{append_chunk, ChunkCrypt, AEAD_OVERHEAD};
use crate::outbound::ws::{WsReader, WsWriter};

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
impl ChunkRead for crate::outbound::grpc::GrpcReader {
    async fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        crate::outbound::grpc::GrpcReader::read_exact(self, out).await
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
pub(crate) struct WsMsgReader<'a, R: AsyncRead + Unpin + Send> {
    pub(crate) inner: &'a mut WsReader<R>,
    pub(crate) stash: Vec<u8>,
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
pub(crate) struct StreamSrc<'a, S: ?Sized>(pub(crate) &'a mut S);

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
impl ChunkWrite for crate::outbound::grpc::GrpcWriter {
    async fn put(&mut self, data: &[u8]) -> Result<()> {
        crate::outbound::grpc::GrpcWriter::message(self, data).await
    }

    /// The terminator chunk is the chunk-stream signal; END_STREAM is propagated
    /// explicitly at the upstream EOF cleanup point
    async fn finish(&mut self) -> Result<()> {
        crate::outbound::grpc::GrpcWriter::finish(self).await
    }
}

/// `&mut S` (S: AsyncWrite) ChunkWrite face - direct-write reuse for the test
/// loopback server (production write faces are WriteHalf/WsWriter/GrpcWriter)
#[cfg(test)]
pub(crate) struct StreamSink<'a, S: ?Sized>(pub(crate) &'a mut S);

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
