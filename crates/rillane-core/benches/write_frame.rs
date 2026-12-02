//! P3-5 performance-io.md §5: mesh two-segment frame write vs vectored comparison benchmark
//! (plaintext loopback TcpStream).
//!
//! Both approaches mirror the mesh_transport frame format `[len: u32 BE][payload]`:
//! - `two_segment`: pre-R2 behavior -- `write_all(len_be)` + `write_all(payload)`;
//! - `vectored`: R2 behavior -- two IoSlice segments submitted in one `write_vectored`
//!   call with short-write advancement (isomorphic with mesh_transport::write_frame;
//!   the function is private, mirrored here to measure the syscall pattern).
//!
//! Run locally; noise is not a CI gate (§5/§7.5).

use std::sync::OnceLock;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FRAMES_PER_ITER: usize = 2048;

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Runtime::new().expect("tokio runtime"))
}

/// Create a loopback TCP pair; return (writer, reader before the reader_task handle).
/// The reader keeps reading and discarding until read_to_end converges after the writer half-closes.
async fn pair() -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stream, accepted) = tokio::join!(TcpStream::connect(addr), async {
        Ok::<_, std::io::Error>(listener.accept().await?.0)
    },);
    Ok((stream?, accepted?))
}

async fn run_frames(payload_len: usize, two_segment: bool) -> std::io::Result<()> {
    let (mut w, mut r) = pair().await?;
    let len_be = (payload_len as u32).to_be_bytes();
    let payload = vec![0u8; payload_len];

    let reader = tokio::spawn(async move {
        // total = FRAMES_PER_ITER * (4 + payload); converge once fully read, no half-close wait
        let total = FRAMES_PER_ITER * (4 + payload_len);
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < total {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "reader EOF before total",
                ));
            }
            got += n;
        }
        drop(r);
        Ok::<_, std::io::Error>(got)
    });

    for _ in 0..FRAMES_PER_ITER {
        if two_segment {
            w.write_all(&len_be).await?;
            w.write_all(&payload).await?;
        } else {
            // Mirror mesh_transport::write_frame: two IoSlice segments + short-write advancement
            let parts: [&[u8]; 2] = [&len_be, &payload];
            let (mut si, mut so) = (0usize, 0usize);
            while si < parts.len() {
                let cur = &parts[si][so..];
                let next = parts.get(si + 1).copied().unwrap_or(&[]);
                let bufs = [std::io::IoSlice::new(cur), std::io::IoSlice::new(next)];
                let n = w.write_vectored(&bufs).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "0-byte vectored write",
                    ));
                }
                let mut rem = n;
                while rem > 0 && si < parts.len() {
                    let avail = parts[si].len() - so;
                    if rem < avail {
                        so += rem;
                        rem = 0;
                    } else {
                        rem -= avail;
                        si += 1;
                        so = 0;
                    }
                }
            }
        }
    }
    w.shutdown().await?;
    reader.await.expect("reader task")?;
    Ok(())
}

fn bench_write_frame(c: &mut Criterion) {
    let mut group = c.benchmark_group("write_frame");
    for payload_len in [4096usize, 64 * 1024] {
        let total = (FRAMES_PER_ITER * (4 + payload_len)) as u64;
        group.throughput(Throughput::Bytes(total));
        for (name, two_segment) in [("two_segment", true), ("vectored", false)] {
            group.bench_with_input(
                BenchmarkId::new(name, format!("payload_{}", payload_len)),
                &two_segment,
                |b, &two_segment| {
                    b.iter(|| {
                        runtime()
                            .block_on(run_frames(payload_len, two_segment))
                            .expect("write_frame iteration");
                    });
                },
            );
        }
    }
    group.finish();
}

criterion_group!(benches, bench_write_frame);
criterion_main!(benches);
