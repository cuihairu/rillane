use std::time::Duration;

pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Upper bound for target DNS resolution of the exit first packet: the serve loop is
/// single-task with no per-packet spawn (§13-5), so an attacker-controlled unresolvable
/// host that blocks indefinitely would head-of-line block every flow on the face. A
/// timeout turns unbounded blocking into a bounded drop (UDP tolerates loss; FULL
/// retransmission rebuilds state automatically).
pub(crate) const EXIT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Transient error classification for UDP serve `recv_from`: EINTR (signal interrupt),
/// EAGAIN (would block, ShouldNotHappen), and ENOBUFS (kernel buffer exhausted) are
/// transient failures -- they must not terminate the whole serve task (otherwise one
/// transient failure stalls UDP for the entire node).
pub(crate) fn is_transient_recv_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Interrupted
        || e.kind() == std::io::ErrorKind::WouldBlock
        || e.raw_os_error() == Some(libc::ENOBUFS)
}

/// Transient error classification for TCP mesh `accept`: ECONNABORTED (client
/// disconnected right after handshake), EINTR (signal interrupt), and
/// EMFILE/ENFILE/ENOBUFS (kernel resources exhausted) must not terminate the whole
/// listen task -- pair with a short sleep to avoid an EMFILE hot loop.
pub(crate) fn is_transient_accept_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Interrupted
        || e.kind() == std::io::ErrorKind::WouldBlock
        || e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.raw_os_error() == Some(libc::EMFILE)
        || e.raw_os_error() == Some(libc::ENFILE)
        || e.raw_os_error() == Some(libc::ENOBUFS)
}

pub(crate) trait MeshStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T> MeshStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
