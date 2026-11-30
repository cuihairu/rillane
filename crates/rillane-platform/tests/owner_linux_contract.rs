//! RIL-030 real /proc integration acceptance: real TCP/UDP connections initiated by
//! this test process itself must be attributed to itself (pid, start identity, full path,
//! comm truncation flagged honestly). Linux-only (same gate as the owner_linux module).

#![cfg(target_os = "linux")]

use std::net::UdpSocket;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rillane_platform::network::{
    ConnectionKey, OwnerCapability, OwnerResolution, OwnerResolver, ProcOwnerResolver,
    TransportProtocol, UnknownReason,
};

fn resolver() -> ProcOwnerResolver {
    ProcOwnerResolver::new()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Own real uid: the Uid line of /proc/self/status (std-only, no nix user feature).
fn self_uid() -> u32 {
    let status =
        std::fs::read_to_string("/proc/self/status").expect("/proc/self/status must be readable");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .expect("first field of the Uid line is the real uid");
        }
    }
    panic!("status missing Uid line");
}

#[test]
fn real_tcp_attribution_known_self() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = std::thread::spawn(move || {
        let (_s, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_millis(500));
    });
    let client = std::net::TcpStream::connect(addr).unwrap();
    let local = client.local_addr().unwrap();
    let key = ConnectionKey::new(TransportProtocol::Tcp, local, addr);
    let out = resolver().resolve(&key, Instant::now() + Duration::from_secs(5));
    let OwnerResolution::Known(identity) = out else {
        panic!("real TCP connection should be attributed to self, actually {out:?}");
    };
    assert_eq!(
        identity.pid,
        std::process::id(),
        "TCP attributed to the test process itself"
    );
    // Start identity: this process started recently, verifiable within seconds
    let started = identity
        .started_at_unix_ms
        .expect("Linux implementation must provide start identity (PID reuse protection)");
    let now = now_unix_ms();
    assert!(
        started > 0 && started <= now,
        "start time should be reasonable: {started} vs now {now}"
    );
    assert!(
        now - started < 3_600_000,
        "test process should have started within the last hour"
    );
    // Full path independently available, not replaced by a short name
    let exe = identity
        .executable_path
        .expect("exe readlink of a same-uid process should be available");
    let exe_name = exe.rsplit('/').next().unwrap_or("");
    assert!(
        exe_name.starts_with("owner_linux_contract"),
        "full path should point to the test binary, actually {exe}"
    );
    // comm is the short name within the kernel 15-character visible limit; truncation is flagged honestly
    let comm = identity.process_name.expect("comm should be available");
    assert!(
        comm.len() <= 15,
        "comm is limited by the kernel 15-character cap, actually {comm}"
    );
    assert_eq!(
        identity.comm_truncated,
        comm.len() >= 15,
        "truncation flag matches length"
    );
    assert_eq!(
        identity.user_id,
        Some(self_uid()),
        "uid attributed to the test process owner"
    );
    accept.join().unwrap();
}

#[test]
fn real_udp_attribution_known_self() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = sock.local_addr().unwrap();
    sock.send_to(b"ril030", peer_addr).unwrap();
    // Unconnected UDP: the table row has a wildcard remote end; fall back to matching on the local side
    let key = ConnectionKey::new(TransportProtocol::Udp, local, peer_addr);
    let out = resolver().resolve(&key, Instant::now() + Duration::from_secs(5));
    let OwnerResolution::Known(identity) = out else {
        panic!("real UDP endpoint should be attributed to self, actually {out:?}");
    };
    assert_eq!(
        identity.pid,
        std::process::id(),
        "UDP attributed to the test process itself"
    );
    assert!(
        identity.started_at_unix_ms.is_some(),
        "start identity must be available"
    );
    drop(sock);
    drop(peer);
}

#[test]
fn real_closed_connection_is_not_known() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let sock = std::net::TcpStream::connect_timeout(
        &"127.0.0.1:1".parse().unwrap(),
        Duration::from_millis(50),
    );
    let _ = sock; // May fail; irrelevant — just query a key that cannot exist
    let key = ConnectionKey::new(TransportProtocol::Tcp, "127.0.0.1:1".parse().unwrap(), addr);
    let out = resolver().resolve(&key, Instant::now() + Duration::from_secs(5));
    assert!(
        matches!(out, OwnerResolution::Unknown(_)),
        "closed connection must never return Known, actually {out:?}"
    );
    // NotFound (no table row and no blind spot) or PermissionDenied (another user's
    // fd directory unreadable on a multi-user machine, blind spot reported honestly)
    // are both honest answers; fabricating an identity is not.
}

#[test]
fn real_deadline_in_past_fails_fast() {
    let resolver = resolver();
    let key = ConnectionKey::new(
        TransportProtocol::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        "127.0.0.1:2".parse().unwrap(),
    );
    let out = resolver.resolve(&key, Instant::now() - Duration::from_secs(1));
    assert_eq!(
        out,
        OwnerResolution::Unknown(UnknownReason::DeadlineExceeded),
        "fail immediately past the deadline, without scanning the table or doing IO"
    );
    assert_eq!(resolver.cache_len(), 0, "failed queries are not cached");
}

#[test]
fn real_capability_is_supported() {
    assert_eq!(resolver().capability(), OwnerCapability::Supported);
}
