//! TUN statistics snapshot (platform-independent face).
//!
//! Split out of tun_ingress.rs: the control-plane metric family
//! `rillane_tun_*` is always-rendered (tun-dataplane.md §2.8 — all zeros when
//! TUN is not assembled; endpoints never disappear due to the toggle), which
//! requires non-Linux compilation units (windows-gnu packaging face,
//! platform-packaging.md) to reference the same-shaped types to render a
//! zero-value face. The TunIngress main body remains in tun_ingress
//! (Linux-gated).

/// TunIngress statistics (direction semantics: received = read up from tun;
/// sent = written back down through tun — unrelated to "proxy outbound
/// sending", which belongs to the UDP sequence's own metrics)
#[derive(Debug, Clone, Default)]
pub struct TunIngressStats {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub bypass_dropped: u64,
    pub parse_errors: u64,
    pub unknown_flow: u64,
    pub process_attr_miss: u64,
}
