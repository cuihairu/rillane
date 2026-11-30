//! Dialing and transport composition boundary (RIL-099 /
//! io-and-accounting.md §1, §4, §7).
//!
//! One legal path (e.g. VLESS over WS over TLS) is a **protocol-required
//! fixed order**, not an arbitrary middleware permutation: the dialer opens
//! TCP -> TLS -> WS -> protocol-target handshake -> business channel. This
//! module freezes three boundaries:
//!
//! - [`UnderlayDialer`] is the **only** entry point that opens a socket —
//!   DNS, interface binding, and platform bypass (SO_MARK / VPN protect)
//!   are all applied when the underlying socket is opened, they cannot be
//!   patched in after protocol wrapping; transport layers and protocol
//!   classes always receive an already-connected stream and structurally
//!   cannot duplicate DNS/bypass logic;
//! - [`TransportStack`] validates TLS/WS/gRPC/HTTPUpgrade permutations with
//!   an **explicit grammar table**: illegal permutations are rejected at
//!   assembly time (`underlay.stack.*`), with no implicit fallback
//!   discovered only at dial time; QUIC/WireGuard are
//!   [`TransportClass::NativeChannel`] — they may hold native resources
//!   (QUIC endpoint / tunnel) and are **not forced to convert** into plain
//!   byte-stream wrappers;
//! - [`PlatformBypass`] makes bypass an injectable port: sockets opened by
//!   external libraries must also be able to receive platform bypass
//!   (`apply_raw` reaches the raw handle); a component declaring
//!   [`BypassCapability::CannotInject`] combined with a "bypass required"
//!   policy is explicitly rejected at assembly time (without injection,
//!   loop prevention cannot be guaranteed).

use std::fmt;

use async_trait::async_trait;

use crate::outbound::{EvidenceKind, OpenContext, OpenError, OpenStage};

// ---------------------------------------------------------------------------
// Stable reason codes
// ---------------------------------------------------------------------------

/// Transport stack contains an unknown carrier name (statically rejected at
/// assembly time)
pub const CODE_STACK_UNKNOWN: &str = "underlay.stack.unknown_layer";
/// Transport stack permutation violates the protocol-required order
/// (statically rejected at assembly time)
pub const CODE_STACK_ORDER: &str = "underlay.stack.bad_order";
/// The same carrier appears twice in the stack (statically rejected at
/// assembly time)
pub const CODE_STACK_DUP: &str = "underlay.stack.duplicate_layer";
/// A native-resource carrier (QUIC/WireGuard) was forced into a byte-stream
/// wrapper stack
pub const CODE_STACK_NATIVE: &str = "underlay.stack.native";
/// A carrier declared in the stack is missing from the assembly registry
pub const CODE_STACK_UNREGISTERED: &str = "underlay.stack.unregistered";
/// A component declares it cannot inject bypass and is combined with a
/// "bypass required" policy (rejected at assembly — without injection,
/// loop prevention cannot be guaranteed)
pub const CODE_BYPASS_UNINJECTABLE: &str = "underlay.bypass.uninjectable";
/// Invalid dial target (empty/oversized host)
pub const CODE_DIAL_TARGET: &str = "underlay.dial.target_invalid";

// ---------------------------------------------------------------------------
// Platform bypass
// ---------------------------------------------------------------------------

/// Raw socket handle (Unix fd / Windows SOCKET). Sockets opened by external
/// libraries are handed to the bypass port through this handle — bypass is
/// applied when the socket opens, leaving no patch-up after wrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSocketHandle(pub i64);

/// Bypass application result (honest accounting): when configured, it must
/// say exactly what happened — degradation is neither success nor silence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BypassOutcome {
    /// Applied (carries the bypass mechanism name, e.g. `so_mark` /
    /// `vpn_protect`)
    Applied {
        /// Bypass mechanism name (stable wording)
        kind: &'static str,
    },
    /// No bypass configured (policy allows the default — zero-difference
    /// semantics)
    NotConfigured,
    /// Configured but application failed and degraded (carries the redacted
    /// reason; behavioral semantics are declared by the implementation,
    /// the result must be reported truthfully — never passed off as Applied)
    Degraded {
        /// Redacted degradation reason
        reason: String,
    },
}

/// Bypass injection capability (declared per component, used for
/// assembly-time validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassCapability {
    /// Opens no socket (a pure wrapper layer) — the bypass face does not
    /// apply
    NotApplicable,
    /// Opens its own socket and applies bypass itself (the standard dialer)
    InjectsAtDial,
    /// Opens its own socket but accepts external injection
    /// ([`PlatformBypass::apply_raw`] reaches the raw handle — the path for
    /// adapting external libraries)
    AcceptsRawInjection,
    /// Opens its own socket and neither applies bypass itself nor accepts
    /// injection — rejected at assembly under a "bypass required" policy
    /// (loop prevention cannot be guaranteed)
    CannotInject,
}

impl BypassCapability {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            BypassCapability::NotApplicable => "not_applicable",
            BypassCapability::InjectsAtDial => "injects_at_dial",
            BypassCapability::AcceptsRawInjection => "accepts_raw_injection",
            BypassCapability::CannotInject => "cannot_inject",
        }
    }
}

/// Platform bypass port: turns "loop prevention" into an injectable
/// capability. The dialer applies it as the socket opens; sockets opened by
/// external libraries are patched via the raw handle by the adapter — "if a
/// library opens its own sockets, the adapter must prove those sockets can
/// apply platform bypass".
pub trait PlatformBypass: Send + Sync {
    /// Bypass mechanism name (stable diagnostic wording, e.g. `so_mark` /
    /// `vpn_protect`)
    fn kind(&self) -> &'static str;

    /// Apply bypass to an already-existing raw socket. `Err` carries the
    /// redacted reason (degradation semantics are decided by the caller,
    /// this port only reports truthfully).
    fn apply_raw(&self, handle: RawSocketHandle) -> Result<(), String>;
}

/// Bypass policy (assembly-time input): `required` = loop prevention on
/// this platform depends on bypass (TUN include routing / mobile VPN protect
/// scenarios).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassPolicy {
    /// Whether bypass is required
    pub required: bool,
}

impl BypassPolicy {
    /// Bypass required (loop prevention depends on it)
    pub fn required() -> Self {
        Self { required: true }
    }

    /// Bypass optional (default zero-difference)
    pub fn optional() -> Self {
        Self { required: false }
    }
}

/// Assembly-time bypass compatibility check: when bypass is required, any
/// component that opens sockets with [`BypassCapability::CannotInject`] is
/// explicitly rejected — giving a deterministic diagnostic at assembly
/// rather than leaving a loop-prevention gap to be found at dial time.
pub fn check_bypass_compat(
    dialer: &dyn UnderlayDialer,
    transports: &[&dyn StreamTransport],
    policy: BypassPolicy,
) -> Result<(), CompositionError> {
    if !policy.required {
        return Ok(());
    }
    let offenders: Vec<&str> = transports
        .iter()
        .filter(|t| t.bypass_capability() == BypassCapability::CannotInject)
        .map(|t| t.name())
        .collect();
    if !offenders.is_empty() {
        return Err(CompositionError::new(
            CODE_BYPASS_UNINJECTABLE,
            format!(
                "transports open sockets without bypass injection: {}",
                offenders.join(",")
            ),
        ));
    }
    if dialer.bypass_capability() == BypassCapability::CannotInject {
        return Err(CompositionError::new(
            CODE_BYPASS_UNINJECTABLE,
            format!(
                "dialer {} opens sockets without bypass injection",
                dialer.name()
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Underlay dialing
// ---------------------------------------------------------------------------

/// Dial target: the host may be an IP literal or a domain name — **DNS
/// resolution is the dialer's platform-implementation responsibility**;
/// this contract only carries the target and does not duplicate DNS at the
/// transport/protocol layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialTarget {
    /// Host (IP literal or domain name; non-empty, <=256 bytes)
    pub host: String,
    /// Port
    pub port: u16,
}

impl DialTarget {
    /// Construct a target (empty/oversized host rejected — deterministic
    /// diagnostic face)
    pub fn new(host: impl Into<String>, port: u16) -> Option<Self> {
        let host = host.into();
        if host.is_empty() || host.len() > 256 {
            return None;
        }
        Some(Self { host, port })
    }
}

/// Dial result: the connected underlying byte stream + an honest record of
/// bypass application.
pub struct DialOutcome {
    /// Connected underlay stream (the only initial IO produced by the
    /// dialer — the transport stack starts wrapping from here)
    pub io: Box<dyn crate::outbound::StreamIo>,
    /// Bypass application result (honest accounting: Applied /
    /// NotConfigured / Degraded are never confused)
    pub bypass: BypassOutcome,
}

impl fmt::Debug for DialOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialOutcome")
            .field("bypass", &self.bypass)
            .finish_non_exhaustive()
    }
}

/// Underlay dialing contract: the **only** entry allowed to open a socket.
/// DNS, interface binding, and platform bypass all land here (implemented
/// by the platform port); the transport and protocol layers always receive
/// an already-connected stream. Establishment makes just one attempt;
/// fallback belongs to the session executor (same accounting as RIL-097).
#[async_trait]
pub trait UnderlayDialer: Send + Sync {
    /// Implementation name (stable diagnostic wording)
    fn name(&self) -> &'static str;

    /// Bypass injection capability declaration (used for assembly-time
    /// validation)
    fn bypass_capability(&self) -> BypassCapability;

    /// Dial `target`. When `bypass` is `Some`, apply it as the socket opens;
    /// an application failure follows the implementation's declared
    /// degradation semantics, but [`BypassOutcome`] must be truthful.
    async fn dial(
        &self,
        target: &DialTarget,
        ctx: &OpenContext,
        bypass: Option<&dyn PlatformBypass>,
    ) -> Result<DialOutcome, OpenError>;
}

/// Static dial-target validation helper: invalid targets are rejected
/// before dialing with predicted evidence (a deterministic diagnostic
/// surface shared by implementations).
pub fn check_dial_target(target: &DialTarget) -> Result<(), OpenError> {
    if target.host.is_empty() || target.host.len() > 256 {
        return Err(OpenError::new(
            OpenStage::Dial,
            CODE_DIAL_TARGET,
            false,
            EvidenceKind::Predicted,
            "dial target host empty or oversized",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Transport composition
// ---------------------------------------------------------------------------

/// Carrier class: byte-stream wrappers may join a [`TransportStack`]
/// permutation; native channels (QUIC/WireGuard) hold their own resources
/// and dial face and are **not forced to convert** into plain TCP wrappers
/// (Hysteria2 holds its own QUIC session, WireGuard holds its tunnel —
/// they provide a channel capability upward, protocols are not forced down
/// one identical byte-stream nesting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportClass {
    /// Byte-stream carrier (may join a transport stack permutation)
    StreamStack,
    /// Native-resource carrier (self-held dial/tunnel; does not join a
    /// stack permutation)
    NativeChannel,
}

impl TransportClass {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            TransportClass::StreamStack => "stream_stack",
            TransportClass::NativeChannel => "native_channel",
        }
    }
}

/// Legal byte-stream carrier names (innermost first): the data surface of
/// the permutation grammar, explicitly frozen — adding a carrier requires
/// extending this table with its legal position, not relying on
/// implementation leniency.
pub const STREAM_TRANSPORTS: &[&str] = &["tls", "ws", "grpc", "httpupgrade"];

/// Native carrier names (the stable wording of
/// [`TransportClass::NativeChannel`]).
pub const NATIVE_TRANSPORTS: &[&str] = &["quic", "wireguard"];

/// Assembly-time composition error: static, deterministic, with stable
/// codes. Happens before any dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionError {
    /// Stable reason code (machine decision)
    pub code: &'static str,
    /// Redacted human-readable detail
    pub detail: String,
}

impl CompositionError {
    /// Construct a composition error
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for CompositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for CompositionError {}

/// Transport stack: a **protocol-required fixed permutation** (innermost
/// first — `["tls", "ws"]` means the dialer opens TCP -> TLS -> WS).
/// Validated at assembly time with an explicit grammar table:
///
/// - the legal permutations are exactly: `[]` (raw), a single layer
///   `tls|ws|grpc|httpupgrade`, and `tls`-based `tls->ws|grpc|httpupgrade`;
/// - `tls` always sits directly on the underlay dial (inner flips such as
///   TLS over WS are not supported — protocol order is a requirement, not
///   freely composable middleware);
/// - repeated layers are rejected; unknown carrier names are rejected
///   (native carriers go through [`TransportClass::NativeChannel`], they
///   do not enter the stack).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportStack {
    layers: Vec<&'static str>,
}

impl TransportStack {
    /// Construct and validate (statically rejected at assembly — illegal
    /// permutations get no implicit dial-time handling)
    pub fn build(layers: &[&'static str]) -> Result<Self, CompositionError> {
        // Unknown carrier names (including native carriers — they are not wrappers)
        for (i, name) in layers.iter().enumerate() {
            if !STREAM_TRANSPORTS.contains(name) {
                let hint = if NATIVE_TRANSPORTS.contains(name) {
                    format!("{name} holds native resources and is not a stream wrapper")
                } else {
                    format!("{name} is not a known stream transport")
                };
                return Err(CompositionError::new(
                    CODE_STACK_UNKNOWN,
                    format!("layer {i}: {hint}"),
                ));
            }
        }
        // Repeated layers
        for (i, name) in layers.iter().enumerate() {
            if layers[..i].contains(name) {
                return Err(CompositionError::new(
                    CODE_STACK_DUP,
                    format!("layer {i}: {name} already present"),
                ));
            }
        }
        // Permutation grammar: tls may only be the base; every other carrier
        // is either a single layer or sits directly on tls
        let legal = matches!(
            layers,
            [] | ["tls"]
                | ["ws"]
                | ["grpc"]
                | ["httpupgrade"]
                | ["tls", "ws"]
                | ["tls", "grpc"]
                | ["tls", "httpupgrade"]
        );
        if !legal {
            let order = layers.join(" -> ");
            return Err(CompositionError::new(
                CODE_STACK_ORDER,
                format!("protocol-required order violated: [{order}]"),
            ));
        }
        Ok(Self {
            layers: layers.to_vec(),
        })
    }

    /// Empty = raw direct connection (no carrier wrapping)
    pub fn raw() -> Self {
        Self { layers: Vec::new() }
    }

    /// Validated permutation (innermost first, read-only)
    pub fn layers(&self) -> &[&'static str] {
        &self.layers
    }

    /// Resolve the stack's carriers through a registry; a single missing
    /// carrier fails assembly (declaration and implementation must agree)
    pub fn resolve<'a>(
        &self,
        registry: impl Fn(&'static str) -> Option<&'a dyn StreamTransport>,
    ) -> Result<Vec<&'a dyn StreamTransport>, CompositionError> {
        self.layers
            .iter()
            .map(|name| {
                registry(name).ok_or_else(|| {
                    CompositionError::new(
                        CODE_STACK_UNREGISTERED,
                        format!("transport {name} declared but not registered"),
                    )
                })
            })
            .collect()
    }
}

/// Byte-stream carrier contract: wraps an **already-connected** underlay
/// stream. A wrap input is always the previous layer's output (the first
/// layer's input is the dialer's product) — the carrier type has no
/// dial/resolve entry, so DNS and bypass logic have nowhere to be copied.
#[async_trait]
pub trait StreamTransport: Send + Sync {
    /// Implementation name (stable wording, one of [`STREAM_TRANSPORTS`])
    fn name(&self) -> &'static str;

    /// Carrier class (native carriers do not join stack permutations)
    fn class(&self) -> TransportClass;

    /// Bypass injection capability (a pure wrapper layer =
    /// [`BypassCapability::NotApplicable`])
    fn bypass_capability(&self) -> BypassCapability;

    /// Wrap an already-connected stream. Failures are reported at the
    /// transport stage (RIL-097 [`OpenError`] accounting).
    async fn wrap(
        &self,
        io: Box<dyn crate::outbound::StreamIo>,
        ctx: &OpenContext,
    ) -> Result<Box<dyn crate::outbound::StreamIo>, OpenError>;
}

/// Chain carriers in stack order (innermost first): the input is the
/// dialer's product, the output is the wrapped stream the protocol adapter
/// wants. Any layer failure stops the chain — **no skipping, no fallback**
/// (fallback belongs to the session executor).
pub async fn wrap_chain(
    transports: &[&dyn StreamTransport],
    mut io: Box<dyn crate::outbound::StreamIo>,
    ctx: &OpenContext,
) -> Result<Box<dyn crate::outbound::StreamIo>, OpenError> {
    for transport in transports {
        // Native carriers do not enter the chain (assembly should have
        // blocked them — this is the last line of defense at dial time,
        // with predicted evidence: no IO action produced)
        if transport.class() != TransportClass::StreamStack {
            return Err(OpenError::new(
                OpenStage::Transport,
                CODE_STACK_NATIVE,
                false,
                EvidenceKind::Predicted,
                format!(
                    "transport {} holds native resources and cannot wrap a stream",
                    transport.name()
                ),
            ));
        }
        io = transport.wrap(io, ctx).await?;
    }
    Ok(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Legal permutations are exactly the grammar-table members; layers
    /// keep their order
    #[test]
    fn legal_stack_grammar() {
        assert!(
            TransportStack::build(&[]).is_ok(),
            "raw direct connection is legal"
        );
        for name in STREAM_TRANSPORTS {
            assert!(
                TransportStack::build(&[name]).is_ok(),
                "single layer {name} is legal"
            );
        }
        for name in ["ws", "grpc", "httpupgrade"] {
            assert!(
                TransportStack::build(&["tls", name]).is_ok(),
                "tls base + {name} is legal"
            );
        }
        let stack = TransportStack::build(&["tls", "ws"]).expect("valid stack");
        assert_eq!(
            stack.layers(),
            &["tls", "ws"],
            "innermost first, order kept"
        );
        let empty: &[&str] = &[];
        assert_eq!(TransportStack::raw().layers(), empty);
    }

    /// Illegal permutations rejected at assembly: tls inner flip, repeated
    /// layer, unknown/native carrier
    #[test]
    fn illegal_stack_grammar_rejected() {
        // TLS over WS — an inner flip that is not a supported permutation
        let err = TransportStack::build(&["ws", "tls"]).unwrap_err();
        assert_eq!(err.code, CODE_STACK_ORDER);
        assert!(err.to_string().contains("ws -> tls"));
        // Three layers have no grammar entry
        assert_eq!(
            TransportStack::build(&["tls", "ws", "grpc"])
                .unwrap_err()
                .code,
            CODE_STACK_ORDER
        );
        // grpc and ws side by side
        assert_eq!(
            TransportStack::build(&["grpc", "ws"]).unwrap_err().code,
            CODE_STACK_ORDER
        );
        // Repeated layer
        assert_eq!(
            TransportStack::build(&["tls", "tls"]).unwrap_err().code,
            CODE_STACK_DUP
        );
        assert_eq!(
            TransportStack::build(&["ws", "ws"]).unwrap_err().code,
            CODE_STACK_DUP
        );
        // Unknown carrier name
        let err = TransportStack::build(&["smtp"]).unwrap_err();
        assert_eq!(err.code, CODE_STACK_UNKNOWN);
        // Native carrier is not a wrapper — its own error wording
        let err = TransportStack::build(&["quic"]).unwrap_err();
        assert_eq!(err.code, CODE_STACK_UNKNOWN);
        assert!(err.detail.contains("native resources"), "{}", err.detail);
    }

    /// Static dial-target validation: empty/oversized rejected
    #[test]
    fn dial_target_validation() {
        assert!(DialTarget::new("", 443).is_none());
        assert!(DialTarget::new("a".repeat(257), 443).is_none());
        let t = DialTarget::new("example.com", 443).expect("valid target");
        assert_eq!((t.host.as_str(), t.port), ("example.com", 443));
        let err = check_dial_target(&DialTarget {
            host: String::new(),
            port: 1,
        })
        .unwrap_err();
        assert_eq!(err.code, CODE_DIAL_TARGET);
        assert_eq!(err.stage, OpenStage::Dial);
        assert!(!err.retryable, "static target error is not retryable");
    }

    /// Bypass capability wording and policy check (CannotInject passes when
    /// bypass is optional; when required, either dialer or carrier with
    /// CannotInject is rejected at assembly — zero dials)
    #[test]
    fn bypass_capability_and_policy() {
        assert_eq!(BypassCapability::NotApplicable.as_str(), "not_applicable");
        assert_eq!(BypassCapability::CannotInject.as_str(), "cannot_inject");

        struct FixedDialer(BypassCapability);
        #[async_trait]
        impl UnderlayDialer for FixedDialer {
            fn name(&self) -> &'static str {
                "fixed-dialer"
            }
            fn bypass_capability(&self) -> BypassCapability {
                self.0
            }
            async fn dial(
                &self,
                _target: &DialTarget,
                _ctx: &OpenContext,
                _bypass: Option<&dyn PlatformBypass>,
            ) -> Result<DialOutcome, OpenError> {
                panic!("assembly checks must not dial");
            }
        }

        // Bypass optional: CannotInject also passes (no loop-prevention dependency)
        assert!(check_bypass_compat(
            &FixedDialer(BypassCapability::CannotInject),
            &[],
            BypassPolicy::optional()
        )
        .is_ok());
        // Bypass required: dialer with CannotInject rejected
        let err = check_bypass_compat(
            &FixedDialer(BypassCapability::CannotInject),
            &[],
            BypassPolicy::required(),
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_BYPASS_UNINJECTABLE);
        assert!(err.detail.contains("fixed-dialer"));
        // Bypass required: carrier with CannotInject rejected (carries the
        // carrier name)
        struct BlindTransport;
        #[async_trait]
        impl StreamTransport for BlindTransport {
            fn name(&self) -> &'static str {
                "blind-ws"
            }
            fn class(&self) -> TransportClass {
                TransportClass::StreamStack
            }
            fn bypass_capability(&self) -> BypassCapability {
                BypassCapability::CannotInject
            }
            async fn wrap(
                &self,
                _io: Box<dyn crate::outbound::StreamIo>,
                _ctx: &OpenContext,
            ) -> Result<Box<dyn crate::outbound::StreamIo>, OpenError> {
                panic!("assembly checks must not wrap");
            }
        }
        let err = check_bypass_compat(
            &FixedDialer(BypassCapability::InjectsAtDial),
            &[&BlindTransport],
            BypassPolicy::required(),
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_BYPASS_UNINJECTABLE);
        assert!(err.detail.contains("blind-ws"));
        // Legal combination: dialer self-applies + pure wrapper layers
        assert!(check_bypass_compat(
            &FixedDialer(BypassCapability::InjectsAtDial),
            &[&BlindTransport],
            BypassPolicy::optional(),
        )
        .is_ok());
    }
}
