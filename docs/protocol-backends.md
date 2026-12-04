# Protocol catalog and library-selection evidence (RIL-104)

This page is the catalog source of truth for egress protocols: each protocol is either reviewed-and-admitted (with its
library-selection conclusion and evidence) or explicitly not admitted (refused at assembly). The machine face lives in
`crates/rillane-config/src/protocol_catalog.rs` (`CATALOG`); the sections below (`## <kind>`) are its evidence anchors,
verified field-by-field by that module's contract tests. User-facing capability boundaries live in
[PROTOCOLS](PROTOCOLS.md); the UDP capability face is the build-time scan (`scan_udp_capability`, runtime).

## Registration spec (Factory ladder)

A protocol reaches the hot path only by completing every rung; a missing rung is a refusal:

1. **Library-selection record**: fill the corresponding section here — candidate library version, license, platforms,
   public API, and the bypass/cancel/stats/reuse conclusions. A "no usable library" conclusion must be recorded too —
   missing implementation evidence is the precondition for self-writing, not a license to self-write.
2. **Catalog entry**: add an entry in `protocol_catalog.rs` (registration state, UDP column, `Backend` conclusion).
   Catalog size must equal the IR egress variant count; a contract test enforces the sync.
3. **IR variant**: add the `EgressConfig` variant (closed enum — uncataloged types cannot enter the config face).
4. **Connector wiring**: register the factory in the rillane-protocols/runtime build match. Not-admitted types are
   refused at assembly with stable codes — `config.egress.not_admitted` (cataloged, not admitted) /
   `config.egress.unknown` (outside the catalog).
5. **Acceptance**: real-peer verification, explicit refusal of unsupported combinations, bidirectional
   subscription-field conversion samples (the uniform acceptance of RIL-105..134, see root `todo.md`).

**Feature pruning** (extends the RIL-040 profiles): a protocol backend that is feature-gated (e.g. a `proto-<name>`
feature) is refused at config-validation time with the stable code `config.combo.unsupported` in builds that lack the
feature — never the hot path, never hidden degradation. Today every backend ships in the default profile; per-platform
exceptions (WireGuard's android/armv7-ohos stubs) are recorded in their sections.

## Evaluation record template

Every admitted section carries these fields (the contract test checks each one; a missing field fails the test):

- **Conclusion**: selected library / self-written (self-writing requires the recorded no-library conclusion first)
- **Version**: version requirement (Cargo.toml) + lock-resolved version
- **License**: SPDX expression
- **Platforms**: support surface and exceptions (stubs are never silent)
- **Public API**: the library/module surface in use
- **Bypass**: whether the library's internal I/O can be bypassed (libraries that own dialing/encryption block pool and
  dial-policy composition — recorded honestly)
- **Cancel**: whether open-phase cancellation/deadline reaches into the library (uninterruptible libraries are stated)
- **Stats**: observability points (how failures surface; no observation points are recorded as unknown)
- **Reuse**: connection reuse / prewarm / multiplex conclusions

## reject

- **Conclusion**: self-written (a one-line refusal face — no third-party option exists or is needed)
- **Version**: in-tree implementation (no third-party dependency)
- **License**: repository license (self-written)
- **Platforms**: all platforms (pure logic, no network I/O)
- **Public API**: `rillane_core::udp::RejectUdpConnector`, runtime `RejectFlowOutput` (crates/rillane-core/src/udp)
- **Bypass**: not applicable (flow dies on match; nothing to bypass)
- **Cancel**: not applicable (no connection is ever opened)
- **Stats**: hits surface through the forward-layer error face; no network observation
- **Reuse**: not applicable
- The UDP face registers a silently-dropping connector — ad/blocklist targets can intercept UDP flows without blocking
  the whole build (G0-5 semantics).

## direct

- **Conclusion**: self-written (no library exists for the direct face)
- **Version**: in-tree implementation (no third-party dependency)
- **License**: repository license (self-written)
- **Platforms**: six platforms (tokio TcpStream/UdpSocket base)
- **Public API**: `DirectConnector` (crates/rillane-protocols/src/outbound/direct.rs),
  `rillane_core::udp::DirectUdpConnector`
- **Bypass**: system bypass is owned by the rillane-platform dial policy (interface binding/fwmark); the connector never
  rewrites system routes — a TCP socket's fwmark does not prove every UDP dial is loop-safe (same wording as
  PROTOCOLS.md)
- **Cancel**: honors open-phase checks (OpenContext cancel/deadline)
- **Stats**: establishment/failures surface through the unified EgressConnector face
- **Reuse**: supports the pre_dial_direct prewarm pool (`DirectConnector::with_pool`, §2.5/D-6 — speculative predial off
  by default)
- UDP face: direct datagrams.

## socks5

- **Conclusion**: selected library `tokio-socks` (TCP face); UDP face self-written — the 0.5.2 sources contain only
  error/io/lib/tcp, no udp module, so no selectable library exists (conclusion recorded before self-writing, RIL-132)
- **Version**: requirement `0.5`, lock-resolved 0.5.2
- **License**: MIT
- **Platforms**: all platforms (tokio-compatible, pure Rust; UDP face on the same stack)
- **Public API**: `tokio_socks::TcpStream` (CONNECT + username/password auth); wrapped as `Socks5Connector`; UDP face
  self-written as `Socks5UdpConnector`/`Socks5UdpRelay` (RFC 1928 §6 ASSOCIATE + §7 datagram framing, same file
  outbound/socks5.rs)
- **Bypass**: TCP face — the library owns dialing, its internal socket establishment cannot be bypassed; transport pool
  / dial policy do not compose with library-owned connects (recorded honestly); UDP face — self-written, control stream
  and datagram socket both in-repo and composable
- **Cancel**: TCP face — the library's `connect` takes no cancellation; cancellation lives at the timeout and task-drop
  layers; in-library establishment is uninterruptible (recorded honestly); UDP face — the control stream is held for
  the relay's lifetime and drop closes the ASSOCIATE (RFC 1928 §7: closing the control stream invalidates the relay,
  visible to the server as EOF)
- **Stats**: TCP face — the library has no observation points, failures surface as io::Error (observed semantics); UDP
  face — source-verification and fragment-drop counters (foreign_dropped/frag_dropped) plus drop logs
- **Reuse**: no pool composition — each CONNECT dials independently; no prewarm; the UDP face reuses the TCP connector's
  node config via `from_connector` (address/credentials consistent)
- UDP: the outbound UDP ASSOCIATE self-written face is delivered (catalog udp=true) — tokio-socks 0.5.2 has no UDP
  module; the no-selectable-library conclusion was recorded before self-writing; source verification (only datagrams
  from the relay endpoint), FRAG≠0 drop, and control-stream lifetime binding all have real-peer contract tests.

## http

- **Conclusion**: self-written (CONNECT tunneling is small and transport-composition-heavy; a library binding would
  constrain more than it helps)
- **Version**: in-tree implementation; header parsing via httparse (shared component, not a protocol library)
- **License**: repository license (self-written); httparse MIT/Apache-2.0
- **Platforms**: all platforms
- **Public API**: `HttpConnector` (crates/rillane-protocols/src/outbound/http.rs; CONNECT tunnel, Basic auth, TLS
  stackable)
- **Bypass**: self-written face — TLS/transport composition goes through TlsConnectorFactory and composes
- **Cancel**: open-phase checks
- **Stats**: connection errors through the unified face
- **Reuse**: no prewarm composition
- UDP: none (catalog udp=false).

## shadowsocks

- **Conclusion**: selected library `shadowsocks` (shadowsocks-rust core)
- **Version**: requirement `1.25` (default-features=false + aead-cipher + aead-cipher-2022), lock-resolved 1.25.0
  (shadowsocks-crypto 0.8.0)
- **License**: MIT
- **Platforms**: all platforms (pure Rust, aead-cipher feature set)
- **Public API**: `ShadowsocksConnector::new` + the shadowsocks crate client layer (ServerConfig cipher parsing, TCP/UDP
  data plane; crates/rillane-protocols/src/outbound/shadowsocks.rs)
- **Bypass**: reuses the library's cipher state machine but never lets it dial — the connector wraps its own streams,
  composing with the transport pool
- **Cancel**: open-phase checks; the data plane cancels with the stream (no independent blocking section)
- **Stats**: cipher-parse failures are named at build time; SIP003 plugin mode is a process bridge — the plugin's own
  I/O is outside this repository's observation points (recorded honestly)
- **Reuse**: the UDP face reuses the TCP face's server_config (`from_connector`); plugin (SIP003) mode refuses UDP
  (SIP003 defines only a TCP data plane)
- **Cipher matrix (RIL-131)**: carried methods follow the compiled dependency face — v1 AEAD `aes-128-gcm` /
  `aes-256-gcm` / `chacha20-ietf-poly1305`; SS2022 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` /
  `2022-blake3-chacha20-poly1305` (feature `aead-cipher-2022`). Refused by name at construction: `none` (no encryption
  never enters the data plane), stream-era names such as `rc4-md5` (feature not compiled). SS2022 password semantics
  are a base64 key whose length must exactly match the algorithm's key length (16 bytes for aes-128, 32 for
  aes-256/chacha20) — validated at construction. All six carried methods were accepted against real crate-server peers
  (TCP roundtrip + stats, UDP roundtrip with header-decoded address, wrong-password silence, cancel/release); see
  `crates/rillane-protocols/tests/shadowsocks_matrix_contract.rs`.
- **Server face (RIL-134)**: reuses the same library's server face — `ProxyListener` (TCP accept + handshake resolving
  the target `Address`; the decrypted stream is the Flow io) and `ProxySocket` (`UdpSocketType::Server` datagram
  unpack/pack). Self-writing adds nothing: cipher-state-machine correctness belongs to the library (client and server
  share one cipher core; RIL-131 already accepted all six methods against this real server face). Inbound role:
  `ShadowsocksIngress` (full TCP face plus a UDP face gated by `udp.enabled`/`udp_enabled`); the SIP003 plugin server
  face is not delivered (named); method/password validation matches the egress posture (`none` and uncompiled-feature
  names refused, SS2022 base64 key shape); UDP session lifetime belongs to the `UdpSessionTable` (same machinery as the
  socks5 ASSOCIATE: sticky routing, idle reclaim, chain-failure revocation).

## shadowsocks-shadow-tls

- **Conclusion**: self-written carrier (RIL-110) — no usable backend exists. Evaluation sweep (2026-11-17, crates.io API
  + GitHub source verification): the official `shadow-tls` crate (ihciah/shadow-tls, registry max 0.2.20, MIT, last
  publish 2023-04-18 — unpulled for three and a half years) is the only registry-published ShadowTLS artifact, and it
  is not embeddable here: (1) its lib root carries `#![feature(impl_trait_in_assoc_type)]` — nightly-only, it does not
  compile on the stable toolchain this workspace's gate runs on; (2) it is built on monoio (thread-per-core io_uring),
  not tokio — the workspace data plane is tokio end to end, and the public API is a listen-and-relay binary face
  (`ShadowTlsClient::new(listen_addr, target_addr, …)` + `serve()`), with no stream-level connect/accept API to wrap
  into EgressConnector/IngressEndpoint; (3) v3 additionally requires a rustls 0.20 fork (`rustls-fork-shadow-tls
  0.20.9-mod.2`) to sign session_ids — adopting a second, stale TLS stack beside the shared rustls 0.23.46 face for a
  carrier is out of proportion. The registry query otherwise surfaces only rustls/monoio forks of the same project — no
  other ShadowTLS protocol library. Conclusion = self-write from the official protocol docs and source as wire ground
  truth (ihciah/shadow-tls tag `v0.2.20` shallow-read 2026-11-17: `docs/protocol-en.md` (v2 spec) + `src/helper_v2.rs`
  + `src/server.rs` `relay_v2`/`copy_until_handshake_finished` + `src/client.rs` `relay_v2`/`connect_v2` +
  `src/util.rs` framing constants).
- **Version**: in-tree implementation (no third-party protocol dependency); ShadowTLS **v2 exactly**. v1 is refused by
  name — officially last implemented at v0.1.4, its post-handshake traffic is unframed raw inner data and it has no
  active-probe defense (the official design doc presents v2 as its replacement). v3 is refused by name — its
  hijack-resistance machinery is not delivered: 4-byte session_id HMAC, ServerRandom extraction with the XOR
  SHA256(PreSharedKey+ServerRandom) transform of every handshake-server frame, bidirectional 4-byte stream HMACs,
  muddled-request fallback, strict-mode TLS1.3-only handshake relay. Carriers rustls fork 0.23.46 / tokio already
  pinned workspace-wide; the client needs NO TLS-library fork for v2 (the challenge is injected by a stream wrapper
  around the post-handshake writes, not by patching rustls).
- **License**: repository license (self-written)
- **Platforms**: follows target-platform TCP support (pure TCP carrier — no QUIC/io_uring surface)
- **Public API**: `ShadowsocksShadowTlsConnector` (crates/rillane-protocols/src/outbound/shadowtls.rs — the SS TCP face
  carried over the v2 carrier, composed via `ProxyClientStream::from_stream`, the shadowsocks crate's stream-injection
  constructor) + `ShadowTlsIngress` (crates/rillane-protocols/src/inbound/shadowtls.rs — handshake relay to the
  configured handshake site with the v2 challenge-response switch, handing switched streams to the configured inner
  data server). No UDP face anywhere: ShadowTLS has no UDP carriage (mihomo models it as an SS plugin on the TCP face
  only), so an SS node carried over shadow-tls takes no UDP connector.
- **Bypass**: the carrier owns its TCP connection (plain dial) — no bottom-socket bypass. The carrier has no addressing
  face at all; target addressing belongs to the inner protocol — that is the combination boundary (Shadowsocks rides
  inside with its routing/fake-ip semantics unchanged).
- **Cancel**: open-phase checks (dial + TLS handshake deadline); after the switch the relay is two bidirectional copy
  halves — dropping either end tears down the connection (peer-observable release)
- **Stats**: relayed-byte counters via the unified EgressConnector face (FlowReport); switch outcomes are named
  (switched / innocent relay / malformed record) — the protocol has no per-packet observation points
- **Reuse**: one carrier connection per inner SS stream (official v2 has no multiplexing); no prewarm composition
- **Delivery boundary (wire-faithful v2, named refusals)**: challenge = HMAC-SHA1 keyed with the password over every
  byte the handshake site sent clientward, truncated to 8 bytes, prefixed inside the first fake application-data record
  (0x17, version bytes 0x03 0x03) after the handshake completes; the server keeps a last-10 hash window (in-flight race
  tolerance) and falls back to permanent innocent relay after 3 mismatched app-data records or any malformed record
  shape (first record must be 0x16, record major 0x03, minor ∈ {0x01, 0x03}); post-switch data is fake-record framed
  both ways with records sized on the official 4096-byte copy buffer (content ≤4091 bytes; the first client record
  carries the 8-byte challenge ahead of inner data). Wildcard SNI / multi-SNI splitting not delivered (single
  configured handshake site); v3 strict mode not delivered; innocent visitors must reach the real handshake site (that
  is the active-probe defense — verified in acceptance).

## vmess

- **Conclusion**: self-written (current state; if a maintained, license-compatible third-party library appears, the
  registration ladder is re-run)
- **Version**: in-tree implementation (no third-party protocol library)
- **License**: repository license (self-written)
- **Platforms**: all platforms
- **Public API**: `VmessConnector` (crates/rillane-protocols/src/outbound/vmess.rs; AEAD only, alter_id=0 — legacy MD5
  refused and named at build time)
- **Bypass**: self-written face composes with the TLS/WS/gRPC/H2 transport factories
- **Cancel**: open-phase checks
- **Stats**: security/network whitelists validated at build time; handshake errors through the unified face
- **Reuse**: no prewarm composition; the UDP face (network=tcp only) reuses the same node config
- UDP: network=tcp only (no UDP face for ws/grpc/h2; the build-time scan refuses).
- **Server face (RIL-137)**: evaluation sweep (2026-11-16, crates.io API query `vmess` + metadata/tarball verification)
  — no lean VMess-server library crate exists. vmess-rs 0.0.0 (MIT, published 2026-07-17) claims "lightweight VMess
  inbound proxy server" but ships an 869-byte crate with **zero dependencies** (no AES/HMAC/crc32/tokio at all) and no
  repository — a stub, not an implementation; 26 downloads. tobira 0.4.0 (2026-06-22) is a VMess relay but
  **AGPL-3.0-or-later** (license-incompatible with this Apache-2.0 repository, same verdict as the GPL trojan family)
  and binary-only (`path = "src/main.rs"`, no lib target), dragging a whole app kernel
  (clap/toml/notify/reqwest/hyper/h2/tokio-tfo). Previously recorded verdicts carry over unchanged: xray-rs 1.0.3 is a
  single ungated 1192-file kernel port (rejected for RIL-136); shoes 0.3.2 is an app with private modules; corduit
  0.3.8 non-standard license; jets 0.4.3 no VMess inbound; meow-proxy outbound-only. Conclusion = self-write, mirroring
  the in-tree interop-validated client face (outbound/vmess.rs, AEAD only / alter_id=0): sealed request header
  `authID(16) ‖ len block AEAD-GCM(18, AAD=authID) ‖ connNonce(8) ‖ header block AEAD-GCM(AAD=authID)` with KDF path
  salts per xray kdf.go, cmdKey = MD5(uuid ‖ salt); authID validated by AES-128-ECB single-block decrypt → `[8B unix
  BE][4B rand][CRC32-IEEE 4B]`, CRC check + ±120s time window + anti-replay cache of seen authIDs; plaintext header
  `[0x01][reqIV 16][reqKey 16][V][option][(pad<<4)|security][0x00][CMD][port BE][ATYP addr][padding][FNV1a32]`
  checksum-verified; response header = two AES-128-GCM blocks keyed from `SHA256(reqKey/reqIV)[:16]` (resp len/resp pay
  salts), first payload byte echoes V; data chunks `[masked 2B BE length][AEAD(plaintext)][plaintext padding]` with
  SHAKE128(iv) streams (draw padding `%64` then mask, per-block order fixed), nonce `[2B BE counter ‖ iv[2..12]]`,
  empty chunk = half-close; UDP CMD 0x02 = raw single-target per connection, one datagram per chunk each way. Server
  accepts both AEAD securities (0x03/0x04) — client-chosen, no config knob; option fixed to the client face's `0x0D`
  (chunk+mask+global padding), others refused by name. Server-side ws/grpc/h2 carriers not delivered (RIL-137 scope is
  the tcp face). Inbound role: `VmessIngress` (no TLS — VMess AEAD header is the auth face); UDP sessions in the
  `UdpSessionTable`.

## vless

- **Conclusion**: the VLESS protocol face is self-written; the REALITY transport face selects the cfal/rustls fork of
  `rustls` — upstream 049d39b9 (0.23.46) plus 5 REALITY commits (client hooks / target-shaped server hello / isolation
  hardening / rebase validation), swapped workspace-wide via a `[patch.crates-io]` pin at rev
  `d17d0fc304c03fe6e2c96ade6cd39c33b951c3af`. The fork's REALITY face deliberately does not authenticate peers
  (authentication and certificate policy are the caller's job) — authentication (x25519 + HKDF + AES-GCM session-id
  seal/open, format per the xray REALITY spec) and certificate binding are assembled in rillane-protocols (RIL-107).
  Alternatives on record: xray-rs (abc15018045126) 1.0.3 is 279 lines of crypto primitives only
  (derive_auth_key/seal_session_id), no TLS transport or ClientHello crafting — unusable as a transport backend (its
  MIT auth format serves as reference); shoes (cfal) 0.3.x has a complete REALITY (2940 lines) but keeps `mod reality`
  private, no library face — unusable; xray-rust (aimalygin) 0.10.0 has a client face with rigorous Go-oracle vectors,
  but MPL-2.0, not on crates.io, no server face, heavy deps (quinn/h3/ml-dsa) — recorded as a fallback, not taken;
  reality-rs (YC-Lammy) is a dead placeholder.
- **Version**: requires `rustls = "0.23"` + a `[patch.crates-io]` git pin at `d17d0fc3` (version stays 0.23.46 inside
  the fork); lock resolves rustls 0.23.46 (fork source), aws-lc-rs 1.18.1
- **License**: Apache-2.0 OR ISC OR MIT (same as upstream rustls; the fork does not change it)
- **Platforms**: all platforms; REALITY record padding depends on the aws-lc-rs backend (see the provider constraint
  below), which needs a C toolchain — build and tests verified on this machine and CI
- **Public API**: VLESS face `VlessConnector` (crates/rillane-protocols/src/outbound/vless.rs); REALITY face in the
  fork: `ClientHooks` (start_key_exchange/session_id/server_hello) + `ClientConnection::new_reality` (rejects TLS1.2
  configs), `PreparedServerHello::new` (validates a target-shaped ServerHello — TLS1.3 only, 32-byte session_id echo
  equality, no HRR/PSK/early-data/unknown extensions, a three-suite whitelist, only the target key-share bytes are
  replaced) + `ServerConnection::new_reality` (rejects non-empty ALPN, client auth, early data, fragment settings)
- **Bypass**: none — the fork owns byte-level ClientHello crafting and record padding (the essence of REALITY); dialing
  and target connections remain composed by rillane (same shape as the existing TLS face)
- **Cancel**: the fork's connection face is plain tokio AsyncRead/AsyncWrite — open-phase cancellation lives at the
  task-drop layer (same as the existing TLS face, stated as-is)
- **Stats**: VLESS face as before; REALITY handshake failures surface as named rustls `Error`s (e.g.
  `PeerIncompatible::RealityUnsupported` — session-id echo mismatch / short-id mismatch takes this shape), never silent
  degradation
- **Reuse**: no prewarm composition; resumption, early data and compression are disabled on REALITY connections
  (explicit in the fork — one full handshake per connection), stated as-is; the UDP face (network=tcp only) reuses the
  node config
- **Provider constraint**: the REALITY flight shaping on both faces (finish_reality → send_reality_record →
  encrypt_with_padding) pads records to the target's real record lengths; the `encrypt_with_padding` default
  implementation rejects nonzero padding and only the aws_lc_rs backend implements it — REALITY connections pass the
  aws_lc_rs provider explicitly, coexisting with the global ring default (explicit per-config, no impact on the
  existing TLS faces)
- **Fingerprint honesty**: the fork shapes the ClientHello with rustls' own encoder — a rustls-shaped fingerprint, not a
  uTLS browser clone; anti-probing strength is weaker than the uTLS face; subscription client-fingerprint stays out of
  the IR (named in the conversion report)
- **Role boundary**: outbound client only (`Vless { reality }` wiring); the fork's server face
  (PreparedServerHello/ServerConnection::new_reality) serves as the test real-peer; rillane ingress does not catalog a
  REALITY listener. Legal combinations: reality requires public_key, short_id is optional; flow accepts exactly
  `xtls-rprx-vision` (delivered in RIL-108 — tcp + TLS/REALITY only, UDP refused; any other flow value is still refused
  at dial time by name, no silent degradation)
- UDP: network=tcp only (ws/grpc/h2 UDP faces unimplemented, refused by the build-time scan); the UDP face of
  vless+reality goes through the VLESS UDP face (gate lifted in RIL-107).
- **Server face (RIL-136)**: evaluation sweep (2026-11-16, crates.io API queries `vless`/`xtls` + repo/tarball
  verification) — no lean VLESS-server library crate exists. xray-rs (abc15018045126) 1.0.3 (published 2026-10-05; MIT)
  actually ships a full 1:1 Xray-core port — the earlier RIL-107 record ("crypto primitives only") described its
  REALITY-transport face only — and its `proxy/vless/inbound` Handler does carry a composable-shaped face
  (`handle_connection(BoxStream, SocketAddr) -> InboundResult{stream, session}`: header decode + UUID validation +
  response-header write; CMD 0x02 returns the raw stream, the length-prefixed packet relay stays caller-side). Not
  adopted: the crate is a single ungated package (no `[features]`, 1192 published files) — adoption drags the whole
  kernel into the workspace (two TUN stacks `tun`+`tun-rs`, `ipstack`, Windows `wintun`, `tokio-tungstenite`, prost/pb
  machinery, clap) for one wire mirror this workspace already implements byte-level on the client side, validated
  against real Xray peers (RIL-107, incl. the ATYP=3=IPv6 correction). Alternatives on record: meow-proxy 0.29.0 (MIT)
  is outbound-only ("Outbound proxy protocol implementations ... for the meow-rs kernel"); jets 0.4.3 (Apache-2.0,
  clash-rs family) ships `inbound-http`/`inbound-tun` only — no VLESS inbound; corduit 0.3.8 non-standard license;
  shoes 0.3.2 (MIT) is an app with private modules. Conclusion = self-write, mirroring the in-tree accepted client face
  (outbound/vless.rs): request `[0x00][UUID 16B][OptLen][addons][CMD 0x01 TCP / 0x02 UDP][Port BE][ATYP addr]` (ATYP
  1=v4 / 2=domain / 3=v6 per xray), UUID 16-byte equality auth (constant-time), response header
  `[Version][OptLen][Opt]` written before relay, UDP single-target per connection with `[2B BE len][payload]` frames
  both ways; Vision/REALITY server combos verified separately (RIL-136 另验 scope). Inbound role: `VlessIngress`; UDP
  sessions in the `UdpSessionTable`.

## vless-xtls-vision

- **Conclusion**: self-written framing (RIL-108) — no usable backend exists. Evaluation sweep (2026-11-16, crates.io API
  queries `xtls`/`vision`/`xray` + GitHub verification): no crates.io crate ships the XTLS Vision (xtls-rprx-vision)
  framing as a reusable library face; XTLS-Fork/Rust is a dead placeholder (1 commit, 0 stars, README only); xray-wasm
  (xrayTun) rewrites VLESS+Vision+REALITY in pure Rust but ships as a wasm32-wasip2 component run under wasmtime — not
  an in-process native library face; xray-rust (aimalygin) implements Vision but is MPL-2.0 and not on crates.io (same
  blockers as the RIL-107 evaluation — recorded as reference, not taken); xray-rs (abc15018045126) 1.0.3 is crypto
  primitives only, no framing (on record since RIL-107); jets is a Java implementation. The framing is therefore
  self-written in rillane-protocols from the Xray-core semantics (shallow-clone read 2026-11-16: `proxy/proxy.go`
  TrafficState/VisionReader/VisionWriter/XtlsFilterTls/XtlsPadding/XtlsUnpadding,
  `proxy/vless/encoding/{encoding,addons}.go`, `proxy/vless/outbound/outbound.go`), consistent with the no-backend
  rule; the cfal/rustls fork is unchanged (Vision lives above TLS and needs no TLS-layer cooperation — the direct-copy
  switch only requires owning the raw TCP socket below the outer TLS, which rillane already owns).
- **Wire format** (verified from source): request addons carry the flow string as protobuf `Addons{Flow=1}` (`0x0A 0x10
  "xtls-rprx-vision"`, OptLen=18; other flows keep OptLen=0). Padding frame: once-per-direction 16-byte user UUID, then
  `[command(1) contentLen(2 BE) paddingLen(2 BE)] + content + padding`. Commands: Continue=0x00 (next frame follows),
  End=0x01 (padding ends, traffic stays inside the outer TLS), Direct=0x02 (both sides stop interpreting and switch to
  the raw TCP socket below the outer TLS). Padding budget (testseed default `[900, 500, 900, 256]`): content < 900 with
  long padding → `rand(0..500) + 900 - content`, else `rand(0..256)`; capped at `2048 - 21 - content`.
- **State machine**: uplink writer pads while filtering (8 packets) the app traffic for inner TLS records; a ServerHello
  with the TLS1.3 supported_versions extension arms EnableXtls; the first complete inner ApplicationData record (`17 03
  03`, coherent length) then emits Direct and switches to raw writes below the outer TLS. Non-TLS or TLS1.2 inner
  traffic ends padding with End after the filter window and stays fully inside the outer TLS. Downlink reader mirrors
  this: UUID-gated frame parse, Continue loops, End returns to plain TLS reads, Direct switches to raw reads.
- **Role boundary**: outbound client only, flow = `xtls-rprx-vision` exactly (other values refused by name as before);
  requires network=tcp and the TLS/REALITY face (outer TLS must be TLS1.3 — checked post-handshake, as xray does); UDP
  command refused with vision; not pooled (inline path only — the direct switch is incompatible with pooled borrow
  semantics).

## xhttp

- **Conclusion**: self-written transport face (RIL-129) — no usable backend exists. Evaluation sweep (2026-11-16,
  crates.io API query `xhttp`: 6 results, none ships the XHTTP transport — a proxy installer, a web SDK, a panel API
  client, an HTTP/1.1 client/server lib, two placeholders; GitHub verification: jacek4yang/rust-xhttp is a
  wire-compatible XHTTP **server daemon** (`src/main.rs` entry, installer + systemd lifecycle, no library face, not
  published to crates.io, single-author pre-1.0, no security audit) — server side only, cannot serve an outbound
  client; jets is a rule-based tunnel binary). The self-write therefore proceeds from the Xray-core source of truth
  (shallow-clone read 2026-11-16: `transport/internet/splithttp/{config,dialer,client}.go` — request/URL shaping, mode
  resolution, POST semantics verified against the dialer and client implementations).
- **Version**: in-tree implementation; carriers h2 0.4.19 + rustls fork 0.23.46 already pinned workspace-wide (no new
  dependency)
- **License**: repository license (self-written)
- **Platforms**: follows the existing TLS+H2 face (all platforms)
- **Public API**: `xhttp_tunnel` (crates/rillane-protocols/src/outbound/xhttp.rs) — TLS+H2 io in, AsyncRead+AsyncWrite
  duplex out; wired as `network: "xhttp"` on VLESS
- **Bypass**: the connector owns the TLS+H2 session (same shape as the h2 transport); request targets carry the node's
  path/host, no bottom-socket bypass
- **Cancel**: open-phase checks; downstream EOF / upload POST failure poisons the tunnel (named error) and the relay
  tears down at the unified face; transport lease drops at relay end (the h2 connection is owned by the tunnel's driver
  task — same not-pooled-returnable boundary as h2)
- **Stats**: bytes through the unified FlowReport; POST failures carry the status line by name; session/seq surface is
  asserted by the mirror peer in acceptance
- **Reuse**: stream-one keeps one H2 request for the whole relay; packet-up reuses one H2 connection for the GET
  download stream plus all POST uploads (no prewarm composition)
- **Modes and parameters** (verified from dialer.go/client.go): `auto`/`packet-up`/`stream-one` carried; over TLS+H2
  with no REALITY and no download settings, auto resolves to packet-up (xray's own resolution). Delivered wire shapes —
  download `GET {path}{session}` → 200, streamed response body = downstream; packet-up upload `POST
  {path}{session}/{seq}` (seq from 0, body = chunk, Content-Length set, each POST expects 200; non-200 poisons the
  tunnel with the status named); stream-one a single `POST {path}` (no session segment) with `Content-Type:
  application/grpc`, open upload body (EOS on close), response body = downstream. Session id is an opaque random token
  (path placement, xray default placement). Not carried — refused by name: `stream-up` (needs the split
  download-settings second connection), HTTP/3 and HTTP/1.1 carriers (ALPN h2 is enforced on the TLS dial), xmux,
  browser dialer, padding obfs (XPaddingObfsMode; zero padding is legal server-side and the client emits none),
  cookie/header placements of session/seq (path placement only, the xray default).
- **Role boundary**: VLESS carrier only (vmess+xhttp is refused at build time by the vmess network whitelist;
  reality/vision + xhttp is refused by the existing tcp-only gates); always TLS (h2-over-TLS semantics, same rule as
  grpc/h2). Subscription face: clash `network: xhttp` + `xhttp-opts: {mode, path, host}` on vless nodes, both
  directions round-trip field-exact.

## trojan

- **Conclusion**: self-written (small protocol face, heavy transport-composition requirements)
- **Version**: in-tree implementation
- **License**: repository license (self-written)
- **Platforms**: all platforms
- **Public API**: `TrojanConnector` (crates/rillane-protocols/src/outbound/trojan.rs; always TLS-stacked, TCP/WS/gRPC/H2
  composition)
- **Bypass**: TLS goes through TlsConnectorFactory (rustls)
- **Cancel**: open-phase checks
- **Stats**: tls=false refused at build time by name; handshake errors through the unified face
- **Reuse**: no prewarm composition; the UDP face (TLS + network=tcp) reuses the node config
- UDP: TLS + network=tcp only.
- **Server face (RIL-135)**: no wireable backend — every Trojan protocol crate on crates.io is GPL-3.0-only
  (`trojan`/`trojan-rs` 0.6/0.18 whole family incl. `trojan-server`/`trojan-proto`/`trojan-auth`,
  `nsproxy-trojan-proto` 0.4), incompatible with this Apache-2.0 workspace; `trojan-server`'s face is additionally a
  monolithic `run(config)` listener loop, not composable into an `IngressEndpoint`. The "no usable library" conclusion
  is recorded here as the precondition for self-writing: TLS via tokio-rustls (self-signed rcgen fixtures in tests),
  password = SHA224 hex compared constant-time (core `constant_time_eq`), TCP request frame `[56-hex][CRLF][CMD][ATYP
  addr port][CRLF]` (CMD 0x01 CONNECT / 0x03 UDP ASSOCIATE — no reply, mirrors the reference server's direct entry into
  the UDP_FORWARD loop; UDP packets ride the same TLS stream as `[ATYP addr port][len][CRLF][payload]` frames), framing
  mirrored from the in-tree client face (outbound/trojan.rs). Inbound role: `TrojanIngress`; UDP sessions in the
  `UdpSessionTable` (same machinery as the socks5 ASSOCIATE).

## anytls

- **Conclusion**: selected library `anytls` (ssrlive/anytls-rs) — a dual client/server library; the alternative
  anytls-rs (jxo-me, same name different repo) was also evaluated: no release since 2025-11 after 0.5.4, weaker
  maintenance than the former — the actively maintained one wins. Role boundary: the egress client is wired in this
  item (RIL-106); the server face is available in the library (Session::new_server + run + accept_stream + read_auth)
  but rillane's ingress face does not catalog an AnyTLS listener — the real-peer acceptance uses the library's own
  server face
- **Version**: requirement `0.5`, lock-resolved 0.5.4 (released 2026-11-11; 36 versions since first release 2026-04,
  actively maintained)
- **License**: MIT
- **Platforms**: all platforms (pure Rust, tokio/rustls stack, edition 2024)
- **Public API**: `Client::new(dialer, padding, idle_timeout, max_session_age)` + `create_stream()` (built-in idle
  session pool); `StreamIo` (AsyncRead/AsyncWrite adapter); `write_auth_with_client_id` (session auth); UoT face
  `uot_sentinel_destination`/`UotRequest`/`uot_encode_packet`/`uot_get_packet_from_stream`; wrapped as
  `AnytlsConnector`/`AnytlsUdpConnector` (crates/rillane-protocols/src/outbound/anytls.rs); the test peer uses the
  server face `Session::new_server`/`run`/`accept_stream` + `read_auth_with_client_id`
- **Bypass**: the library owns neither dialing nor TLS — the `Dialer` closure is caller-supplied; this repo composes it
  via TlsConnectorFactory (skip_cert_verify/sni controllable); session framing/multiplexing/padding stay in-library
  (not bypassed, recorded honestly)
- **Cancel**: `Client::shutdown`; the library re-exports tokio-util CancellationToken; stream drop → FIN close; session
  auth reads/writes take no timeout — connection-phase cancellation lives at the task-drop layer (recorded honestly)
- **Stats**: the library face has no observation points (traffic_status is the library's own CLI-app face, not part of
  the library API) — failures surface as io::Error (observed semantics); traffic accounting reuses FlowReport up/down
  bytes (copy_bidirectional semantics)
- **Reuse**: session reuse is the protocol itself — Client has a built-in idle session pool
  (idle_timeout/max_session_age parameterized); `create_stream` prefers opening a new stream on an idle session; no
  external pool needed
- UDP: the library's uot feature (UDP-over-TCP, delivered per actual library capability) — upstream
  `uot_encode_packet(UotMode::Datagram, dest, payload)`, downstream `uot_get_packet_from_stream`, with the session
  stream pre-writing the sentinel destination + UotRequest declaring datagram mode; catalog udp=true. Subscription-side
  alpn/client-fingerprint do not enter the IR (the conversion report names the loss; prefer omission over guessing).

## hysteria

- **Conclusion**: self-written (RIL-109) — no usable backend exists. Evaluation sweep (2026-11-17, crates.io API +
  GitHub source verification): no crate named `hysteria` exists on crates.io (404), and the registry "hysteria" query
  surfaces only Hysteria **2** artifacts (the in-tree `hysteria2` 0.1.6 v2 client, `rsteria2` 0.1.1 v2 client, and
  unrelated tools) — nothing v1. The GitHub sweep is likewise v2-only: every proxy-protocol match is a Hysteria2
  client/server rewrite (`xray-rust` MPL-2.0 and not on crates.io — refused on license + supply chain as in the VLESS
  evaluation; `rusteria` v2 server with no license field; `crapthings/hysteria-rust` v2, refused under RIL-138;
  `differs/RUST-HYSTERIA` and `Ashrafty/miro` — 0-1 stars, no license field, dead/no release, not on crates.io). The
  maintained upstream (apernet/hysteria) is Go, MIT — nothing linkable from Rust. Conclusion = self-write from the
  official v1 source as wire ground truth (apernet/hysteria tag `v1.3.5` shallow-read 2026-11-17: `core/cs/protocol.go`
  + `core/cs/client.go`/`server.go` + `core/pktconns/obfs/obfs.go` + `app/cmd/client.go`).
- **Version**: in-tree implementation (no third-party protocol dependency); wire version byte `0x03` (v1.3.5
  `protocolVersion`, first byte of the control stream); carriers quinn 0.11.9 / rustls fork 0.23.46 already pinned
  workspace-wide by RIL-133/RIL-107
- **License**: repository license (self-written)
- **Platforms**: follows target-platform QUIC (quinn ecosystem) support — same surface as hysteria2
- **Public API**: `HysteriaConnector`/`HysteriaUdpConnector` + `HysteriaIngress` (delivered, at
  crates/rillane-protocols/src/outbound/hysteria.rs + inbound/hysteria.rs) — auth handshake on a control stream
  (version byte + big-endian structs in the official `struc` shape (the library packs big-endian by default; v1 wire
  structs carry no endian tags): clientHello{Rate SendBPS/RecvBPS u64, AuthLen u16, Auth} → serverHello{OK, Rate,
  Message}; `OK=false` → QUIC application error 2 auth error); TCP = per-stream clientRequest{UDP=false, HostLen u16,
  Host, Port u16} → serverResponse{OK, UDPSessionID u32, Message}; UDP = `udpMessage{SessionID u32, HostLen u16, Host,
  Port u16, MsgID u16, FragID u8, FragCount u8, DataLen u16, Data}` over QUIC unreliable datagrams with defrag-by-MsgID
  (v1 `defragger` semantics); QUIC application error codes 0 generic / 1 protocol / 2 auth
- **Bypass**: the connector owns the QUIC session (quinn) — no bottom-socket bypass; UDP datagrams carry the true source
  address per packet in the protocol header (same face as hysteria2)
- **Cancel**: open-phase checks + an explicit dial timeout (15s, single-flight hold like hysteria2); the v1 protocol has
  no named session teardown — closing the relay stream (TCP) or dropping the QUIC connection (UDP sessions) is the
  release face
- **Stats**: the official v1 exposes no per-packet observation points — session counters only (foreign-session drops /
  fragment drops), same observability wording as hysteria2
- **Reuse**: one QUIC connection carries the control stream, all TCP request streams and all UDP datagrams
  (single-flight connect + reuse, invalidated on error — same shape as hysteria2/TUIC); no prewarm composition
- **Delivery boundary (named refusals at build/dial time)**: transport = QUIC over native UDP only — v1's pluggable
  packet transports (`obfs` XPlus sha256(key‖salt) XOR payload, `wechat`, `faketcp`) are not delivered (they replace
  the entire QUIC payload — same verdict family as hysteria2 salamander); Brutal congestion control is not delivered
  (QUIC default CC; hello Rate fields are carried honestly, no bandwidth negotiation dressed up); port hopping accepted
  but not consumed (same as hysteria2 mport); ACL routing, ACME, traffic-stats API not delivered. ALPN is a config knob
  in v1 (client `NextProtos: []string{config.ALPN}`, TLS 1.3 minimum, `app/cmd/client.go`) — the in-tree face pins the
  default `hysteria` and requires TLS 1.3.

## hysteria2

- **Conclusion**: self-written, both faces (RIL-138) — the `hysteria2` crate is out of the dependency tree. History:
  RIL-133 selected `hysteria2` 0.1.6 (MulanPSL-2.0) for the TCP face and self-wrote the official UDPMessage datagram
  face (the crate has no datagram public API; evaluation recorded under UDP). Removal ground: the crate's `connect()`
  returns only the `Connection` — the `quinn` Endpoint handle lives in a local and drops when `connect` returns, taking
  every connection with it (the TCP face dies end-to-end, connection reuse impossible); the self-written face retains
  the endpoint handle (`RetainedConn`) and mirrors the interop-validated wire formats. QUIC carrier stays
  single-version-in-lock (`quinn 0.11.9` / `h3 0.0.8` / `h3-quinn 0.0.10`).
- **Version**: in-tree carrier versions (`quinn` 0.11.9, `h3` 0.0.8, `h3-quinn` 0.0.10, lock-resolved); the removed
  `hysteria2` crate was requirement `0.1.6`, lock-resolved 0.1.6
- **License**: in-tree code (repository license applies); the removed crate was MulanPSL-2.0
- **Platforms**: follows target-platform QUIC (quinn ecosystem) support
- **Public API**: `Hysteria2Connector`/`Hysteria2UdpConnector` (crates/rillane-protocols/src/outbound/hysteria2.rs; TCP
  stream over QUIC + official UDPMessage datagram face — self-written on both faces since RIL-138)
- **Bypass**: the self-written face owns the QUIC session — the connector performs no bottom-socket bypass; the UDP face
  carries the true source address per packet in the protocol header (bypass semantics asserted field-by-field in
  acceptance)
- **Cancel**: open-phase checks + the connector's session-close face; on the UDP face, dropping the relay closes the
  QUIC connection (peer-observable release, counted in acceptance)
- **Stats**: no per-packet observation points — loss-class statistics are unavailable (never dressed up as game packet
  loss; same observability wording as mesh.md); the UDP face exposes session counters (foreign-session drops / fragment
  drops)
- **Reuse**: no prewarm composition
- UDP (RIL-133): datagram face delivered. Evaluation first: the hysteria2 crate 0.1.6 exposes no datagram public API
  (all wire-format modules are private; only the connect/DuplexStream TCP face) — after recording the "no selectable
  datagram API" conclusion, the face was self-written per the official PROTOCOL.md: UDPMessage over QUIC unreliable
  datagrams (session/packet/frag delimited header + varint address), authentication reusing the official HTTP/3 /auth
  face (status 233 + Hysteria-UDP declaration; undeclared support is refused by name); fragmentation/reassembly and
  foreign-session filtering, drop/relay counters observable; carriers quinn/h3/h3-quinn share the crate's source with a
  single version in the lock. obfs (salamander) replaces the entire QUIC payload — refused on the UDP face; mport is a
  TCP-face reconnect policy, not applicable. Acceptance: mirror-peer contract tests (roundtrip / bidirectional
  fragmentation / auth refusal / no-UDP refusal / cancel-release / stats / protocol-header source address).
- **Server face (RIL-138)**: evaluation sweep (2026-11-17, crates.io API + GitHub source verification) — no
  registry-published Hysteria2-server library exists. hysteria2 0.1.6 (the crate RIL-133 had in-tree for the TCP client
  face; removed since) is client-only by its own description, and RIL-133 already established all wire-format modules
  are private; rsteria2 0.1.1 (2026-06-10, 592 downloads) is likewise a client ("A clean async Rust client for the
  Hysteria2 proxy protocol"); crates.io metadata carries no license field (repo is MIT). crapthings/hysteria-rust
  v0.1.0-rc.7 (MIT, active — pushed 2026-11-14) is the one real candidate: `hysteria-transport` exposes a composable
  server face (`HysteriaServer` bind/from_endpoint, `ServerHandshake`, `AuthenticatedConnection` accept_bi/quinn()) and
  CI runs real Go-client/Rust-server interop against upstream v2.13.0. Refused on four grounds: (1) `publish = false`
  workspace-wide — crates.io has no such crate; adoption means a git-only dependency with no registry audit surface
  (the only prior git dependency in this workspace is the cfal/rustls fork, whose provenance is upstream + 5 recorded
  REALITY commits); (2) it transitively drags `hysteria-realm` (STUN/hole-punching/UPnP/NAT-PMP stack) and
  `hysteria-obfs` into the protocols crate for a server face; (3) maturity — rc-grade, first release under six months
  old, 4 stars, for an auth-bearing ingress face; (4) toolchain coupling — edition 2024 / rust-version 1.91 binds our
  gate to an external repo's MSRV policy. Carrier hygiene was checked and is NOT the blocker: our `[patch.crates-io]`
  rustls pin redirects their crates.io rustls 0.23.46 to the fork, and quinn (0.11.9→0.11.12 bump), h3 0.0.8, h3-quinn
  0.0.10 semver-unify — the verdict rests on supply chain, drag, and maturity. Conclusion = self-write, mirroring the
  in-tree interop-validated client wire formats (outbound/hysteria2.rs, RIL-133): server = quinn Endpoint accept loop +
  HTTP/3 /auth handler (verify base64 userpass → status 233 + Hysteria-UDP declaration header; no UDP enabled = no
  declaration, the server-side mirror of the client's named refusal); TCP = accept_bi → TCPRequest (varint address) →
  dial target → bidirectional relay with the mirrored response/error face; UDP = UDPMessage over QUIC unreliable
  datagrams (session/packet/frag delimited header + varint address) → session table → return UDPMessage. obfs
  (salamander) server face not delivered (replaces the entire QUIC payload, same verdict as the RIL-133 client face);
  masquerade/ACME/Brutal bandwidth negotiation/traffic-stats API not delivered (the authenticated bare dial face is the
  delivery scope). Inbound role: `Hysteria2Ingress`; UDP sessions in the `UdpSessionTable`.

## tuic

- **Conclusion**: self-written (RIL-105) — no usable backend exists. Evaluation sweep (2026-11-16, crates.io API +
  GitHub source verification): the EAimTY `tuic` family (`tuic`, `tuic-quinn`, `tuic-client`, `tuic-server`) has
  **every published version yanked** (highest 5.0.0; crates.io max_version falls back to a 0.0.0 placeholder — the
  author disowned the crates), and the family is **GPL-3.0-or-later** — linking it into this Apache-2.0 workspace is a
  license mismatch, so it is not selectable regardless of maintenance state. No other crates.io crate ships the TUIC
  protocol as a library face (48 crates match the "tuic" query; the rest are unrelated tools/placeholders). The
  maintained MetaCubeX/tuic fork is GPL too and ships client/server binaries, not a library. The self-write therefore
  proceeds from the official wire spec (EAimTY/tuic master `SPEC.md`, cross-checked against the MetaCubeX fork's
  `tuic/src/marshal.rs` / `protocol/*.rs` source).
- **Version**: in-tree implementation (no third-party protocol dependency); carriers quinn 0.11.9 / rustls fork 0.23.46
  already pinned workspace-wide by RIL-133/RIL-107
- **License**: repository license (self-written)
- **Platforms**: follows target-platform QUIC (quinn ecosystem) support — same surface as hysteria2
- **Public API**: `TuicConnector`/`TuicUdpConnector` (crates/rillane-protocols/src/outbound/tuic.rs; TCP Connect stream
  face + UDP Packet datagram face, TUIC v5 exactly)
- **Bypass**: the connector owns the QUIC session (quinn) — no bottom-socket bypass; UDP datagrams carry the true source
  address per packet in the protocol header
- **Cancel**: open-phase checks + an explicit dial timeout (15s, single-flight hold like hysteria2); relay drop sends
  Dissociate (named session teardown) and closing the session closes the QUIC connection (peer-observable release,
  counted in acceptance)
- **Stats**: auth/stream/datagram failures surface through the unified EgressConnector face with named reasons; the UDP
  face exposes session counters (foreign-session drops / fragment drops); the protocol has no error-response face —
  target-unreachable on Connect is carried by stream teardown (our mirror peer resets the stream; against real peers a
  clean zero-byte close is reported as an empty tunnel, never dressed up as success)
- **Reuse**: TUIC v5 is multiplexed by design — one QUIC connection carries all Connect/Packet faces of the node
  (single-flight connect + reuse, invalidated on error like hysteria2); Heartbeat datagrams keep the session alive
  while relays are active; no prewarm composition
- Version boundary (v4/v5): v5 only. TUIC v4 (the impl-0.6..1.0 branch line of EAimTY/tuic) is a different wire protocol
  — Authenticate carries only a 32-byte digest (no UUID), `assoc_id` is u32, Packet has no pkt_id/frag_total/frag_id
  fields, and a Response command exists; v5 frames are UUID+TOKEN, u16 assoc_id, fragmented Packet, no response
  command. The two are never silently interchanged: the client emits VER=0x05 only, the mirror peer refuses VER≠0x05 by
  name, and no v4 code path exists. `congestion-controller` other than `cubic` (bbr/new_reno) is refused by name at
  dial time — the self-write rides quinn's default cubic, no silent degradation.
- UDP (RIL-105): datagram face delivered with the client — official v5 Packet commands over QUIC unreliable datagrams
  (native mode; the quic-stream relay mode is not carried), per-assoc_id server socket (full-cone reply wrapping),
  client-side fragmentation/reassembly (the first fragment carries the address, continuations a single 0xff None byte —
  verified against marshal.rs), Dissociate teardown, Heartbeat keepalive. Acceptance: mirror-peer contract tests (auth
  success / wrong-token refusal by name / v4 refusal by name / TCP roundtrip / dial-failure teardown / UDP roundtrip /
  fragmentation / dissociate resource release / stats / cancel).

## wireguard

- **Conclusion**: selected library `defguard_wireguard_rs` (boringtun core)
- **Version**: requirement `0.11`, lock-resolved 0.11.2
- **License**: Apache-2.0
- **Platforms**: six-platform mainline; exceptions — android and armv7-ohos are refusal stubs (defguard_boringtun lacks
  platform support / ohos 32-bit libc field collision, see platforms/ohos/README.md); cross-compilation does not prove
  availability
- **Public API**: `WireguardConnector`/`WireguardUdpConnector` (crates/rillane-protocols/src/outbound/wireguard.rs;
  userspace carriage)
- **Bypass**: the userspace WireGuard frame face routes by allowed_ips; no system-interface takeover
- **Cancel**: open-phase checks
- **Stats**: handshake failures through the unified face
- **Reuse**: session persistence + persistent_keepalive
- UDP: datagram face (catalog udp=true).

## snell

- **Conclusion**: self-written (RIL-111) — no usable Rust backend exists. Evaluation sweep (2026-11-18, crates.io
  registry + GitHub source verification): the registry "snell" query surfaces only `snells` 0.1.0 (2021-11-26, 12.9KB
  crate, 7 versions all abandoned at 0.1.0, no license field, ~500 lifetime downloads) — a placeholder carrying no
  protocol API. The maintained implementations are Go: sagernet/sing-snell (Apache-2.0/MIT, actively maintained) and
  the closed upstream Surge — nothing linkable from Rust. Conclusion = self-write from the verified public source
  sagernet/sing-snell master (shallow-read 2026-11-18: `snell.go` constants, `crypto.go` Argon2id/AES-128-GCM,
  `snellv4/record.go` record framing, `snellv4/client.go` request/reply faces, `request.go` payload layout,
  `address.go` target handshake data, `internal/reuse/reuse.go` reply dispatch), cross-checked against sing-box
  `protocol/snell/outbound.go` (v4/v6 dispatch, UDP over a TCP conn).
- **Version**: in-tree implementation (no third-party protocol dependency); crypto carriers `argon2` 0.6.0 (requirement
  `0.6`, default features off except `alloc` — this face uses the KDF only, the PHC password-string face is dead
  weight) + `aes-gcm` 0.10.3 already pinned workspace-wide
- **License**: repository license (self-written); carriers argon2 MIT OR Apache-2.0, aes-gcm MIT OR Apache-2.0
- **Platforms**: all platforms (pure Rust; `argon2` 0.6.0 is edition 2024 / rust-version 1.85 — the workspace toolchain
  is 1.100.0, so the six-platform surface is the usual tokio TcpStream base)
- **Public API**: `SnellConnector` (crates/rillane-protocols/src/outbound/snell.rs) — wire faces in one file: record
  framing (`SnellStream`, 7-byte header + 16-byte tag, first record carries the 16-byte salt and the initial padding,
  even-index byte swap between padding and payload cipher), request payload `{0x01, 0x05, len(userkey), userkey,
  1-byte-len(host), host, port u16 BE}`, reply opcodes `0x00` tunnel / `0x02` error (`{code u8, SockString message}`,
  no trailing data allowed); the mirror peer reads the request against `address.go`'s target handshake data (CONNECT
  targets are host strings even for literal IPs)
- **Bypass**: the connector owns both the TCP connect and the record encryption — there is no bottom-socket bypass;
  snell is a bare TCP carriage with no transport-composition face, so the transport pool / dial-policy composition does
  not apply (recorded honestly, same wording as wireguard's userspace carriage)
- **Cancel**: open-phase checks + an explicit dial timeout; a Snell session has no named teardown — dropping the TCP
  conn releases it (the peer sees EOF on its record reader)
- **Stats**: the protocol has no per-record observation points; failures surface as io::Error through the unified
  EgressConnector face (observed semantics); traffic accounting reuses FlowReport up/down bytes (copy_bidirectional
  semantics)
- **Reuse**: connector reuse is part of the protocol in the official implementation (`CommandConnectV2`,
  `snellv4/reuse.go`) — not delivered in this segment (named); the first segment is one TCP record context per flow, no
  prewarm composition
- UDP: not delivered in this segment (catalog udp=false) — the official UDP face is `snellv4/packet.go`'s UDP-over-TCP
  datagram face (`CommandUDP` 0x06 + `UDPCommandForward` 0x01 + literal-IP `0x00` family framing), a later stage;
  sing-box's snell outbound declares UDP over a TCP conn, so this column is a delivery boundary, not a protocol absence
- Server face: not delivered (named) — rillane's ingress face does not catalog a snell listener; acceptance is against a
  mirror peer, not a real snell server
- Version boundary: v4 + obfs=none only. v5/v6 are a different handshake family (sing-box's snell outbound accepts
  version 4 and 6; `snellv6/{handshake,salt,profile,mixing}.go` were not mirrored) — refused by name at config time,
  never silently downgraded. obfs `http`/`tls` is not delivered (it replaces the TLS/HTTP handshake phase, the same
  verdict family as hysteria's salamander obfs). v4 UDP, connector reuse and the padding one-ratio shaping are all
  named boundaries: the padding content is not validated by the receiver (the reader swaps it back and discards it),
  and this client emits uniform-random padding — the official `fillPadding` one-ratio shaping is a fingerprint
  heuristic, not wire structure, and is refused by name. The mirror peer mirrors the official reader/writer record code
  in Rust (the seat has no Go toolchain); the Go source is the wire ground truth.

## ssh

- **Conclusion**: library-carried (RIL-113) — a maintained embeddable backend exists, so the self-write ladder is not
  triggered. Evaluation sweep (2026-11-18, crates.io registry + probe validation): `russh` 0.65.2 (Apache-2.0, active,
  the maintained continuation of the thrussh lineage; edition 2024 / rust-version 1.89 vs workspace toolchain 1.100.0)
  is the only pure-Rust async SSH-2 stream library with an embeddable client face (`client::connect` + `Handler` +
  `channel_open_direct_tcpip().into_stream()` giving AsyncRead/AsyncWrite). Rejected alternatives, recorded: `thrussh`
  0.35 (the predecessor, unmaintained since 2022); `ssh2`/`async-ssh2-lite` (libssh2 **C bindings** — native C
  toolchain dependency, and `ssh2` is sync-only); `openssh` (wraps the system `ssh` **binary** as a process — not an
  embeddable stream face). Probe validation (`/tmp/sshprobe`, russh 0.65.2): connect, host-key fingerprint capture,
  publickey auth with passphrase-protected OpenSSH keys, direct-tcpip echo — all against the seat's real OpenSSH sshd.
- **Version**: carriers `russh` 0.65.2 (requirement `0.65`) + `ssh-key` 0.7.0-rc.12 (requirement pinned `=0.7.0-rc.12` —
  the rc line drifts, an unpinned requirement would silently float between incompatible rc APIs; russh re-exports the
  same crate as `russh::keys`)
- **License**: russh Apache-2.0; ssh-key Apache-2.0 OR MIT — both compatible with the repository license
- **Platforms**: russh is pure Rust at the protocol layer but its crypto provider tree pulls `ring`/`aws-lc-rs`
  (aws-lc-rs builds need cmake on some targets — validated on this seat's linux-amd64 only, cross-build is not runtime
  proof, same wording as wireguard)
- **Public API**: `SshConnector` (crates/rillane-protocols/src/outbound/ssh.rs) — `client::connect_stream` with a
  `Handler` whose `check_server_key` pins the server host key by SHA256 fingerprint (`SHA256:` base64,
  `ssh_key::HashAlg::Sha256`) against the configured `host_key`; auth is exactly-one-of `password` / `private_key`
  (`authenticate_password` or `authenticate_publickey` with `PrivateKeyWithHashAlg`, OpenSSH-format keys optionally
  passphrase-decoded); data plane is `channel_open_direct_tcpip(host, port, originator_ip, originator_port)` →
  `into_stream()` — a channel stream usable as the flow IO under the unified EgressConnector face
- **Bypass**: delivered and exercised (RIL-113 acceptance item "platform bypass") — `SshConnector::forward_over(flow,
  bottom)` runs the whole SSH session (pin/auth/channel/relay) over a caller-established bottom stream
  (`russh::client::connect_stream`); `forward` (the trait face) dials plain TCP and delegates to the same session
  logic, so both faces behave identically. Contract test rides the seat's real sshd through a local TCP front hop — the
  session runs on a transport the connector never dialed, and FlowReport accounting holds on the bypass path too
- **Cancel**: dial timeout (15s family) wraps the connect phase; auth and channel-open failures surface as named errors;
  a flow's channel stream dropping tears down with the TCP conn (the peer's sshd observes the connection close)
- **Stats**: the SSH channel has no per-packet observation points; traffic accounting reuses FlowReport up/down bytes
  (copy_bidirectional semantics); auth failures surface as named errors through the unified EgressConnector face
- **Keepalive** (connection lifecycle): `keepalive_interval` 30s + `keepalive_max` 3 injected into the client config
  (russh default is None — long-idle streams previously depended on the server sshd policy; the client now probes
  actively and tears down after 3 unanswered probes). The long-idle probe behavior is not exercised in-suite (needs a
  >90s idle window) — config values carry a sealed assertion, named boundary
- **Reuse**: SSH natively multiplexes channels over one transport connection (`channel_open` per flow) — that
  protocol-builtin reuse is not delivered (one SSH connection per flow, named; an optimization face outside this item's
  outbound-tunnel scope); no prewarm composition
- UDP: not delivered (catalog udp=false) — direct-tcpip is TCP-only; SSH has no standardized UDP forwarding face in
  common deployment
- Server face: not delivered (named) — rillane's ingress face does not catalog an SSH listener; acceptance runs against
  the seat's real OpenSSH sshd (dedicated config, port 23411, probe key material)
- Version boundary: SSH-2 only (russh speaks SSH-2; no SSH-1 path exists). Host-key pinning is REQUIRED — a node without
  `host_key` is refused at construction (an unpinned SSH client silently trusts first-use, which is a downgrade this
  face refuses by name); the fingerprint compares after stripping an optional `SHA256:` prefix. Auth faces: exactly one
  of password / private-key, carrying both or neither is refused at construction. Direct-tcpip target addressing uses
  the host string verbatim (the sshd resolves it) — fake-ip pools are not consulted on this face.

## shadowsocksr

- **Conclusion**: **blocked — no license-compatible backend** (RIL-115, evaluation recorded 2026-11-18; nothing
  delivered, no catalog entry, no IR variant). Evaluation sweep, all carriers rejected with evidence:
  - `ssr-client-rs` 0.1.1 (crates.io, created 2026-09-26, 44 downloads, MSRV 1.82, tarball inspected) is the only real
    SSR client library found in any ecosystem: a byte-compatible port of the private `ssr-n` C implementation claiming
    21/28 ciphers, 14 protocols, 6 obfs, TCP+UDP relay, self-reported e2e matrix against its own C reference server —
    but **GPL-3.0-or-later**. Linking it into this Apache-2.0 workspace is a license mismatch, so it is not selectable
    regardless of maintenance state (the same verdict recorded for the GPL trojan family and the yanked GPL tuic
    family).
  - `ssr-native-rs` (same author, GitHub, client+server) is **GPL-3.0** — refused for the same reason.
  - crates.io sweep (2026-11-18, query `shadowsocksr`): the rest of the match set is unrelated — Clash API TUI tools, an
    outbound-chain crate of the eggress app shipping **no license field at all** (non-standard license family, same
    posture as corduit), engine placeholders. GitHub sweep (`shadowsocksr language:rust`) returns a MIT desktop client
    app (a binary application, not an embeddable library crate), an SSPanel manyuser server backend (wrong role), and a
    GPL subscription converter. The maintained mainstream Shadowsocks family (shadowsocks/shadowsocks-rust 1.25.0)
    implements the Shadowsocks wire only — its README carries zero SSR mentions (verified 2026-11-18); the SSR wire
    (legacy stream ciphers keyed by an EVP_BytesToKey-MD5 KDF, plus the protocol and obfs plugin layers) is
    deliberately out of its scope.
  - Real-peer landscape for the self-write ladder: the only library's own acceptance anchor (`ssr-n` C server) is not
    publicly available — the crate repository removed the vendored upstream sources (68 MB) on 2026-09-25, and no
    public repository under that name resolves via GitHub search (2026-11-18). The python reference implementation is
    python2-era (Debian 13 ships no python2). The C implementations (shadowsocksr-native, GPL-3.0) would serve as
    external peer **binaries** — a GPL peer process is house-legal (the ssh item accepts against the system OpenSSH
    sshd), so a buildable or prebuilt SSR peer binary remains a viable acceptance anchor in principle; no such build
    was attempted this session and none is known to ship a maintained linux-amd64 build.
  - Self-write ladder: **triggered** (no usable backend), and the primitive layer is license-clean (RustCrypto
    `rc4`/`cfb-mode`/`aes` plus an EVP_BytesToKey(MD5) KDF are MIT/Apache) — code size is not the binding constraint,
    the acceptance anchor is. The wire spans three plugin layers (crypto; protocol — the deployed set being
    auth_aes128_md5/sha1 and the auth_chain family; obfs — http_simple and tls1.2_ticket_auth) plus the UDP face, and
    per-item acceptance requires success/failure/cancel/stats against a real peer; self-writing both faces would be the
    never-run self-interop class of delivery this repository refuses (the same judgment family as naive's fingerprint
    refusal: delivering the transport while silently dropping the protocol's reason to exist — here, compatibility with
    deployed legacy servers).
- Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face: **not pinned** — no
  backend delivered; no carrier crate, no wire mirror, no connector face.
- Re-open condition: a maintained license-compatible (MIT/Apache/BSD) SSR client library appears on crates.io, or a real
  SSR server peer becomes runnable on the acceptance seat (prebuilt binary, or a clean build of a GPL peer —
  house-legal as an external process), at which point the self-write ladder proceeds scoped to actually-deployable
  cipher/protocol/obfs combinations with the subscription round-trip fields sampled.
- Re-open basis satisfied (2026-11-23, both arms of the narrowed condition simultaneously resolved, recorded in the
  RIL-115 progress line): the "byte-level truth lives only in GPL C source" premise is **disproven** — the truth is
  fully present in **breakwa11's own Apache-2.0 implementation**. `shadowsocksr-backup/shadowsocksr` (the backup org of
  breakwa11's original SSR manyuser repo, 6.1k stars) `manyuser` branch (shallow-cloned on this seat, /tmp/ssrpy) is a
  **complete SSR reference implementation** licensed **Apache-2.0** (root LICENSE is Apache-2.0; every SSR-specific
  file header reads "Copyright 2015-2015 breakwa11 / Licensed under the Apache License, Version 2.0" — auth.py 787
  lines / auth_chain.py 692 / http_simple.py 314 / obfs_tls.py 305 / obfs.py / encrypt.py; base files are clowwindy
  Apache-2.0; no GPL COPYING). Byte-level completeness verified: all deployed protocol plugins (auth_sha1_v4,
  auth_aes128_md5, auth_aes128_sha1, auth_chain_a, auth_chain_b + compatible variants) + obfs plugins (plain,
  http_simple, http_post, random_head, tls1.2_ticket_auth) + the cipher layer (EVP_BytesToKey-MD5 KDF +
  openssl/sodium/rc4-md5/table) all carry exact byte operations — auth_chain_a `pack_client_data`: `[len(buf) ^
  last_hash[14:16] as u16 LE][rnd_data padding][payload][HMAC[:2]]`, mac_key = user_key + pack_id u32 LE, rnd_data
  through the xorshift128plus PRNG (trapezoid distribution), auth header = timestamp u32 LE + client_id 4B +
  connection_id u32 LE, check_head 4B random + HMAC[:8], uid XOR last_hash[8:12], head encrypted with aes-128-cbc
  (keyed from base64(user_key)+salt), rc4 stream after the head, http_simple `GET /<head> HTTP/1.1\r\nHost:
  <host>:<port>\r\n`; the SSR head (`pack_addr`/`get_head_size`) is in common.py. **Judgment**: this IS the breakwa11
  original (the author's own implementation — stronger than the deleted wiki document, since the code is the normative
  definition of the on-the-wire bytes), and it is an authored byte-level non-GPL (Apache-2.0) truth source — both arms
  of the narrowed condition are satisfied; the prior "byte-level truth only in GPL C source" finding no longer holds
  because a complete non-GPL reference exists (Apache-2.0 source derivation is legal and workspace-license-compatible,
  the opposite of the GPL-derivation posture). **Delivery truth source and acceptance anchor are separate and both
  present**: implementation truth = the Apache-2.0 Python reference (non-GPL, readable, derivable); acceptance anchor =
  the GPL C native `ssr-server` binary (this seat's Release build at /tmp/ssrprobe/build/src/, house-legal as an
  external process — ssh/OpenSSH and mieru/mita precedents; its config.json example is auth_aes128_md5 +
  tls1.2_ticket_auth + aes-128-ctr). The two interop (both implement the SSR protocol family). **Reopen achieved**:
  self-write proceeds from the Apache-2.0 reference validated against the GPL ssr-server — neither side is a GPL
  derivation (the reference is non-GPL; the peer is only an external process). First-segment scope to be named (TCP
  client face, deployed protocol set auth_aes128_md5/sha1 + obfs plain/http_simple + core stream ciphers; UDP/server
  face/remaining plugins deferred). Still unchecked: delivery not yet made.

- **Delivered (2026-11-25, TCP client face)**: `ShadowsocksrConnector`
  (crates/rillane-protocols/src/outbound/shadowsocksr.rs) — self-written from the Apache-2.0 Python reference only (the
  GPL C source was not read and nothing is derived from it); acceptance = the seat's GPL ssr-native `ssr-server`
  loopback. Delivered: catalog entry (`kind: "shadowsocksr"`, udp=false) + IR variant + runtime TCP factory face +
  clash import/export (ss:// SSR params: obfs/obfsparam/protocol/protocolparam round-tripped both ways) + cipher set
  aes-128/192/256-cfb|ctr + chacha20-ietf + rc4-md5, protocol auth_aes128_md5/sha1, obfs plain/http_simple (GET /%HH…
  header camouflage). **Acceptance anchor relocated to persistent disk**: /tmp tmpfs was wiped twice (work lost twice),
  the anchor now lives at /home/cui/ssrrefs/ssrnative/build-debug/src/ssr-server (submodule-vendored GPL C, Debug
  build); the Release build is miscompiled by `-O3` on this seat (`init_obfs` SIGSEGV at startup, random-source pointer
  corruption; Debug starts and listens normally — 2026-11-23 verified), so Debug is the usable anchor. **Two real wire
  defects caught during acceptance** (both found by chasing the C peer's silent-close path — the server drops the
  tunnel with no log when its `ss_decrypt` fails; a Python wire-replay harness then proved the constructed wire was
  accepted byte-exactly, isolating the defect to the client read path): (1) the response decrypt consumed the peer's
  16-byte IV prefix but re-appended the full original chunk after the iv-stripped remainder — the first response chunk
  decrypted as garbage and the tunnel aborted with no diagnostic; fixed to decrypt only the iv-stripped remainder on
  the first call; (2) the client sent the EVP-derived (fixed) cipher_iv — the C peer keeps a process-global IV replay
  cache (encrypt.c `iv_cache`), so a second connection reusing the fixed IV is silently dropped (the reference sends
  `random_string(iv_len)` per connection); fixed to per-connection random IV with the auth-frame mac_key keyed on the
  actually-sent IV (reference `server_info.iv` semantics). Contract-test fixes: the wrong-password assertion was
  inverted (`Ok(Err(early eof))` — the peer-terminated read — IS the expected outcome), and the peer config/log files
  are now keyed by port (parallel tests overwrote the shared config and collided on one port). Acceptance green:
  contract tests 3/3 against the real peer (4KB binary byte-exact roundtrip; wrong-password no-echo with the peer
  logging the auth-stage rejection; unsupported method/protocol/obfs names refused at connector build), 294 unit tests
  green, fmt/clippy clean, full workspace gate green. Boundaries unchanged: UDP face, server face, tls1.2_ticket_auth /
  auth_chain / auth_sha1_v4 families not delivered (named refusal at build); public-network real nodes not reached (no
  raw egress on this seat).

## naive (NaiveProxy)

- **Conclusion**: **blocked — no embeddable backend** (RIL-112, evaluation recorded 2026-11-18; nothing delivered, no
  catalog entry, no IR variant). Evaluation sweep, all carriers rejected with evidence:
  - crates.io (2026-11-18): no NaiveProxy client crate exists — the `naive` search returns only string-search /
    Naive-Bayes / timer crates, none proxy-related.
  - Official `naiveproxy` (klzgrad/naiveproxy, BSD-3-Clause, active — pushed 2026-11-01) is a **Chromium overlay**: its
    `src/` tree is Chromium's net stack plus build scripts, and the client IS a Chromium binary. Not embeddable in a
    Rust workspace — a C++ Chromium network-stack build (heavy native toolchain + platform matrix), the same rejection
    family as the libssh2 C bindings and the openssh binary, but far heavier.
  - The maintained Go ecosystem does not reimplement the protocol either: sing-box's naive outbound embeds Chromium via
    `cronet-go` ("Go bindings for naiveproxy", CGo, nonstandard license) — `client *cronet.NaiveClient`. The Go world
    carries the C++ stack rather than mirroring the wire, which is strong evidence the wire is not a small
    self-contained spec.
  - Self-write ladder: **triggered** (no usable backend) but **declined with a named masquerade judgment**. NaiveProxy's
    primary purpose is probing resistance via Chrome-identical TLS/HTTP-2 fingerprints (ClientHello, ALPN,
    SETTINGS/HEADERS ordering, C116123 padding). A plain-Rust TLS + h2 CONNECT client would be wire-functional against
    a forwardproxy server but fingerprint-divergent — it delivers the transport while silently dropping the protocol's
    reason to exist, the same refusal family as mapping relay groups to consistent-hashing (masquerading success is
    refused). The padding component (C116123) is a fingerprint heuristic tied to the Chrome stack, not a self-contained
    wire spec like sing-snell's records.
  - Re-open arm-1 candidate recheck (2026-11-23, three browser-fingerprint HTTP client crates verified one by one, **all
    rejected**): `courierust` 1.1.3 (published 2026-11-12, 2776 downloads, a single crate with no sub-crates —
    `courierust_http`/`courierust_h2`/`courierust_fingerprint` etc. are its modules) looks exactly like the arm-1
    carrier: pure Rust, zero dependencies, from-scratch TLS 1.2/1.3, a `courierust_fingerprint` module with JA3/JA4,
    `chrome_tls_profile()` and Chrome H2 SETTINGS/header-order fingerprints — but the **license is PolyForm Perimeter
    1.0.1** (Cargo.toml uses `license-file`, license field `None` on crates.io; the README's License section states
    "Not an OSI-approved open-source license. It is a source-available license"; no MIT/Apache dual-license files in
    the repo) — the restricted-license carrier family rejection (same verdict as libzt BSL 1.1 and easytier LGPL-3.0,
    and PolyForm has no BSL-style time-based release to permissive); moreover its **Noncompete/Competition clauses**
    explicitly forbid "providing to others any product that competes with the software", covering "even if it is ported
    to a different platform or programming language" — courierust itself is an HTTP/1.1+2+3+WebSocket+gRPC protocol
    stack and this repo (rillane) is a protocol-tunnel stack of the same category (its own H2/H3/WS/TLS faces), so
    using it as a carrier is providing a competing product with it, inside the clause's forbidden scope. `warpsock`
    4.3.2 (updated 2026-10-27, jaredboynton/warpsock): HTTP/1.1+2 are hand-written pure Rust (README states it uses
    neither hyper nor h2), but **TLS is BoringSSL** — Cargo.toml depends on `boring`/`boring-sys`/`tokio-boring` 4.x
    with a vendored `lib/boringssl/`, README: "TLS uses BoringSSL - Chrome's actual TLS library" — not pure Rust (a C++
    native TLS stack), and the crates.io license field is `None` (the nonstandard-license family). `crawlex` 1.0.6
    (updated 2026-06-28, forattini-dev/crawlex): the "Chrome-perfect TLS/H2" likewise **rests on BoringSSL** —
    Cargo.toml depends on `boring`/`boring-sys`/`tokio-boring` 5.x (reqwest is an optional dependency with
    `default-features = false`, not the fingerprint path); a Chrome-identical ClientHello is not obtainable without
    BoringSSL (rustls has no GREASE and a different cipher order) — not pure Rust, and license field `None`. **Verdict:
    the ready source of Chrome fingerprints in the Rust ecosystem is BoringSSL (C++) itself; the only pure-Rust
    implementation (courierust) is license-incompatible and non-compete — arm 1 (a maintained pure-Rust embeddable
    Chrome-fingerprint stream-face carrier) currently has no qualifying candidate.**
  - Re-open arm-2 feasibility check (2026-11-23, peer and increment for the self-written downgrade path): **peer
    available** — the naiveproxy server is caddy + the `klzgrad/forwardproxy` plugin (Apache-2.0, `xcaddy build
    --with`, Caddyfile `probe_resistance` + `basic_auth`, HTTP/1.1+2+3 all supported); building blocks in-tree (rustls
    / h2 / httparse). **But the delivery face overlaps the existing `http` backend** — `HttpConnector`
    (crates/rillane-protocols/src/outbound/http.rs; CONNECT tunnel + TLS stackable + Basic auth; the TLS fingerprint
    face is configurable as P2-5 but the default rustls form is not Chrome) already IS an HTTPS CONNECT proxy client,
    and the naiveproxy wire is exactly HTTPS CONNECT (H1 or H2 — forwardproxy accepts H1). So arm-2's naive downgrade
    adds only H2-CONNECT over the in-tree capability while dropping the Chrome fingerprint and the C116123 padding —
    the very family this repo refuses as "delivering the transport while silently dropping the protocol's reason to
    exist" (masquerading success is refused). **Marginal value is thin: an RIL-112 delivered via arm 2 would be
    near-duplicate of the in-tree `http` backend, while naive's reason to exist (Chrome-fingerprint probe resistance)
    is precisely what arm 2 explicitly gives up.**
- Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face: **not pinned** — no
  backend delivered; no carrier crate, no wire mirror, no connector face.
- Re-open condition: a maintained pure-Rust NaiveProxy client with an embeddable stream face appears on crates.io, or an
  explicit posture decision accepts a fingerprint-divergent client as a documented downgrade (this repository's current
  posture refuses that class of silent downgrade).

## tor

- **Conclusion**: library-carried (RIL-114, evaluation + probe recorded 2026-11-18; carrier pinned to `arti-client`).
  Evaluation sweep (2026-11-18, crates.io registry + cached-source verification + real-network probe): the Rust Tor
  ecosystem is the arti stack itself — `arti-client` 0.48.0 (MIT OR Apache-2.0, active, rust-version 1.92 vs workspace
  toolchain 1.100.0) exposes a genuine embeddable client face (`TorClient::create_bootstrapped` →
  `client.connect((host, port))` → `TorTcpStream`, AsyncRead/AsyncWrite) — the only embeddable Tor client library in
  any language. Rejected alternative posture, recorded: sing-box's tor outbound is a **managed tor process**
  (github.com/cretz/bine control-port: torrc + DataDir + ProcessCreator, supervising an external `tor` daemon binary) —
  the same rejection family as the `openssh` binary wrapper: process supervision, not a library carrier. C tor itself
  is a C project (not linkable as a Rust library).
- Probe evidence (this seat, real Tor network, `/tmp/torprobe` scratch crate, arti-client 0.48.0): cold bootstrap 25.6s,
  warm (disk cache) 2.4s; real circuit to `example.com:80` with a full HTTP/1.0 GET → `HTTP/1.1 200 OK` (488 bytes)
  roundtrip; `isolated_client()` per-stream-isolation face verified. Bootstrap ran through **channel-level proxy
  fronting** because this seat's raw egress is firewalled (all direct TCP blocked; only the LAN HTTP proxy reaches
  outside): arti 0.48 natively supports fronting every channel through an outbound proxy (`tor-chanmgr`
  `ProxyProtocol`: `socks5://`/`socks4a://`/`http://` CONNECT, IP-host only, parsed with curl's proxy-URI syntax,
  empty-string-treated-as-unset). This makes Tor usable on fronted networks without any bridge/PT machinery — the
  delivery carries this face as an optional `proxy` field.
- Probe-verified gotcha (delivery-relevant): `TorTcpStream` requires an explicit `flush().await` after writes —
  unflushed writes buffer locally and never leave the client (traced at tor_proto level: BEGIN sent, CONNECTED
  received, zero DATA cells outbound, exit closes the idle stream ~15s later, reads return EOF).
  `tokio::io::copy_bidirectional` never calls flush, so it is **unusable** on this stream; the delivered connector must
  run an explicit read→write→flush pump per direction.
- **Version**: `arti-client` 0.48.0 (requirement `0.48`), features `tokio` + `rustls` + `compression`, default features
  OFF (the default pulls `native-tls`/OpenSSL — the workspace is rustls-only). The workspace rustls fork ships no
  default process-level crypto provider (same as the rest of this repo) — the connector installs
  `rustls::crypto::ring::default_provider()` before bootstrap, tolerating an existing install with the in-repo `let _
  =` idiom (mesh_transport/dns_engine same posture). Type-level companions pinned at the same line: `tor-chanmgr` 0.48
  (`ProxyProtocol`, arti's own fronting-proxy URI parser used for constructor-time validation), `tor-rtcompat` 0.48
  (`PreferredRuntime` type), `toml` 0.8 (the config face — the connector builds `TorClientConfig` from a toml string,
  the probe-verified shape)
- **License**: MIT OR Apache-2.0 — compatible with the repository license
- **Platforms**: pure Rust; the 63-crate direct-dependency tree is first-party tor-* crates; rust-version 1.92 vs
  workspace toolchain 1.100.0; validated on this seat's linux-amd64 only (cross-build is not runtime proof, same
  wording as wireguard/russh)
- **Public API**: `TorConnector` (crates/rillane-protocols/src/outbound/tor.rs) — one shared `TorClient` per connector,
  lazily bootstrapped on the first flow via `OnceCell` (`create_bootstrapped`, cold 25.6s / warm 2.4s probe-verified,
  180s gate; a failed bootstrap leaves the cell empty and the next flow retries); per-flow `isolated_client()` derives
  an isolation client that shares the directory but not circuits; `proxy` validated at construction with arti's own
  `ProxyProtocol` parser (named refusal for bad scheme / domain host / missing port); data plane = `connect((host,
  port))` → `DataStream` under the unified EgressConnector face. `forward_over_client(flow, client)` is the
  platform-bypass dial face: the whole session (isolation derivation + exit stream + relay pumps) runs over a
  caller-supplied client, generic in the runtime `R: tor_rtcompat::Runtime` (both `isolated_client` and `connect` are
  `impl<R: Runtime>`), so the caller's own runtime/channel factory is the one in effect — `forward` bootstraps and
  delegates to the same `relay_flow` body, the two faces running identical session logic
- **Bypass**: delivered and exercised (RIL-114 acceptance item) — `forward_over_client` takes a caller-built
  `Arc<TorClient<R>>` (built by the caller via `TorClient::with_runtime(runtime).config(cfg).create_bootstrapped()`,
  i.e. the caller owns the runtime and the channel factory); the connector never bootstraps on that face (`client_cell`
  stays empty, asserted). Contract test bootstraps a real client itself and drives an HTTP 200 roundtrip through
  `forward_over_client` against the real Tor network — the session runs over a runtime the connector never created
  (2026-11-23). The contract uses the caller-chosen concrete runtime `tor_rtcompat::tokio::TokioRustlsRuntime`
  (`current()`), a distinct type from the connector's default `PreferredRuntime`, so the generic `R: Runtime` face is
  exercised with a real second runtime type
- **Cancel**: bootstrap gate 180s, stream-open gate 30s (circuit building + exit BEGIN/CONNECTED); a flow's teardown
  rides the relay pump: EOF on either direction → flush-drain → half-close (the exit sees an END cell) — dropping the
  stream fires arti's best-effort async channel teardown; the opposite direction gets a 5s drain grace, remainder
  counted as 0 (named). Dedicated cancel/resource-release contract (2026-11-23): mid-relay abort of the forward task —
  the client-side duplex closes promptly (`flow.io` dropped with the task) and a follow-up flow on the same connector
  completes an HTTP 200 roundtrip, i.e. the shared bootstrap slot is not poisoned and no leaked circuit state blocks
  later flows. The exit-side END cell is best-effort and not directly observable here (named boundary — the
  connector-level observable is the follow-up flow's health)
- **Stats**: the Tor stream has no per-cell observation points; traffic accounting comes from the explicit pump counters
  into FlowReport up/down (the 15s-idle-EOF failure mode is silent no-data, not an error — the acceptance test asserts
  nonzero counts so a flush regression cannot pass); failures surface as named errors through the unified
  EgressConnector face
- **Reuse**: per-flow `isolated_client()` is the delivered isolation posture — no circuit sharing across flows (the same
  no-reuse family as ssh's one-connection-per-flow); arti's default cross-stream circuit sharing is not delivered
  (named); no prewarm composition. Multiple tor nodes bootstrap separately (same default storage paths, concurrency
  carried by the sqlite lock face; no cross-node client pool)
- UDP: not delivered (catalog udp=false) — arti client streams are TCP-only; the Tor datagram face does not exist in
  common deployment (tor-spec UDP is experimental and not part of arti's client face)
- Server face: not delivered (named) — onion services are a separate arti feature (`onion-service-service`); rillane's
  ingress face does not catalog a tor listener
- Version boundary: the delivered face is arti's client face only — no bridges/pluggable transports in the first segment
  (the optional `proxy` is channel-level fronting through an ordinary proxy, a different mechanism than a bridge; on a
  network that blocks Tor it may not suffice). The fronting face is exercised against the real Tor network through an
  in-test local CONNECT front (same family as the ssh fronted-stream hop): the seat's standing proxies (2026-11-23)
  answer CONNECT with 405 Method Not Allowed — absolute-form GET forwarders only, unusable for channel fronting — so
  the 2026-11-18 probe ran through a LAN CONNECT proxy that is no longer present; the contract test now self-hosts a
  CONNECT front and drives bootstrap + a real HTTP 200 roundtrip through it (14.3s), plus `RILLANE_TOR_FRONT` stays
  available for a real external front. Raw egress on this seat was restored by 2026-11-23 (probe: example.com →
  200/0.05s, no proxy env — superseding the 2026-11-18 firewalled posture), and the direct arm is exercised too:
  `TorConnector::new(None)` bootstraps straight into the Tor network and roundtrips (env-gated `RILLANE_TOR_DIRECT=1`,
  CI-safe skip default). Target addressing uses the host string verbatim (exit-side DNS — fake-ip pools are not
  consulted on this face, same wording as ssh). Storage uses arti's default paths (`~/.cache/arti`,
  `~/.local/share/arti`) — the probe-verified config shape pins `[storage] permissions.denied = []`. The flush gotcha
  is load-bearing: any future refactor replacing the explicit-flush pump with `copy_bidirectional` reintroduces the
  silent no-data failure mode the probe traced.

## sudoku (Sudoku/ASCII)

- **Conclusion**: **no backend — self-write constrained by a missing obfuscation-layer wire spec** (RIL-117, evaluation
  recorded 2026-11-18, boundary updated 2026-11-23; nothing delivered, no catalog entry, no IR variant). Evaluation
  sweep:
  - crates.io (2026-11-18): **zero** protocol crates — every `sudoku` match is the puzzle game (solvers/generators); the
    protocol and the game share a name and the registry carries only the game.
  - The reference implementation is **SUDOKU-ASCII/sudoku** (GPL-3.0, Go, 437 stars, pushed 2026-10-31, release
    v0.5.2-1): the protocol's own README declares it "finished its last major update" and transitioning into slow-paced
    maintenance mode. A proxy **application** — binary wrapping is the openssh/Chromium rejection family, and there is
    no library face to link regardless of license.
  - Ecosystem is single-implementation: per the README, official support exists only in Mihomo (itself GPL); Xray ships
    a same-named protocol that is explicitly **not compatible** with the real Sudoku protocol; sing-box support is an
    unofficial branch only. No independent second implementation exists to cross-check a wire against.
  - Wire-spec state (2026-11-23 probe, upstream raw egress restored — `raw.githubusercontent.com` returns 200 again, the
    2026-11-18 broken-404 posture is gone): **the inner framing is now byte-level specified** — `doc/README.md`
    §"Protocol (Wire Formats)" (an authored document inside the GPL repo; usable as the implementation truth source per
    the mieru precedent — GPL source unread, no derivation) gives exact layouts: record layer (`body_len` uint16 BE +
    12-byte plaintext header = `epoch` uint32 BE + `seq` uint64 BE, used as both nonce and AAD, `body_len` ≤ 65535,
    ciphertext = AEAD.Seal(nonce=header, plaintext, aad=header)); KIP control frame (`kip` 3 ASCII + `type` uint8 +
    `payload_len` uint16 BE + payload; ClientHello 0x01 / ServerHello 0x02 / OpenTCP 0x10 / StartMux 0x11 / StartUoT
    0x12 / StartRev 0x13 / KeepAlive 0x14); ClientHello payload (timestamp uint64 BE + user_hash 8 bytes =
    SHA256(client_private_key)[:8] + nonce 16 bytes + X25519 client_pub 32 bytes + features uint32 BE); ServerHello
    payload (nonce 16 bytes, must match the client, + X25519 server_pub 32 bytes + selected_features uint32 BE);
    SOCKS5-style address (atyp 0x01 IPv4 / 0x03 domain / 0x04 IPv6 + addr + port uint16 BE); mux stream frames
    (frame_type uint8 Open 0x01 / Data 0x02 / Close 0x03 / Reset 0x04 + stream_id uint32 BE + payload_len uint32 BE +
    payload); UoT datagram frames (addr_len uint16 BE + payload_len uint16 BE + addr + payload, self-delimiting and
    coalescable — a receiver must stream-parse and never assume one frame per record). The README flow remains the
    concept layer (shared-key mapping table; handshake = encrypted timestamp + nonce; data → AEAD (AES-128-GCM /
    ChaCha20-Poly1305) → slicing → 4x4 clue mapping → arbitrary padding; two downlink modes; decoy fallback on
    malformed input).
  - **But the layer that produces the actual on-the-wire bytes is still only high-level**: the same document's "How the
    Sudoku layer hides bytes" section is explicitly high-level — deterministic mapping-table construction from `key` (+
    `custom_table`/`custom_tables` rotation, 420 permutations of the `xpxvvpvv` layout), byte→4x4-puzzle-hint encoding,
    arbitrary padding inserted/filtered by uniquely-solvable validation, `prefer_ascii`/`prefer_entropy`/custom XVP
    layouts, packed 6-bit downlink — with no byte-level layout of the table, the clue encoding, or the padding; the
    document states on the real network bytes are still transformed by the Sudoku obfuscation layer. PFS session-key
    derivation is not specified either (the README claims per-connection keys derived from the X25519 exchange with
    rotation during long transfers, and the interop suite crosses KeyUpdateAfterBytes = 32 MiB, but no derivation
    formula is documented). HTTP-mask stream/poll/auto/ws session mechanics are likewise undocumented beyond the mode
    names.
  - **The obfuscation wire bytes are implementation-coupled** (changelog v0.5.2.0 evidence): "编码器随机数的抽取顺序有调整，wire 字节序列不同
    但解码等价（wire_compat 摘要重新生成）" — the same payload produced different wire bytes between reference versions while decode
    stayed equivalent, and the design gives each byte multiple valid encodings (288 non-isomorphic 4x4 sudokus). So
    black-box probing cannot pin a deterministic wire encoding to verify a self-write against — the
    no-spec-to-verify-against basis is unchanged in kind and now stronger (the target wire is non-deterministic by
    design, not merely unspecified).
  - Peer anchor is obtainable (2026-11-23 posture): official Go binary releases (`sudoku-linux-amd64.tar.gz`, v0.5.2-1),
    the seat already holds go1.26.11 (downloaded for the masque peer), and a GPL peer process is house-legal
    (ssh/OpenSSH and mieru/mita precedents); `sudoku-desktop` (official desktop client) also exists. The reference
    interop suite (`tests/interop_test.go`, `SUDOKU_REF_BIN=sudoku-v0.5.1`, plus v0.5.1 golden vectors fixing decode
    behavior) is the upstream ground truth — but those vectors live in the GPL Go test source, not usable as a
    self-write basis.
  - crates.io re-probed (2026-11-23): still zero protocol crates — 100 hits are all the number-puzzle game
    (solvers/generators); the protocol and the game share a name and the registry carries only the game. No non-GPL
    published reference: mihomo is GPL; "Anywhere" is named only as an interop partner in the changelog, with no
    published permissive reference or spec; the Xray same-named protocol is explicitly incompatible; sing-box support
    is an unofficial branch.
  - Self-write ladder: **open in principle, blocked on the obfuscation basis** — the framing basis now exists
    (2026-11-23) but the wire-encoding basis does not; no scope pinned until the obfuscation layer is specified.
- Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face: **not pinned** — no
  backend delivered; no carrier crate, no wire mirror, no connector face.
- Re-open condition (narrowed 2026-11-23): an authored byte-level spec for the obfuscation layer (mapping-table
  construction + puzzle-hint encoding + padding encoding) and the PFS session-key derivation appears in
  non-source-derived form — the framing is already specified, so this is the remaining wire basis — or a non-GPL
  reference implementation, or a maintained license-compatible Rust sudoku-protocol library appears.

## shadowquic

- **Conclusion**: **library-carried — `shadowquic` 0.4.12 delivered as the connector (RIL-118, delivered 2026-11-18)**.
  Evaluation sweep (2026-11-18, crates.io + cached-source verification + in-process probe): `shadowquic` (MIT,
  crates.io created 2026-02-09, ~40k downloads, releases every few days, latest 2026-11-16) is the protocol's own Rust
  implementation and the only one — client (`ShadowQuicClient`) and server (`ShadowQuicServer`) faces are both
  embeddable libraries, and the direct connector path does not require the crate's app machinery (`Manager`/SOCKS
  harness): `ShadowQuicClient::new(cfg, resolver)` → `get_conn()` (address resolve → QUIC connect; the direct path
  opens a fresh QUIC connection per flow, with 0-RTT handshake resumption when enabled — probe measured the second
  `get_conn()` at 0.64ms; the client's internal `prepare_conn` connection cache belongs to the app machinery face the
  direct path bypasses) → `squic::outbound::connect_tcp(&conn, SocksAddr) -> Unsplit` (a bi-stream opened with the
  `SQConnect(dst)` request pre-encoded, AsyncRead/AsyncWrite). Companion crate `shadowquic-macros` (same version, wire
  derive support) rides along. No other crates.io crate implements the protocol; the client ecosystem named by the
  README (nekobox, v2rayN) interops over the same wire.
- **Version**: requirement `0.4.12`, default features (`shadowquic-quinn` + `sunnyquic-noq` + `ring` + `statistics`) —
  the probe-verified face
- **License**: MIT — compatible with the repository license
- **Platforms**: no MSRV declared; compiled clean on the workspace toolchain 1.100.0 with default features; validated on
  this seat's linux-amd64 only (cross-build is not runtime proof, same wording as wireguard/russh/arti)
- **Public API**: `ShadowQuicConnector` (crates/rillane-protocols/src/outbound/shadowquic.rs) — ctor validations named
  at startup: username/password non-empty, empty-ALPN table refused (no common ALPN loses the handshake), congestion
  control normalized within the supported set (`bbr` default / `new-reno` with the mihomo key form `new_reno` accepted
  / `cubic`; `brutal` needs the mihomo-private up/down parameter face and is refused by name, `bbr3` is outside the
  crate's documented set), SNI falls back to server (the crate docs name that it must match the server's `jls_upstream`
  domain), ALPN defaults `["h3"]`, `zero_rtt` defaults **false** (mihomo's documented default — official server
  ≤v0.3.11 has a named zero-rtt disconnect bug; the crate's own default true is not adopted). Probe-pinned carrier
  values: `initial_mtu = 1200` (crate floor), `over_stream = true`. Forward = `get_conn` (15s dial timeout) →
  `connect_tcp` (15s stream-open timeout) → `copy_bidirectional_with_sizes` → FlowReport byte counts
- **Bypass**: none — the carrier owns the UDP socket and the whole QUIC/TLS stack (JLS camouflage); there is no
  bottom-socket seam for the transport pool to compose with (same posture as anytls/tuic)
- **Cancel**: per-stage dial timeouts (connect 15s, stream open 15s); mid-flow cancellation drops the flow's
  duplex/stream — the QUIC connection is closed by QUIC idle semantics; the endpoint lives in the connector
  (`Arc<ShadowQuicClient>`) and is never dropped while flows are live
- **Stats**: FlowReport up/down bytes (copy_bidirectional semantics); the crate's per-user stats APIs are not delivered
  (named)
- **Reuse**: the QUIC connection itself is per-flow on the direct path (0-RTT resumption softens the handshake when
  enabled); no connector-level prewarm/reuse composition — named boundary
- Probe evidence (this seat, `/tmp/sqprobe` scratch crate, in-process client against the library's own server face — the
  anytls-acceptance posture): QUIC handshake 3.1ms cold (127.0.0.1), bi-stream open 96µs, TCP echo byte-exact roundtrip
  4.7ms through the full stack (SQConnect request → server accept → relay to a real TCP echo peer), write-half shutdown
  honored by the peer side. Probe-verified teardown nit (delivery-shaped): dropping the QUIC endpoint while background
  tasks still poll panics inside the crate ("Quic endpoint closed", `quinn_wrapper/wrapper.rs:486`) — the delivered
  connector holds the client in an `Arc` for the connector's lifetime
- Auth face (crate source verified): username/password is carried by the JLS camouflage TLS handshake layer — the server
  takes the user from `authed_user()` at connection acceptance and refuses unknown users; wrong credentials surface at
  the QUIC handshake stage (test-pinned: wrong password fails forward within the dial timeout, never silently
  succeeds). The direct TCP path sends no separate `SQAuthenticate` stream (that is the sunnyquic/UDP face)
- UDP: not delivered (catalog udp=false) — the library ships both UDP faces (over-datagram and over-stream) and they are
  named as undelivered; the `udp-over-stream` mihomo key is tolerated at import and pinned into the IR without behavior
  (there is no UDP face to switch on)
- Server face: not delivered (named) — the library's `ShadowQuicServer` is used in-process as the acceptance mirror peer
  only (same posture as anytls)
- Version boundary: QUIC version family v1 only — mihomo's `quic-versions` key defaults `[v1]`; an explicit non-v1 (v2
  is a different wire family) is refused by name at import. mihomo-private tuning keys (`up`/`down` brutal, `cwnd`,
  `bbr-profile`, `recv-window` family, `max-datagram-frame-size`, `max-open-streams`, `disable-mtu-discovery`) do not
  enter the IR — named boundary

## mieru

- **Conclusion**: self-written (RIL-116, delivered 2026-11-18) — the official protocol.md documentation face is the sole
  implementation ground truth, and the **GPL source was never read or derived from** (the ssh/snell precedent: official
  GPL reference binaries as external black-box peers is legitimate, the source never enters the repo). crates.io has no
  Rust implementation of the protocol (evaluation sweep 2026-11-18: the `mieru`/`mita` and related queries hit zero
  protocol crates). Every wire fact was pinned by **byte-level AEAD verification against wire captures of the official
  reference binaries mieru/mita v3.39.0** (the seat's resident peer `/tmp/mierupeer`: mita server on 127.0.0.1:23420 +
  mieru client daemon (socks5 11080) + a passive byte-logging relay, captures kept under `cap2/`; two clean probe
  sessions, c2s/s2c both directions) — the key schedule, salt rounding, nonce shape, counter direction, segment
  framing, payload-section omission rule, in-tunnel SOCKS5 payloads and close-handshake order are all capture-proven
  facts, not doc inference
- **Version**: in-tree implementation (no third-party protocol dependency); crypto carriers `chacha20poly1305` 0.10
  (XChaCha20Poly1305 is exported unconditionally — the 24-byte-nonce AEAD, per the official protocol.md) plus the
  workspace's existing `hmac`/`sha2` (hand-rolled single-block PBKDF2-SHA256)
- **License**: repository license (self-written); carriers chacha20poly1305/hmac/sha2 MIT OR Apache-2.0 — the official
  implementation's GPL-3.0 serves only as a black-box peer and never enters the dependency tree
- **Platforms**: all platforms (pure Rust on the tokio TcpStream base, no platform gates on the six-platform surface)
- **Public API**: `MieruConnector` (crates/rillane-protocols/src/outbound/mieru.rs) — wire faces in one file. Key =
  PBKDF2-SHA256(hashedPassword, timeSalt, 64 iters, 32B), hashedPassword = SHA-256(password ‖ 0x00 ‖ username) (vector
  pinned by the official `mieru describe config` echo), timeSalt = SHA-256(be64(round_2min(unix))), round_2min rounds
  the half-minute up; the receive side tries 3 salt candidates [R−120, R, R+120] (cross-minute sessions tolerate a
  ±4-minute window) and pins the key that opens the first segment. Nonce 24B = random 20B + SHA-256(username ‖
  nonce[0..16])[0..4] user-locator hint (hit at offset 0 in both directions of the captures); the counter advances
  big-endian +1 per encryption (payload tags verify at meta nonce +1, little-endian fails — capture-pinned); the
  implementation counts the tail 8 bytes (the captured counter range cannot distinguish full-24 from tail-64 width,
  real counters never reach 2^64, the two are byte-for-byte identical). Segment framing = [nonce, first segment per
  direction only][meta ct 32][tag 16][padding1, data segments only][payload ct][tag only when plen>0][padding2] —
  **when plen=0 the payload section is absent entirely** (capture-proven: openSessionResponse 134B = 24+48+62
  padding2). The openSessionRequest payload = raw SOCKS5 request bytes (captured vectors `05 01 00 03 0e
  "api.github.com" 01bb` / `05 01 00 01 7f000001 46a0`); **mita injects the SOCKS5 reply verbatim as the first dataS2C
  payload in-tunnel** (BND.ADDR/BND.PORT = the target connection outcome) — the connector consumes that reply
  (VER/REP/ATYP parsed, REP≠0 refused by name — unreachable targets surface, reply bytes never leak into the tunnel)
  after which the face is pure target bytes. Close handshake: both sides send closeSessionRequest(4) + reply
  closeSessionResponse(5), order tolerant (conn1 server-first, conn2 client-first both capture-proven); the connector's
  poll_shutdown sends 4 (protocol half-close, **no TCP FIN** — the return 5/4 legs still need writing) and the read
  side replies 5 and EOFs upon seeing the peer's 4
- **Bypass**: the connector owns both the TCP connect and the segment encryption — there is no bottom-socket bypass;
  mieru is a bare TCP carriage (no transport-composition face), so transport-pool / dial-policy composition does not
  apply (recorded honestly, same wording as snell)
- **Cancel**: per-stage dial timeouts (connect 15s, openSessionResponse 15s); wrong credentials fail named at
  first-segment key pinning (salt candidates + nonce hint check); the close handshake is the protocol's named teardown
  (bidirectional 4/5) and the wire TCP closes on flow drop
- **Stats**: FlowReport up/down bytes (copy_bidirectional semantics); the protocol has no per-segment observation
  points, failures surface as io::Error through the unified EgressConnector face (observed semantics)
- **Reuse**: the official default is the MULTIPLEXING_OFF shape — one wire connection per flow, fresh nonce per
  connection (capture-proven distinct nonces across two connections); the in-protocol multiplexing face is not
  delivered (named); no prewarm composition. The mihomo `multiplexing` key is tolerated at import without behavior
- Acceptance (this seat, live): `connector_roundtrip_via_in_process_echo` (in-process mirror-server loopback — the
  mirror implements the server face of the same capture-pinned wire: salt-candidate key pinning + in-tunnel SOCKS5
  reply + bidirectional close handshake; text + 10KB crossing segment boundaries byte-exact + FlowReport accounting),
  `tunnel_socks5_rep_nonzero_fail_named` (REP≠0 refused by name), `wrong_credentials_fail_named` (wrong credentials
  fail fast and named, no hang), `real_official_mita_server_roundtrip` (**the official mita v3.39.0 as a live peer** —
  named skip when absent; user ril116, allowLoopbackIP, echo upstream, "official hello" + 10KB byte-exact). Vector
  tests pin the key schedule (official describe-config echo), segment metadata wire format (captured hex decoded
  field-by-field + re-encode equality), SOCKS5 request construction (captured vectors) and the salt-rounding boundary
  (half-minute rounds up)
- UDP: not delivered (catalog udp=false) — the official UDP carriage (mieru datagram face over QUIC) is unimplemented;
  the mihomo `transport: udp` import is refused by name (silently connecting as TCP would doom the tunnel), the `udp`
  key is tolerated
- Server face: not delivered (named) — mita serves only as the external acceptance peer, rillane's ingress face does not
  catalog a mieru listener
- Version boundary: TCP carriage + standard handshake only (HANDSHAKE_STANDARD); the multiplexing face, UDP carriage,
  the port-range key form (`port-range` refused at import) and the in-protocol ACK/window flow control (the connector
  declares win=u16::MAX and never ACKs — no ACK segments appeared in the small-flow captures; the reader tolerates and
  skips them) are all named boundaries; the metadata timestamp field is not strictly validated server-side (tolerated
  face, capture-proven) — the connector sends the current minute value

## trusttunnel

- **Conclusion**: **self-written (RIL-119, delivered 2026-11-18)** — the official spec TrustTunnel/TrustTunnel
  `PROTOCOL.md` v1.0 (2025-12-24, self-described by the endpoint repo as "enabling independent implementations that are
  interoperable with existing TrustTunnel clients and endpoints") is the sole implementation ground truth, with **both
  the TCP and UDP faces delivered**. Evaluation sweep (2026-11-18): the crates.io `trusttunnel` query hits zero; the
  reference family is the TrustTunnel org (open-sourced by AdGuard VPN, active — the endpoint repo was pushed
  2026-11-18) with all three repos Apache-2.0 (license-compatible — the opposite of the mieru GPL-refusal family): the
  endpoint repo is a Rust VPN **server application** (its `lib` crate 0.1.0 is an unpublished path-dep, endpoint-side
  terminating face only — **no client-dial API**; an embedding-hostile dependency stack of boring BoringSSL + quiche on
  the boringssl carrier + cc/net_utils.c, with `http 0.2`/`h2 0.3` semver-conflicting the workspace); the client repo
  is **C++** (CMake/conan) — library-carry has no Rust face to link, so the self-write proceeds from the official spec
  (the tuic/mieru posture). **Acceptance passed live against the official endpoint prebuilt linux-x86_64 binary**
  (trusttunnel_endpoint v1.1.0 stable, an Apache-2.0 black-box peer resident on this seat at `/tmp/trusttunnelpeer`:
  127.0.0.1:23430, self-signed cert with SNI=localhost + Basic credentials + allow_private_network_connections loopback
  echo face — the snell/mita posture).
- **Version**: in-repo implementation (no third-party protocol dependency); the TLS carrier is the workspace's existing
  `rustls` 0.23 + `tokio-rustls` 0.26 (ALPN h2 + certificate verification + the optional uTLS fingerprint face) and the
  HTTP/2 carriage the workspace's existing `h2` 0.4 — zero new dependencies
- **License**: the repository license (self-written); the spec and the acceptance peer are Apache-2.0 (the endpoint
  binary serves only as an external black-box peer and never enters the dependency tree)
- **Platforms**: all platforms (pure Rust on a tokio TcpStream + rustls base, no platform gates across the six faces)
- **Public API**: `TrustTunnelConnector` / `TrustTunnelUdpConnector`
  (crates/rillane-protocols/src/outbound/trusttunnel.rs) — the wire format lives in the same file. TCP face: an
  authority-form CONNECT (`:authority` = host:port, IPv6 bracketed — injection characters refused by name, pinned by
  the §11.3 vectors) plus the mandatory `user-agent: <platform> rillane` and `proxy-authorization: Basic` headers
  (pinned by the §9.1 vectors) — 200 turns the stream into a bidirectional byte pipe (carried by `h2::H2Stream` +
  copy_bidirectional), 407 is the named auth-failure family, any other non-200 is a connection failure; staged dial
  timeouts (connect 15s, TLS+h2+CONNECT response 15s). UDP face: one `_udp2` CONNECT stream per association (spec §6),
  upstream framing `[len u32 BE][src 16B][sport][dst 16B][dport][appname-len u8][appname][payload]` (v4 zero-padded to
  16B — detected by 12 leading zero bytes and not ::1, pinned by the §11.2 vectors; appname = "rillane"), downstream
  parsing in the no-appname form (half-packet tolerant + coalesced frames consumed one by one, pinned by the §6.4
  vectors); the demux task re-assembles by dst == the process pseudo-source (127.0.0.1 + a per-association incrementing
  port) and drops stray-tuple frames (the leftover/reused-flow tolerance family — the endpoint tracks by the 4-tuple);
  relay drop sends END_STREAM to close the stream (the endpoint frees the 4-tuple after 120s idle). Construction-time
  validation: empty username/password/server are refused by name. Wrong credentials surface at the CONNECT response
  (407 named failure, never a silent success)
- **Bypass**: none — the connector owns the whole TCP+TLS+h2 dial; with a factory it composes the TLS dial through
  TlsConnectorFactory (the same shape as the existing TLS protocol family); the bare TCP carriage has no
  transport-composition face
- **Cancel**: staged dial timeouts (connect 15s, tunnel handshake 15s); 407/non-200 fails immediately by name; stream
  closure tears the connection down (END_STREAM graceful half-close / RST abrupt — spec §5.2); a UDP relay drop sends
  EOS to close the stream
- **Stats**: FlowReport up/down bytes (copy_bidirectional semantics); the endpoint metrics API (the `[metrics]` listen
  face) is not a connector consumption face — not delivered (named)
- **Reuse**: the TCP face opens one CONNECT per stream — the protocol has no connection-level reuse delivery face (the
  mihomo reuse knobs max-connections/min-streams/max-streams are tolerated on import without behavior — one stream per
  connection is the same shape as reuse-off defaults); the UDP face has the protocol-built-in `_udp2` single-stream
  multiplexing (many datagrams over one CONNECT stream); the HTTP/2 connection face is owned by h2 (no connector-level
  warm-up composition)
- Acceptance (live on this seat): `real_official_endpoint_roundtrip` (**the official trusttunnel_endpoint v1.1.0 live
  peer** — named skip when absent; TCP "official hello" + 10KB cross-frame byte-exact roundtrip + FlowReport
  accounting; UDP `_udp2` association + 4-tuple re-assembly), `connector_roundtrip_via_tls_mirror` (an in-process TLS
  h2 mirror over the full production path TLS+ALPN h2+CONNECT+bidirectional relay: text + 10KB cross-frame byte-exact
  roundtrip + FlowReport accounting), `udp_relay_roundtrip_via_tls_mirror` (the `_udp2` full chain: stray-tuple frame
  dropped + the real reply re-assembled with src = responder / proto = Udp), `connect_407_fail_named` (the 407
  named-failure family), and the vector suite (authority §11.3 / Basic §9.1 / upstream framing byte-by-byte §6.3 /
  downstream parsing half-packet+coalesced §6.4 / v6 detection §11.2 / construction-time named rejects). **h2
  mirror-face note**: in h2 0.4 `send_response` only queues — flushing HEADERS/DATA depends on the connection being
  polled concurrently (the outer accept loop keeps it driven; the same grpc/xhttp mirror lesson) — both the mirror
  peers and the tests follow this shape
- UDP pseudo-source semantics: the official client sends its TUN interface address as src; a proxy-egress scenario has
  no TUN — the connector fabricates a stable per-process pseudo-source (127.0.0.1 + an incrementing port); the endpoint
  only re-assembles by the 4-tuple and never routes to src (semantically equivalent, named in the module header)
- Import boundaries: `quic: true` (the H3/QUIC carriage) is refused by name at import (against silent TCP fallback);
  `name-cert-verify: false` is refused by name (the downgrade-no-verification semantics — the spec requires certificate
  verification); an alpn list without h2 is refused by name (the spec pins h2); the `udp` key is tolerated (the UDP
  face is delivered and registered by routing demand); the reuse knobs / health-check / congestion-controller /
  bbr-profile are tolerated without behavior
- Server face: not delivered (named) — trusttunnel_endpoint serves only as the external acceptance peer; the reserved
  pseudo-hosts `_icmp` (a VPN concept, not a proxy-egress face) and `_check` (the endpoint policy face) are not
  delivered
- Version boundary: the HTTP/2 initial window takes the h2 crate default (the spec's 131072 is the official client's
  value, not a wire constraint — flow control negotiates itself); the H3/QUIC carriage (fully specified) is not
  delivered; the ICMP face is not delivered

## masque

MASQUE / CONNECT-UDP (RFC 9298 / 9297) — HTTP/3 datagram-capable proxy client face.

- **Conclusion**: **delivered** (RIL-120; self-written client faces on the in-tree HTTP/3 carrier, zero new
  dependencies; both faces accepted against an in-tree h3 mirror peer and the UDP face additionally against the real
  `quic-go/masque-go` `cmd/proxy` peer built on this seat). The evaluation pinning below (spec, carrier, peer) held
  through delivery — nothing needed re-evaluation. Delivery scope: `crates/rillane-protocols/src/outbound/masque.rs`
  (`MasqueConfig` / `MasqueConnector` TCP face / `MasqueUdpConnector` + `MasqueUdpRelay` + `MasqueUdpStats` UDP face);
  config IR `EgressConfig::Masque { server, port, sni, skip_cert_verify, uri_template }`; catalog entry (RFC 9298
  CONNECT-UDP proxy client face, `udp: true`); runtime_builder wiring (UDP associate arm + TCP forward arm);
  subscription boundary (mihomo `type: masque` is a key-tunnel — different protocol family — import = named refusal,
  export = named skip).
- Spec pinning (RFC 9298 / 9297 section by section; the delivery face implements exactly this):
  - Request (§3.4, identical for HTTP/2 and HTTP/3): HTTP Extended CONNECT — `:method = CONNECT`, `:protocol =
    connect-udp`, `:authority` = the UDP proxy's authority, `:scheme`/`:path` from the URI Template expansion, plus
    `capsule-protocol = ?1`. Default URI Template
    `https://$PROXY_HOST:$PROXY_PORT/.well-known/masque/udp/{target_host}/{target_port}/` (§2; the Well-Known URI is
    §8.2).
  - Target address forms (§2/§3): `target_host` = DNS name / IPv4 literal / IPv6 literal (**colons MUST be
    percent-encoded**, e.g. `2001%3Adb8%3A%3A42`); IPv6 scoped zone ids are **not supported**; `target_port` =
    1..65535; neither variable may be empty. DNS names are resolved by the **proxy**, and resolution failure MUST be
    rejected with a 4xx plus `Proxy-Status` (`dns_error`) (§3.1).
  - Response (§3.5): 2xx meeting the Capsule Protocol response requirements is success; **any other response is failure
    and the client MUST abort the request**.
  - Payload (§5 + RFC 9297 §2.1): over HTTP/3, HTTP Datagrams ride directly in **QUIC DATAGRAM frames** (not
    capsule-wrapped) — frame body = `Quarter Stream ID` (varint) + `HTTP Datagram Payload`; the MASQUE payload is
    `Context ID` (varint, **0 reserved for UDP payloads**) + the **unmodified raw UDP octets** (no address headers —
    the destination address lives in the URI). `Context ID` is a 62-bit variable-length integer; non-zero values are
    allocated dynamically (even = client, odd = proxy) and MUST NOT be re-allocated within one HTTP namespace; an
    unknown Context ID is dropped silently or buffered on the order of a round trip.
  - Limits and failures (§5/§3.1/§6.1): a Context ID 0 UDP payload **longer than 65527 bytes MUST abort the stream**;
    the proxy MUST NOT introduce IP-layer fragmentation (the IPv4 DF bit MUST be set when possible), and oversized
    datagrams are dropped silently; a proxy MUST NOT queue datagrams to batch them; an inactivity-driven socket close
    SHOULD NOT use a period below two minutes; the socket's lifetime is bound to the request stream, and an unusable
    socket MUST close the request stream.
  - HTTP/3 specifics: a datagram is associated with its request by the Quarter Stream ID (request stream ID divided by
    4); HTTP/3 Datagrams MUST NOT be sent unless the corresponding stream's send side is open; receiving a datagram
    associated with a request that has no known datagram semantics aborts the request stream with `H3_DATAGRAM_ERROR
    (0x33)` (RFC 9297 §2); enabling it requires exchanging `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1).
  - The TCP tunnelling face is outside RFC 9298 (that RFC specifies UDP only) — the CONNECT-IP face is covered by the
    sibling draft-level specification; that is the CONNECT-UDP/IP split this item records.
- Carrier verification (2026-11-19, in-tree source read): h3 0.0.8 **already supports Extended CONNECT** — the
  `:protocol` pseudo-header emission site is `src/proto/headers.rs:185`, the parsing site `:306` (`Field::Protocol`);
  quinn 0.11.9 / quinn-proto 0.11.19 provide the QUIC DATAGRAM frame face; the `[patch.crates-io]` rustls fork
  coexisting with those versions is already proven on the Hysteria2 face. **Conclusion: zero new dependencies are
  needed to carry it** (against RIL-119 trusttunnel's h2 route, the new surface here is the QUIC/H3 flow-control face).
- Acceptance peer located (2026-11-19, seat evidence, **the peer is obtainable**):
  - The authoritative implementation is **`quic-go/masque-go`** (MIT, 266 stars, pushed 2026-11-15, latest tag v0.6.0):
    "MASQUE: Proxying UDP in HTTP/3, RFC 9298", providing both a client and a proxy, built on quic-go. The server entry
    point `cmd/proxy/main.go` takes `flag` arguments `-t <URI template>`, `-b <bind ip:port>`, `-k <key>`, `-c <cert>`,
    runs `http3.Server{ EnableDatagrams: true }` (the datagram face is enabled), expands the template path with
    `uritemplate` to register the `http.HandleFunc`, and hands off to `masque.Proxy{}.Proxy(w, req)` to dial the target
    and relay.
  - Acquisition path evidence from this seat: GitHub's REST API is exhausted through this seat's **proxied** egress IP
    (shared proxy 13.230.254.187) for unauthenticated limits (all 403), but **direct** `api.github.com` works
    (`/rate_limit` → 200, 59/60 remaining, 1.3s); `raw.githubusercontent.com` returns corrupted 404s both direct and
    proxied (the control fetch `tokio-rs/tokio/main/LICENSE-MIT`, which definitely exists, also 404s) — so **file
    contents must be read through the API `contents` endpoint (base64)**, which is how the go.mod / README /
    cmd/proxy/main.go quoted here were retrieved.
  - crates.io sparse index: `masque` / `masque-quic` / `masque-proxy` / `masque-client` / `quic-masque` / `h3-masque` /
    `masque-connector` all 404 — **there is no MASQUE library landing on the Rust side**, so the carrier has to be
    self-written (h3 + quinn are already in tree). Note: the previously recalled name `miekg/masque-quic` is
    **confirmed absent** (API 404); the real one is `quic-go/masque-go`.
  - Toolchain: this seat had no Go (`go version` absent); the Go module proxy is reachable (`golang.org/x/net` → 200,
    `github.com/quic-go/quic-go` returns its version list); **go1.26.11.linux-amd64.tar.gz** (64M, sha256
    `9849f4e0…710ec`, matching the value published by go.dev byte for byte) satisfies the `go.mod` requirement `go
    1.26.0` — **the peer can be built on this seat** (there are no prebuilt release assets, so a local build is
    required).
  - Faces delivered: TCP = an HTTP/3 CONNECT with no `:protocol` (RFC 9298 does not cover TCP; that face comes from the
    sibling draft specification; the masque-go proxy registers only the URI-template path handler and **no general
    CONNECT handler** — so the TCP face is accepted against an in-tree mirror peer with a named boundary recorded); UDP
    = `:protocol = connect-udp` + QUIC DATAGRAM frames (`Quarter Stream ID` + `Context ID` 0 + raw UDP octets) +
    `capsule-protocol: ?1`, accepted against both the in-tree h3 mirror peer and the real `quic-go/masque-go`
    `cmd/proxy` peer.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face**: delivered as
  pinned here — **Public API** = `MasqueConnector` / `MasqueUdpConnector` / `MasqueUdpRelay` / `MasqueUdpStats`
  (crates/rillane-protocols/src/outbound/masque.rs, re-exported from `rillane_protocols`); **Bypass** = target host is
  never resolved on the client side (the proxy resolves it — `target_host` `.invalid` reserved-domain roundtrip proves
  the platform bypass); **Cancel** = relay drop / forward-task abort releases the peer connection (mirror `closed`
  counter); **Stats** = `MasqueUdpStats` datagrams_sent / datagrams_recv / datagrams_dropped; **Reuse** = one QUIC
  connection per association (no connection-reuse pool delivered); **UDP** = delivered (`udp: true`, RFC 9298
  CONNECT-UDP); **Server face** = not delivered (named — ingress side out of scope, RIL-120 is the client face).
  **Version / License / Platforms**: no external library — carrier is the in-tree h3 0.0.8 + h3-quinn 0.0.10 + quinn
  0.11.9 / quinn-proto 0.11.19 (zero new dependencies); self-written against the RFC; the real peer
  (`quic-go/masque-go` v0.6.0, MIT, locally built) is a process-internal acceptance peer only.
- Reopening conditions: **delivered — no reopening pending**. The evaluation pinning above (spec, carrier, peer) held
  through delivery; the remaining named boundaries (server face, connection reuse pool, mihomo key-tunnel equivalence)
  are separate items, not reopeners of this one.

## openconnect

OpenConnect / Cisco AnyConnect (Cisco Secure Tunnel Protocol, CSTP) — layer-3 VPN client face (egress).

- **Conclusion**: **no usable library backend** — every crates.io option is C bindings or unlicensed; none fit the
  workspace pure-Rust + rustls posture (survey below). Self-writing is **permitted** (the no-backend conclusion is
  recorded here, satisfying the item's gate) and architecturally feasible: the CSTP tunnel rides HTTPS + HTTP CONNECT
  over TLS (rustls in-tree), the cstp frame codec is small, and the layer-3 → TCP bridge follows an in-tree precedent.
  **Delivered** (RIL-121, `crates/rillane-protocols/src/outbound/openconnect.rs`): control channel (two-step webvpn
  form auth + `CONNECT /CSCOSSLC/tunnel`), the CSTP frame codec (`STF\x01` header, magic/version/reserved-byte
  validation), and the userspace smoltcp layer-3 bridge (egress dialer with tunnel-side DNS over the CSTP DATA frames).
  **TCP application face only**; the acceptance peer is the real `ocserv` server on this seat (see below) — real-peer
  success/failure/cancel/teardown/stats verified against it.
- Backend survey (2026-11-22, seat evidence):
  - crates.io: `openconnect-core` / `openconnect-sys` — C bindings to the C library; `anyconnect` / `anyconnect-sys` —
    **vendors the OpenConnect 9.20 C source** (LGPL-2.1-only, openssl + libxml2, autotools build, 0 stars, 74-128
    downloads, v0.1.1, edition 2024 / rust-version 1.85) — a C build chain + openssl would enter the tree, breaking the
    pure-Rust + rustls posture; `reopenconnect` — no license, no repository (2021), unusable.
  - GitHub: only `ctaggart/openconnect-rust` (1 star, a c2rust experiment, not a maintained binding). **No pure-Rust
    OpenConnect implementation exists.**
- Wire shape (the OpenConnect source is the implementation ground truth, read from gitlab.com/openconnect/openconnect
  `cstp.c` / `auth.c` / `openconnect-internal.h`):
  - **Control channel**: HTTPS POST to `/+webvpn+/index.html` (form auth: username/password/group) → XML response
    carrying the session token + `webvpn` cookie; the tunnel reuses that cookie.
  - **Tunnel establishment**: HTTP CONNECT `/CSCOSSLC/tunnel HTTP/1.1` with the `webvpn` Cookie plus `X-CSTP-Version:
    1`, `X-CSTP-Hostname`, `X-CSTP-Protocol: Copyright (c) <year> <user>`, `X-CSTP-Base-MTU`, `X-CSTP-MTU` (optional),
    `X-CSTP-Address-Type: IPv4|IPv6`, `X-CSTP-Address` (optional), `X-CSTP-Full-IPv6-Capability: true` (optional). 2xx
    → the connection becomes the CSTP tunnel.
  - **CSTP framing**: 8-byte header `S T F 0x01` + `payload_len` (big-endian u16) + `packet_type` (u8) + `0x00`; the
    receive side rejects any header not matching the magic/version and any nonzero byte 7. Packet types
    (`openconnect-internal.h`): `AC_PKT_DATA=0` (uncompressed IP packet), `AC_PKT_DPD_OUT=3`, `AC_PKT_DPD_RESP=4`,
    `AC_PKT_DISCONN=5`, `AC_PKT_KEEPALIVE=7`, `AC_PKT_COMPRESSED=8`, `AC_PKT_TERM_SERVER=9`.
  - **Data payload = a raw IP packet** (layer-3 — the CSTP tunnel is an IP tunnel, not a byte stream). This is the key
    architectural fact: OpenConnect is a **layer-3 VPN client** (WireGuard class), not an address-oriented proxy.
  - **DTLS data channel is optional** (`www/anyconnect.xml`: "DTLS is optional and not required for basic connectivity";
    the client attempts UDP datagrams but "will only actually pass traffic over the HTTPS connection if that fails") —
    the baseline tunnel rides the HTTPS CONNECT connection, so the baseline needs no DTLS (the DTLS face is a named
    enhancement, not the baseline).
- Architecture in rillane (layer-3 → TCP bridge, in-tree precedent):
  - The WireGuard egress (`crates/rillane-protocols/src/outbound/wireguard.rs`) is the layer-3 VPN precedent:
    system-level (creates a TUN interface, injects wg-quick-style routes + DNS) and dials through
    `net_mark::connect_tcp` so the kernel TCP stack routes into the interface; Windows is a refusal stub.
  - The TUN ingress (`crates/rillane-runtime/src/tun_tcp.rs`) is the userspace smoltcp precedent: a single smoltcp 0.14
    `Interface` (in-tree dependency) over a `TunPhy` (packet-queue adapter) with per-flow socket handles and wakers.
  - For an OpenConnect egress the portable choice is the **userspace smoltcp dialer** over the CSTP IP tunnel (no root,
    cross-platform, no system-interface takeover); the system-TUN route (WireGuard-style) is the unix/root alternative.
    The cstp frame codec sits at the tunnel boundary; DTLS is a named future face.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse**: delivered — **Version** = no library
  selected (self-written on the in-tree rustls + smoltcp 0.14; the only dependency change is enabling
  `socket-udp`/`socket-dns` on the already-present smoltcp workspace dep — no new crate); **License** = self-written,
  repository license; **Platforms** = the userspace smoltcp path is cross-platform (the system-TUN path is unix-only);
  **Public API** = `OpenConnectConnector` (in tree, `crates/rillane-protocols/src/outbound/openconnect.rs`) with
  `EgressConfig::OpenConnect` in the config IR; **Bypass** = layer-3 — the target IP is routed through the VPN tunnel
  (the smoltcp stack's default route via the ocserv gateway) and DNS resolved by the tunnel's X-CSTP-DNS servers;
  **Cancel** = open-phase (TLS handshake / webvpn POST / CONNECT) timeouts + flow-drop socket teardown; **Stats** =
  per-flow `FlowReport { upstream, downstream }` via the unified EgressConnector face; **Reuse** = one tunnel per node
  (CSTP is a single tunnel stream; no multiplex) with lazy re-establishment after a broken tunnel.
- Acceptance peer: **`ocserv`** (C; authoritative at gitlab.com/openconnect/ocserv — the GitHub mirror is archived 2021;
  latest release 1.6.0). Ubuntu 25.10 ships `ocserv 1.3.0` via `apt` — **this seat has the peer installed and running**
  (`/home/cui/ocpeer`, `sudo ocserv -c /home/cui/ocpeer/ocserv.conf -f`, listening `127.0.0.1:4433`; config:
  `listen-host = 127.0.0.1`, `tcp-port = 4433`, `auth = "plain[/home/cui/ocpeer/passwd]"`, `device = ocpeer0`,
  `ipv4-network = 10.200.0.0/24`, `dns = 8.8.8.8`, `mtu = 1400`). The wire format was confirmed empirically (auth
  POSTs, `Set-Cookie: webvpncontext`/`webvpn`, `CONNECT /CSCOSSLC/tunnel` → `200 CONNECTED` with `X-CSTP-Address:
  10.200.0.x` / `X-CSTP-MTU`, and CSTP frames `STF\x01`+be16 len+type+0x00). **Real-peer interop gate**:
  `real_peer_openconnect_reaches_tunnel` (`#[ignore]`, local — CI 不跑) authenticates `demo/demo`, establishes the
  CONNECT tunnel and routes the first TCP SYN into it (the failure point is the unreachable in-tunnel target
  `10.200.0.99:9` → 「目标连接建立失败」, never an auth error) — genuine-ocserv interop verified. **Full contract** (success
  roundtrip + per-flow `FlowReport` stats + session reuse across two flows on one tunnel + wrong-password named failure
  + UDP-flow named refusal + mid-flow cancel teardown observable on the peer) is verified against the in-tree **CSTP
  mirror peer** in `crates/rillane-protocols/tests/openconnect_contract.rs` (rustls self-signed TLS + webvpn two-step
  auth + `CONNECT` + CSTP frames over a userspace smoltcp echo stack) — CI-runnable, no sudo.
- Delivery boundaries (recorded, not re-litigated): **TCP application face only** — UDP/QUIC application flows are
  refused by name (the layer-3 stack carries them in principle, but the UDP application face is not delivered; catalog
  `udp=false`); **no DTLS** (the baseline rides the HTTPS CONNECT connection; DTLS is an enhancement); **no system TUN
  route** (the userspace smoltcp path is chosen; the system-TUN/root path is the unix alternative, not delivered).
  Subscription boundary: mihomo/Clash has no `openconnect` outbound type — import reports it via the existing
  type-unsupported loss channel (no same-named type to refuse), export skips it by name.
- Reopening conditions: delivered (RIL-121); the named boundaries above are enhancements, not baseline requirements.

## openvpn

- **Conclusion**: **library-backed — carrier pinned to `corevpn-protocol` 0.6.0**, delivered as `OpenVpnConnector`
  (RIL-122, 2026-11-22; catalog entry, IR variant, connector face, runtime wiring and clash import/export all in
  place). Self-writing is **not triggered** (a usable pure-Rust backend exists). Survey evidence (crates.io 2026-11-22
  + the carrier repo's source read):
  - OpenVPN 3 Core bindings rejected — same family as the OpenConnect C-binding survey: `openvpn-connect` /
    `openvpn-connect-sys` 0.1.2 ("Safe/Raw Rust bindings to the OpenVPN 3 Core client API") and `openvpn-rust-bindings`
    0.1.0 — all C bindings over the OpenVPN 3 Core native library (gnutls/openltp), which breaks the workspace's
    pure-Rust + rustls posture.
  - `openvpn-parser` 0.6.0 (rusticata, MIT/Apache-2.0, ~48K downloads) is a **config parser only** (last updated
    2021-09, ~5 years stale) — no session/protocol/channel face.
  - The remaining hits are not embeddable clients: `nm-openvpn-sso` (NetworkManager plugin), `openvpn-manager` /
    `openvpn-mgmt-codec` / `openvpn-mgmt-frame` (management-interface tooling), `vortix` / `vopono` / `tunsmith` /
    `product-os-vpn` / `vpn-shroud` / `openvpn3-indicator-rs` (all drive the **system `openvpn` binary**),
    `openaws-vpn-client` 0.1.8 / `fvpnc` 0.1.3 (CLI clients for specific commercial providers).
  - **Carrier = `corevpn-protocol` 0.6.0** (pegasusheavy/corevpn; **MIT OR Apache-2.0**; updated 2026-03-05; deps
    `rustls 0.23` + `tokio-rustls 0.26` + `tokio` + `bytes` + `socket2` + the sibling `corevpn-core`/`corevpn-crypto` —
    a workspace-compatible TLS/toolchain posture, no C, no non-standard license). A full Rust OpenVPN implementation
    with **both roles**: session face `ProtocolSession::{new_client, new_server, create_hard_reset_client,
    create_hard_reset_response, create_control_packets, create_control_packet, create_ack_packet,
    install_keys(is_server), encrypt_data, get_retransmits, should_send_ack, next_timeout, is_established, rotate_key,
    set_tls_auth, set_cipher_suite}`; TLS face `TlsHandler` / `TlsClientHandler` + `create_client_config` /
    `create_server_config` + `load_certs_from_pem` / `load_key_from_pem`; channel modules `control` (`ControlPacket` /
    `ControlMessage` / **`KeyMethodV2`** / `PushReply` / `PushRoute` / `Topology`), `data` (`DataChannel` /
    `DataPacket`), `reliable` (`ReliableTransport` / `ReliableConfig` / `TlsRecordReassembler`), `opcode` / `packet`.
  - Exercised by **`corevpn-cli` 0.6.0** — a real VPN **client** binary: a **stock `.ovpn` parser** (`remote` /
    `protocol` / `cipher` / `data_ciphers` (NCP) / `auth` / `verb` / CA + client cert + key PEM / `tls-auth` key +
    `key-direction` / `remote-cert-tls` / `dev tun|tap`) and a documented flow "including tls-auth, TLS 1.3,
    KeyMethodV2 exchange, and TUN forwarding" that emits the stock control message `V4,dev-type tun,link-mtu
    1560,tun-mtu 1500,proto UDPv4,cipher {},auth [null-digest],keysize 256,key-method 2,tls-client` and then awaits the
    server's KeyMethodV2 + **PUSH_REPLY** (routes / DNS). `corevpn-server` states "Standard OpenVPN certificate
    authentication works out of the box".
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face**: delivered
  (RIL-122) — **Version** = carrier pin `corevpn-protocol` 0.6.0 (+ siblings `corevpn-core`/`corevpn-crypto`,
  workspace-pinned alongside the rustls patch); **License** = carrier **MIT OR Apache-2.0**; **Platforms** = the
  userspace smoltcp path is cross-platform (no root, no TUN); **Public API** = `OpenVpnConnector` (in tree,
  `crates/rillane-protocols/src/outbound/openvpn.rs`) with `EgressConfig::OpenVpn` in the config IR (fields: `server` /
  `port` / `ca_pem` (required non-empty — the carrier's root store must be non-empty) / `cert_pem` / `key_pem` /
  `cipher` (whitelist `AES-256-GCM` | `CHACHA20-POLY1305`, others refused by name) / `tls_auth_key` + `key_direction`
  (optional tls-auth) / `sni`); **Bypass** = layer-3 — the target IP is routed through the tunnel (the smoltcp stack's
  default route via the pushed `route-gateway`, DNS by the pushed `dns` servers), `tun-mtu` taken from the server's
  KeyMethodV2 options; **Cancel** = handshake / KeyMethodV2 / PUSH_REPLY timeouts + flow-drop socket teardown;
  **Stats** = per-flow `FlowReport { upstream, downstream }` via the unified EgressConnector face; **Reuse** = one
  tunnel per node (one OpenVPN session; no multiplex) with lazy re-establishment after a broken tunnel; **UDP** = not
  delivered (catalog `udp=false`, UDP/QUIC application flows refused by name); **Server face** = not delivered (client
  role only).
- **Real-peer acceptance — VERIFIED 2026-11-22** (stock-peer interop, this seat): peer = stock **`openvpn` 2.7.0** (apt)
  server @ 127.0.0.1:21194/udp with **`disable-dco`** (see the carrier boundaries below); client = rillane
  `OpenVpnConnector`. Result: the full control plane (TLS 1.3 + KeyMethodV2 + **PUSH_REPLY** with
  `ifconfig`/`route-gateway`/`dns`/`ping`, then PRF data-channel keys installed on both sides), then a **complete
  data-plane roundtrip** — a TCP flow from the client stack (10.8.0.2/24) through the tunnel to a local echo listener
  on the server's tun0 (10.8.0.1), echo verified byte-for-byte with `FlowReport` accounting. Driven by
  `real_peer_openvpn_2_7_roundtrip` (`#[ignore]`, local manual acceptance — CI 不跑; needs the sudo server + PKI at
  `/home/cui/ovpnsrv`).
- **Full contract** (success roundtrip + per-flow `FlowReport` stats + session reuse across two flows on one tunnel +
  CA-missing named failure + UDP-flow named refusal + mid-flow cancel teardown observable on the peer) is verified
  against the in-tree **corevpn server-role mirror** (carrier `ProtocolSession::new_server` + TLS 1.3 server +
  KeyMethodV2 server-format + PUSH_REPLY + PRF `install_keys(true)`, riding a userspace smoltcp echo stack) in
  `crates/rillane-protocols/tests/openvpn_contract.rs` — CI-runnable, no sudo.
- Delivery boundaries (recorded, not re-litigated): **TCP application face only** (UDP/QUIC application flows refused by
  name, catalog `udp=false`); **no server role** (client only); **no system TUN route** (the userspace smoltcp path is
  chosen; the system-TUN/root path is the unix alternative, not delivered). **Carrier boundaries**: the carrier derives
  data-channel keys **only via the classic OpenVPN PRF** (`export_keying_material` exists in its TLS face but is never
  wired into key derivation) and its client sends **P_DATA_V1** — the connector therefore advertises `IV_PROTO=20`
  (dropping the `data-v2` 0x02 and `tls-ekm` 0x08 bits it does not implement) so a stock server negotiates
  `key-derivation prf` + no `peer-id`; a stock server's **DCO** (kernel data-channel offload, on by default in 2.7)
  requires P_DATA_V2 and drops the client otherwise — the acceptance server runs `disable-dco` and the userspace data
  channel then accepts P_DATA_V1 + PRF. No `skip_cert_verify` field: the carrier's verifier checks nothing beyond a
  non-empty root store, so `ca_pem` is required non-empty and the certificate chain is validated by rustls against it.
  Subscription boundary: mihomo/Clash has no `openvpn` outbound type — import reports it via the existing
  type-unsupported loss channel (no same-named type to refuse), export skips it by name.
- Reopening conditions: delivered (RIL-122); the named boundaries above are enhancements, not baseline requirements
  (re-open the data plane if `tls-ekm`/P_DATA_V2 support is needed against a DCO-enabled stock server).
- **Acceptance peer**: **`openvpn` 2.7.0** — apt-installed on this seat and used as the real peer for the decisive check
  above (`openvpn: 2.7.0-1ubuntu1.4`).
- **Decisive point — VERIFIED 2026-11-22** (stock-peer interop, this seat): peer = stock **`openvpn` 2.7.0** (apt)
  server @ 127.0.0.1:21194/udp (openssl CA+server+client certs, `data-ciphers AES-256-GCM`, `auth SHA256`, `topology
  subnet`, `server 10.8.0.0/24`); client = `corevpn-cli` 0.6.0 built from the carrier repo, driven with a **stock**
  `client.ovpn` (inline CA/cert/key, `remote-cert-tls server`, `cipher AES-256-GCM`, `auth SHA256`). Result: TLS 1.3
  handshake complete (`TLS13_AES_256_GCM_SHA384`); server KeyMethodV2 parsed (`V4,dev-type tun,link-mtu 1553,tun-mtu
  1500,proto UDPv4,auth SHA256,keysize 128,key-method 2,tls-server`); **PUSH_REPLY received and parsed**
  (`route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 120,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher
  AES-256-GCM,key-derivation tls-ekm`); data-channel keys derived and installed; "VPN session established!". The only
  failure is TUN device creation (EPERM as non-root) — an OS boundary, not a protocol failure (rillane is a userspace
  L3 connector and never creates a TUN). The carrier is therefore **confirmed**; the demotion clause is closed.
## tailscale

- **Conclusion**: **library-backed — carrier pinned to `tailscale` 0.7.1**, delivered as `TailscaleConnector` (RIL-123,
  2026-11-22; catalog entry, IR variant, connector face, runtime wiring and clash import/export all in place).
  Self-writing is **not triggered** (a maintained pure-Rust implementation exists). Survey evidence (crates.io
  2026-11-22 + the carrier repo's README/source read):
  - **`libtailscale` / `libtailscale-sys` 0.2.2** (dl 12.6K/12.9K, 2026-02) and its mirrors `esper-libtailscale(-sys)`
    0.2.3, plus `rsnet` 0.2.0 — all **FFI to Tailscale's `libtailscale` C library** (the Go control plane + netstack
    linked natively). Same family as the OpenVPN 3 Core / OpenConnect C-binding rejections: breaks the workspace's
    pure-Rust + rustls posture.
  - **`tsnet` 0.1.0** (dl 2.3K, **2023-03-12** — 3.5 years stale, no releases since) — the "compile Tailscale into your
    program" crate; unmaintained.
  - **`tailscale-client` 0.1.5** (dl 4.8K, 2025-03, no repository/homepage) — a **control-plane management API client**
    (auth keys / tailnet admin), not a data-plane tunnel.
  - **`rscale` 0.1.0** (dl 31, 2026-04-16) — a **self-hosted control plane server** ("operating a single tailnet"), i.e.
    the coordination-server side, not a client.
  - **`geiserx_tailscale` 0.58.9** (dl 4.9K, 2026-11-19) — a fork of the upstream repo whose own README carries a
    standing `CAUTION`: "This software is unstable and insecure... **do not** build production software using these
    libraries or rely on it for data privacy until I've had a chance to batten down some hatches and complete a
    third-party audit." Rejected on that wording; the upstream crate is the carrier.
  - **`ts_derp` 0.7.1** (dl 319K) — not a client but the carrier's DERP module; recorded because the data plane can fall
    back onto it.
  - **Carrier = `tailscale` 0.7.1** (tailscale/tailscale-rs; **BSD-3-Clause**; published 2026-11-06, recent_dl 12K; deps
    `ts_control`/`ts_keys`/`ts_netstack_smoltcp`/`ts_runtime` 0.7.1 + `tokio` + `rand 0.10` + `serde`/`serde_json` +
    `thiserror 2` + `tracing` + `url` — **pure Rust, no C**; optional `axum`/`ratatui`/`russh` features behind the
    tailnet-SSH face we do not enable). "A work-in-progress Tailscale library written in Rust", with C/Elixir/Python
    bindings shipped as **separate** crates (`ts_ffi` etc.) so the core crate stays pure Rust.
  - Implemented (self-declared, README *Status*): **create TCP and UDP sockets on the tailnet**; **communicate with
    peers via public DERP relays**; **communicate with peers via direct connections in many cases**; **communicate with
    the Tailscale Go client, `tsnet`, and `libtailscale`**; Rust API. Coming soon: DNS forwarding, peer lookups by
    hostname, port mapping. Unsupported: exit nodes (either role), MagicDNS, private DERP, subnet routers, taildrop,
    serve/funnel/SSH, node sharing, app capabilities, automatic key rotation; platforms
    AIX/Android/BSD/iOS/Plan9/QNAP/Synology.
  - TLS posture is workspace-compatible: the carrier's `ts_tls_util` rides **`tokio-rustls 0.26`** (→ rustls 0.23 — the
    same pair this workspace pins; `ts_http_util`/`ts_transport` sit under it) plus `webpki-roots` for the coordination
    server's chain, and the userspace data path is `ts_netstack_smoltcp` — an **"opinionated wrapper around smoltcp"**,
    i.e. the same userspace L3 bridge pattern as the in-tree OpenConnect/OpenVPN backends.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face**: delivered
  (RIL-123) — **Version** = carrier pin `tailscale` 0.7.1 (workspace `tailscale = "0.7"`, lock-resolved 0.7.1; siblings
  `ts_control`/`ts_keys`/`ts_netstack_smoltcp`/`ts_runtime` 0.7.1); **License** = carrier **BSD-3-Clause**;
  **Platforms** = the userspace smoltcp path is cross-platform (no root, no TUN); **Public API** = `TailscaleConnector`
  (in tree, `crates/rillane-protocols/src/outbound/tailscale.rs`) with `EgressConfig::Tailscale` in the config IR
  (fields: `control_url` (required non-empty — never silently the official coordination endpoint) / `auth_key`
  (required, preauth key) / `hostname` (optional) / `ephemeral` / `key_file` (node-identity persistence; the carrier
  `load_or_init` creates a fresh identity when absent)); **Bypass** = layer-3 — the target is resolved to a tailnet
  address (literal IP or peer hostname via `peer_by_name` → `tailnet_address.ipv4`) and the carrier's userspace
  WireGuard data plane (direct or DERP-relayed) delivers it; **Cancel** = connect deadline + auth timeout + flow-drop
  socket teardown + `Device::shutdown`; **Stats** = per-flow `FlowReport { upstream, downstream }` via the unified
  EgressConnector face; **Reuse** = one `Device` (one tailnet identity) per node, multiplexing all flows on the single
  control + data channel; **UDP** = not delivered (catalog `udp=false`, UDP/QUIC application flows refused by name);
  **Server face** = not delivered (client role only).
- **Full contract** (construction named refusals — empty control_url / invalid control URL / empty auth_key / empty
  key_file — plus UDP-flow named refusal) is verified in `crates/rillane-protocols/tests/tailscale_contract.rs`
  (CI-runnable, no tailnet) with the in-tree module unit tests.
- **Control-plane key fetch**: the carrier's `ts_control::fetch_control_key` rewrites the key URL to **https** unless
  the `ts_control` `insecure-keyfetch` feature is enabled. This workspace enables it (workspace `ts_control = { version
  = "0.7", features = ["insecure-keyfetch"] }`, feature-unified onto `rillane-protocols` — no direct call), so the key
  URL honours the user-supplied `control_url` scheme: a **https** official control plane still validates the
  certificate chain, while a **plain-http** self-hosted `headscale` control plane is usable. This is the documented
  integration-testing flag and is gated behind an explicit, named `control_url` choice in the IR (never silent).
- **Acceptance peer**: **self-hosted `headscale` + the stock Go `tailscaled`** — the decisive gate is a real tailnet
  (the carrier's README claims interop with the Go client / `tsnet` / `libtailscale`). Pinned on this seat:
  **`headscale` v0.29.7** (2026-10-30, commit c9cf210b8) + **`tailscaled` 1.104.4** (commit 938213198), static binaries
  under `/home/cui/tsrs_acceptance/bin` (no apt candidate for either; the peer infra lives under `/home/cui`, not
  `/tmp`). Driven by `real_peer_tailnet_roundtrip` (`#[ignore]`, local manual acceptance — CI 不跑). **Real-peer interop
  verified** (2026-11-22): the test passed on the live seat — the connector registered with the self-hosted `headscale`
  via a preauth key, resolved the peer (literal `100.64.0.1`), and completed a **byte-exact TCP echo roundtrip** to
  `tailscaled-peer` (the stock Go client's tailnet address) in ~5 s over the **plain-HTTP** control plane
  (`http://127.0.0.1:9880`).
- **Named risk** (recorded, not re-litigated): the carrier is pre-1.0 and states "There are no compatibility guarantees
  at the moment"; its NAT traversal is a work in progress, so the data plane **may fall back to DERP relaying** with a
  corresponding latency/throughput hit — an acceptance that passes over DERP is still a genuine roundtrip, but must be
  labelled as such.
- Re-open condition: a maintained pure-Rust Tailscale client with a stock-tailnet acceptance record superseding this
  one.

## zerotier

ZeroTier — layer-2 overlay mesh network (the item is a 组网 endpoint: authorization, virtual networks and exit/recovery).

- **Conclusion**: **no usable library backend (data plane)** — the only pure-Rust ZeroTier crates on crates.io are
  crypto/protocol *primitives*, not mesh nodes; the only real data-plane carrier is the official **C++** `libzt` (a
  C/C++ binding that breaks the pure-Rust + rustls posture, upstream **BSL 1.1**, and **no license declared** on
  crates.io — rejected on all three counts). Self-writing is **not proportionate**: a working node is a complete L2
  overlay protocol stack (VL1 identity / encrypted channel / peer discovery / NAT traversal / root-server relay + VL2
  Ethernet framing / network config + controller interaction), an order of magnitude beyond the in-tree self-written
  precedents (point-to-point tunnel / proxy protocols: OpenConnect CSTP, MASQUE, XHTTP). **Not delivered** — evaluation
  recorded below; reopening conditions at the end.
- Backend survey (2026-11-22, seat evidence):
  - crates.io `zerotier` 0.1.0 (2020-04-22, transumption/zerotier-rust; 1749 dl, 4 recent) — **6 years stale**,
    pure-Rust crypto/protocol primitives (ed25519-dalek / salsa20 / x25519-dalek dep family, no network stack, no async
    runtime).
  - crates.io `zerotier-api` 0.2.0 (2024-07-30, zo-el/zerotier-rs; 4008 dl, 21 recent) — a fork of
    `lukateras/rust-zerotier-crypto`; **crypto primitives only** (1 star, 0 forks, 19 commits, no releases); not a mesh
    node.
  - crates.io `libzt` 0.1.2 (2021-05-31, zerotier/libzt; 5372 dl) — **C/C++ core** (build deps `bindgen` + `cmake` +
    `libc`; a C toolchain and CMake are required to build); upstream license **BSL 1.1** (commercial use restricted);
    **license field `None` on crates.io** — rejected on all three counts (a C binding, a restricted upstream license,
    and an undeclared license).
  - crates.io `zerotier-client` 1.0.1 / `zerotier-central-api` 1.2.1 / `zerotier-one-api` 1.2.1 / `ikit-net` 0.1.1 —
    **control-plane management API clients** (ZeroTier Central / ZeroTierOne JSON API), not data-plane tunnels.
  - crates.io `zeronsd` 0.5.0 (official) — a DNS resolver utility, not a node; `zt` 0.1.1 — namespace placeholder;
    `ztui` / `ztui-core` / `ztnet` / `ztcli` — CLI / UI wrappers over `zerotier-cli` / the Central API.
  - GitHub (official `zerotier` org, 50 repos, both pages): the **entire Rust rewrite family is archived** — `zssp`
    (ZeroTier Secure Sessions Protocol, archived **2024-10-04**, MPL-2.0, a **Noise XK session-protocol primitive** —
    NIST/FIPS crypto + Kyber1024 PQ, payload-agnostic, self-described as "has not yet completed peer review or code
    audit"), plus `crypto-glue`, `identity`, `common-utils`, `udwee`, `sequential-exchange`, `nat-emulation` — all
    archived. The active Rust repos are only `zerotier-rust-api` (Central + ZeroTierOne API client) and `zeronsd`
    (DNS). The **data-plane node is C++ only**: `ZeroTierOne` (the core, **MPL-2.0**) and `libzt` (embedded).
- **Controller (the acceptance blocker)**: joining a ZeroTier network requires a **controller** to authorize the member
  and distribute network config. There is **no open-source controller** — ZeroTierOne's controller lives in the
  `nonfree/` portion of the repository (source-available, non-free license; the README's "Network Controller" link
  points at `nonfree/controller/README.md`), and the public zerotier.com controller is a proprietary hosted service.
  The community answer to "self-host the ZeroTier control plane" is a **substitute protocol** (Tailscale/headscale,
  NetBird, EasyTier, Netmaker, n2n), not a ZeroTier controller. Contrast RIL-123: Tailscale ships the open-source
  `headscale`, which is exactly what made the self-hosted tailnet acceptance possible.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse**: not applicable — no delivery (no
  catalog entry, no IR variant, no connector face). The only data-plane option (`libzt`) is C++ / BSL-1.1 /
  no-license-declared; the pure-Rust crates expose no node or data-plane API at all.
- Re-opening conditions: a **maintained pure-Rust ZeroTier node** appears (the official Rust rewrite revived, a
  community implementation, or `zssp` matured and extended into a full node) **and** a free/open self-hosted controller
  exists for the acceptance peer. Until both hold, delivery is blocked by no-carrier + no-peer-infra — the "自己对自己"
  family, which this repo refuses (no real peer means no acceptance evidence, per the standing rule; the same family
  that blocked MASQUE pre-peer and OpenConnect pre-ocserv).

## easytier

EasyTier — layer-3 overlay mesh VPN (the item is a 组网 endpoint: node lifecycle and route ownership).

- **Conclusion**: **carrier candidate exists but is not embeddable as a stream-face backend** — `easytier` is a
  pure-Rust, TLS-compatible, decentralized mesh VPN, but it is **LGPL-3.0 (only)**, its public API is a **node daemon +
  TUN** (no embedded `tcp_connect`-style stream primitive), and its only practical integration is **driving the
  `easytier-core` CLI binary** (system TUN + route injection) — the family this repo already rejected for OpenVPN.
  **Not delivered** — evaluation recorded; reopening conditions at the end.
- Carrier survey (2026-11-22, seat evidence):
  - **Carrier candidate = `easytier`** (EasyTier/EasyTier, GitHub, **14.9k stars**, active — commits 2026-11-20, PR
    #2859; latest stable **v2.6.4 (2026-05-12)**, newest **v2.7.1 pre-release (2026-11-16)**). Pure Rust + Tokio;
    **decentralized** (no controller — peers discover each other and the mesh carries traffic directly; contrast
    ZeroTier's controller requirement). Data plane = **`boringtun-easytier` 0.6.1** (pure-Rust WireGuard) +
    **`tun-easytier`** (TUN) + **`smoltcp 0.11`** (userspace stack); peer links over `quinn 0.11` / `tokio-websockets`;
    NAT traversal via `stun_codec`. **TLS posture workspace-compatible**: `rustls ^0.23` + `tokio-rustls ^0.26` (the
    exact pair this workspace pins) + `rcgen` (self-signed mesh certs) + `ring ^0.17` — no C, no C toolchain.
  - **License = LGPL-3.0 (only)** — confirmed by the GitHub license indicator, the README ("EasyTier is released under
    the LGPL-3.0"), and the LICENSE file (standard LGPL-3.0 text, v3 29 June 2007); **no dual license, no commercial
    option**. crates.io labels it `non-standard`.
  - **API shape**: the crate's public face (docs.rs last successful build 1.2.3) is `launcher::{EasyTierLauncher,
    MyNodeInfo, NetworkInstance, NetworkInstanceRunningInfo}` + `rpc` (management gRPC via `tonic`/`tarpc`) +
    `common`/`tunnel`/`utils` — a **node daemon launcher**, not a per-flow connector. **No `tcp_connect(peer) ->
    stream` primitive** (contrast `tailscale` 0.7.1's `Device::tcp_connect -> netstack::TcpStream`): the data plane
    egresses via the mesh **TUN virtual IP**, not through borrowable socket streams. Documentation coverage **11.81%**;
    **docs.rs failed to build `easytier` 2.0.3** (last successful build 1.2.3); versions 0.1.0–1.0.0 were labeled "is
    not a library".
  - **Version lag**: the crates.io crate stops at **2.0.3 (2024-10-13)** while the GitHub project is at **2.6.4 / 2.7.1
    (2025–2026)** — the project releases on GitHub, not crates.io.
  - Related crates (all EasyTier's, LGPL-3.0): `easytier-rpc-build` 0.1.0 (protobuf RPC generator), `boringtun-easytier`
    0.6.1 (pure-Rust WireGuard), `tun-easytier` 1.1.1 (TUN device). No permissive fork exists.
- **Why not delivered**:
  - **License**: an LGPL-3.0 carrier into an **Apache-2.0** host (this workspace's license) with **binary distribution**
    (nightly builds) triggers LGPL §4's static-link obligation — the Combined Work must convey the Minimal
    Corresponding Source so a user can modify the library and relink. Rust statically links; there is no shared-library
    mechanism. Every carrier selected in this repo so far is permissive (MIT / Apache-2.0 / BSD): rustls, tokio-rustls,
    h2, quinn, smoltcp, corevpn (MIT/Apache-2.0), tailscale (BSD-3-Clause), boringtun, defguard_wireguard_rs. The one
    prior non-permissive carrier considered (`libzt`, BSL 1.1) was rejected — the "restricted-license carrier" family.
  - **API shape**: no embedded stream primitive; the only data-plane exit is the mesh TUN. A rillane connector would
    have to own the TUN + routes (the RIL-104 WireGuard system-TUN path, root/unix) or run `easytier-core` as a sidecar
    and inject routes.
  - **Integration family**: driving the `easytier-core` CLI binary is the repo's **rejected family** — RIL-122 rejected
    `openvpn-manager`/`vortix`/`vopono`/`tunsmith`/`vpn-shroud`/`openvpn3-indicator-rs` precisely because they "drive
    the system `openvpn` binary".
  - **API maturity**: 11.81% documented, docs.rs build failure for the pinned crates.io version.
- **Acceptance peer**: **decentralized — a peer node on this seat** (run `easytier-core` with a shared network key; no
  controller, no external account) — the easiest real peer among the mesh backends. It is not the blocker; the carrier
  license/API is.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse**: not applicable — no delivery (no
  catalog entry, no IR variant, no connector face).
- Re-opening conditions: (1) a **permissive-licensed, embeddable stream-face** EasyTier library API appears (the lib
  re-licensed or a compatible fork), or (2) the project re-licenses to MIT/Apache/BSD, or (3) this repo formally
  accepts **sidecar / binary-driving** integration (the LGPL obligation is avoided by running `easytier-core` as a
  separate process; note RIL-126 Gost's evaluation did **not** set that precedent — it concluded 不交付).

## gost-relay

Gost Relay — go-gost's own relay/chaining protocol (the item is an outbound transport: gost-specific relaying, distinct
from the policy-group relay).

- **Conclusion**: **no usable backend — evaluation recorded; not delivered**. The relay protocol is **GOST-specific and
  proprietary** (parsed only by go-gost, implementation-defined in Go, no RFC/spec), and this repo is Rust. There is
  **no Rust carrier** (no go-gost crate; every `gost*` crate on crates.io is the unrelated Russian GOST crypto
  standard), the Go library is **not embeddable via FFI** without disproportionate cgo/Go-runtime work, and the only
  practical integration is **driving the `gost` CLI binary** — the family this repo already rejected for OpenVPN.
  Self-write (porting gost's relay protocol to Rust) is permitted only after this "no usable backend" record, and is a
  future effort, not delivered. Re-opening conditions at the end.
- Carrier survey (2026-11-22, seat evidence):
  - **No Rust carrier.** crates.io has **zero** go-gost crates: `gost-rs` / `go-gost` / `gostx` / `gost-relay` all
    return 0 results; the 103 `gost*` hits are the **Russian GOST crypto standard** (`gost-crypto`, `gost94`,
    `gost-modes`, `gost-56042`, …) — unrelated. No crate implements the gost relay wire protocol (`gost-relay-protocol`
    = 0; the generic `relay-protocol` hits are other domains — manabrew / hns-dns / iridium / ap-relay / mpc / dig —
    not gost). Standard SOCKS5 crates (`socks5`, `socks5-impl`, `resocks5-net`, …) speak RFC 1928, **not** gost relay.
  - **Upstream = go-gost/gost** (GitHub, **MIT**, **7.9k stars**, 858 forks, active: latest stable **v3.3.3
    (2026-11-02)**, newest **v3.3.4-nightly.20261111 (2026-11-11)**; v3.3.3 carries an MPTCP-default-off fix for
    CVE-2026-98432 and bumps `go-gost/x` to **v0.28.1**). It is a **Go CLI/service binary**: `go build cmd/gost` →
    standalone executable; ships as DEB/RPM, an install script, and a Docker image (`gogost/gost`); the library face is
    the Go service framework (`go-gost/core` + `go-gost/x`), **not** a C-ABI library.
  - **Protocol nature**: the doc states "The Relay protocol is a GOST-specific protocol that has both proxy and
    forwarding functions" — **proprietary, not SOCKS5/HTTP; no RFC or external spec**; the wire format lives in the Go
    source only. Handles TCP+UDP, username/password, wrap-around transports (`relay+tls` / `+ws` / `+wss` / `+kcp`), a
    SOCKS5-style BIND mode (`bind=true`, off by default), and a `nodelay` client option. Version-coupled behavior, no
    stable contract.
  - **Library vs binary**: no documented embedding for foreign (non-Go) hosts; the service framework is designed for
    in-Go embedding. FFI would need a Go `c-shared` build of the whole gost runtime (goroutine scheduler + GC + cgo
    call overhead + panic/exit semantics into a Rust host) — disproportionate and fragile.
- **Why not delivered**:
  - **No Rust carrier**: no crate implements go-gost or its relay protocol; a Rust host cannot link a Go service
    framework.
  - **Protocol is implementation-defined in Go**: no spec/RFC; a Rust self-write means reverse-engineering gost's relay
    framing + handshake + TLS/WS/KCP wrapping + BIND + nodelay semantics, then tracking gost's versioned behavior —
    disproportionate and fragile, and gated behind this very record per the task's acceptance clause ("无可用后端结论留证后才允许自写
    ").
  - **Integration family**: driving the `gost` CLI binary is the repo's **rejected family** — RIL-122 rejected
    `openvpn-manager`/`vortix`/`vopono`/`tunsmith`/`vpn-shroud`/`openvpn3-indicator-rs` precisely because they "drive
    the system `openvpn` binary". gost exposes no embedded stream primitive either.
- **Acceptance peer**: **a gost peer (go-gost v3.3.x) on this seat** — run `gost -L relay://:port` and point a client at
  it. It is available; the blocker is the carrier, not the peer.
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse**: not applicable — no delivery (no
  catalog entry, no IR variant, no connector face).
- Re-opening conditions: (1) a **permissive-licensed Rust crate** implements the gost relay protocol, or go-gost
  publishes a stable protocol spec that can be ported cleanly; or (2) this repo formally accepts **sidecar /
  binary-driving** integration (gost's relay is then driven as a process boundary; gost is MIT, so no license
  obstacle); or (3) the task's self-write gate is exercised as a separate, larger effort against a published spec.

## tailcat

Tailcat — control-plane-free TCP over WireGuard + DERP (the item is a mesh transport: the `tc` compact address is the
endpoint identity).

- **Conclusion**: **library-backed — carrier pinned to `tailcat-client` 0.1.1**, delivered as `TailcatConnector`
  (RIL-127, 2026-11-22; catalog entry, IR variant, connector face, runtime wiring and clash import/export all in
  place). Self-writing is **not triggered** (a maintained pure-Rust client exists). The **egress/client face is
  delivered**; the **ingress/server face is not** (the carrier is client-only, and the dual-face Rust carrier is
  blocked by a dependency conflict — see below). Survey evidence (crates.io 2026-11-22 + the carrier repo's
  README/source read):
  - **Upstream = tailscale/tailcat** (GitHub, **BSD-3-Clause**, **10.1k stars**, Go; open-sourced 2026-08 at
    TailscaleUp, originated 2023-09 as "derpcat"). "A remix of Tailscale open source pieces to act like netcat, but
    over Tailscale's data plane, without Tailscale's control plane." Control-plane-free: the `tc` address (a `tc`
    prefix + base64 CBOR of the server's WireGuard public key, a path-discovery key, an optional PSK, and DERP region
    info) carries all connection metadata out-of-band; a DERP relay bootstraps and a "Meow/Meowed" discovery handshake
    adds the peer to the WireGuard peer list; NAT hole-punching (disco) upgrades to direct UDP when possible, DERP
    remains the fallback. Userspace stack (userspace WireGuard, magicsock, gVisor/Netstack TCP/IP, DERP) — no TUN,
    routes, DNS, root, or Tailscale account. Ships a CLI (`cmd/tailcat`), C bindings (`cmd/libtailcat`), a Swift
    package, and a WASM demo. **No public wire spec** and explicitly "no API or CLI stability promises" — the wire
    format may change.
  - **Carrier = `tailcat-client` 0.1.1** (kosumic/whip — the Whip mobile-SSH app's transport; published **2026-11-01**,
    dl 72; **MIT**; note 0.1.0 was BSD-3-Clause). **Client-only** transport ("no server, CLI, TUN interface, or system
    routing"), built on BoringTun (WireGuard, `default_features=false`) + smoltcp (userspace TCP) + Tokio + a
    DERP/discovery implementation; **no SSH, no React Native, no UniFFI, no Go, no cgo, no C ABI**. Deps are
    **feature-gated** (`transport` default): only `anyhow`/`base64`/`ciborium`/`hex`/`serde` are non-optional; with
    `transport` it pulls `boringtun ^0.7.1`, `smoltcp ^0.14`, `tokio`, `rustls ^0.23`/`tokio-rustls ^0.26`
    (**default_features=false**, resolved through this workspace's `[patch.crates-io]` rustls fork), `x25519-dalek ^2`,
    `crypto_box ^0.9`, `reqwest ^0.12` (rustls), `hmac`/`sha2`/`rand 0.8`, `if-addrs`/`socket2`, `webpki-roots`,
    `zeroize`, `tracing`. API = `Identity::generate` / `from_private_key` / `from_saved_keys` (import errors **never**
    silently generate replacement keys) / `private_key` / `public_key` (`nodekey:` prefix); `Client::connect(address,
    &Identity, ClientOptions)` (parse + expand DERP map + start runtime + **relay-authenticated ping**);
    `Client::dial_tcp(port) -> Stream` (**AsyncRead + AsyncWrite**, bounded duplex, independent FIN in both directions,
    `Drop` cancels); `ping` / `disco_ping` / `status -> RuntimeStatus` / `network_changed` / `close`;
    `ClientCache::connect` (dedupes concurrent connects per identity+server, rejects conflicting active configs);
    `validate_address` (offline CBOR/key/relay validation, address never echoed in errors); `ClientOptions {
    connect_timeout (30s) / dial_timeout (20s) / relay_only / max_streams (32, 1..=256) / derp_map_url /
    allow_insecure_relays (keep false) }`.
  - **Dual-face carrier `tailcat` 0.1.0** (spullara/tailcat-rs; **BSD-3-Clause**, published 2026-09-03, dl 63) — an
    independent Rust port with both `Server`/`Client` faces and an **interoperability test suite vs the official Go
    implementation** (baseline `tailscale/tailcat @ 83921d7`), with `runtime`/`derp` (native DERP v2)/`protocol` (keys,
    compact addresses, meow and disco)/`services` (SSH/SFTP/file)/`webdemo`/`cli` modules; docs coverage **11.8%**;
    early-stage (5 commits, 14 open PRs, "experimental... API, CLI, and wire compatibility may change"). **Rejected as
    carrier here on a dependency conflict**: it requires `russh ^0.63.1` which pins `ssh-key = "=0.7.0-rc.11"`, while
    this workspace deliberately pins `ssh-key = "=0.7.0-rc.12"` for the RIL-113 SSH-2 face (`russh 0.65`; "rc 线漂移，钉死
    rc.12") — the two russh majors each demand their own exact pre-release rc, which Cargo cannot unify, and the rc
    line is not a semver-compatible range. So the **ingress/server face has no integrable Rust carrier** (the only
    dual-face carrier is dependency-blocked; the official Go binary is the binary-driving family this repo rejects for
    OpenVPN).
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face**: delivered
  (RIL-127) — **Version** = carrier pin `tailcat-client` 0.1.1 (workspace `tailcat-client = "0.1"`, lock-resolved
  0.1.1); **License** = carrier **MIT**; **Platforms** = userspace WireGuard + smoltcp path, cross-platform (no root,
  no TUN, no routes); **Public API** = `TailcatConnector` (in tree, `crates/rillane-protocols/src/outbound/tailcat.rs`)
  with `EgressConfig::Tailcat` in the config IR (fields: `server_address` (required non-empty — never silently a
  default DERP/endpoint; build-time offline `validate_address`, error never echoes the address content since it carries
  credentials) / `private_key` (optional; default is a fresh ephemeral identity; an invalid key is a named construction
  refusal — the carrier never silently replaces a key) / `relay_only` (default false) / `derp_map_url` (optional));
  **Bypass** = layer-3 userspace WireGuard data plane (direct UDP after disco, or DERP-relayed) — the `tc` address
  **is** the endpoint identity, the flow target port selects the server's served port, and the flow target host **does
  not participate** in addressing (the carrier has no host-addressing surface; named in the module docs); **Cancel** =
  carrier connect/dial timeouts + stream-drop cancel + `Client::close`; **Stats** = per-flow `FlowReport { upstream,
  downstream }` via the unified EgressConnector face; **Reuse** = one `Client` per server address (lazy `OnceCell`),
  multiplexing flows on the single runtime (carrier `max_streams` 32); **UDP** = not delivered (catalog `udp=false`,
  UDP/QUIC application flows refused by name); **Server face** = not delivered (carrier is client-only; the dual-face
  carrier `tailcat` 0.1.0 is dependency-blocked — see above).
- **Full contract** (construction named refusals — empty `server_address` / invalid `tc` address (offline-validated,
  address content never echoed) / invalid `private_key` / empty and invalid `derp_map_url` — plus UDP-flow named
  refusal) is verified in `crates/rillane-protocols/tests/tailcat_contract.rs` (CI-runnable, no network) with the
  in-tree module unit tests.
- **Acceptance peer**: **the official `tailscale/tailcat` Go server** (BSD-3-Clause; control-plane-free — no account, no
  controller, no config server; `tailcat serve <port>` prints the `tc` address). Driven by
  `real_peer_tailcat_roundtrip` (`#[ignore]`, local manual acceptance — CI 不跑). The peer infra lives under `/home/cui`
  (not `/tmp`); the gate needs the Go binary + a reachable DERP relay (the default DERP map is the upstream project's;
  for an isolated local run use a local `derper` + `RIL_TAILCAT_ADDRESS`/`RIL_TAILCAT_PORT`). **2026-11-22: passed** —
  official Go `tailcat serve 39301` (go1.27.4, built from `tailscale/tailcat @ 7dda987`) selected DERP region 304
  (Tokyo); the connector parsed the current Go address (`tc` + base64url CBOR `{p,i,q}` — the `wire.go` field names
  `p/k/q/i/r/c/m/N/h/t/4/6/s/d/x` match the carrier one-for-one, and default `--hybrid false` omits the `y` field the
  carrier ignores), resolved region 304 from the shared `tailcat.dev` map, registered over the DERP relay, completed
  the WireGuard handshake (PSK from the address's `q` field participates) and dialled the served port — **byte-exact
  echo roundtrip in 8.37s** with the `FlowReport` upstream count asserted.
- **Named risk** (recorded, not re-litigated): the carrier is pre-1.0 and warns "API, CLI, and wire compatibility may
  change" — the workspace pins 0.1.1 so the wire format is frozen per build, but a bump may not interoperate; the
  license changed **BSD-3-Clause → MIT** between 0.1.0 and 0.1.1 (both permissive; a re-license is itself a signal of a
  young project). DERP relaying is the **reachability floor** — direct discovery is attempted first and falls back to
  the relay, so an acceptance that passes over DERP is still a genuine roundtrip but must be labelled as such. The
  client-only carrier means no server face; the `tc` address is a bearer credential (treat it like a secret; the
  connector refuses to echo it).
- Re-open condition: a **permissive Rust carrier with an ingress/server face** that integrates (e.g., the `tailcat`
  0.1.0 `Server` face once the `ssh-key` rc conflict is resolved upstream, or a lean server-side carrier), or this repo
  formally accepts **sidecar / binary-driving** integration for the ingress face (driving the Go `tailcat` binary — it
  is BSD-3-Clause, so no license obstacle).

## cloudflared

Cloudflared — Cloudflare Tunnel client face (WS-over-TLS to a public tunnel hostname carrying raw TCP bytes; the
hostname is the endpoint identity).

- **Conclusion**: **self-written client face in-tree**, delivered as `CloudflaredConnector` (RIL-128, 2026-11-23;
  catalog entry, IR variant, connector face, runtime wiring and clash export all in place). The production carrier is
  **not a dependency** — rillane's role is the client face (WS-over-TLS upgrade to the tunnel's public hostname
  carrying raw TCP bytes, the same semantics as `cloudflared access tcp`: Cloudflare exposes a `tcp://` route as a
  WebSocket connection carrying raw bytes). The reference peer carrier `libcfd` is a **dev-dependency only** (test
  gate; resolver v2 so it does not leak into production builds). Survey evidence (crates.io 2026-11-22 + the carrier
  repo HEAD/source read):
  - **Carrier = `libcfd` 0.2.0** (apersomany/libcfd, GitHub **47 stars**; published **2026-09-23**, dl 2402;
    **Apache-2.0** — a 202-line Apache LICENSE is in-crate; edition 2024). A Cloudflare Tunnel client library: **quick
    tunnels** (`trycloudflare.com`, anonymous) + **named tunnels**; edges over **QUIC** (quinn ^0.11.11, rustls 0.23
    ring) and **HTTP/2**; origin faces TCP/WS/HTTP (`axum-origin` optional, off by default); reconnect/backoff. The
    repo HEAD describes an unpublished **0.3.0** and is restructured to a workspace (`crates/`, `.gitmodules`,
    AGENTS.md, flake.nix, `research/`) — crates.io still publishes 0.2.0. **Companion `libcfd-rpc` 0.2.0** (dl 199):
    its build.rs calls `capnp --version`, and when the compiler is absent it falls back to committed
    `pregenerated/*.rs` ("consumers never need to install capnproto") — **zero install surface**.
  - **Carrier API (0.2.0)**: `EdgeConnector::new(EdgeOptions).run(tunnel, origin, shutdown)`;
    `create_quick_tunnel(&QuickTunnelOptions)` → `QuickTunnel` with `.url()`;
    `Origin::http(O).with_websocket(StreamOrigin<WebSocketResponder>).with_tcp(...)`;
    `respond.upgrade(WebSocketConnection { response, origin: Stream })`; `Stream::from_io` bridges a futures-io stream.
    `pump()` moves raw (frame-terminated) bytes between the origin duplex and the edge stream — **the origin sees
    unmasked payload bytes** (the CF edge terminates WS framing).
- **Version / License / Platforms / Public API / Bypass / Cancel / Stats / Reuse / UDP / Server face**: delivered
  (RIL-128) — **Version** = no production carrier version (in-tree; reference peer carrier pinned `libcfd = "0.2"` as a
  dev-dependency, lock-resolved 0.2.0); **License** = in-tree (no third-party carrier in the build; the dev-dependency
  carrier is **Apache-2.0**); **Platforms** = WS-over-TLS to the CF edge, cross-platform (needs only outbound 443 to
  the edge); **Public API** = `CloudflaredConnector` (in tree, `crates/rillane-protocols/src/outbound/cloudflared.rs`)
  with `EgressConfig::Cloudflared` in the config IR (fields: `hostname` (required, non-empty, bare hostname — no
  scheme, no port; the public tunnel hostname is the endpoint identity) / `path` (optional, defaults to `/`, must start
  with `/`) / `access_client_id` + `access_client_secret` (optional, must be paired — a CF Access service token for a
  named tunnel under Access; a half pair is a named construction refusal, never silently degraded to anonymous));
  **Bypass** = raw TCP bytes carried in WS frames over TLS to the tunnel's public hostname (the CF edge terminates WS
  framing so the origin sees unmasked payload); the hostname is the endpoint identity and the flow target host does not
  participate in addressing (the connector dials the hostname, not the flow target — named in the module docs);
  **Cancel** = 15s dial/upgrade timeouts + WS close half-shutdown propagation; **Stats** = per-flow `FlowReport {
  upstream, downstream }` via the unified EgressConnector face; **Reuse** = one connector per public hostname; per-flow
  independent TLS+WS dial (the CF edge treats each connection independently — no shared tunnel session, unlike
  tailscale's shared Device); **UDP** = not delivered (catalog `udp=false`; UDP/QUIC application flows refused by
  name); **Server face** = not delivered (rillane is a client; the tunnel-client/daemon face — `cloudflared tunnel run`
  — is not built here).
- **DNS resolution is a real failure surface**: the local resolver cannot resolve `*.trycloudflare.com` on the
  acceptance box, so the connector tries the **system resolver first and falls back to Cloudflare DoH** (literal
  `1.1.1.1:443` over TLS, `GET /dns-query?name=<hostname>&type=A`, `Accept: application/dns-json`, parse
  `Answer[].data`, A then AAAA) — the same fallback the reference carrier's `resolve_host` uses. Named in `forward`.
- **Full contract** (construction named refusals — empty hostname / hostname with scheme / hostname with port / path not
  starting with `/` / half CF Access token pair — plus UDP-flow named refusal) is verified in
  `crates/rillane-protocols/tests/cloudflared_contract.rs` (CI-runnable, no network) with the in-tree module unit
  tests.
- **Acceptance peer**: **the real Cloudflare edge** (production) → QUIC/H2 tunnel → tunnel client (the reference carrier
  `libcfd` 0.2.0, quick tunnel self-provisioned — `trycloudflare.com`, anonymous) → local echo bridge. Driven by
  `real_peer_cloudflared_roundtrip` (`#[ignore]`, local manual acceptance — CI 不跑). A named tunnel can be external via
  `RIL_CLOUDFLARED_HOSTNAME` / `RIL_CLOUDFLARED_PATH` / `RIL_CLOUDFLARED_ACCESS_ID` / `RIL_CLOUDFLARED_ACCESS_SECRET`
  (the tunnel client is then run by the operator; libcfd is not part of that gate). **2026-11-23: passed** — quick
  tunnel self-provisioned, byte-exact echo roundtrip in **15.15s** (`FlowReport { upstream: 26, downstream: 26 }`,
  upstream count asserted ≥ msg len).
- **Named risk** (recorded, not re-litigated): the reference carrier is pre-1.0 and its repo HEAD describes an
  unpublished 0.3.0 restructure — but it is a **dev-dependency only**, so no production exposure; the delivered face is
  self-written against the CF edge's stable WS-over-TLS semantics. The edge is reachable only over outbound 443; a
  local resolver that filters or fails tunnel hostnames needs the DoH fallback. Named tunnels need a paired CF Access
  service token (admin-provisioned); the acceptance gate uses a quick tunnel (anonymous, no token).
- Re-open condition: a need for the **tunnel-client/daemon face** (`cloudflared tunnel run` semantics — e.g., an ingress
  face), or a UDP/QUIC application face, or a production carrier if the self-written client face needs to be replaced.

## Shared transport face (cross-protocol)

| Library | Version (requirement / lock) | License | Role |
|---|---|---|---|
| rustls | 0.23 / 0.23.46 | Apache-2.0 OR ISC OR MIT | TLS transport |
| tokio-rustls | 0.26 / 0.26.4 | MIT OR Apache-2.0 | TLS async bridge |
| h2 | 0.4 / 0.4.19 | MIT | HTTP/2 transport |

Transport combinations (TLS/WS/gRPC/H2/HTTPUpgrade) are an orthogonal face of protocol fields and are accepted
separately; this page does not repeat their conclusions per protocol.

## Common transport and reuse matrix (RIL-130)

- **Conclusion**: audit + three actual gaps filled — httpupgrade subscription export face, vless UDP packet encodings
  (raw/xudp/packetaddr), gRPC gun stream reuse; no new external backend (everything new is self-written against primary
  sources, verified byte-by-byte). Evaluation sweep (2026-11-16).
- **Current matrix (code face; build-time whitelists + dial-time named refusals in place)**: vless =
  tcp/ws/grpc/h2/httpupgrade/xhttp (RIL-129); vmess = tcp/ws/grpc/h2/httpupgrade; trojan = tcp/ws/grpc (TLS always);
  shadowsocks = tcp (SIP003 plugin bridge); anytls/tuic/hysteria2 = native face (TLS/QUIC built in, no network field).
- **UoT (UDP-over-TCP)**: delivered, no gap — anytls outbound UDP face (RIL-106) rides the anytls crate UoT module
  (uot_sentinel_destination/UotRequest/uot_encode_packet/uot_get_packet_from_stream, pinned in-repo); mihomo outbound
  schema has no uot transport field for vless/vmess (its SupportUOT() is a UDP-face capability claim, not a config
  field).
- **XUDP / packetaddr (vless UDP packet encodings)**: no library backend — no standalone xudp/packetaddr crate on
  crates.io; Xray-core embeds it (not a library); sing-vmess is Go. Self-written against primary sources:
  - Encoding selection = mihomo adapter/outbound/vless.go (source read 2026-11-16): `packet-encoding: packetaddr|packet`
    → packetaddr, otherwise xudp by default (`packet-addr`/`xudp` legacy booleans). In-repo semantics: default raw
    (Xray-native UDP face, already accepted), explicit `xudp`/`packetaddr` enable the matching encoding — mihomo's
    "xudp by default" is not mirrored (documented boundary).
  - xudp frames = sing-vmess v0.2.4 xudp.go line-by-line (mihomo pins v0.2.5, same shape): first datagram `[2B BE
    metaLen][0x00 0x00][0x01 New][0x01 opt-data][0x02 NetworkUDP][address][8B GlobalID (omitted when zero)][2B BE
    payloadLen][payload]`; later datagrams `[2B BE metaLen][0x00 0x00][0x02 Keep][0x01][0x02][address][2B][payload]`;
    downlink same shape (metaLen==4 → session destination; 3=End→EOF, 4=KeepAlive ignored — sing and xray swap 3/4
    semantics; the client treats "2=data, 3/4=session close" tolerantly; option bits 0x01 has-payload, 0x02 remote
    error).
  - Address serializer = sing-vmess protocol.go AddressSerializer (port-first: `[2B BE port][0x01 v4 | 0x02 domain(1B
    len+str) | 0x03 v6][address]`, same as Xray PortThenAddress).
  - vless carrier header = mihomo transport/vless/conn.go: the Mux branch writes command 0x03 with **no destination
    address** (version+uuid+addons-len+addons+0x03); the destination appears only in the first New frame.
  - packetaddr frames = sing-vmess packetaddr/conn.go: datagram = `[0x01 v4 | 0x02 v6][address][2B BE port][payload]`
    (family-first, no domain face — ErrFqdnUnsupported); vless carrier header = command 0x02 + magic address
    `sp.packet-addr.v2fly.arpa`:443 (packetaddr.SeqPacketMagicAddress); both directions same shape.
  - vmess carrier not self-written: sing-vmess mux/chunk stream (AEAD face) differs from the in-repo vmess UDP face (raw
    single-target) — non-raw vmess encodings are refused by name at build time.
- **Multiplexing**: mihomo outbound reuse face = gRPC gun stream reuse (grpc-opts `{max-connections, min-streams,
  max-streams}` — connection cap × per-connection stream bounds); smux/yamux is **not in the mihomo outbound schema**
  (none of the vless/vmess/trojan Option structs has an smux field; the leftover `smux:` key on wiki sample pages is
  inert). Rust smux candidates evaluated (crates.io 2026-11-16): `smux` 0.2.0 (iberryful, MIT, 2025-07, edition 2024,
  "compatible with the Go smux protocol"), `tokio_smux` 0.2.0 (oyyd, MIT, 2024-01), `async_smux` 0.4.0 (black-binary,
  MIT, 2026-09) — none adopted: no smux face in the schema means no peer to interop with. Gun stream reuse is
  self-written to gun semantics (h2 0.4.19 already in-repo; pool.rs `TransportReuse::Multiplexed` contract seat
  reserved, so far referenced only by tests); subscription grpc-opts gains max-connections/min-streams/max-streams.
- **httpupgrade**: already self-written and delivered (vless/vmess, loopback tested as G2-15/G3-16) — the gap is the
  subscription export face: clash_export has no httpupgrade branch (an network=httpupgrade node exports without a
  network key or httpupgrade-opts, degrading to tcp on re-read), and config.md/PROTOCOLS.md do not document it. This
  item fills the export branch and bilingual docs.
- **Delivery boundary (named refusals)**: non-raw vmess packet encodings (carrier not delivered); vless packet-encoding
  values outside the whitelist; grpc-opts stream keys on non-grpc transports (build-time refusal).
