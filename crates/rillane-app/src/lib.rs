//! Application service boundary (RIL-065, control.md): the
//! narrowed diagnostic and config call contract shared by CLI/UI/MCP. The
//! operation set is a **closed enumeration** — every call has a name, a
//! type, and bounds; the request line/path/params are built by the
//! [`ops::AppOperation::request`] pure function from typed payloads, and no
//! entry point exists for "forwarding arbitrary method+path" (structurally
//! no generic HTTP, no shell, no arbitrary file reads, no raw admin surface
//! passthrough — raw config and subscription URLs are admin-grade surfaces
//! deliberately kept outside this boundary; config changes enter via the
//! RIL-073+ proposal surface instead).
//!
//! Layers:
//! - [`api_types`]: the JSON-RPC 2.0 / MCP **wire types** — envelope,
//!   request id, error object, and the payload wrappers that name the role
//!   of the genuinely open-ended parts (`params` / `result`); pure types, no
//!   IO and no dispatch;
//! - [`ops`]: closed operation set → [`ops::OpRequest`]
//!   (method/path/query/body); pure functions, zero IO, and exhaustive
//!   contract tests pin the request shape of every operation;
//! - [`reply`]: status code + body → [`reply::AppReply`] /
//!   [`reply::AppError`] (versioned envelope + stable-code decoding —
//!   absence/error semantics do not drift with the executor);
//! - `client` (`client-blocking` feature): reference executor
//!   [`client::BlockingApp`] — the base URL and admin token go in and never
//!   come out; the public surface is only `execute`;
//! - [`mcp`] / [`tools`] (RIL-066): the MCP protocol contract (pinned
//!   version + JSON-RPC 2.0 envelope + cancellation semantics) and the
//!   frozen tool catalog (input schema / annotations / server-side
//!   authorization scopes kept separate — annotations never act as
//!   authorization).
//! - [`authz`] (RIL-068): pure engine for server-side scope authorization
//!   (scope parsing/decisions + fixed-window rate limiting) — authorization
//!   state comes only from startup config, and the request surface has no
//!   field that can change it (the model being unable to escalate scopes by
//!   claiming so is a structural guarantee).
//! - [`pages`] (RIL-148): pure projection layer for the desktop's six pages
//!   — pages declare the closed operation names they depend on + platform
//!   capability matrix + takeover state (receipts are authoritative) +
//!   honest statistics projection; no data channels are invented (surfaces
//!   that cannot be read are honestly marked unavailable, never faked as
//!   available).
//!
//! The kernel (rillane-core) does not depend on this crate or on any MCP
//! SDK — the boundary is one-way: surfaces consume kernel contracts, and the
//! kernel is unaware of the surfaces.

pub mod api_types;
pub mod authz;
pub mod dev_snippets;
pub mod dispatch;
pub mod mcp;
pub mod ops;
pub mod pages;
pub mod reply;
pub mod tools;

#[cfg(feature = "client-blocking")]
pub mod client;

#[cfg(feature = "client-blocking")]
pub use client::BlockingApp;
pub use ops::AppOperation;
pub use reply::AppError;
