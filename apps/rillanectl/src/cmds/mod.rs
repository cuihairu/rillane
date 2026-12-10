//! Subcommand implementations for the `rillanectl` binary.
//!
//! Split out of `main.rs` (large-file split batch 2026-12-10): `main()` keeps
//! the CLI parse plus a one-line dispatch per arm, and each arm body lives in
//! a `cmd_*` function here. Every function returns `Result<()>`, so the `?`
//! and `return` sites inside an arm keep exactly the meaning they had when the
//! body was inlined. Functions that read the config path take `config: &str`
//! because `cli` is a local of `main()`.

mod config_cmds;
mod diag_cmds;
mod misc_cmds;
mod net_cmds;

pub(crate) use config_cmds::*;
pub(crate) use diag_cmds::*;
pub(crate) use misc_cmds::*;
pub(crate) use net_cmds::*;
