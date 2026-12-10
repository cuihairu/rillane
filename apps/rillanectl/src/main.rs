// clap's generated parse arms for the full subcommand tree allocate a large
// dev-profile stack frame; the codegen is not ours to reshape and the frame is
// benign for a short-lived CLI. The lint fires on the derive site itself and
// ignores item-level allows, so this is scoped at crate level. `unknown_lints`
// keeps older stable clippy (which predates the lint) from erroring on the
// allow itself under -D warnings.
#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use clap::Parser;
use reqwest::blocking::Client;
use rillane_app::client::BlockingApp;
use rillane_app::dev_snippets::{
    diff_preview, forbidden_ssh_lines, git_config_lines, plan_ssh_write, ssh_config_block,
    terminal_env_lines, ProxyEndpoints,
};
use rillane_app::ops::{AppOperation, FlowEventsParams, FlowListFilter};
use rillane_config::{EgressConfig, EgressDescriptor, RillaneConfig};
use rillane_subscription::{ClashConverter, ClashExporter};

mod cli;
mod udp_probe;

use cli::*;

mod cmds;

use cmds::*;

fn main() -> Result<()> {
    // Frozen syntax (RIL-060/061 help self-description): 1=usage or connection error / 2=explicit absence.
    // clap gives argument usage errors exit code 2 by default, which would override the absence code 2
    // (that code belongs only to explicit absence answered by the daemon; manual id parsing already
    // isolated a similar issue) -- here usage errors are converged to 1. help/version remain 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let usage_error = !matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = e.print();
            std::process::exit(if usage_error { 1 } else { 0 });
        }
    };
    match cli.command {
        Command::Check => {
            cmd_check(&cli.config)?;
        }
        Command::Show => {
            cmd_show(&cli.config)?;
        }
        Command::Stats { endpoint } => {
            cmd_stats(&cli.config, endpoint)?;
        }
        Command::Group { endpoint } => {
            cmd_group(&cli.config, endpoint)?;
        }
        Command::Switches { endpoint } => {
            cmd_switches(&cli.config, endpoint)?;
        }
        Command::Pool { endpoint, command } => {
            cmd_pool(&cli.config, endpoint, command)?;
        }
        Command::Profile { variant, out } => {
            cmd_profile(variant, out)?;
        }
        Command::TlsFingerprint => {
            cmd_tls_fingerprint()?;
        }
        Command::DevEnv {
            shell,
            http,
            socks,
            ssh_hosts,
            ssh_diff,
            write_ssh,
            apply_git,
        } => {
            cmd_dev_env(
                shell, http, socks, ssh_hosts, ssh_diff, write_ssh, apply_git,
            )?;
        }
        Command::ImportRules {
            source,
            target,
            face,
            name,
            out,
        } => {
            cmd_import_rules(source, target, face, name, out)?;
        }
        Command::UdpProbe {
            socks5,
            host,
            port,
            payload_hex,
            timeout,
            user,
            pass,
        } => {
            cmd_udp_probe(socks5, host, port, payload_hex, timeout, user, pass)?;
        }
        Command::Nodes { endpoint } => {
            cmd_nodes(&cli.config, endpoint)?;
        }
        Command::ImportClash { source, output } => {
            cmd_import_clash(source, output)?;
        }
        Command::ExportClash { source, output } => {
            cmd_export_clash(source, output)?;
        }
        Command::Chain { endpoint, command } => {
            cmd_chain(&cli.config, endpoint, command)?;
        }
        Command::Subscription { endpoint, command } => {
            cmd_subscription(&cli.config, endpoint, command)?;
        }
        Command::Route { endpoint, command } => {
            cmd_route(&cli.config, endpoint, command)?;
        }
        Command::Config { endpoint, command } => {
            cmd_config(&cli.config, endpoint, command)?;
        }
        Command::Ai { endpoint, command } => {
            cmd_ai(&cli.config, endpoint, command)?;
        }
        Command::Diagnose {
            endpoint,
            output,
            scope,
            no_redact,
            no_local,
        } => {
            cmd_diagnose(&cli.config, endpoint, output, scope, no_redact, no_local)?;
        }
        Command::Trace { endpoint, command } => {
            cmd_trace(&cli.config, endpoint, command)?;
        }
        Command::Probe { endpoint, command } => {
            cmd_probe(&cli.config, endpoint, command)?;
        }
        Command::Explain {
            endpoint,
            host,
            port,
            proto,
            ingress,
            generation,
            domain_source,
            process_name,
            process_path,
            annotations,
            json,
        } => {
            cmd_explain(
                &cli.config,
                endpoint,
                host,
                port,
                proto,
                ingress,
                generation,
                domain_source,
                process_name,
                process_path,
                annotations,
                json,
            )?;
        }
        Command::Mtls { command } => {
            cmd_mtls(&cli.config, command)?;
        }
    }
    Ok(())
}
