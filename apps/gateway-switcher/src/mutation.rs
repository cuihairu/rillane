// The mutation face (RIL-158): every kernel touch goes through `iproute2`
// here, mirroring rillane-net's query idioms (JSON-free verbatim rows for the
// receipt, LC_ALL=C, family flag). All functions report failures instead of
// guessing, and none of them interpret — plan.rs decides.
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context};
use rillane_net::{lookup_route, AddressFamily};

use crate::plan::{row_argv, Receipt, RECEIPT_VERSION};

fn family_flag(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "-4",
        AddressFamily::Ipv6 => "-6",
    }
}

/// Verbatim default rows across all tables, exactly as `ip route show table
/// all exact default` prints them. These strings are what the receipt stores,
/// so restore can replay them byte-for-byte.
pub fn snapshot_defaults(family: AddressFamily) -> anyhow::Result<Vec<String>> {
    let output = Command::new("ip")
        .arg(family_flag(family))
        .args(["route", "show", "table", "all", "exact", "default"])
        .env("LC_ALL", "C")
        .output()
        .context("could not start iproute2 'ip' (is it installed?)")?;
    if !output.status.success() {
        bail!(
            "ip route show table all exact default failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect())
}

/// Run one route-table mutation and surface stderr on failure. The caller
/// must already hold authorization; this layer does not re-check it.
pub fn run_route(family: AddressFamily, route_args: &[String]) -> anyhow::Result<()> {
    let output = Command::new("ip")
        .arg(family_flag(family))
        .args(route_args)
        .env("LC_ALL", "C")
        .output()
        .context("could not start iproute2 'ip' (is it installed?)")?;
    if !output.status.success() {
        bail!(
            "ip {} failed ({}): {}",
            route_args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// The interface that reaches a gateway, asked from the kernel (`ip route get
/// <gateway>`) so derivation follows the live table, not an assumption. The
/// gateway address itself rides a connected prefix, so the resolved next hop
/// names the egress interface even when the gateway is down.
pub fn derive_interface(gateway: IpAddr) -> anyhow::Result<String> {
    let resolved = lookup_route(gateway).context("kernel route lookup failed")?;
    Ok(resolved.next_hop.interface)
}

/// Write the receipt atomically (temp + rename) BEFORE the first mutation, so
/// a crash mid-write never leaves a half-written receipt that looks applied.
pub fn write_receipt(path: &Path, receipt: &Receipt) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("could not create receipt dir {}", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(receipt).context("could not serialize receipt")?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json.as_bytes())
        .with_context(|| format!("could not write receipt temp file {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("could not move receipt into place at {}", path.display()))?;
    Ok(())
}

pub fn load_receipt(path: &Path) -> anyhow::Result<Receipt> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read receipt {}", path.display()))?;
    let receipt: Receipt = serde_json::from_str(&text)
        .with_context(|| format!("malformed receipt {}", path.display()))?;
    if receipt.version != RECEIPT_VERSION {
        bail!(
            "receipt {} has unsupported version {}",
            path.display(),
            receipt.version
        );
    }
    Ok(receipt)
}

/// Replay one verbatim row as a restore step.
pub fn replay_row(family: AddressFamily, action: &str, row: &str) -> anyhow::Result<()> {
    run_route(family, &row_argv(action, row))
}
