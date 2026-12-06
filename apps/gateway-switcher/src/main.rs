// gateway-switcher (RIL-158): standalone default-gateway switch tool.
//
// No daemon, no rillane config, no proxy engine in the dependency tree — it
// talks to the kernel route table through iproute2 and to nothing else. The
// five faces: candidates (what can the default be), preview (what would
// change, as JSON), apply (change it, but only with explicit --yes, writing
// the receipt before the first mutation), verify (did the target really win),
// restore (converge back from the receipt, however far the apply got).
//
// plan.rs decides everything from verbatim `ip route` rows; mutation.rs only
// executes; this file is the CLI skin.
mod mutation;
mod plan;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context};
use clap::{Parser, Subcommand};
use rillane_net::{default_routes, lookup_route, AddressFamily};

use plan::{
    add_argv, build_plan, delete_selection, family_name, parse_family, reassert_selection,
    row_matches_target, Receipt, Target, RECEIPT_VERSION,
};

/// Receipts live on tmpfs: they only make sense while this boot's route state
/// is alive, and a stale receipt must not survive a reboot.
const DEFAULT_RECEIPT: &str = "/run/gateway-switcher/receipt.json";

const DEFAULT_PROBE_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const DEFAULT_PROBE_V6: IpAddr =
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));

#[derive(Parser)]
#[command(
    name = "gateway-switcher",
    about = "Switch the host default gateway: list candidates, preview, apply with explicit authorization, verify, restore from a receipt",
    after_help = "apply and restore change the kernel route table and need root.\n\
                  Typical round: candidates -> preview --to <gw> -> apply --to <gw> --yes\n\
                  -> verify --to <gw> -> restore --receipt <path>"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List default-route candidates for both families
    Candidates,
    /// Show what apply would change, as JSON, without touching the routes
    Preview {
        /// Target gateway address (its family selects IPv4 or IPv6)
        #[arg(long)]
        to: IpAddr,
        /// Interface that reaches the gateway; derived from the kernel when omitted
        #[arg(long)]
        interface: Option<String>,
    },
    /// Apply the switch; requires --yes; the receipt is written before any route change
    Apply {
        #[arg(long)]
        to: IpAddr,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long, default_value = DEFAULT_RECEIPT)]
        receipt: PathBuf,
        /// Authorize the change; without it apply only prints the plan and fails
        #[arg(long)]
        yes: bool,
    },
    /// Check the target now wins the default route and a probe resolves through it
    Verify {
        #[arg(long)]
        to: IpAddr,
        #[arg(long)]
        interface: Option<String>,
        /// Destination for the kernel route lookup; 1.1.1.1 / 2606:4700:4700::1111 by default
        #[arg(long)]
        probe: Option<IpAddr>,
    },
    /// Undo a switch from its receipt; the receipt is deleted only on success
    Restore {
        #[arg(long, default_value = DEFAULT_RECEIPT)]
        receipt: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Candidates => candidates(),
        Command::Preview { to, interface } => preview(to, interface),
        Command::Apply {
            to,
            interface,
            receipt,
            yes,
        } => apply(to, interface, &receipt, yes),
        Command::Verify {
            to,
            interface,
            probe,
        } => verify(to, interface, probe),
        Command::Restore { receipt } => restore(&receipt),
    }
}

fn resolve_target(to: IpAddr, interface: Option<String>) -> anyhow::Result<Target> {
    let interface = match interface {
        Some(name) => name,
        None => mutation::derive_interface(to)
            .context("could not derive the interface for the target gateway; pass --interface")?,
    };
    Ok(Target {
        gateway: to,
        interface,
    })
}

fn candidates() -> anyhow::Result<()> {
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let routes = default_routes(family).context("kernel route query failed")?;
        println!(
            "{} default routes ({}):",
            family_name(family),
            if routes.is_empty() {
                "none"
            } else {
                "best metric marked *"
            }
        );
        let best = routes.iter().map(|r| r.metric.unwrap_or(0)).min();
        for route in &routes {
            let mark = if best.is_some() && route.metric.unwrap_or(0) == best.unwrap() {
                "*"
            } else {
                " "
            };
            for hop in &route.next_hops {
                println!(
                    "{} metric {}  table {}  {}dev {}{}",
                    mark,
                    opt_u32(route.metric),
                    opt_u32(route.table),
                    match hop.gateway {
                        Some(gateway) => format!("via {gateway} "),
                        None => String::new(),
                    },
                    hop.interface,
                    match hop.weight {
                        Some(weight) => format!(" weight {weight}"),
                        None => String::new(),
                    }
                );
            }
        }
        let winners = routes
            .iter()
            .filter(|r| best.is_some() && r.metric.unwrap_or(0) == best.unwrap())
            .count();
        if winners > 1 {
            println!("  (ambiguous: {winners} rows share the best metric)");
        }
    }
    Ok(())
}

fn opt_u32(value: Option<u32>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
}

fn preview(to: IpAddr, interface: Option<String>) -> anyhow::Result<()> {
    let target = resolve_target(to, interface)?;
    let family = AddressFamily::from(to);
    let plan = build_plan(&mutation::snapshot_defaults(family)?, &target);
    if plan.noop() {
        println!(
            "target via {} dev {} is already the only default route; nothing to do",
            target.gateway, target.interface
        );
        return Ok(());
    }
    let draft = draft_receipt(&target, family, &plan);
    println!(
        "# apply adds:     ip {} {}",
        match family {
            AddressFamily::Ipv4 => "-4",
            AddressFamily::Ipv6 => "-6",
        },
        add_argv(&target).join(" ")
    );
    for row in &plan.removed {
        println!("# apply removes:  ip route del {row}");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&draft).context("could not serialize preview")?
    );
    Ok(())
}

fn draft_receipt(target: &Target, family: AddressFamily, plan: &plan::Plan) -> Receipt {
    Receipt {
        version: RECEIPT_VERSION,
        created_utc: now_utc_iso(),
        family: family_name(family).to_string(),
        target: target.clone(),
        target_preexisting: plan.target_preexisting,
        removed: plan.removed.clone(),
        // Filled from the post-mutation snapshot by apply; the canonical form
        // is what the kernel should report and is already good enough to
        // restore from if the process dies right after the route change.
        applied: Some(target.canonical_added_row(family)),
        host: host_name(),
    }
}

fn apply(
    to: IpAddr,
    interface: Option<String>,
    receipt_path: &std::path::Path,
    yes: bool,
) -> anyhow::Result<()> {
    let family = AddressFamily::from(to);
    let target = resolve_target(to, interface)?;
    let plan = build_plan(&mutation::snapshot_defaults(family)?, &target);
    if plan.noop() {
        println!(
            "target via {} dev {} is already the only default route; nothing to do",
            target.gateway, target.interface
        );
        return Ok(());
    }
    if !yes {
        println!("switch plan for {} family:", family_name(family));
        println!(
            "  add:    ip {} {}",
            if family == AddressFamily::Ipv4 {
                "-4"
            } else {
                "-6"
            },
            add_argv(&target).join(" ")
        );
        for row in &plan.removed {
            println!("  remove: ip route del {row}");
        }
        bail!(
            "refusing to change routes without --yes (run 'preview --to {}' first)",
            to
        );
    }

    // Receipt first, mutation second: from here on, every crash window is
    // recoverable with `restore --receipt <path>` (see plan::delete_selection).
    let mut receipt = draft_receipt(&target, family, &plan);
    mutation::write_receipt(receipt_path, &receipt)?;

    mutation::run_route(family, &add_argv(&target))?;
    let after_add = mutation::snapshot_defaults(family)?;
    match after_add.iter().find(|row| row_matches_target(row, &target)) {
        Some(actual) => {
            if *actual != target.canonical_added_row(family) {
                // The kernel recorded a different form than predicted — pin
                // the real row so restore deletes exactly it.
                receipt.applied = Some(actual.clone());
                mutation::write_receipt(receipt_path, &receipt)?;
            }
        }
        None => bail!(
            "the added route did not show up in the post-change snapshot; leaving the receipt at {}",
            receipt_path.display()
        ),
    }
    for row in &plan.removed {
        if after_add.iter().any(|present| present == row) {
            mutation::replay_row(family, "del", row)?;
        } else {
            // The kernel already dropped it — a colliding IPv6 replace can
            // remove a same-metric row as a side effect, and an external
            // writer (DHCP) can race the same way. Nothing to delete.
            println!("  already gone: {row}");
        }
    }

    println!(
        "switched {} default to via {} dev {}",
        family_name(family),
        target.gateway,
        target.interface
    );
    if let Some(applied) = &receipt.applied {
        println!("  applied row: {applied}");
    }
    println!("  removed {} pre-switch default(s)", plan.removed.len());
    println!("  receipt: {}", receipt_path.display());
    println!("  check:   gateway-switcher verify --to {}", target.gateway);
    Ok(())
}

fn verify(to: IpAddr, interface: Option<String>, probe: Option<IpAddr>) -> anyhow::Result<()> {
    let family = AddressFamily::from(to);
    let target = resolve_target(to, interface)?;
    let probe_ip = probe.unwrap_or(match family {
        AddressFamily::Ipv4 => DEFAULT_PROBE_V4,
        AddressFamily::Ipv6 => DEFAULT_PROBE_V6,
    });
    let mut failed = false;

    let routes = default_routes(family).context("kernel route query failed")?;
    match best_default(&routes) {
        Ok(best) => {
            let hit = best.next_hops.iter().any(|hop| {
                hop.gateway == Some(target.gateway) && hop.interface == target.interface
            });
            println!(
                "{} best default ({}) points at via {} dev {}",
                if hit { "PASS" } else { "FAIL" },
                best.metric
                    .map(|m| format!("metric {m}"))
                    .unwrap_or_else(|| "no metric".into()),
                target.gateway,
                target.interface
            );
            failed |= !hit;
        }
        Err(reason) => {
            println!("FAIL best default: {reason}");
            failed = true;
        }
    }

    match lookup_route(probe_ip) {
        Ok(resolved) => {
            let hit = resolved.next_hop.gateway == Some(target.gateway)
                && resolved.next_hop.interface == target.interface;
            println!(
                "{} route to probe {} leaves via {} dev {} (table {})",
                if hit { "PASS" } else { "FAIL" },
                probe_ip,
                resolved
                    .next_hop
                    .gateway
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "on-link".into()),
                resolved.next_hop.interface,
                opt_u32(resolved.table)
            );
            failed |= !hit;
        }
        Err(error) => {
            println!("FAIL route lookup for probe {probe_ip}: {error}");
            failed = true;
        }
    }

    if failed {
        bail!(
            "gateway switch verification failed for via {} dev {}",
            target.gateway,
            target.interface
        );
    }
    Ok(())
}

/// The single lowest-metric default row in the main routing plane — the plane
/// the switch operates on. Rows in other tables are alternate-plane facts, not
/// the winning default (the probe lookup, which walks policy rules, decides
/// what actually leaves). Ties stay ambiguous on purpose: "which default
/// wins" has no per-connection answer when the kernel load-balances them.
fn best_default(
    routes: &[rillane_net::DefaultRoute],
) -> anyhow::Result<&rillane_net::DefaultRoute> {
    const MAIN_TABLE: u32 = 254;
    let main_plane: Vec<&rillane_net::DefaultRoute> = routes
        .iter()
        .filter(|r| matches!(r.table, None | Some(MAIN_TABLE)))
        .collect();
    if main_plane.is_empty() {
        bail!("no default route in the main routing plane");
    }
    let metric = |r: &rillane_net::DefaultRoute| r.metric.unwrap_or(0);
    let best = main_plane.iter().map(|r| metric(r)).min().unwrap();
    let winners: Vec<&rillane_net::DefaultRoute> = main_plane
        .into_iter()
        .filter(|r| metric(r) == best)
        .collect();
    if winners.len() != 1 {
        bail!(
            "ambiguous: {} default rows share the best metric {best}",
            winners.len()
        );
    }
    Ok(winners[0])
}

fn restore(receipt_path: &std::path::Path) -> anyhow::Result<()> {
    let receipt = mutation::load_receipt(receipt_path)?;
    let family = parse_family(&receipt.family)
        .ok_or_else(|| anyhow!("receipt names unknown family {}", receipt.family))?;

    let before = mutation::snapshot_defaults(family)?;
    let deletes = delete_selection(&receipt, family, &before);
    if deletes.is_empty() {
        println!(
            "no rows left to delete for via {} dev {}",
            receipt.target.gateway, receipt.target.interface
        );
    }
    for row in &deletes {
        println!("delete: {row}");
        mutation::replay_row(family, "del", row)?;
    }
    let after_deletes = mutation::snapshot_defaults(family)?;
    let reassert = reassert_selection(&receipt.removed, &after_deletes);
    for row in &reassert {
        println!("reassert: {row}");
        mutation::replay_row(family, "replace", row)?;
    }
    if reassert.is_empty() && !deletes.is_empty() {
        println!("all pre-switch defaults already present; nothing re-asserted");
    }

    std::fs::remove_file(receipt_path).with_context(|| {
        format!(
            "could not remove consumed receipt {}",
            receipt_path.display()
        )
    })?;
    println!(
        "restored {} defaults ({} deleted, {} re-asserted); receipt consumed",
        family_name(family),
        deletes.len(),
        reassert.len()
    );
    Ok(())
}

fn host_name() -> String {
    StdCommand::new("hostname")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// UTC timestamp without pulling a date crate into a tool whose dependency
/// tree should stay trivial. Civil-from-days (Hinnant).
fn now_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formatter_shape_and_ranges() {
        // The formatter reads the clock, so the pin is the ISO shape and
        // component ranges — a civil-from-days slip (month/day swap, epoch
        // offset, carry bug) lands outside them.
        let now = now_utc_iso();
        let (date, time) = now.split_once('T').expect("ISO shape");
        let date_parts: Vec<&str> = date.split('-').collect();
        assert_eq!(date_parts.len(), 3);
        let (year, month, day) = (
            date_parts[0].parse::<i32>().expect("year"),
            date_parts[1].parse::<u32>().expect("month"),
            date_parts[2].parse::<u32>().expect("day"),
        );
        assert!((2026..=2100).contains(&year), "year {year} from {now}");
        assert!((1..=12).contains(&month), "month {month} from {now}");
        assert!((1..=31).contains(&day), "day {day} from {now}");
        let time_parts: Vec<&str> = time.trim_end_matches('Z').split(':').collect();
        assert_eq!(time_parts.len(), 3);
        let (hour, minute, second) = (
            time_parts[0].parse::<u32>().expect("hour"),
            time_parts[1].parse::<u32>().expect("minute"),
            time_parts[2].parse::<u32>().expect("second"),
        );
        assert!(
            hour < 24 && minute < 60 && second < 60,
            "clock face {time} from {now}"
        );
    }

    #[test]
    fn best_default_rejects_empty_and_ties() {
        use rillane_net::{DefaultRoute, NextHop};
        let hop = |iface: &str| NextHop {
            interface: iface.into(),
            gateway: None,
            weight: None,
        };
        let route = |metric: Option<u32>, table: Option<u32>| DefaultRoute {
            family: AddressFamily::Ipv4,
            table,
            metric,
            next_hops: vec![hop("eth0")],
        };
        assert!(best_default(&[]).is_err());
        let tie = [route(Some(100), Some(254)), route(Some(100), Some(254))];
        assert!(best_default(&tie).is_err());
        let clear = [route(Some(200), Some(254)), route(Some(100), Some(254))];
        assert_eq!(best_default(&clear).unwrap().metric, Some(100));
        // A lower-metric row in an alternate table is not the winning default.
        let other_table = [route(Some(0), Some(1002)), route(Some(100), Some(254))];
        assert_eq!(best_default(&other_table).unwrap().metric, Some(100));
        let only_other = [route(Some(0), Some(1002))];
        assert!(best_default(&only_other).is_err());
    }
}
