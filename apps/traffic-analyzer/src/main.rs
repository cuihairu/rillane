// Standalone traffic analyzer (RIL-156): offline connection lists, details,
// aggregates, and exports over saved traces, REST/FFI dumps, and packet
// captures. No daemon, no rillane config, no proxy engine in the tree —
// contract-valid traces decode through the RIL-155 library's replay face,
// and everything else becomes a named finding instead of a silent guess.

mod gaps;
mod model;
mod report;
mod sources;
mod utc;

use std::io::{BufRead, Write};
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};

use model::{SourceFormat, SourceReport};
use report::Analysis;

/// Exit code when `--fail-on-findings` is set and any diagnostic fired.
const EXIT_FINDINGS: u8 = 3;

#[derive(Parser)]
#[command(
    name = "traffic-analyzer",
    about = "Offline traffic analyzer over saved traces, dumps, and captures (RIL-156)",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Exit nonzero when any field gap, loss, truncation, or unsupported
    /// record was found (for pipelines).
    #[arg(long, global = true)]
    fail_on_findings: bool,
}

#[derive(Subcommand)]
enum Command {
    /// One line per record across all sources.
    List {
        /// Files to analyze: REST/FFI response dumps (JSON/JSONL/array) or
        /// pcap/pcapng captures. Formats are detected by magic bytes.
        files: Vec<PathBuf>,
    },
    /// Full detail for one flow id.
    Show {
        files: Vec<PathBuf>,
        /// Flow identifier (trace flow id, list-row flow, or capture flow key).
        #[arg(long)]
        flow: String,
    },
    /// Machine-field counts (stage / evidence / reason code) across traces.
    Aggregate { files: Vec<PathBuf> },
    /// Export records in a shareable or machine-readable shape.
    Export {
        files: Vec<PathBuf>,
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Reason codes trusted to pass through the redacted export verbatim.
        #[arg(long = "trusted-code")]
        trusted_codes: Vec<String>,
        /// Write to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Consume a live JSONL event stream from stdin (one saved response
    /// record per line); prints a summary when the stream ends. Actual
    /// capture needs platform permissions and stays outside this tool —
    /// point the daemon's event stream here.
    Live,
}

#[derive(ValueEnum, Clone, Copy)]
enum ExportFormat {
    /// Alias export via the library's redaction face — flow ids, generations,
    /// and free text become opaque aliases; only trusted reason codes pass.
    RedactedJson,
    /// Structural fields only, one row per record.
    Csv,
}

fn main() {
    let cli = Cli::parse();
    let result = real_main(&cli);
    let code = match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("traffic-analyzer: {err:#}");
            1
        }
    };
    std::process::exit(i32::from(code));
}

fn real_main(cli: &Cli) -> anyhow::Result<u8> {
    match &cli.command {
        Command::Live => live_face(cli),
        Command::List { files } => {
            let analysis = analyze_files(files)?;
            print!("{}", report::render_list(&analysis));
            Ok(exit_code(cli, &analysis))
        }
        Command::Show { files, flow } => {
            let analysis = analyze_files(files)?;
            print!("{}", report::render_show(&analysis, flow));
            Ok(exit_code(cli, &analysis))
        }
        Command::Aggregate { files } => {
            let analysis = analyze_files(files)?;
            print!("{}", report::render_aggregate(&analysis));
            Ok(exit_code(cli, &analysis))
        }
        Command::Export {
            files,
            format,
            trusted_codes,
            out,
        } => {
            let analysis = analyze_files(files)?;
            let (text, skipped) = match format {
                ExportFormat::RedactedJson => report::export_redacted(&analysis, trusted_codes),
                ExportFormat::Csv => (report::export_csv(&analysis), Vec::new()),
            };
            match out {
                Some(path) => {
                    std::fs::write(path, &text)
                        .with_context(|| format!("could not write export {}", path.display()))?;
                }
                None => {
                    std::io::stdout()
                        .write_all(text.as_bytes())
                        .context("could not write export to stdout")?;
                }
            }
            if !skipped.is_empty() {
                eprintln!("export skipped {} record(s):", skipped.len());
                for note in &skipped {
                    eprintln!("  {note}");
                }
            }
            Ok(exit_code(cli, &analysis))
        }
    }
}

fn exit_code(cli: &Cli, analysis: &Analysis) -> u8 {
    if cli.fail_on_findings && analysis.has_findings() {
        EXIT_FINDINGS
    } else {
        0
    }
}

fn analyze_files(files: &[PathBuf]) -> anyhow::Result<Analysis> {
    if files.is_empty() {
        anyhow::bail!("no input files given — pass dump or capture paths to analyze");
    }
    let mut sources = Vec::new();
    for path in files {
        let bytes =
            std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
        let name = path.display().to_string();
        sources.push(sources::ingest_file(&name, &bytes));
    }
    Ok(Analysis { sources })
}

/// The live face: stdin, one JSONL response record per line, aggregate at
/// EOF. Truncation of the stream (EOF mid-line) is named, not swallowed.
fn live_face(cli: &Cli) -> anyhow::Result<u8> {
    let stdin = std::io::stdin();
    let mut report = SourceReport::new("<stdin>", SourceFormat::LiveStream);
    let mut buffer = String::new();
    let mut line_no = 0usize;
    let mut partial_line = String::new();
    loop {
        buffer.clear();
        let read = stdin.lock().read_line(&mut buffer)?;
        if read == 0 {
            break;
        }
        line_no += 1;
        if buffer.ends_with('\n') {
            let line = std::mem::take(&mut partial_line);
            let line = format!("{line}{}", buffer);
            emit_live_line(line_no, &line, &mut report);
        } else {
            // Stream ended (or interleaved write) without a newline.
            partial_line.push_str(&buffer);
        }
    }
    if !partial_line.trim().is_empty() {
        report.diagnostics.push(model::Diagnostic::new(
            model::DiagKind::Truncation,
            format!("<stdin>:{}", line_no + 1),
            "stream ended without a newline mid-record — the final line is incomplete and not analyzed",
        ));
    }
    let analysis = Analysis {
        sources: vec![report],
    };
    print!("{}", report::render_aggregate(&analysis));
    Ok(exit_code(cli, &analysis))
}

fn emit_live_line(line_no: usize, line: &str, report: &mut SourceReport) {
    let location = format!("<stdin>:{line_no}");
    let analysis = sources::rest::analyze_stream_line(line, &location);
    for row in &analysis.rows {
        if let Some(out) = report::live_line(&location, row) {
            print!("{out}");
        }
    }
    report.rows.extend(analysis.rows);
    report.diagnostics.extend(analysis.diagnostics);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DiagKind;

    #[test]
    fn live_stream_flags_incomplete_final_line() {
        // feed: one good record + a cut line without trailing newline
        let input = concat!(
            r#"{"schema_version":1,"flow":"f","from_seq":0,"events":[]}"#,
            "\n",
            r#"{"schema_version":1,"found":true,"tr"#,
        );
        let mut report = SourceReport::new("<stdin>", SourceFormat::LiveStream);
        for (i, line) in input.lines().enumerate() {
            emit_live_line(i + 1, line, &mut report);
        }
        // last line lacks newline -> serde error (truncation) named per line
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Truncation),
            "{:?}",
            report.diagnostics
        );
        assert_eq!(report.rows.len(), 1);
    }
}
