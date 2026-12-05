# RIL-156 standalone traffic analyzer — offline acceptance (2026-12-06)

Delivery: `apps/traffic-analyzer` — a standalone CLI that lists, details,
aggregates, and exports what saved rillane traffic sources actually contain:
REST/FFI response dumps (single document, JSON array, or JSONL), pcap and
pcapng captures, and a live JSONL event stream on stdin. No daemon, no rillane
config, no proxy engine: contract-valid traces decode only through the
`rillane-traffic` (RIL-155) replay face, and everything else becomes a named
finding instead of a silent guess.

Acceptance mapping — "various sources' field gaps, losses, and truncations
must all be recognisable":

| defect class | where it is named |
|---|---|
| field gap | missing fields the frozen wire shape promises (list items, traces, events); Attempt-stage event with no attempt id; unknown link types; non-IP/non-TCP-UDP packets; absence envelopes missing collector counters |
| loss | list pages short of `total_matching` ("N flows are in other pages"); collector drop counters; trace seq gaps and nonzero start seq; unclosed traces in a dump; pcapng ISB drop/received counters; `from_seq` mismatch on events pages |
| truncation | serde EOF with line/column; cut-off final JSONL line; pretty document cut mid-structure; pcap record header or packet bytes cut; snaplen cuts (`captured < original`, counted capture-wide); pcapng blocks cut, stdin stream ending without a newline |
| unsupported | foreign schema majors (analysis stops); invalid pcapng block lengths; files that are neither capture nor UTF-8; JSON lines matching no known shape |

## Faces

`list` (one line per record), `show --flow` (full detail per flow),
`aggregate` (stage/evidence/reason-code/origin counts), `export --format csv`
(structural fields only), `export --format redacted-json` (library alias
export, trusted reason codes only), and `live` (stdin JSONL stream with
aggregate at EOF). Every face leads with a `findings:` header;
`--fail-on-findings` (global) turns findings into exit code 3 for pipelines.

Export safety: contract-valid traces go through
`rillane_traffic::trace_json::redacted_trace_json`; records that failed
contract validation are named and skipped — never exported raw, because
their content has not passed any validation.

## Verification

Two layers, both on the delivered binary and library:

1. **Unit tests — 40 green** (`cargo test -p traffic-analyzer --bin
   traffic-analyzer`): every ingest path (rest dispatch, pcap header/record
   walk, pcapng block walk with endianness and `if_tsresol`), the L2 peelers
   (null, Ethernet + double VLAN, raw, SLL, SLL2), the Hinnant UTC formatter
   against known instants (epoch, 2026-12-06, leap day), and every renderer
   (findings header counts, grouped diagnostics, clean-run "(none)", CSV
   escaping).
2. **Contract tests — 16 green**
   (`cargo test -p traffic-analyzer --test analyzer_contract`): drive the
   real binary end-to-end over hand-built fixtures — list-page shortfall,
   truncated JSONL (with `--fail-on-findings` exit 3), truncated pretty
   document (line position named), schema-major refusal, absence envelope
   with both a drop counter and a missing counter, stats overflow, events
   page seq gap, pcap snaplen cut + file cut mid-record-header + unknown
   link type, pcapng ISB drops + received-vs-stored gap + truncated trailing
   block, mixed sources in one invocation, `show` hit and miss, redacted
   export (flow id and generation must NOT appear; trusted code passes;
   partials named as skipped), CSV row-per-record, and live stdin with a
   cut final line.

Gates on this tree: `cargo +nightly fmt` clean; `cargo clippy -p
traffic-analyzer --all-targets --all-features -- -D warnings` clean on both
stable and nightly; `cargo build --workspace` exit 0; `cargo test --workspace`
exit 0 with **2238 passed, 0 failed** across 146 suites (log:
`/tmp/ril156-workspace-test.log`).

Honest scope: this is offline acceptance over synthetic fixtures and the
frozen wire shapes in `control_plane/observe.rs` (RIL-045/RIL-155 lineage).
No real-world capture corpus was replayed and no live daemon produced the
input; the live face is exercised through a piped stdin, and on-site packet
capture remains a platform-permission concern outside this tool, per the
item's own clause.
