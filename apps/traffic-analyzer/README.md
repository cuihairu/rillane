# traffic-analyzer (RIL-156)

Standalone offline analyzer over saved rillane traffic traces, REST/FFI
response dumps, and packet captures. No daemon, no rillane config, no proxy
engine — point it at files (or a live JSONL event stream on stdin) and it
lists, details, aggregates, and exports what those sources actually contain,
with every defect named instead of guessed away.

Contract-valid traces decode through the
[`rillane-traffic`](../../crates/rillane-traffic) replay face
(RIL-155); everything else becomes a finding.

## Faces

| command | what it does |
| --- | --- |
| `list <files>` | one line per record across all sources |
| `show <files> --flow <id>` | full detail for one flow id |
| `aggregate <files>` | machine-field counts (stage / evidence / reason code / origin) |
| `export <files> --format csv` | structural fields only, one row per record |
| `export <files> --format redacted-json` | alias export via the library redaction face |
| `live` | stdin JSONL stream, one-line summaries + aggregate at EOF |

`--fail-on-findings` (global): exit 3 when any finding fired — for pipelines.

## Sources

- REST/FFI response dumps: single JSON document, JSON array, or JSONL.
  Records are recognised by shape (`/trace/flows` list pages, `/trace/flow`
  details, `/trace/events` pages, collector stats, absence envelopes).
- pcap (µs/ns, both endiannesses) and pcapng (SHB/IDB/EPB/ISB, per-section
  byte order, `if_tsresol` handling).
- Live JSONL event stream on stdin (`live`).

Link types parsed: null/loopback, Ethernet (+ VLAN tags), raw IP, Linux SLL
and SLL2. Flows are keyed by canonical bidirectional TCP/UDP endpoints.

## Findings discipline

The acceptance bar for this tool: **field gaps, loss, and truncation in any
source must be recognisable, never silent.** Every face leads with a
`findings:` header; `--fail-on-findings` turns findings into an exit code.

- `field-gap` — a field the wire shape promises is missing or nonsense
  (missing expected fields, Attempt-stage event with no attempt id, unknown
  link type, non-IP packets).
- `loss` — records or bytes that existed but are not in this source: list
  pages short of `total_matching`, collector drop counters, sequence gaps,
  unclosed traces in a dump, pcapng interface-statistics drops.
- `truncation` — the file/stream stopped mid-record: cut-off JSON
  (with line/column), pcap records promising more bytes than remain,
  snaplen-shortened packets (`captured < original`), cut pcapng blocks,
  stdin streams ending without a newline.
- `unsupported` — shapes this tool refuses to interpret: foreign schema
  majors, invalid block lengths, not-JSON-not-capture files.

## Export safety

`export --format redacted-json` sends contract-valid traces through the
library's alias export (flow ids, generations, and free text become opaque
aliases; only `--trusted-code` reason codes pass through). Records that
failed contract validation are named and **skipped, never exported raw** —
their content has not passed any validation.

## Testing

```sh
cargo test -p traffic-analyzer
```

Unit tests cover every ingest path and renderer; `tests/analyzer_contract.rs`
drives the built binary end-to-end over hand-built fixtures (dumps, pcap and
pcapng byte streams, stdin) and asserts the findings, exit codes, and export
non-leakage claims.

Real on-site packet capture needs platform permissions and stays outside
this tool; bring the resulting file (or pipe the daemon's event stream) here.
