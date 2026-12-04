#!/usr/bin/env python3
"""P1-5 §0.2 egress connection pool acceptance statistics script.

Scrapes the rillane_pool_* / rillane_tls_* series from the rillaned
control-plane /metrics endpoint and prints an acceptance verdict per the
three criteria in egress-connection-pool.md §0.2. Standard library only,
no third-party dependencies.

Three groups of numbers (§0.2 caliber note: explicit grouping avoids the
"handshake count dropped" ambiguity):
  (1) foreground handshakes = rillane_pool_dials_total{origin="foreground",result="ok"}
                - request-path blocking dials/handshakes; requests that hit a
                  borrowed connection dial zero times (measurable form of criterion 2)
  (2) resumed ratio   = rillane_tls_handshakes_total{type="resumed"} /
                rillane_tls_handshakes_total{type=*}
                - share of warm/refill dials whose handshake was replaced by a
                  session resumption (HandshakeKind::Resumed)
  (3) total dials     = sum of rillane_pool_dials_total{origin=*,result="ok"}
                - ~= flow count does not drop (structural constraint: one
                  connection per flow, §1.2; a real drop needs V2 multiplexing)

Criteria (--requests N, default 10):
  1. rillane_pool_acquires_total{result="hit"} >= N-1 (after assembly warm-up, miss may be 0)
  2. rillane_pool_reuse_ratio >= (N-1)/N
  3. foreground handshakes <= 1

Usage:
    python3 scripts/pool_reuse_stats.py --url http://127.0.0.1:9090/metrics
    python3 scripts/pool_reuse_stats.py --requests 20 --url ...
    cat metrics.txt | python3 scripts/pool_reuse_stats.py --in -
    python3 scripts/pool_reuse_stats.py --in metrics.txt

Exit codes: 0 = all three criteria pass; 1 = some criterion failed;
2 = input lacks rillane_pool_* series (pool not enabled - §8.2 off-state
control shape, not a collection error).
"""

import argparse
import json
import re
import sys
import urllib.request

SERIES_RE = re.compile(
    r"^(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)"
    r"(?:\{(?P<labels>[^}]*)\})?"
    r"\s+(?P<value>[0-9.eE+%-]+)$"
)

LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"')


def parse_metrics(text: str) -> dict:
    """Prometheus text format -> {(name, frozenset(labels)): value}."""
    series = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = SERIES_RE.match(line)
        if not m:
            continue
        labels = frozenset(LABEL_RE.findall(m.group("labels") or ""))
        try:
            value = float(m.group("value"))
        except ValueError:
            continue
        series[(m.group("name"), labels)] = value
    return series


def get(series: dict, name: str, **labels) -> float:
    key = (name, frozenset(labels.items()))
    return series.get(key, 0.0)


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.read().decode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="P1-5 egress connection pool acceptance statistics (§0.2)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="control-plane /metrics address")
    src.add_argument("--in", dest="infile", help="metrics text file path, - = stdin")
    ap.add_argument("--requests", type=int, default=10,
                    help="serialized acceptance request count N (criterion threshold N-1, default 10)")
    args = ap.parse_args()

    if args.url:
        text = fetch(args.url)
    elif args.infile == "-":
        text = sys.stdin.read()
    else:
        with open(args.infile, encoding="utf-8") as f:
            text = f.read()

    series = parse_metrics(text)
    if not any(name.startswith("rillane_pool_") for name, _ in series):
        print("input has no rillane_pool_* series: egress connection pool not enabled "
              "(without an egress_pool block /metrics does not render the family; "
              "§8.2 off-state control shape)", file=sys.stderr)
        return 2

    n = args.requests
    threshold_ratio = (n - 1) / n

    # ---- three groups of numbers (§0.2 caliber note) ---------------------
    hit = get(series, "rillane_pool_acquires_total", result="hit")
    miss = get(series, "rillane_pool_acquires_total", result="miss")
    stale = get(series, "rillane_pool_acquires_total", result="stale_redial")
    fg_ok = get(series, "rillane_pool_dials_total", origin="foreground", result="ok")
    fg_err = get(series, "rillane_pool_dials_total", origin="foreground", result="error")
    warm_ok = get(series, "rillane_pool_dials_total", origin="warm", result="ok")
    refill_ok = get(series, "rillane_pool_dials_total", origin="refill", result="ok")
    total_dials = fg_ok + fg_err + warm_ok + refill_ok
    reuse_gauge = get(series, "rillane_pool_reuse_ratio")
    h_full = get(series, "rillane_tls_handshakes_total", type="full")
    h_hrr = get(series, "rillane_tls_handshakes_total", type="full_hrr")
    h_resumed = get(series, "rillane_tls_handshakes_total", type="resumed")
    h_all = h_full + h_hrr + h_resumed
    resumed_ratio = h_resumed / h_all if h_all > 0 else 0.0

    # reuse ratio from two sources: prefer the gauge when present, otherwise
    # compute from counters (same caliber = hit/(hit+miss))
    if reuse_gauge > 0:
        reuse = reuse_gauge
    elif hit + miss > 0:
        reuse = hit / (hit + miss)
    else:
        reuse = 0.0

    print("=" * 64)
    print("P1-5 egress connection pool acceptance statistics (egress-connection-pool.md §0.2)")
    print("=" * 64)
    print(f"(1) foreground handshakes  rillane_pool_dials_total{{origin=foreground}} ok={fg_ok:.0f} err={fg_err:.0f}")
    print(f"    resumed ratio          rillane_tls_handshakes_total resumed={h_resumed:.0f}/all={h_all:.0f}"
          f" = {resumed_ratio * 100:.1f}%  (full={h_full:.0f} full_hrr={h_hrr:.0f})")
    print(f"(3) total dials             rillane_pool_dials_total ok sum = {total_dials:.0f}"
          f"  (fg={fg_ok:.0f} warm={warm_ok:.0f} refill={refill_ok:.0f}; ~= flow count unchanged, §1.2)")
    print("-" * 64)
    print(f"acquires hit={hit:.0f} miss={miss:.0f} stale_redial={stale:.0f}"
          f"  reuse_ratio={reuse:.3f}")

    verdicts = [
        (f"criterion 1 hit>={n - 1}", hit >= n - 1),
        (f"criterion 2 reuse_ratio>={threshold_ratio:.2f}", reuse >= threshold_ratio),
        ("criterion 3 foreground handshakes<=1", fg_ok <= 1),
    ]
    ok = True
    for label, passed in verdicts:
        mark = "PASS" if passed else "FAIL"
        ok = ok and passed
        print(f"  [{mark}] {label}")
    print("=" * 64)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
