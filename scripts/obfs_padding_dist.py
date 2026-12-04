#!/usr/bin/env python3
"""P1-4 §7.2 padding frame-length distribution check script.

Computes a header frame-length distribution over captured rillaned mesh
data-plane traffic and verifies that padding is actually in effect (the
distribution must depart from the "off = frame length always equals the
plaintext header length" single-point shape; obfuscation-middleware.md
§0/§7.2). Standard library only, no third-party dependencies.

Wire format (mesh_transport.rs MeshEnvelope, TCP mesh data-plane leading
frame):
    [u32 big-endian N][N bytes = header JSON (version/flow_id/target_host/
    target_port/path[/pad_len]) + pad_len bytes of 0x00 padding]
Padded frames carry version=2 and pad_len>0; unpadded frames are
byte-identical to the legacy behavior (version=1, no pad_len field).
Payloads flow after the frame, so parsing is scan-based: probe
[u32][strict JSON + trailing zeros] frames at each offset and, on a hit,
jump to the end of the frame and continue.

Usage:
    # (1) raw mode: byte stream captured by tcpdump/socat (TCP stream or
    #     concatenated datagrams both work)
    python3 scripts/obfs_padding_dist.py raw capture.bin --require-padding

    # (2) pcap mode: libpcap file (TCP/UDP payloads are extracted and
    #     concatenated automatically; frames truncated across packets are
    #     skipped - a tolerable under-sample for distribution purposes)
    python3 scripts/obfs_padding_dist.py pcap capture.pcap

    # (3) stdin: tcpdump -w - | ... or socat -u TCP-LISTEN:... -
    cat capture.bin | python3 scripts/obfs_padding_dist.py raw -

Output: frame-length histogram (min/p50/p90/p99/max/mean + per-length
counts) plus the padded-frame ratio.
Verdict: with --require-padding, exit code 1 when frames were parsed but
the pad_len>0 ratio is 0 (§7.2 off-state control shape: distribution did
not depart from the default); exit code 2 when no frames were found.
"""

import argparse
import json
import math
import struct
import sys
from collections import Counter

REQUIRED_FIELDS = {"version", "flow_id", "target_host", "target_port", "path"}


def try_frame(data: bytes, off: int):
    """Probe one frame at data[off:]; return (declared length N, meta, error) or None."""
    if off + 4 > len(data):
        return None
    (n,) = struct.unpack_from(">I", data, off)
    if n < 2 or n > 65536 or off + 4 + n > len(data):
        return None
    body = data[off + 4 : off + 4 + n]
    # Find the JSON tail (padding is 0x00 trailing zeros; JSON itself never ends with 0x00)
    json_end = n
    while json_end > 0 and body[json_end - 1] == 0:
        json_end -= 1
    pad_len = n - json_end
    try:
        meta = json.loads(body[:json_end].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(meta, dict) or not REQUIRED_FIELDS.issubset(meta):
        return None
    declared_pad = int(meta.get("pad_len", 0))
    if declared_pad != pad_len:
        return meta, n, f"E7 check failed: declared pad_len={declared_pad} but trailing zeros are {pad_len}"
    if declared_pad > 0 and int(meta["version"]) < 2:
        return meta, n, f"E7 check failed: version={meta['version']} yet padded (legacy-peer rejection shape)"
    return meta, n, None


def scan_frames(data: bytes):
    """Scan-based full-frame extraction: on hit skip to frame end, on mismatch advance 1 byte and retry."""
    frames, warnings = [], []
    off = 0
    while off + 6 <= len(data):
        hit = try_frame(data, off)
        if hit is None:
            off += 1
            continue
        meta, n, warn = hit
        if warn:
            warnings.append(warn)
        frames.append((meta, n))
        off += 4 + n
    return frames, warnings


def extract_pcap_payloads(data: bytes):
    """Walk libpcap global header + record headers, extract TCP/UDP payloads per packet into one scan buffer."""
    if len(data) < 24:
        return b""
    magic = data[:4]
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
              b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
    if endian is None:
        print("error: not a libpcap magic number", file=sys.stderr)
        return b""
    out = []
    off = 24
    n = len(data)
    while off + 16 <= n:
        _, _, caplen, _ = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        pkt = data[off : off + caplen]
        off += caplen
        payload = extract_l4_payload(pkt)
        if payload:
            out.append(payload)
    return b"".join(out)


def extract_l4_payload(pkt: bytes):
    """Ethernet or raw IP -> IPv4/IPv6 -> TCP/UDP payload; return b"" when unparseable."""
    if len(pkt) < 40:
        return b""
    l3 = 14
    if pkt[0] >> 4 in (4, 6):
        l3 = 0  # raw IP (no link-layer header)
    else:
        ethertype = struct.unpack_from(">H", pkt, 12)[0]
        if ethertype not in (0x0800, 0x86DD):
            return b""
    ver = pkt[l3] >> 4
    if ver == 4:
        ihl = (pkt[l3] & 0x0F) * 4
        proto = pkt[l3 + 9]
        l4 = l3 + ihl
    elif ver == 6:
        proto = pkt[l3 + 6]
        l4 = l3 + 40
    else:
        return b""
    if proto not in (6, 17) or len(pkt) <= l4:
        return b""
    return pkt[l4:]


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0
    k = max(0, min(len(sorted_vals) - 1, math.ceil(p / 100 * len(sorted_vals)) - 1))
    return sorted_vals[k]


def report(frames, require_padding):
    padded = sum(1 for (m, _) in frames if int(m.get("pad_len", 0)) > 0)
    print(f"frames: {len(frames)} (padded pad_len>0: {padded}, ratio {padded / len(frames):.1%})")
    lens = sorted(n for (_, n) in frames)
    print(
        f"frame length: min={lens[0]} p50={percentile(lens, 50)} p90={percentile(lens, 90)} "
        f"p99={percentile(lens, 99)} max={lens[-1]} mean={sum(lens) / len(lens):.1f}"
    )
    hist = Counter(lens)
    print("histogram (frame length x count):")
    for length in sorted(hist):
        print(f"  {length:>6}  {hist[length]:>6}  {'#' * min(60, hist[length])}")
    print(f"distinct frame lengths: {len(hist)}")
    if len(hist) == 1 and padded == 0:
        print("hint: single-point distribution with zero padding - §7.2 off-state control shape (padding not in effect)")
    if require_padding and padded == 0:
        print("verdict failed: --require-padding but padded-frame ratio is 0 (distribution did not depart from the default shape)")
        return 1
    print("verdict passed: padded frames present, distribution data above")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("mode", choices=["raw", "pcap"], help="input format")
    ap.add_argument("input", help="file path, or - for stdin")
    ap.add_argument(
        "--require-padding",
        action="store_true",
        help="verdict mode: exit code 1 when frames parse but the padded-frame ratio is 0 (§7.2 acceptance)",
    )
    args = ap.parse_args()

    data = sys.stdin.buffer.read() if args.input == "-" else open(args.input, "rb").read()
    if args.mode == "pcap":
        data = extract_pcap_payloads(data)
    frames, warnings = scan_frames(data)
    for w in warnings[:10]:
        print(f"warning: {w}", file=sys.stderr)
    if len(warnings) > 10:
        print(f"warning: {len(warnings)} validation warnings in total (showing first 10)", file=sys.stderr)
    if not frames:
        print(
            "error: no frames parsed - check the capture filter (mesh data-plane TCP stream direction)",
            file=sys.stderr,
        )
        return 2
    return report(frames, args.require_padding)


if __name__ == "__main__":
    sys.exit(main())
