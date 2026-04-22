"""
main.py
-------
Entry point for the Python Packet Analyzer.

This is a Python rebuild of the C++ Packet_analyzer project.
It reads a .pcap file and displays per-packet details plus a summary
of how many packets were seen for each protocol.

Original C++ project features reproduced here
---------------------------------------------
  - Parse Ethernet + IPv4 + TCP/UDP headers     (packet_parser.py)
  - Extract src/dst IP, protocol, src/dst ports (packet_parser.py)
  - Count packets per protocol                  (stats_counter.py)

Bonus features added in this Python rebuild
-------------------------------------------
  - CLI arguments (--filter, --limit, --no-ports)
  - Filtering by protocol (TCP only, UDP only, or both)
  - Packet limit so you can preview a large capture quickly

Usage examples
--------------
  python main.py test_dpi.pcap
  python main.py test_dpi.pcap --filter tcp
  python main.py test_dpi.pcap --filter udp
  python main.py test_dpi.pcap --limit 20
  python main.py test_dpi.pcap --filter tcp --limit 10 --no-ports
"""

import argparse
import sys
from datetime import datetime

# Our own modules (same package folder)
from packet_parser import read_pcap
from stats_counter import ProtocolStats


# ── Helpers ───────────────────────────────────────────────────────────────────

def format_address(ip: str, port: int | None, show_ports: bool) -> str:
    """
    Format an IP address, optionally with a port number appended.

    Examples
    --------
    format_address("192.168.1.1", 443, True)  -> "192.168.1.1:443"
    format_address("192.168.1.1", None, True) -> "192.168.1.1"
    format_address("192.168.1.1", 443, False) -> "192.168.1.1"
    """
    if show_ports and port is not None:
        return f"{ip}:{port}"
    return ip


def format_timestamp(ts: float) -> str:
    """Convert a Unix timestamp float to a human-readable string."""
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]  # trim to ms


# ── Argument parser ───────────────────────────────────────────────────────────

def build_arg_parser() -> argparse.ArgumentParser:
    """
    Define and return the CLI argument parser.

    argparse is Python's built-in module for handling command-line arguments.
    It automatically generates --help text and validates inputs.
    """
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Python Packet Analyzer – reads a .pcap file and shows IP/protocol info",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py test_dpi.pcap
  python main.py test_dpi.pcap --filter tcp
  python main.py test_dpi.pcap --filter udp --limit 5
  python main.py test_dpi.pcap --no-ports
        """,
    )

    parser.add_argument(
        "pcap_file",
        help="Path to the .pcap file to analyse (e.g. test_dpi.pcap)",
    )
    parser.add_argument(
        "--filter",
        choices=["tcp", "udp", "icmp"],
        default=None,
        metavar="PROTO",
        help="Show only packets of this protocol: tcp | udp | icmp  (default: show all)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help="Stop after printing N packets (default: print all)",
    )
    parser.add_argument(
        "--no-ports",
        action="store_true",
        help="Hide port numbers from the output (show IP only)",
    )

    return parser


# ── Main logic ────────────────────────────────────────────────────────────────

def main() -> None:
    """
    Main function: parse arguments, iterate packets, display results.
    """
    parser = build_arg_parser()
    args   = parser.parse_args()

    pcap_path   = args.pcap_file
    proto_filter = args.filter.upper() if args.filter else None  # e.g. "TCP"
    limit        = args.limit           # int or None
    show_ports   = not args.no_ports    # True by default

    # ── Print startup banner ──────────────────────────────────────────────────
    print()
    print("=" * 65)
    print("  Python Packet Analyzer")
    print(f"  File    : {pcap_path}")
    print(f"  Filter  : {proto_filter if proto_filter else 'ALL protocols'}")
    print(f"  Limit   : {limit if limit else 'no limit'}")
    print(f"  Ports   : {'shown' if show_ports else 'hidden'}")
    print("=" * 65)

    # Column headers
    # The widths are chosen to line up nicely for typical IPv4 + port values
    print(
        f"\n  {'#':>5}  {'Time':>12}  {'Protocol':>8}  "
        f"{'Source':<22}  {'Destination':<22}"
    )
    print("  " + "-" * 61)

    # ── Per-packet processing ─────────────────────────────────────────────────
    stats         = ProtocolStats()
    printed_count = 0   # how many lines we've printed (respects --limit)

    try:
        for pkt in read_pcap(pcap_path):
            proto = pkt["protocol"]

            # Count EVERY packet regardless of the filter, so the stats
            # summary at the end reflects the real contents of the file.
            stats.record(proto)

            # Decide whether to print this packet
            # Skip if --filter is set and doesn't match
            if proto_filter and proto != proto_filter:
                continue

            # Stop printing if we've hit the --limit
            if limit is not None and printed_count >= limit:
                continue  # keep counting, just stop printing

            src = format_address(pkt["src_ip"], pkt["src_port"], show_ports)
            dst = format_address(pkt["dst_ip"], pkt["dst_port"], show_ports)
            ts  = format_timestamp(pkt["timestamp"])

            # Packet number is based on total seen (all protocols), so
            # numbering stays consistent with the file even when filtering.
            pkt_num = stats.total()

            print(
                f"  {pkt_num:>5}  {ts:>12}  {proto:>8}  "
                f"{src:<22}  {dst:<22}"
            )
            printed_count += 1

    except FileNotFoundError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    # ── Summary ───────────────────────────────────────────────────────────────
    if proto_filter and printed_count == 0:
        print(f"\n  (no {proto_filter} packets found in this capture)")

    stats.print_summary()


# ── Entry point guard ─────────────────────────────────────────────────────────
# This block only runs when you execute this file directly:
#   python main.py test_dpi.pcap
# It does NOT run if another file does "import main".
if __name__ == "__main__":
    main()
