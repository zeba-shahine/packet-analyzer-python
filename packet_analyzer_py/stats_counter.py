"""
stats_counter.py
----------------
Accumulates and displays protocol statistics.

This mirrors the DPIStats struct from the original types.h, but in plain
Python – no atomic variables needed because we run single-threaded.
"""

from collections import defaultdict


class ProtocolStats:
    """
    Tracks how many packets were seen for each protocol.

    Usage
    -----
    stats = ProtocolStats()
    stats.record("TCP")
    stats.record("UDP")
    print(stats)
    """

    def __init__(self):
        # defaultdict(int) returns 0 for any key that hasn't been set yet
        self._counts: dict[str, int] = defaultdict(int)
        self._total: int = 0

    def record(self, protocol: str) -> None:
        """Increment the counter for the given protocol."""
        self._counts[protocol] += 1
        self._total += 1

    def total(self) -> int:
        """Return the total number of packets recorded."""
        return self._total

    def counts(self) -> dict:
        """Return a plain dict of protocol -> count."""
        return dict(self._counts)

    def print_summary(self) -> None:
        """Print a formatted summary table to stdout."""
        print()
        print("=" * 45)
        print("           PROTOCOL STATISTICS SUMMARY")
        print("=" * 45)
        print(f"  {'Protocol':<12}  {'Packets':>8}  {'Share':>8}")
        print("-" * 45)

        # Sort by count descending so the most common protocol appears first
        for proto, count in sorted(self._counts.items(), key=lambda x: -x[1]):
            pct = (count / self._total * 100) if self._total > 0 else 0
            print(f"  {proto:<12}  {count:>8}  {pct:>7.1f}%")

        print("-" * 45)
        print(f"  {'TOTAL':<12}  {self._total:>8}")
        print("=" * 45)
