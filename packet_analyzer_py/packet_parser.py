"""
packet_parser.py
----------------
Responsible for reading a .pcap file and extracting individual packet details.

This module mirrors the role of packet_parser.cpp + pcap_reader.cpp from the
original C++ project.  Instead of raw byte manipulation we use the 'dpkt'
library, which handles all the header parsing for us.
"""

import socket
import dpkt


# ── Protocol constants (same values as the original types.h) ─────────────────
PROTO_ICMP = 1
PROTO_TCP  = 6
PROTO_UDP  = 17


def protocol_name(ip_packet: dpkt.ip.IP) -> str:
    """
    Return a human-readable protocol name for the transport layer.

    Parameters
    ----------
    ip_packet : dpkt.ip.IP
        A parsed IPv4 packet.

    Returns
    -------
    str
        "TCP", "UDP", "ICMP", or "OTHER(<number>)".
    """
    proto = ip_packet.p          # raw protocol number (e.g. 6 for TCP)

    if proto == PROTO_TCP:
        return "TCP"
    elif proto == PROTO_UDP:
        return "UDP"
    elif proto == PROTO_ICMP:
        return "ICMP"
    else:
        return f"OTHER({proto})"


def parse_packet(timestamp: float, raw_buf: bytes) -> dict | None:
    """
    Parse a single raw packet buffer captured from the .pcap file.

    Parameters
    ----------
    timestamp : float
        Unix timestamp from the pcap header.
    raw_buf : bytes
        Raw bytes of the captured frame (Ethernet frame).

    Returns
    -------
    dict or None
        A dictionary with packet fields, or None if the frame is not IPv4.

    Dictionary keys
    ---------------
    timestamp   – float  : capture time (Unix seconds)
    src_ip      – str    : source IP address (dotted decimal)
    dst_ip      – str    : destination IP address
    protocol    – str    : "TCP", "UDP", "ICMP", or "OTHER(n)"
    src_port    – int|None : source port (None for non-TCP/UDP)
    dst_port    – int|None : destination port (None for non-TCP/UDP)
    """
    try:
        eth = dpkt.ethernet.Ethernet(raw_buf)
    except Exception:
        return None  # malformed frame – skip it

    # We only care about IPv4 packets
    if not isinstance(eth.data, dpkt.ip.IP):
        return None

    ip = eth.data

    # Convert 4-byte binary IP to dotted-decimal string (e.g. "192.168.1.1")
    src_ip = socket.inet_ntoa(ip.src)
    dst_ip = socket.inet_ntoa(ip.dst)

    proto_str = protocol_name(ip)

    # Extract ports only for TCP and UDP – other protocols don't have ports
    src_port = None
    dst_port = None
    if isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        src_port = ip.data.sport
        dst_port = ip.data.dport

    return {
        "timestamp": timestamp,
        "src_ip":    src_ip,
        "dst_ip":    dst_ip,
        "protocol":  proto_str,
        "src_port":  src_port,
        "dst_port":  dst_port,
    }


def read_pcap(filepath: str):
    """
    Generator that yields parsed packet dictionaries from a .pcap file.

    Using a generator means we never load the whole file into memory at once –
    important for large captures.

    Parameters
    ----------
    filepath : str
        Path to the .pcap file on disk.

    Yields
    ------
    dict
        One parsed-packet dict per IPv4 packet (see parse_packet for keys).
    """
    try:
        fh = open(filepath, "rb")
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Could not find pcap file: '{filepath}'\n"
            "Make sure the path is correct and the file exists."
        )

    with fh:
        reader = dpkt.pcap.Reader(fh)
        for timestamp, raw_buf in reader:
            result = parse_packet(timestamp, raw_buf)
            if result is not None:
                yield result
