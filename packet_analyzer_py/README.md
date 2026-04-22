# Python Packet Analyzer

A clean Python rebuild of the C++ `Packet_analyzer` project.  
Reads a `.pcap` capture file and displays per-packet details plus a protocol summary.

---

## File Structure

```
packet_analyzer_py/
│
├── main.py            ← Entry point – CLI arguments, output formatting
├── packet_parser.py   ← Reads the .pcap file and parses each packet
├── stats_counter.py   ← Counts and summarises packets per protocol
├── requirements.txt   ← pip dependencies (just dpkt)
└── README.md          ← This file
```

**Where to put your pcap file:**  
Place `test_dpi.pcap` (or any other `.pcap` file) in the same folder as `main.py`,
or supply the full path when running the tool.

---

## Prerequisites

- Python 3.10 or newer  
  Download from https://www.python.org/downloads/  
  ✅ Tick **"Add Python to PATH"** during installation on Windows.

---

## Step-by-Step Setup

### Step 1 – Open a terminal

| OS | How |
|----|-----|
| Windows | Press `Win + R`, type `cmd`, press Enter |
| macOS / Linux | Open Terminal |

### Step 2 – Navigate to the project folder

```bash
cd path\to\packet_analyzer_py      # Windows
cd path/to/packet_analyzer_py      # macOS / Linux
```

### Step 3 – Install the only dependency

```bash
pip install -r requirements.txt
```

> **Windows note:** if `pip` is not found, try `python -m pip install -r requirements.txt`

That installs `dpkt` – a lightweight packet-decoding library.  
No other packages are needed.

---

## Running the Analyzer

### Basic – show all packets

```bash
python main.py test_dpi.pcap
```

### Show only TCP packets

```bash
python main.py test_dpi.pcap --filter tcp
```

### Show only UDP packets

```bash
python main.py test_dpi.pcap --filter udp
```

### Limit output to the first 10 packets

```bash
python main.py test_dpi.pcap --limit 10
```

### Combine filter + limit

```bash
python main.py test_dpi.pcap --filter tcp --limit 5
```

### Hide port numbers (show IPs only)

```bash
python main.py test_dpi.pcap --no-ports
```

### See all options

```bash
python main.py --help
```

---

## Sample Expected Output

```
=================================================================
  Python Packet Analyzer
  File    : test_dpi.pcap
  Filter  : ALL protocols
  Limit   : no limit
  Ports   : shown
=================================================================

      #          Time  Protocol  Source                  Destination
  -------------------------------------------------------------
      1  00:00:00.000       TCP  192.168.1.100:54552     142.250.185.206:443
      2  00:00:01.000       TCP  142.250.185.206:443     192.168.1.100:54552
      3  00:00:02.000       TCP  192.168.1.100:54552     142.250.185.206:443
    ...
     74  00:01:13.000       UDP  192.168.1.100:51234     8.8.8.8:53
     77  00:01:16.000       UDP  8.8.8.8:53              192.168.1.100:51234

=============================================
           PROTOCOL STATISTICS SUMMARY
=============================================
  Protocol       Packets     Share
---------------------------------------------
  TCP                 73     94.8%
  UDP                  4      5.2%
---------------------------------------------
  TOTAL               77
=============================================
```

---

## How It Maps to the Original C++ Project

| C++ file | Python equivalent |
|---|---|
| `pcap_reader.cpp / .h` | `packet_parser.py` → `read_pcap()` generator |
| `packet_parser.cpp / .h` | `packet_parser.py` → `parse_packet()` function |
| `types.h` (DPIStats) | `stats_counter.py` → `ProtocolStats` class |
| `main_simple.cpp` | `main.py` → `main()` function |

The C++ code manually unpacked binary header bytes using struct offsets.  
Python's `dpkt` library does the same thing under the hood, but exposes a clean
object-oriented API so we can write `ip.src` instead of `data[12:16]`.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `python: command not found` | Use `python3` instead of `python` |
| `pip: command not found` | Use `python -m pip install ...` |
| `ModuleNotFoundError: dpkt` | Run `pip install -r requirements.txt` again |
| `FileNotFoundError: test_dpi.pcap` | Make sure the pcap file is in the same folder, or supply the full path |
| Permission error on Windows | Run the terminal as Administrator |
