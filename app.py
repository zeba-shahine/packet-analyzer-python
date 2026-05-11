""""
app.py
------
Streamlit web interface for the Python Packet Analyzer.
Run with: streamlit run app.py
""""

import streamlit as st
import socket
import dpkt
import pandas as pd
from collections import defaultdict
import plotly.express as px
import plotly.graph_objects as go

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Packet Analyzer",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;600;800&display=swap');

* { font-family: 'Syne', sans-serif; }
code, .mono { font-family: 'JetBrains Mono', monospace; }

/* Dark terminal background */
.stApp {
    background-color: #0a0e1a;
    color: #e2e8f0;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background-color: #0f1628 !important;
    border-right: 1px solid #1e2d4a;
}

/* Metric cards */
div[data-testid="metric-container"] {
    background: linear-gradient(135deg, #0f1628, #162040);
    border: 1px solid #1e3a5f;
    border-radius: 12px;
    padding: 16px;
    box-shadow: 0 4px 20px rgba(0,100,255,0.1);
}

/* Dataframe */
div[data-testid="stDataFrame"] {
    border: 1px solid #1e3a5f;
    border-radius: 8px;
}

/* Headers */
h1, h2, h3 { color: #60a5fa !important; }

/* Protocol badges */
.tcp-badge {
    background: #1e3a5f;
    color: #60a5fa;
    padding: 2px 10px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}
.udp-badge {
    background: #1e3a2f;
    color: #34d399;
    padding: 2px 10px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}

/* Banner */
.banner {
    background: linear-gradient(135deg, #0f1628 0%, #162040 50%, #0f1628 100%);
    border: 1px solid #1e3a5f;
    border-radius: 16px;
    padding: 32px;
    margin-bottom: 24px;
    text-align: center;
    position: relative;
    overflow: hidden;
}
.banner h1 {
    font-size: 2.5rem !important;
    font-weight: 800 !important;
    background: linear-gradient(90deg, #60a5fa, #34d399, #60a5fa);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0 !important;
}
.banner p {
    color: #64748b;
    margin-top: 8px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.85rem;
}

/* IP address styling */
.ip-text {
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    color: #94a3b8;
}

/* Divider */
hr { border-color: #1e2d4a !important; }

/* Buttons */
.stButton button {
    background: linear-gradient(135deg, #1e3a5f, #1e4a5f) !important;
    color: #60a5fa !important;
    border: 1px solid #1e3a5f !important;
    border-radius: 8px !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* Info/success boxes */
.stAlert {
    border-radius: 8px !important;
    border: 1px solid #1e3a5f !important;
}
</style>
""", unsafe_allow_html=True)


# ── Packet parsing functions ──────────────────────────────────────────────────

def parse_pcap(file_bytes: bytes) -> list[dict]:
    """Parse pcap bytes and return list of packet dicts."""
    packets = []
    try:
        reader = dpkt.pcap.Reader(file_bytes)
        for i, (ts, buf) in enumerate(reader, 1):
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data
                src_ip = socket.inet_ntoa(ip.src)
                dst_ip = socket.inet_ntoa(ip.dst)

                if isinstance(ip.data, dpkt.tcp.TCP):
                    proto = "TCP"
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                elif isinstance(ip.data, dpkt.udp.UDP):
                    proto = "UDP"
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                else:
                    proto = f"OTHER({ip.p})"
                    src_port = None
                    dst_port = None

                packets.append({
                    "No":        i,
                    "Protocol":  proto,
                    "Source IP": src_ip,
                    "Src Port":  src_port if src_port else "-",
                    "Dest IP":   dst_ip,
                    "Dst Port":  dst_port if dst_port else "-",
                    "Timestamp": ts,
                })
            except Exception:
                continue
    except Exception as e:
        st.error(f"Error reading pcap: {e}")
    return packets


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("### 🔍 Packet Analyzer")
    st.markdown("---")

    # File upload
    st.markdown("#### 📁 Upload PCAP File")
    uploaded_file = st.file_uploader(
        "Choose a .pcap file",
        type=["pcap", "pcapng"],
        help="Upload your .pcap network capture file"
    )

    st.markdown("---")

    # Filters
    st.markdown("#### 🎛️ Filters")
    proto_filter = st.multiselect(
        "Protocol",
        options=["TCP", "UDP", "OTHER"],
        default=["TCP", "UDP"],
        help="Select protocols to display"
    )

    limit = st.slider(
        "Max packets to show",
        min_value=10,
        max_value=500,
        value=100,
        step=10
    )

    show_ports = st.toggle("Show port numbers", value=True)

    st.markdown("---")
    st.markdown("""
    <div style='color:#475569; font-size:12px; font-family: JetBrains Mono, monospace;'>
    Built with Python + dpkt<br>
    GitHub: zeba-shahine
    </div>
    """, unsafe_allow_html=True)


# ── Main content ──────────────────────────────────────────────────────────────

# Banner
st.markdown("""
<div class="banner">
    <h1>🔍 Packet Analyzer</h1>
    <p>Network traffic analysis tool · reads .pcap files · extracts IP + protocol data</p>
</div>
""", unsafe_allow_html=True)


# Load data
if uploaded_file is not None:
    file_bytes = uploaded_file.read()
    import io
    packets = parse_pcap(io.BytesIO(file_bytes))
    filename = uploaded_file.name
else:
    # Load default test file
    try:
        with open("test_dpi.pcap", "rb") as f:
            import io
            packets = parse_pcap(io.BytesIO(f.read()))
        filename = "test_dpi.pcap (default)"
        st.info("📂 Showing default **test_dpi.pcap** — upload your own file in the sidebar!")
    except FileNotFoundError:
        st.warning("⚠️ Please upload a .pcap file using the sidebar.")
        packets = []

if packets:
    df = pd.DataFrame(packets)

    # ── Metrics row ───────────────────────────────────────────────────────────
    total     = len(df)
    tcp_count = len(df[df["Protocol"] == "TCP"])
    udp_count = len(df[df["Protocol"] == "UDP"])
    unique_ips = df["Source IP"].nunique() + df["Dest IP"].nunique()

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("📦 Total Packets", total)
    with col2:
        st.metric("🔵 TCP Packets", tcp_count, f"{tcp_count/total*100:.1f}%")
    with col3:
        st.metric("🟢 UDP Packets", udp_count, f"{udp_count/total*100:.1f}%")
    with col4:
        st.metric("🌐 Unique IPs", unique_ips)

    st.markdown("---")

    # ── Charts row ────────────────────────────────────────────────────────────
    col_left, col_right = st.columns(2)

    with col_left:
        st.markdown("#### Protocol Distribution")
        proto_counts = df["Protocol"].value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Count"]
        fig = px.pie(
            proto_counts,
            values="Count",
            names="Protocol",
            color_discrete_map={"TCP": "#60a5fa", "UDP": "#34d399"},
            hole=0.5,
        )
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#94a3b8",
            margin=dict(t=20, b=20),
            legend=dict(font=dict(color="#94a3b8"))
        )
        st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.markdown("#### Top Destination IPs")
        top_dst = df["Dest IP"].value_counts().head(8).reset_index()
        top_dst.columns = ["IP", "Count"]
        fig2 = px.bar(
            top_dst,
            x="Count",
            y="IP",
            orientation="h",
            color="Count",
            color_continuous_scale=["#1e3a5f", "#60a5fa"],
        )
        fig2.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#94a3b8",
            margin=dict(t=20, b=20),
            coloraxis_showscale=False,
            yaxis=dict(tickfont=dict(family="JetBrains Mono", size=11)),
        )
        st.plotly_chart(fig2, use_container_width=True)

    st.markdown("---")

    # ── Packet table ──────────────────────────────────────────────────────────
    st.markdown("#### 📋 Packet Details")

    # Apply filters
    filtered_df = df[df["Protocol"].isin(proto_filter)].head(limit)

    if not show_ports:
        display_df = filtered_df[["No", "Protocol", "Source IP", "Dest IP"]].copy()
    else:
        display_df = filtered_df[["No", "Protocol", "Source IP", "Src Port", "Dest IP", "Dst Port"]].copy()

    st.dataframe(
        display_df,
        use_container_width=True,
        height=400,
        column_config={
            "No":        st.column_config.NumberColumn("# ", width="small"),
            "Protocol":  st.column_config.TextColumn("Protocol", width="small"),
            "Source IP": st.column_config.TextColumn("Source IP"),
            "Src Port":  st.column_config.TextColumn("Port", width="small"),
            "Dest IP":   st.column_config.TextColumn("Destination IP"),
            "Dst Port":  st.column_config.TextColumn("Port", width="small"),
        },
        hide_index=True,
    )

    st.caption(f"Showing {len(filtered_df)} of {total} packets · File: {filename}")

    # ── Download button ───────────────────────────────────────────────────────
    st.markdown("---")
    csv = display_df.to_csv(index=False)
    st.download_button(
        label="⬇️ Download Results as CSV",
        data=csv,
        file_name="packet_analysis.csv",
        mime="text/csv"
    )
