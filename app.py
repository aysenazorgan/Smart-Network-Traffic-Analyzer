from pathlib import Path
from tempfile import TemporaryDirectory

import streamlit as st

from generate_traffic import generate_sample_traffic
from packet_reader import read_packets
from protocol_classifier import classify_packets
from traffic_statistics import traffic_overview
from anomaly_detector import detect_anomalies
from visualizations import (
    protocol_chart,
    service_chart,
    source_chart,
    traffic_chart
)


st.set_page_config(
    page_title="Smart Network Traffic Analyzer",
    page_icon="🌐",
    layout="wide"
)

st.title("Smart Network Traffic Analyzer")
st.write("Analyze network packets and visualize traffic patterns.")

st.sidebar.header("Analysis Settings")

uploaded_file = st.sidebar.file_uploader(
    "Upload a PCAP file",
    type=["pcap"]
)

packet_size = st.sidebar.number_input(
    "Packet size threshold",
    min_value=1,
    value=1500
)

packet_rate = st.sidebar.number_input(
    "Packet rate threshold",
    min_value=1,
    value=100
)

port_limit = st.sidebar.number_input(
    "Unique destination port threshold",
    min_value=1,
    value=20
)

try:
    with TemporaryDirectory() as directory:
        path = Path(directory) / "traffic.pcap"

        if uploaded_file is not None:
            path.write_bytes(uploaded_file.getvalue())
        else:
            generate_sample_traffic(path)
            st.info("Currently analyzing synthetic network traffic.")

        data = read_packets(path)

    if data.empty:
        st.warning("No supported IP packets found.")
        st.stop()

    data = classify_packets(data)
    overview = traffic_overview(data)

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Packets",
        overview["total_packets"]
    )

    col2.metric(
        "Total Bytes",
        overview["total_bytes"]
    )

    col3.metric(
        "Average Packet Size",
        f"{overview['average_packet_size']:.1f} B"
    )

    col4.metric(
        "Unique Source IPs",
        overview["unique_sources"]
    )

    st.divider()

    left, right = st.columns(2)

    with left:
        st.plotly_chart(protocol_chart(data))
        st.plotly_chart(source_chart(data))

    with right:
        st.plotly_chart(service_chart(data))
        st.plotly_chart(traffic_chart(data))

    st.subheader("Network Anomaly Detection")

    anomalies = detect_anomalies(
        data,
        packet_size_limit=packet_size,
        packet_rate_limit=packet_rate,
        unique_port_limit=port_limit
    )

    if anomalies.empty:
        st.info("No anomalies detected by the configured rules.")
    else:
        st.warning(f"{len(anomalies)} anomalies detected.")
        st.dataframe(anomalies)

    st.subheader("Network Packet Records")
    st.dataframe(data)

    st.download_button(
        label="Download Analysis as CSV",
        data=data.to_csv(index=False),
        file_name="network_analysis.csv",
        mime="text/csv"
    )

except Exception as error:
    st.error(f"Unable to analyze network traffic: {error}")

st.divider()

st.caption(
    "Educational network analysis tool. "
    "Only analyze authorized network captures. "
    "Detected anomalies do not confirm security threats."
)
