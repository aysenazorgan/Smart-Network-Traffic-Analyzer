import pandas as pd


def detect_anomalies(
    data,
    packet_size_limit=1500,
    packet_rate_limit=100,
    unique_port_limit=20
):
    """Detect unusual network traffic patterns."""

    anomalies = []

    columns = [
        "source_ip", "type", "severity", "details"
    ]

    if data.empty:
        return pd.DataFrame(columns=columns)

    # Detect unusually large packets
    large_packets = data[
        data["length"] > packet_size_limit
    ]

    for _, packet in large_packets.iterrows():
        anomalies.append({
            "source_ip": packet["source_ip"],
            "type": "Large packet",
            "severity": "Medium",
            "details": f"Packet size: {packet['length']} bytes"
        })

    # Detect unusually high packet rates
    df = data.copy()

    df["second"] = pd.to_datetime(
        df["timestamp"], unit="s", utc=True
    ).dt.floor("s")

    rates = df.groupby(
        ["source_ip", "second"]
    ).size()

    for (source, second), count in rates.items():
        if count > packet_rate_limit:
            anomalies.append({
                "source_ip": source,
                "type": "High packet rate",
                "severity": "High",
                "details": f"{count} packets per second at {second}"
            })

    # Detect unusual destination port diversity
    ports = df.groupby(
        "source_ip"
    )["destination_port"].nunique()

    for source, count in ports.items():
        if count > unique_port_limit:
            anomalies.append({
                "source_ip": source,
                "type": "High port diversity",
                "severity": "Medium",
                "details": f"{count} unique destination ports"
            })

    return pd.DataFrame(anomalies, columns=columns)
