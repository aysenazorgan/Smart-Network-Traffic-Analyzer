import pandas as pd


def traffic_overview(data):
    """Calculate overall network traffic statistics."""

    return {
        "total_packets": len(data),
        "total_bytes": int(data["length"].sum()),
        "average_packet_size": (
            float(data["length"].mean())
            if not data.empty else 0
        ),
        "unique_sources": data["source_ip"].nunique(),
        "unique_destinations": data["destination_ip"].nunique()
    }


def protocol_distribution(data):
    """Calculate packet distribution by protocol."""

    return data["protocol"].value_counts().reset_index(
        name="packet_count"
    ).rename(columns={"index": "protocol"})


def service_distribution(data):
    """Calculate packet distribution by network service."""

    return data["service"].value_counts().reset_index(
        name="packet_count"
    ).rename(columns={"index": "service"})


def top_sources(data, limit=10):
    """Identify the most active source IP addresses."""

    return data.groupby("source_ip").agg(
        packet_count=("length", "count"),
        total_bytes=("length", "sum")
    ).sort_values(
        "packet_count", ascending=False
    ).head(limit).reset_index()


def traffic_over_time(data):
    """Calculate network traffic per second."""

    df = data.copy()

    df["time"] = pd.to_datetime(
        df["timestamp"], unit="s", utc=True
    ).dt.floor("s")

    return df.groupby("time").agg(
        packet_count=("length", "count"),
        total_bytes=("length", "sum")
    ).reset_index()
