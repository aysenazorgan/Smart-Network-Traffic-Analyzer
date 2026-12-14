import plotly.express as px

from traffic_statistics import (
    protocol_distribution,
    service_distribution,
    top_sources,
    traffic_over_time
)


def protocol_chart(data):
    """Visualize network protocol distribution."""

    summary = protocol_distribution(data)

    return px.pie(
        summary,
        names="protocol",
        values="packet_count",
        title="Network Protocol Distribution",
        hole=0.4
    )


def service_chart(data):
    """Visualize network service distribution."""

    summary = service_distribution(data)

    return px.bar(
        summary,
        x="service",
        y="packet_count",
        color="service",
        title="Network Service Distribution"
    )


def source_chart(data):
    """Visualize the most active source IP addresses."""

    summary = top_sources(data)

    return px.bar(
        summary,
        x="source_ip",
        y="packet_count",
        color="total_bytes",
        title="Most Active Source IP Addresses"
    )


def traffic_chart(data):
    """Visualize network traffic over time."""

    summary = traffic_over_time(data)

    return px.line(
        summary,
        x="time",
        y="packet_count",
        markers=True,
        title="Network Traffic Over Time",
        labels={
            "time": "Timestamp",
            "packet_count": "Packets per Second"
        }
    )
