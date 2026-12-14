TCP_SERVICES = {
    20: "FTP",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS"
}

UDP_SERVICES = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    443: "QUIC"
}


def classify_packet(packet):
    """Identify likely network services."""

    protocol = packet["protocol"]

    if packet["is_dns"]:
        return "DNS"

    if protocol == "ICMP":
        return "ICMP"

    if protocol == "TCP":
        services = TCP_SERVICES
    elif protocol == "UDP":
        services = UDP_SERVICES
    else:
        return "Other"

    for port in [
        packet["destination_port"],
        packet["source_port"]
    ]:
        if port in services:
            return services[port]

    return protocol


def classify_packets(data):
    """Classify all packets in a dataset."""

    df = data.copy()

    if df.empty:
        df["service"] = []
        return df

    df["service"] = df.apply(
        classify_packet,
        axis=1
    )

    return df
