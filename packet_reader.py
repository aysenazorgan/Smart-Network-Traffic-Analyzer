import pandas as pd
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP, DNS


def read_packets(file_path):
    """Extract network packet information from a PCAP file."""

    records = []

    with PcapReader(str(file_path)) as reader:
        for packet in reader:

            if IP in packet:
                network = packet[IP]
            elif IPv6 in packet:
                network = packet[IPv6]
            else:
                continue

            protocol = "Other"
            source_port = None
            destination_port = None

            if TCP in packet:
                protocol = "TCP"
                source_port = packet[TCP].sport
                destination_port = packet[TCP].dport

            elif UDP in packet:
                protocol = "UDP"
                source_port = packet[UDP].sport
                destination_port = packet[UDP].dport

            elif ICMP in packet:
                protocol = "ICMP"

            records.append({
                "timestamp": float(packet.time),
                "source_ip": network.src,
                "destination_ip": network.dst,
                "protocol": protocol,
                "source_port": source_port,
                "destination_port": destination_port,
                "length": len(packet),
                "is_dns": DNS in packet
            })

    columns = [
        "timestamp", "source_ip", "destination_ip",
        "protocol", "source_port", "destination_port",
        "length", "is_dns"
    ]

    return pd.DataFrame(records, columns=columns)
