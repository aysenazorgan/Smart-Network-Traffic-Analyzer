from scapy.all import (
    IP, TCP, UDP, ICMP, DNS, DNSQR, Ether, wrpcap
)
from pathlib import Path
import random


def generate_sample_traffic(output_file="sample_traffic.pcap"):
    """Generate synthetic packets for network analysis."""

    random.seed(42)
    packets = []

    for i in range(50):
        packet = Ether() / IP(
            src="192.0.2.10",
            dst="198.51.100.20"
        ) / TCP(
            sport=random.randint(1024, 65535),
            dport=443,
            flags="S"
        )

        packets.append(packet)

    for i in range(30):
        packet = Ether() / IP(
            src="192.0.2.15",
            dst="198.51.100.53"
        ) / UDP(
            sport=random.randint(1024, 65535),
            dport=53
        ) / DNS(
            rd=1,
            qd=DNSQR(qname="example.com")
        )

        packets.append(packet)

    for i in range(20):
        packet = Ether() / IP(
            src="192.0.2.20",
            dst="198.51.100.30"
        ) / ICMP()

        packets.append(packet)

    random.shuffle(packets)

    for index, packet in enumerate(packets):
        packet.time = 1700000000 + index * 0.1

    wrpcap(str(output_file), packets)

    return len(packets)


if __name__ == "__main__":
    output = Path(__file__).with_name("sample_traffic.pcap")
    count = generate_sample_traffic(output)

    print(f"Generated {count} sample packets.")
    print(f"Saved to: {output}")
