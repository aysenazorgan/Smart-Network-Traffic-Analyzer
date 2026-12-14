import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from generate_traffic import generate_sample_traffic
from packet_reader import read_packets
from protocol_classifier import classify_packets
from traffic_statistics import (
    traffic_overview,
    protocol_distribution,
    service_distribution,
    top_sources,
    traffic_over_time
)
from anomaly_detector import detect_anomalies


class TestNetworkAnalyzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.directory = TemporaryDirectory()
        cls.path = Path(cls.directory.name) / "test.pcap"

        generate_sample_traffic(cls.path)

        cls.data = classify_packets(
            read_packets(cls.path)
        )

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_packet_count(self):
        self.assertEqual(len(self.data), 100)

    def test_protocol_distribution(self):
        counts = self.data["protocol"].value_counts()

        self.assertEqual(counts["TCP"], 50)
        self.assertEqual(counts["UDP"], 30)
        self.assertEqual(counts["ICMP"], 20)

    def test_service_classification(self):
        counts = self.data["service"].value_counts()

        self.assertEqual(counts["HTTPS"], 50)
        self.assertEqual(counts["DNS"], 30)
        self.assertEqual(counts["ICMP"], 20)

    def test_traffic_overview(self):
        result = traffic_overview(self.data)

        self.assertEqual(result["total_packets"], 100)
        self.assertEqual(result["unique_sources"], 3)
        self.assertGreater(result["total_bytes"], 0)

    def test_top_sources(self):
        result = top_sources(self.data)

        self.assertEqual(len(result), 3)
        self.assertEqual(result.iloc[0]["packet_count"], 50)

    def test_traffic_over_time(self):
        result = traffic_over_time(self.data)

        self.assertEqual(result["packet_count"].sum(), 100)

    def test_normal_traffic(self):
        result = detect_anomalies(self.data)

        self.assertTrue(result.empty)

    def test_large_packet_detection(self):
        data = self.data.copy()
        data.loc[data.index[0], "length"] = 2000

        result = detect_anomalies(data)

        self.assertIn("Large packet", result["type"].values)

    def test_distribution_totals(self):
        protocols = protocol_distribution(self.data)
        services = service_distribution(self.data)

        self.assertEqual(protocols["packet_count"].sum(), 100)
        self.assertEqual(services["packet_count"].sum(), 100)


if __name__ == "__main__":
    unittest.main()
