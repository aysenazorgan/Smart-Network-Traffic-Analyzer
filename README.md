# Smart Network Traffic Analyzer

A Python dashboard for exploring offline network packet captures, summarizing traffic patterns and flagging potential anomalies. Built with Scapy, Pandas, Plotly and Streamlit.

## Features

- Generate 100 synthetic TCP, UDP/DNS and ICMP packets without transmitting traffic.
- Read IPv4 and IPv6 packets from PCAP files and extract metadata.
- Infer likely network services from transport protocols, ports and decoded DNS layers.
- Explore packet counts, byte totals, source addresses and traffic over time.
- Flag large packets, high packet rates and destination-port diversity using configurable thresholds.
- Visualize results interactively and export packet metadata as CSV.

## Getting started

Requires Python 3.11 or 3.12 (the CI configuration uses Python 3.11).

```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

The dashboard opens with synthetic example traffic. Optionally upload an authorized `.pcap` capture using the sidebar. To generate a standalone example capture:

```bash
python generate_traffic.py
```

The generated capture contains 100 packets: 50 TCP, 30 UDP/DNS and 20 ICMP, from three documentation-range source IP addresses.

## Project structure

| File | Purpose |
| --- | --- |
| `generate_traffic.py` | Offline synthetic PCAP generation |
| `packet_reader.py` | Packet metadata extraction |
| `protocol_classifier.py` | Likely service classification |
| `traffic_statistics.py` | Traffic aggregation and statistics |
| `anomaly_detector.py` | Configurable rule-based anomaly detection |
| `visualizations.py` | Interactive Plotly charts |
| `app.py` | Streamlit dashboard and CSV export |
| `test_network_analyzer.py` | Automated unit and integration tests |
| `requirements.txt` | Python dependencies |
| `.github/workflows/tests.yml` | GitHub Actions test workflow |

## Tests

```bash
python -m unittest -v test_network_analyzer
```

The test suite checks packet counts, protocol and service distribution, aggregate statistics, source ranking, time aggregation and anomaly detection. GitHub Actions is configured to run the suite on pushes and pull requests, followed by a dashboard smoke test. See the **Actions** tab for actual results.

## Scope and limitations

- This is an educational offline analyzer, not a production intrusion detection system.
- Port-based service labels are estimates; for example, TCP port 443 does not prove that TLS/HTTPS traffic is present.
- Anomaly rules are heuristic and can produce false positives and false negatives.
- Non-IP frames are skipped; not all IPv6 transport protocols are explicitly classified.
- The current implementation processes captured metadata in memory, so very large captures may require additional safeguards.
- Analyze only captures you are authorized to access. Captures and exported CSVs can contain sensitive metadata; do not commit them to public repositories.

## License

MIT. See the repository's `LICENSE` file.
