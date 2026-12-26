"""Batch-level rules, checked with hand-built packets."""
import unittest

from scapy.layers.inet import IP, TCP, UDP

from capture.simulator import TrafficSimulator
from features.extractor import extract_flow_features


def label(packets):
    simulator = TrafficSimulator.__new__(TrafficSimulator)
    for i, packet in enumerate(packets):
        packet.time = i * 0.001
    return simulator._detect_aggregate_flood(extract_flow_features(packets))


def syn(src, dst, port, sport=50000):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=port, flags="S")


class BatchRules(unittest.TestCase):
    def test_port_scan(self):
        packets = [syn("10.0.0.5", "10.0.0.9", port) for port in range(20, 60)]
        self.assertEqual(label(packets), (True, "Potential Port Scan"))

    def test_host_sweep(self):
        packets = [syn("10.0.0.5", f"10.0.0.{host}", 22) for host in range(10, 40)]
        self.assertEqual(label(packets), (True, "Potential Port Scan"))

    def test_syn_flood_is_not_a_scan(self):
        packets = [syn("10.0.0.5", "10.0.0.9", 80, sport) for sport in range(20000, 20200)]
        self.assertEqual(label(packets), (True, "Potential DDoS / SYN Flood"))

    def test_browsing_many_sites_is_normal(self):
        packets = []
        for i in range(20):
            site = f"93.184.216.{i + 1}"
            packets.append(IP(src="10.0.0.5", dst="1.1.1.1") / UDP(sport=40000 + i, dport=53))
            packets.append(syn("10.0.0.5", site, 443, 50000 + i))
            packets.append(IP(src=site, dst="10.0.0.5") / TCP(sport=443, dport=50000 + i, flags="SA"))
            packets += [IP(src="10.0.0.5", dst=site) / TCP(sport=50000 + i, dport=443, flags="A") for _ in range(4)]
        self.assertEqual(label(packets), (False, ""))


if __name__ == "__main__":
    unittest.main()
