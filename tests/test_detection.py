import time
import pytest
from unittest.mock import patch, MagicMock
from scapy.layers.inet import IP, TCP
from scapy.packet import Packet

from aurora_ids.detection.anomaly_detector import AnomalyDetector
from aurora_ids.detection.rule_engine import Rule


# ── helpers ──────────────────────────────────────────────────────────────────

def _tcp_pkt(src: str, dport: int, flags: str = "S") -> Packet:
    return IP(src=src, dst="192.168.1.1") / TCP(dport=dport, flags=flags)


# ── rule matching ─────────────────────────────────────────────────────────────

class TestRule:
    def test_matches_src_ip(self):
        rule = Rule(id="R1", description="test", severity="HIGH", src_ips=["1.2.3.4"])
        assert rule.matches(_tcp_pkt("1.2.3.4", 80))

    def test_no_match_wrong_src(self):
        rule = Rule(id="R1", description="test", severity="HIGH", src_ips=["1.2.3.4"])
        assert not rule.matches(_tcp_pkt("9.9.9.9", 80))

    def test_matches_dst_port(self):
        rule = Rule(id="R2", description="test", severity="MEDIUM", dst_ports=[23])
        assert rule.matches(_tcp_pkt("1.1.1.1", 23))

    def test_no_match_wrong_port(self):
        rule = Rule(id="R2", description="test", severity="MEDIUM", dst_ports=[23])
        assert not rule.matches(_tcp_pkt("1.1.1.1", 80))


# ── anomaly detection ─────────────────────────────────────────────────────────

class TestAnomalyDetector:
    def _detector(self):
        return AnomalyDetector(
            port_scan_window=10,
            port_scan_limit=5,
            brute_force_window=60,
            brute_force_limit=3,
        )

    def test_port_scan_triggered(self):
        det = self._detector()
        src = "10.0.0.1"
        events = []
        for port in range(5, 10):
            events.extend(det.analyze(_tcp_pkt(src, port)))
        kinds = [e.kind for e in events]
        assert "PORT_SCAN" in kinds

    def test_port_scan_not_triggered_below_limit(self):
        det = self._detector()
        events = []
        for port in range(1, 4):
            events.extend(det.analyze(_tcp_pkt("10.0.0.2", port)))
        assert not any(e.kind == "PORT_SCAN" for e in events)

    def test_brute_force_triggered(self):
        det = self._detector()
        src = "10.0.0.3"
        events = []
        for _ in range(3):
            events.extend(det.analyze(_tcp_pkt(src, 22, flags="S")))
        assert any(e.kind == "BRUTE_FORCE" for e in events)
