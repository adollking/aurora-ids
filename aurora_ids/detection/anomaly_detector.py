from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass
from scapy.all import Packet
from scapy.layers.inet import IP, TCP


@dataclass
class AnomalyEvent:
    kind: str          # PORT_SCAN | BRUTE_FORCE
    src_ip: str
    detail: str
    severity: str = "HIGH"


class AnomalyDetector:
    def __init__(self, port_scan_window: int, port_scan_limit: int,
                 brute_force_window: int, brute_force_limit: int):
        self._ps_window = port_scan_window
        self._ps_limit = port_scan_limit
        self._bf_window = brute_force_window
        self._bf_limit = brute_force_limit

        # src_ip -> list of (timestamp, dst_port)
        self._port_hits: dict[str, list[tuple[float, int]]] = defaultdict(list)
        # src_ip -> list of timestamps for SYN to auth ports
        self._syn_hits: dict[str, list[float]] = defaultdict(list)

        self._AUTH_PORTS = {22, 23, 3389, 5900, 8080, 8443}

    def analyze(self, pkt: Packet) -> list[AnomalyEvent]:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            return []

        events: list[AnomalyEvent] = []
        now = time.monotonic()
        src = pkt[IP].src
        dport = pkt[TCP].dport
        flags = pkt.sprintf("%TCP.flags%")

        # port scan detection
        hits = self._port_hits[src]
        hits.append((now, dport))
        cutoff = now - self._ps_window
        self._port_hits[src] = [(t, p) for t, p in hits if t >= cutoff]
        unique_ports = {p for _, p in self._port_hits[src]}
        if len(unique_ports) >= self._ps_limit:
            events.append(AnomalyEvent(
                kind="PORT_SCAN",
                src_ip=src,
                detail=f"{len(unique_ports)} ports in {self._ps_window}s",
            ))
            self._port_hits[src].clear()

        # brute-force detection on SYN to auth ports
        if "S" in flags and "A" not in flags and dport in self._AUTH_PORTS:
            syns = self._syn_hits[src]
            syns.append(now)
            cutoff = now - self._bf_window
            self._syn_hits[src] = [t for t in syns if t >= cutoff]
            if len(self._syn_hits[src]) >= self._bf_limit:
                events.append(AnomalyEvent(
                    kind="BRUTE_FORCE",
                    src_ip=src,
                    detail=f"{len(self._syn_hits[src])} SYNs to port {dport} in {self._bf_window}s",
                    severity="CRITICAL",
                ))
                self._syn_hits[src].clear()

        return events
