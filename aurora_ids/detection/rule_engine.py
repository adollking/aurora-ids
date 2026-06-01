from __future__ import annotations

import yaml
from dataclasses import dataclass, field
from pathlib import Path
from loguru import logger
from scapy.all import Packet
from scapy.layers.inet import IP, TCP, UDP


@dataclass
class Rule:
    id: str
    description: str
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    src_ips: list[str] = field(default_factory=list)
    dst_ports: list[int] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)
    tcp_flags: str | None = None

    def matches(self, pkt: Packet) -> bool:
        if not pkt.haslayer(IP):
            return False

        ip = pkt[IP]

        if self.src_ips and ip.src not in self.src_ips:
            return False

        proto = None
        port = None
        flags = None

        if pkt.haslayer(TCP):
            proto = "TCP"
            port = pkt[TCP].dport
            flags = pkt.sprintf("%TCP.flags%")
        elif pkt.haslayer(UDP):
            proto = "UDP"
            port = pkt[UDP].dport

        if self.protocols and proto not in self.protocols:
            return False
        if self.dst_ports and port not in self.dst_ports:
            return False
        if self.tcp_flags and self.tcp_flags not in (flags or ""):
            return False

        return True


class RuleEngine:
    def __init__(self, rules_path: Path):
        self.rules: list[Rule] = []
        self._load(rules_path)

    def _load(self, path: Path) -> None:
        if not path.exists():
            logger.warning(f"Rules file not found: {path}")
            return
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        for r in data.get("rules", []):
            self.rules.append(Rule(**r))
        logger.info(f"Loaded {len(self.rules)} rule(s) from {path}")

    def evaluate(self, pkt: Packet) -> list[Rule]:
        return [r for r in self.rules if r.matches(pkt)]
