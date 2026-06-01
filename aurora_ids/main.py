from __future__ import annotations

import sys
import signal
import click
from loguru import logger
from scapy.all import Packet
from scapy.layers.inet import IP

from aurora_ids.config.settings import settings
from aurora_ids.capture.packet_capture import PacketCapture
from aurora_ids.detection.rule_engine import RuleEngine
from aurora_ids.detection.anomaly_detector import AnomalyDetector
from aurora_ids.alerts.alert_manager import AlertManager


def _configure_logging() -> None:
    logger.remove()
    logger.add(sys.stderr, level=settings.log_level, colorize=True,
               format="<green>{time:HH:mm:ss}</green> | <level>{level}</level> | {message}")
    logger.add(settings.log_file, level="DEBUG", rotation="10 MB", retention="7 days")


def _build_engine() -> tuple[RuleEngine, AnomalyDetector, AlertManager]:
    rules = RuleEngine(settings.rules_path)
    anomaly = AnomalyDetector(
        port_scan_window=settings.port_scan_window,
        port_scan_limit=settings.port_scan_limit,
        brute_force_window=settings.brute_force_window,
        brute_force_limit=settings.brute_force_limit,
    )
    alerts = AlertManager(
        webhook_url=settings.alert_webhook,
        token=settings.alert_webhook_token,
    )
    return rules, anomaly, alerts


@click.command()
@click.option("--interface", "-i", default=None, help="Network interface to sniff")
@click.option("--filter", "-f", "pkt_filter", default="ip", help="BPF filter string")
def cli(interface: str | None, pkt_filter: str) -> None:
    """Aurora IDS — DIY intrusion detection for Spring Boot services."""
    _configure_logging()

    iface = interface or settings.interface
    rules, anomaly, alerts = _build_engine()

    def handle(pkt: Packet) -> None:
        src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"

        for rule in rules.evaluate(pkt):
            alerts.from_rule(src_ip, rule)

        for event in anomaly.analyze(pkt):
            alerts.from_anomaly(event)

    capture = PacketCapture(interface=iface, handler=handle)

    def _shutdown(sig, frame):  # noqa: ANN001
        logger.info("Shutting down...")
        capture.stop()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    capture.start(packet_filter=pkt_filter)


if __name__ == "__main__":
    cli()
