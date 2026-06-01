from collections.abc import Callable
from scapy.all import sniff, Packet
from loguru import logger


class PacketCapture:
    def __init__(self, interface: str, handler: Callable[[Packet], None]):
        self.interface = interface
        self.handler = handler
        self._running = False

    def start(self, packet_filter: str = "ip") -> None:
        self._running = True
        logger.info(f"Capturing on interface '{self.interface}' with filter '{packet_filter}'")
        sniff(
            iface=self.interface,
            filter=packet_filter,
            prn=self._dispatch,
            store=False,
            stop_filter=lambda _: not self._running,
        )

    def stop(self) -> None:
        self._running = False
        logger.info("Capture stopped")

    def _dispatch(self, pkt: Packet) -> None:
        try:
            self.handler(pkt)
        except Exception as exc:
            logger.error(f"Handler error: {exc}")
