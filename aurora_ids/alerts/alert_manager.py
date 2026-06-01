from __future__ import annotations

import time
import requests
from loguru import logger
from dataclasses import dataclass, asdict
from aurora_ids.detection.rule_engine import Rule
from aurora_ids.detection.anomaly_detector import AnomalyEvent


@dataclass
class Alert:
    timestamp: float
    severity: str
    kind: str
    src_ip: str
    detail: str


class AlertManager:
    def __init__(self, webhook_url: str | None = None, token: str | None = None):
        self._webhook = webhook_url
        self._token = token

    def from_rule(self, src_ip: str, rule: Rule) -> None:
        self._emit(Alert(
            timestamp=time.time(),
            severity=rule.severity,
            kind=f"RULE:{rule.id}",
            src_ip=src_ip,
            detail=rule.description,
        ))

    def from_anomaly(self, event: AnomalyEvent) -> None:
        self._emit(Alert(
            timestamp=time.time(),
            severity=event.severity,
            kind=event.kind,
            src_ip=event.src_ip,
            detail=event.detail,
        ))

    def _emit(self, alert: Alert) -> None:
        logger.warning(
            f"[ALERT] {alert.severity} | {alert.kind} | src={alert.src_ip} | {alert.detail}"
        )
        if self._webhook:
            self._post(alert)

    def _post(self, alert: Alert) -> None:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        try:
            resp = requests.post(self._webhook, json=asdict(alert), headers=headers, timeout=5)
            resp.raise_for_status()
        except Exception as exc:
            logger.error(f"Webhook delivery failed: {exc}")
