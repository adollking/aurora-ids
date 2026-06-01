from __future__ import annotations

import os
import yaml
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

_BASE = Path(__file__).resolve().parents[2]


def _load_yaml(path: Path) -> dict:
    if path.exists():
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


class Settings:
    def __init__(self):
        cfg = _load_yaml(_BASE / "config.yaml")

        self.interface: str = os.getenv("IDS_INTERFACE", cfg.get("interface", "eth0"))
        self.rules_path: Path = _BASE / os.getenv("IDS_RULES", cfg.get("rules", "rules/default_rules.yaml"))
        self.log_level: str = os.getenv("IDS_LOG_LEVEL", cfg.get("log_level", "INFO"))
        self.log_file: str = os.getenv("IDS_LOG_FILE", cfg.get("log_file", "logs/aurora-ids.log"))

        alert_cfg = cfg.get("alerts", {})
        self.alert_webhook: str | None = os.getenv("IDS_WEBHOOK_URL", alert_cfg.get("webhook_url"))
        self.alert_webhook_token: str | None = os.getenv("IDS_WEBHOOK_TOKEN", alert_cfg.get("token"))

        thresh = cfg.get("thresholds", {})
        self.port_scan_window: int = int(os.getenv("IDS_PS_WINDOW", thresh.get("port_scan_window", 10)))
        self.port_scan_limit: int = int(os.getenv("IDS_PS_LIMIT", thresh.get("port_scan_limit", 20)))
        self.brute_force_window: int = int(os.getenv("IDS_BF_WINDOW", thresh.get("brute_force_window", 60)))
        self.brute_force_limit: int = int(os.getenv("IDS_BF_LIMIT", thresh.get("brute_force_limit", 10)))


settings = Settings()
