from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "risk_config.yaml"


@dataclass(frozen=True)
class RiskConfig:
    raw: dict[str, Any]

    @property
    def thresholds(self) -> dict[str, int]:
        t = self.raw["thresholds"]
        return {
            "allow_max": int(t["allow_max"]),
            "low_threshold": int(t["low_threshold"]),
            "high_threshold": int(t["high_threshold"]),
            "min_score": int(t["min_score"]),
            "max_score": int(t["max_score"]),
        }

    @property
    def weights(self) -> dict[str, Any]:
        return self.raw["weights"]

    @property
    def baseline(self) -> dict[str, Any]:
        return self.raw["baseline"]

    @property
    def device_trust(self) -> dict[str, Any]:
        return self.raw["device_trust"]

    @property
    def inspection(self) -> dict[str, Any]:
        return self.raw["inspection"]

    @property
    def approval(self) -> dict[str, Any]:
        return self.raw["approval"]


def load_risk_config(config_path: str | Path | None = None) -> RiskConfig:
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid risk config format in {path}")
    for section in ("thresholds", "weights", "baseline", "device_trust", "inspection", "approval"):
        if section not in data:
            raise ValueError(f"Missing required config section '{section}' in {path}")
    return RiskConfig(raw=data)
