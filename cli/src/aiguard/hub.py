"""Locate and read assets from the central agent-quality-framework hub."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


def resolve_hub_dir() -> Path:
    """Resolve the Policy & Harness Hub directory in priority order.

    1. AIGUARD_HUB_DIR environment variable
    2. Parent repo containing this installed package (editable / local checkout)
    3. ~/.aiguard-hub default user checkout
    """
    env_dir = os.environ.get("AIGUARD_HUB_DIR")
    if env_dir:
        candidate = Path(env_dir).expanduser().resolve()
        if (candidate / "policies").is_dir():
            return candidate

    # cli/src/aiguard/hub.py -> parents[3] is repo root
    pkg_repo = Path(__file__).resolve().parents[3]
    if (pkg_repo / "policies").is_dir():
        return pkg_repo

    home_hub = Path.home() / ".aiguard-hub"
    if (home_hub / "policies").is_dir():
        return home_hub

    return pkg_repo


def load_yaml_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}, got {type(data).__name__}")
    return data
