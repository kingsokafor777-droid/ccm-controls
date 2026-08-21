"""Export stable JSON Schema documents for the public ccm-controls v1 contract surface."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ccm_controls.models import ControlPack, ControlResult, ResourceDocument, TechnicalControl

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOT = ROOT / "schemas" / "v1"
MODELS: dict[str, type[Any]] = {
    "control-pack": ControlPack,
    "control-result": ControlResult,
    "resource-document": ResourceDocument,
    "technical-control": TechnicalControl,
}


def main() -> None:
    SCHEMA_ROOT.mkdir(parents=True, exist_ok=True)
    for name, model in MODELS.items():
        schema = json.dumps(
            model.model_json_schema(),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        (SCHEMA_ROOT / f"{name}.schema.json").write_text(schema + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
