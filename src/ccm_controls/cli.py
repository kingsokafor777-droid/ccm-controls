"""Local validation and deterministic control evaluation CLI for ccm-controls."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from .evaluator import evaluate_pack
from .models import ControlPack, ResourceDocument

T = TypeVar("T", bound=BaseModel)


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read valid JSON from {path}") from exc


def _validate(model: type[T], source: Any) -> T:
    try:
        return model.model_validate_json(json.dumps(source))
    except ValidationError as exc:
        raise ValueError(exc.json()) from exc


def _resource_documents(source: Any) -> tuple[ResourceDocument, ...]:
    if not isinstance(source, list):
        raise ValueError("resources input must be a JSON array")
    return tuple(_validate(ResourceDocument, item) for item in source)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ccm-controls",
        description="Validate and deterministically evaluate versioned technical controls.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser(
        "validate-pack",
        help="Validate one control-pack JSON document.",
    )
    validate.add_argument("pack", type=Path)
    evaluate = subparsers.add_parser(
        "evaluate",
        help="Evaluate an enabled control pack over JSON resources.",
    )
    evaluate.add_argument("pack", type=Path)
    evaluate.add_argument("resources", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        pack = _validate(ControlPack, _load_json(args.pack))
        if args.command == "validate-pack":
            payload: dict[str, Any] = {
                "valid": True,
                "pack_id": pack.pack_id,
                "pack_version": pack.pack_version,
                "integrity_valid": pack.verify_integrity(),
            }
        else:
            resources = _resource_documents(_load_json(args.resources))
            results = evaluate_pack(pack.controls, resources)
            payload = {
                "valid": True,
                "pack_id": pack.pack_id,
                "pack_version": pack.pack_version,
                "results": [result.model_dump(mode="json") for result in results],
            }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
        return 0 if payload["valid"] else 1
    except ValueError as exc:
        error = {"valid": False, "error": str(exc)}
        print(json.dumps(error, sort_keys=True, separators=(",", ":")))
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
