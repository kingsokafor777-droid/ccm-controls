from __future__ import annotations

import json
from pathlib import Path

from ccm_controls.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_cli_validates_sealed_pack_and_evaluates_resources(capsys: object) -> None:
    pack = ROOT / "fixtures" / "cloud-baseline.pack.json"
    resources = ROOT / "fixtures" / "resource-inventory.json"
    assert main(["validate-pack", str(pack)]) == 0
    assert json.loads(capsys.readouterr().out)["integrity_valid"] is True  # type: ignore[attr-defined]
    assert main(["evaluate", str(pack), str(resources)]) == 0
    output = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert {result["status"] for result in output["results"]} == {"partial", "fail"}


def test_cli_rejects_malformed_pack_and_non_array_resources(capsys: object, tmp_path: Path) -> None:
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{", encoding="utf-8")
    assert main(["validate-pack", str(malformed)]) == 2
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]
    invalid_pack = tmp_path / "invalid-pack.json"
    invalid_pack.write_text("[]", encoding="utf-8")
    assert main(["validate-pack", str(invalid_pack)]) == 2
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]
    resources = tmp_path / "resources.json"
    resources.write_text("{}", encoding="utf-8")
    assert (
        main(["evaluate", str(ROOT / "fixtures" / "cloud-baseline.pack.json"), str(resources)]) == 2
    )
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]
    schemas = ROOT / "schemas" / "v1"
    assert {item.name for item in schemas.glob("*.schema.json")} == {
        "control-pack.schema.json",
        "control-result.schema.json",
        "resource-document.schema.json",
        "technical-control.schema.json",
    }
