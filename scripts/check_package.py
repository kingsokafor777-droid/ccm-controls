"""Verify that the local wheel includes public source and excludes development-only material."""

from __future__ import annotations

from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
WHEELS = sorted((ROOT / "dist").glob("ccm_controls-*.whl"))


def main() -> None:
    if len(WHEELS) != 1:
        raise SystemExit("expected exactly one ccm-controls wheel")
    with ZipFile(WHEELS[0]) as archive:
        contents = set(archive.namelist())
    required = {
        "ccm_controls/__init__.py",
        "ccm_controls/canonical.py",
        "ccm_controls/cli.py",
        "ccm_controls/evaluator.py",
        "ccm_controls/models.py",
    }
    missing = sorted(required - contents)
    prohibited_prefixes = ("tests/", "fixtures/", ".github/")
    prohibited = sorted(item for item in contents if item.startswith(prohibited_prefixes))
    if missing or prohibited:
        message = f"wheel content validation failed: missing={missing}, prohibited={prohibited}"
        raise SystemExit(message)
    print(f"VALID wheel={WHEELS[0].name} files={len(contents)}")


if __name__ == "__main__":
    main()
