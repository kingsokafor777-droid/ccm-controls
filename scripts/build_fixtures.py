"""Build sealed deterministic control-pack and resource fixtures without I/O dependencies."""

from __future__ import annotations

import json
from pathlib import Path

from ccm_controls.models import (
    ControlPack,
    MappingProvenance,
    MappingRelation,
    Predicate,
    PredicateKind,
    ResourceDocument,
    Severity,
    TechnicalControl,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
REVIEWED_AT = "2026-08-21T17:42:00Z"


def dump(name: str, payload: object) -> None:
    (FIXTURES / name).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    FIXTURES.mkdir(exist_ok=True)
    identity_control = TechnicalControl(
        control_id="identity_mfa_required",
        control_version="1.0.0",
        title="Require multi-factor authentication for identities",
        intent="Ensure identities in the supplied scope report enabled MFA.",
        resource_kind="cloud_identity",
        selector=Predicate(kind=PredicateKind.EQUALS, path="provider", value="aws"),
        assertion=Predicate(kind=PredicateKind.EQUALS, path="mfa_enabled", value=True),
        severity=Severity.HIGH,
        remediation_sla_days=14,
        mappings=(
            MappingProvenance(
                framework_id="nist_csf",
                framework_version="2.0",
                external_control_id="PR.AA-01",
                relation=MappingRelation.SUPPORTS,
                source_reference="https://www.nist.gov/cyberframework",
                reviewed_by="security_engineering",
                reviewed_at=REVIEWED_AT,
            ),
        ),
    )
    encryption_control = TechnicalControl(
        control_id="storage_encryption_required",
        control_version="1.0.0",
        title="Require encryption at rest for storage resources",
        intent="Ensure supplied storage resources report encryption at rest enabled.",
        resource_kind="cloud_storage",
        assertion=Predicate(kind=PredicateKind.EQUALS, path="encryption_at_rest", value=True),
        severity=Severity.HIGH,
        remediation_sla_days=14,
    )
    pack = ControlPack(
        pack_id="cloud_baseline",
        pack_version="1.0.0",
        title="Cloud baseline technical controls",
        controls=(identity_control, encryption_control),
    ).seal()
    resources = (
        ResourceDocument(
            resource_id="identity_alice",
            resource_kind="cloud_identity",
            attributes={"provider": "aws", "mfa_enabled": True},
        ),
        ResourceDocument(
            resource_id="identity_bob",
            resource_kind="cloud_identity",
            attributes={"provider": "aws", "mfa_enabled": False},
        ),
        ResourceDocument(
            resource_id="identity_carla",
            resource_kind="cloud_identity",
            attributes={"provider": "azure", "mfa_enabled": False},
        ),
        ResourceDocument(
            resource_id="storage_public_assets",
            resource_kind="cloud_storage",
            attributes={"encryption_at_rest": False},
        ),
    )
    dump("cloud-baseline.pack.json", pack.model_dump(mode="json"))
    dump("resource-inventory.json", [resource.model_dump(mode="json") for resource in resources])


if __name__ == "__main__":
    main()
