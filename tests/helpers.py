from __future__ import annotations

from ccm_controls import (
    ControlPack,
    Lifecycle,
    MappingProvenance,
    MappingRelation,
    Predicate,
    PredicateKind,
    ResourceDocument,
    Severity,
    TechnicalControl,
)

REVIEWED_AT = "2026-08-21T17:42:00Z"


def mapping() -> MappingProvenance:
    return MappingProvenance(
        framework_id="nist_csf",
        framework_version="2.0",
        external_control_id="PR.AA-01",
        relation=MappingRelation.SUPPORTS,
        source_reference="https://www.nist.gov/cyberframework",
        reviewed_by="security_engineering",
        reviewed_at=REVIEWED_AT,
    )


def identity_control(*, lifecycle: Lifecycle = Lifecycle.ENABLED) -> TechnicalControl:
    return TechnicalControl(
        control_id="identity_mfa_required",
        control_version="1.0.0",
        title="Require multi-factor authentication for identities",
        intent="Ensure identities in the supplied scope report enabled MFA.",
        resource_kind="cloud_identity",
        selector=Predicate(kind=PredicateKind.EQUALS, path="provider", value="aws"),
        assertion=Predicate(kind=PredicateKind.EQUALS, path="mfa_enabled", value=True),
        severity=Severity.HIGH,
        remediation_sla_days=14,
        lifecycle=lifecycle,
        mappings=(mapping(),),
    )


def storage_control() -> TechnicalControl:
    return TechnicalControl(
        control_id="storage_encryption_required",
        control_version="1.0.0",
        title="Require encryption at rest for storage resources",
        intent="Ensure supplied storage resources report encryption at rest enabled.",
        resource_kind="cloud_storage",
        assertion=Predicate(kind=PredicateKind.EQUALS, path="encryption_at_rest", value=True),
        severity=Severity.HIGH,
        remediation_sla_days=14,
    )


def resources() -> tuple[ResourceDocument, ...]:
    return (
        ResourceDocument(
            resource_id="identity_alice",
            resource_kind="cloud_identity",
            attributes={"provider": "aws", "mfa_enabled": True, "tier": "production"},
        ),
        ResourceDocument(
            resource_id="identity_bob",
            resource_kind="cloud_identity",
            attributes={"provider": "aws", "mfa_enabled": False, "tier": "development"},
        ),
        ResourceDocument(
            resource_id="identity_carla",
            resource_kind="cloud_identity",
            attributes={"provider": "azure", "mfa_enabled": False, "tier": "production"},
        ),
        ResourceDocument(
            resource_id="storage_public_assets",
            resource_kind="cloud_storage",
            attributes={"encryption_at_rest": False},
        ),
    )


def pack() -> ControlPack:
    return ControlPack(
        pack_id="cloud_baseline",
        pack_version="1.0.0",
        title="Cloud baseline technical controls",
        controls=(identity_control(), storage_control()),
    )
