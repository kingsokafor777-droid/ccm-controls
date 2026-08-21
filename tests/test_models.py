from __future__ import annotations

import pytest
from pydantic import ValidationError

from ccm_controls import (
    ControlPack,
    ControlResult,
    FailureDetail,
    MappingProvenance,
    Predicate,
    PredicateKind,
    ResourceDocument,
    ResultStatus,
    Severity,
    TechnicalControl,
)

from .helpers import REVIEWED_AT, identity_control, mapping, pack, storage_control


def test_predicate_shape_is_closed_and_control_hash_is_deterministic() -> None:
    with pytest.raises(ValidationError):
        Predicate(kind=PredicateKind.ALL)
    with pytest.raises(ValidationError):
        Predicate(kind=PredicateKind.EQUALS, path="enabled")
    with pytest.raises(ValidationError):
        Predicate(kind=PredicateKind.IN, path="tier")
    assert identity_control().content_hash == identity_control().content_hash


def test_control_mapping_pack_and_resource_integrity_rules() -> None:
    duplicate_mapping = mapping()
    duplicate_control = identity_control().model_dump()
    duplicate_control["mappings"] = (duplicate_mapping, duplicate_mapping)
    with pytest.raises(ValidationError):
        TechnicalControl(**duplicate_control)
    sealed = pack().seal()
    assert sealed.verify_integrity()
    changed = sealed.model_copy(update={"title": "changed"})
    assert not changed.verify_integrity()
    with pytest.raises(ValidationError):
        ControlPack(
            pack_id="duplicate_pack",
            pack_version="1.0.0",
            title="Duplicate controls",
            controls=(identity_control(), identity_control()),
        )
    with pytest.raises(ValidationError):
        ControlPack(
            pack_id="empty_pack",
            pack_version="1.0.0",
            title="Empty controls",
            controls=(),
        )
    with pytest.raises(ValidationError):
        ResourceDocument(
            resource_id="unsafe_float",
            resource_kind="cloud_identity",
            attributes={"score": 1.5},
        )
    with pytest.raises(ValidationError):
        MappingProvenance(
            framework_id="nist_csf",
            framework_version="2.0",
            external_control_id="PR.AA-01",
            relation="supports",
            source_reference="reference",
            reviewed_by="security_engineering",
            reviewed_at=REVIEWED_AT,
            unexpected="forbidden",
        )


def test_control_result_count_and_status_invariants() -> None:
    control = storage_control()
    failure = FailureDetail(
        resource_id="storage_public_assets",
        predicate_hash="sha256:" + ("0" * 64),
    )
    with pytest.raises(ValidationError):
        ControlResult(
            control_id=control.control_id,
            control_version=control.control_version,
            control_hash=control.content_hash,
            status=ResultStatus.PASS,
            severity=Severity.HIGH,
            remediation_sla_days=14,
            selected_resource_count=1,
            passing_resource_count=0,
            failing_resource_count=1,
            failures=(failure,),
        )
    with pytest.raises(ValidationError):
        ControlResult(
            control_id=control.control_id,
            control_version=control.control_version,
            control_hash=control.content_hash,
            status=ResultStatus.FAIL,
            severity=Severity.HIGH,
            remediation_sla_days=14,
            selected_resource_count=1,
            passing_resource_count=1,
            failing_resource_count=0,
        )
    with pytest.raises(ValidationError):
        ControlResult(
            control_id=control.control_id,
            control_version=control.control_version,
            control_hash=control.content_hash,
            status=ResultStatus.PARTIAL,
            severity=Severity.HIGH,
            remediation_sla_days=14,
            selected_resource_count=1,
            passing_resource_count=1,
            failing_resource_count=0,
        )
    with pytest.raises(ValidationError):
        ControlResult(
            control_id=control.control_id,
            control_version=control.control_version,
            control_hash=control.content_hash,
            status=ResultStatus.NOT_ASSESSED,
            severity=Severity.HIGH,
            remediation_sla_days=14,
            selected_resource_count=1,
            passing_resource_count=1,
            failing_resource_count=0,
        )


def test_not_and_exists_predicates_reject_invalid_shapes() -> None:
    with pytest.raises(ValidationError):
        Predicate(kind=PredicateKind.NOT, children=())
    with pytest.raises(ValidationError):
        Predicate(kind=PredicateKind.EXISTS, path="present", value=True)
