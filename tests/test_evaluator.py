from __future__ import annotations

from ccm_controls import (
    Lifecycle,
    Predicate,
    PredicateKind,
    ResourceDocument,
    ResultStatus,
    evaluate_control,
    evaluate_pack,
    evaluate_predicate,
)

from .helpers import identity_control, resources, storage_control


def test_evaluate_control_returns_partial_fail_and_not_assessed_states() -> None:
    inventory = resources()
    identity = evaluate_control(identity_control(), inventory)
    assert identity.status == ResultStatus.PARTIAL
    assert identity.selected_resource_count == 2
    assert identity.passing_resource_count == 1
    assert identity.failing_resource_count == 1
    assert identity.verify_integrity()
    storage = evaluate_control(storage_control(), inventory)
    assert storage.status == ResultStatus.FAIL
    absent = evaluate_control(
        identity_control(),
        (inventory[2],),
    )
    assert absent.status == ResultStatus.NOT_ASSESSED


def test_closed_predicate_vocabulary_is_pure_and_type_strict() -> None:
    attributes = {"enabled": True, "tier": "production", "nested": {"region": "us-east-1"}}
    assert evaluate_predicate(
        Predicate(kind=PredicateKind.EXISTS, path="nested.region"),
        attributes,
    )
    assert evaluate_predicate(
        Predicate(kind=PredicateKind.IN, path="tier", values=("production", "staging")),
        attributes,
    )
    assert evaluate_predicate(
        Predicate(
            kind=PredicateKind.ANY,
            children=(
                Predicate(kind=PredicateKind.EQUALS, path="tier", value="development"),
                Predicate(kind=PredicateKind.EQUALS, path="tier", value="production"),
            ),
        ),
        attributes,
    )
    assert not evaluate_predicate(
        Predicate(kind=PredicateKind.EQUALS, path="enabled", value=1),
        attributes,
    )
    assert evaluate_predicate(
        Predicate(kind=PredicateKind.NOT_EQUALS, path="tier", value="development"),
        attributes,
    )
    assert not evaluate_predicate(
        Predicate(kind=PredicateKind.EQUALS, path="missing", value="absent"),
        attributes,
    )
    assert evaluate_predicate(
        Predicate(
            kind=PredicateKind.ALL,
            children=(
                Predicate(kind=PredicateKind.EQUALS, path="enabled", value=True),
                Predicate(
                    kind=PredicateKind.NOT,
                    children=(
                        Predicate(kind=PredicateKind.EQUALS, path="tier", value="development"),
                    ),
                ),
            ),
        ),
        attributes,
    )
    assert not evaluate_predicate(Predicate(kind=PredicateKind.EXISTS, path="missing"), attributes)


def test_evaluate_pack_skips_deprecated_controls() -> None:
    controls = (identity_control(), identity_control(lifecycle=Lifecycle.DEPRECATED))
    results = evaluate_pack(controls, resources())
    assert len(results) == 1
    assert results[0].control_id == "identity_mfa_required"


def test_evaluate_control_returns_pass_when_every_selected_resource_meets_assertion() -> None:
    resource = ResourceDocument(
        resource_id="storage_encrypted",
        resource_kind="cloud_storage",
        attributes={"encryption_at_rest": True},
    )
    result = evaluate_control(storage_control(), (resource,))
    assert result.status == ResultStatus.PASS
