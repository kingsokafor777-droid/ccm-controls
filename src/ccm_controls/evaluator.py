"""Pure, deterministic evaluation of ccm-controls predicates over supplied resources."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .canonical import sha256_digest
from .models import (
    ControlResult,
    FailureDetail,
    Predicate,
    PredicateKind,
    ResourceDocument,
    ResultStatus,
    TechnicalControl,
)

MISSING = object()


def _read_path(attributes: Mapping[str, Any], path: str) -> Any:
    current: Any = attributes
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return MISSING
        current = current[part]
    return current


def _same_scalar(left: Any, right: Any) -> bool:
    return type(left) is type(right) and left == right


def evaluate_predicate(predicate: Predicate, attributes: Mapping[str, Any]) -> bool:
    """Evaluate one closed DSL predicate with no I/O, mutation, or wall-clock dependency."""
    if predicate.kind == PredicateKind.ALL:
        return all(evaluate_predicate(child, attributes) for child in predicate.children)
    if predicate.kind == PredicateKind.ANY:
        return any(evaluate_predicate(child, attributes) for child in predicate.children)
    if predicate.kind == PredicateKind.NOT:
        return not evaluate_predicate(predicate.children[0], attributes)
    path = predicate.path
    if path is None:  # Defensive guard; model validation enforces a path for leaf predicates.
        return False
    actual = _read_path(attributes, path)
    if predicate.kind == PredicateKind.EXISTS:
        return actual is not MISSING
    if actual is MISSING:
        return False
    if predicate.kind == PredicateKind.EQUALS:
        return _same_scalar(actual, predicate.value)
    if predicate.kind == PredicateKind.NOT_EQUALS:
        return not _same_scalar(actual, predicate.value)
    if predicate.kind == PredicateKind.IN:
        return any(_same_scalar(actual, candidate) for candidate in predicate.values)


def _selected(control: TechnicalControl, resource: ResourceDocument) -> bool:
    if resource.resource_kind != control.resource_kind:
        return False
    return control.selector is None or evaluate_predicate(control.selector, resource.attributes)


def evaluate_control(
    control: TechnicalControl,
    resources: tuple[ResourceDocument, ...],
) -> ControlResult:
    """Evaluate one enabled control over supplied resources and seal the result hash."""
    selected = tuple(resource for resource in resources if _selected(control, resource))
    failures = tuple(
        FailureDetail(
            resource_id=resource.resource_id,
            predicate_hash=sha256_digest(control.assertion.model_dump(mode="json")),
        )
        for resource in selected
        if not evaluate_predicate(control.assertion, resource.attributes)
    )
    failing_count = len(failures)
    passing_count = len(selected) - failing_count
    if not selected:
        status = ResultStatus.NOT_ASSESSED
    elif failing_count == 0:
        status = ResultStatus.PASS
    elif passing_count == 0:
        status = ResultStatus.FAIL
    else:
        status = ResultStatus.PARTIAL
    return ControlResult(
        control_id=control.control_id,
        control_version=control.control_version,
        control_hash=control.content_hash,
        status=status,
        severity=control.severity,
        remediation_sla_days=control.remediation_sla_days,
        selected_resource_count=len(selected),
        passing_resource_count=passing_count,
        failing_resource_count=failing_count,
        failures=failures,
    ).seal()


def evaluate_pack(
    pack_controls: tuple[TechnicalControl, ...],
    resources: tuple[ResourceDocument, ...],
) -> tuple[ControlResult, ...]:
    """Evaluate enabled controls in the declared pack order without implicit sorting or mutation."""
    return tuple(
        evaluate_control(control, resources)
        for control in pack_controls
        if control.lifecycle.value == "enabled"
    )
