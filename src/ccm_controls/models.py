"""Versioned strict contracts for the ccm-controls declarative DSL."""

from __future__ import annotations

import re
from enum import Enum
from typing import Annotated, Any, Final, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .canonical import CanonicalizationError, canonical_json, require_digest, sha256_digest

DSL_SCHEMA_VERSION: Final = "ccm.controls/v1"
SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
PATH_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
UTC_TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")

StableId = Annotated[str, StringConstraints(pattern=ID_PATTERN.pattern)]
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=512)]
SemanticVersion = Annotated[str, StringConstraints(pattern=SEMVER_PATTERN.pattern)]
DottedPath = Annotated[str, StringConstraints(pattern=PATH_PATTERN.pattern)]
UTCDateTime = Annotated[str, StringConstraints(pattern=UTC_TIMESTAMP_PATTERN.pattern)]


class StrictModel(BaseModel):
    """Shared fail-closed configuration for all public DSL records."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Lifecycle(str, Enum):
    ENABLED = "enabled"
    DEPRECATED = "deprecated"


class MappingRelation(str, Enum):
    SUPPORTS = "supports"
    PARTIAL = "partial"
    INFORMATIVE = "informative"


class PredicateKind(str, Enum):
    ALL = "all"
    ANY = "any"
    NOT = "not"
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    EXISTS = "exists"
    IN = "in"


class ResultStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"


class MappingProvenance(StrictModel):
    """Reviewed mapping metadata; public packs never contain copied framework text."""

    framework_id: StableId
    framework_version: NonEmpty
    external_control_id: NonEmpty
    relation: MappingRelation
    source_reference: NonEmpty
    license_reference: str | None = Field(default=None, max_length=512)
    reviewed_by: StableId
    reviewed_at: UTCDateTime

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.framework_id, self.framework_version, self.external_control_id)


class Predicate(StrictModel):
    """Closed, recursive predicate vocabulary with no executable code surface."""

    kind: PredicateKind
    path: DottedPath | None = None
    value: bool | int | str | None = None
    values: tuple[bool | int | str, ...] = ()
    children: tuple[Predicate, ...] = ()

    @model_validator(mode="after")
    def _validate_shape(self) -> Predicate:
        group_kinds = {PredicateKind.ALL, PredicateKind.ANY}
        comparison_kinds = {PredicateKind.EQUALS, PredicateKind.NOT_EQUALS}
        if self.kind in group_kinds:
            if not self.children or self.path is not None or self.value is not None or self.values:
                raise ValueError("all and any predicates require only one or more child predicates")
        elif self.kind == PredicateKind.NOT:
            if (
                len(self.children) != 1
                or self.path is not None
                or self.value is not None
                or self.values
            ):
                raise ValueError("not predicates require exactly one child predicate")
        elif self.kind in comparison_kinds:
            if self.path is None or self.value is None or self.children or self.values:
                raise ValueError("comparison predicates require path and value only")
        elif self.kind == PredicateKind.EXISTS:
            if self.path is None or self.children or self.value is not None or self.values:
                raise ValueError("exists predicates require a path only")
        elif self.kind == PredicateKind.IN and (
            self.path is None or not self.values or self.children or self.value is not None
        ):
            raise ValueError("in predicates require path and one or more values only")
        return self


Predicate.model_rebuild()


class TechnicalControl(StrictModel):
    """One versioned technical rule in a control pack."""

    schema_version: Literal["ccm.controls/v1"] = DSL_SCHEMA_VERSION
    control_id: StableId
    control_version: SemanticVersion
    title: NonEmpty
    intent: NonEmpty
    resource_kind: StableId
    selector: Predicate | None = None
    assertion: Predicate
    severity: Severity
    remediation_sla_days: int = Field(ge=1, le=3650)
    lifecycle: Lifecycle = Lifecycle.ENABLED
    mappings: tuple[MappingProvenance, ...] = ()

    @model_validator(mode="after")
    def _validate_mappings(self) -> TechnicalControl:
        identities = tuple(mapping.identity for mapping in self.mappings)
        if len(set(identities)) != len(identities):
            raise ValueError(
                "control mappings must not duplicate framework/version/control identities"
            )
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def content_hash(self) -> str:
        return sha256_digest(self.hash_projection())


class ControlPack(StrictModel):
    """Versioned collection of unique controls with a self-excluding integrity hash."""

    schema_version: Literal["ccm.controls/v1"] = DSL_SCHEMA_VERSION
    pack_id: StableId
    pack_version: SemanticVersion
    title: NonEmpty
    controls: tuple[TechnicalControl, ...]
    content_hash: str | None = None

    @field_validator("content_hash")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_controls(self) -> ControlPack:
        if not self.controls:
            raise ValueError("a control pack must contain at least one control")
        identities = tuple(
            (control.control_id, control.control_version) for control in self.controls
        )
        if len(set(identities)) != len(identities):
            raise ValueError("control packs must not duplicate control ID and version pairs")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def seal(self) -> ControlPack:
        return self.model_copy(update={"content_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == sha256_digest(
            self.hash_projection()
        )


class ResourceDocument(StrictModel):
    """Caller-supplied resource view; no cloud-SDK or provider object is accepted."""

    resource_id: StableId
    resource_kind: StableId
    attributes: dict[str, Any] = Field(json_schema_extra={"additionalProperties": True})

    @field_validator("attributes")
    @classmethod
    def _validate_canonical_attributes(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            canonical_json(value)
        except CanonicalizationError as exc:
            raise ValueError(str(exc)) from exc
        return value


class FailureDetail(StrictModel):
    resource_id: StableId
    predicate_hash: str
    reason_code: Literal["assertion_failed"] = "assertion_failed"

    @field_validator("predicate_hash")
    @classmethod
    def _validate_predicate_hash(cls, value: str) -> str:
        return require_digest(value)


class ControlResult(StrictModel):
    """Coverage-aware output from a pure technical-control evaluation."""

    schema_version: Literal["ccm.controls/v1"] = DSL_SCHEMA_VERSION
    control_id: StableId
    control_version: SemanticVersion
    control_hash: str
    status: ResultStatus
    severity: Severity
    remediation_sla_days: int = Field(ge=1, le=3650)
    selected_resource_count: int = Field(ge=0)
    passing_resource_count: int = Field(ge=0)
    failing_resource_count: int = Field(ge=0)
    failures: tuple[FailureDetail, ...] = ()
    result_hash: str | None = None

    @field_validator("control_hash", "result_hash")
    @classmethod
    def _validate_hashes(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_counts(self) -> ControlResult:
        completed_count = self.passing_resource_count + self.failing_resource_count
        if self.selected_resource_count != completed_count:
            raise ValueError("selected resources must equal passing plus failing resources")
        if self.failing_resource_count != len(self.failures):
            raise ValueError("failure details must match failing resource count")
        if self.status == ResultStatus.NOT_ASSESSED and self.selected_resource_count != 0:
            raise ValueError("not_assessed results require zero selected resources")
        if self.status == ResultStatus.PASS and self.failing_resource_count != 0:
            raise ValueError("pass results cannot contain failures")
        if self.status == ResultStatus.FAIL and self.passing_resource_count != 0:
            raise ValueError("fail results cannot contain passing resources")
        if self.status == ResultStatus.PARTIAL and (
            self.passing_resource_count == 0 or self.failing_resource_count == 0
        ):
            raise ValueError("partial results require both passing and failing resources")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"result_hash"}, exclude_none=True)

    def seal(self) -> ControlResult:
        return self.model_copy(update={"result_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.result_hash is not None and self.result_hash == sha256_digest(
            self.hash_projection()
        )
