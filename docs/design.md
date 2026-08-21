# ccm-controls design contract

## Purpose

`ccm-controls` is the deterministic control-engineering repository in the Continuous Control Monitoring program. It owns a small declarative technical-control DSL, versioned control packs, mapping provenance, severity and remediation-SLA policy, and pure evaluation over supplied resource documents. It does not collect cloud configuration, call an API, retain evidence payloads, manage identities, create tickets, or certify framework conformance.

> A `pass`, `fail`, `partial`, or `not_assessed` result is a technical evaluation of supplied input under one named control revision. It is not an ISO certification, SOC 2 attestation, CIS conformance statement, or audit opinion.

## DSL surface

The v1 DSL is a strict JSON/YAML-shaped data model. JSON is the only packaged fixture format; callers that parse YAML must use a safe parser before submitting the equivalent in-memory object. Rules are intentionally declarative: no embedded Python, shell, JMESPath, template expansion, plugin execution, network access, or time lookup is allowed.

| Layer | v1 construct | Deterministic rule |
|---|---|---|
| Pack | `ControlPack` | A named, semantic-versioned collection with stable content hash. |
| Control | `TechnicalControl` | Stable ID, revision, resource kind, selector, assertions, severity, SLA, mappings, and lifecycle state. |
| Predicate | `all`, `any`, `not`, `equals`, `not_equals`, `exists`, `in` | Reads dotted paths from an input document with no side effects. |
| Input | `ResourceDocument` | Caller-supplied identifier, kind, and canonical JSON attributes; no provider SDK object is accepted. |
| Output | `ControlResult` | Coverage-aware status, counts, bounded failure details, stable result fingerprint, and exact control revision. |

Selectors define a control’s in-scope resources. Assertions define what those selected documents must satisfy. An empty selected scope always returns `not_assessed`; it never returns `pass`. Mixed passing and failing selected resources returns `partial`; all selected resources failing returns `fail`; all passing resources returns `pass`.

## Severity and remediation policy

Severity is an explicit property of a control revision, not an evaluator guess. Each enabled control must carry a positive remediation SLA in days. The evaluator carries both values unchanged into every result. Risk aggregation, ownership assignment, exception approval, ticket workflow, and expiration clocks remain the responsibility of later repositories.

## Mapping provenance and framework boundary

Mappings store framework identifier, framework version, external control identifier, relation, source reference, licensing context, reviewer, and review time. They deliberately do not store copied standard text. NIST distinguishes Organizational Profiles for comparing current and target outcomes, and Informative References for indicating how outcomes may be achieved; NIST also states that listing a non-NIST submitted mapping does not imply endorsement. [1] [2]

For that reason, a mapping in a ccm-controls pack is a reviewed engineering relationship, not a representation of framework authority or certification. Packs that need licensed content must reference a customer-authorized source and record its license/provenance outside public fixtures.

## Integrity and compatibility

The package uses the `ccm-controls-jcs/v1` profile: sorted object keys, UTF-8 output, I-JSON-safe integers only, no floats, no non-finite values, and SHA-256 values rendered as `sha256:<lowercase-hex>`. A `ControlPack` content hash excludes its own hash field. A change to a control’s selector, assertion, resource kind, severity, SLA, mapping, or lifecycle state requires a new control revision. A canonicalization or required-semantic change requires a new DSL schema version.

`ccm-controls` remains independently installable to keep CI and developer tooling reproducible before a package index exists for `ccm-core`. Interoperability is field-level: `control_id`, `control_version`, severity, mappings, and stable hashes are designed to be carried into later `ccm-core` assessment contracts by `ccm-assessor`. No unpublished Git dependency or copy of cloud evidence is introduced.

## Failure rules and non-negotiable rules

Malformed identifiers, duplicate control IDs, unsupported predicate variants, empty enabled-control assertion lists, duplicate mappings, missing or invalid hashes, unknown input fields, floats, missing predicate paths where a value is required, and non-positive SLA values fail closed. A selector that does not match any resource returns `not_assessed` rather than an inferred pass.

The package must remain offline and deterministic. Tests must never use cloud credentials, cloud SDKs, a database, a network request, the wall clock, a random source, or a live framework download.

## References

[1] [NIST, *CSF 2.0 Profiles*](https://www.nist.gov/cyberframework/profiles)

[2] [NIST, *CSF 2.0 Informative References*](https://www.nist.gov/cyberframework/informative-references)
