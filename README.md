# ccm-controls

`ccm-controls` provides an offline, deterministic DSL for versioned technical-control packs. It validates control definitions, carries reviewed framework-mapping provenance, enforces severity and remediation-SLA policy, and evaluates supplied resource documents with no cloud SDK, credential, database, network, time, or executable-plugin dependency.

> **Scope boundary:** a result is a technical evaluation of caller-supplied input under an explicit control revision. It is not a cloud assessment, compliance certification, SOC 2 attestation, audit opinion, or guarantee of framework conformance.

## Control-pack model

| Layer | Contract | Role |
|---|---|---|
| Pack | `ControlPack` | Semantic-versioned collection with a deterministic self-excluding content hash. |
| Control | `TechnicalControl` | Rule revision, resource kind, selector, assertion, severity, SLA, lifecycle, and reviewed mappings. |
| Predicate | `all`, `any`, `not`, `equals`, `not_equals`, `exists`, `in` | Closed, pure assertion vocabulary over dotted input paths. |
| Input | `ResourceDocument` | Caller-supplied resource identifier, kind, and canonical JSON attributes. |
| Output | `ControlResult` | Coverage-aware result with counts, failure fingerprints, severity, SLA, and a sealed result hash. |

An empty scope is `not_assessed`, never an implicit `pass`. Mixed outcomes are `partial`; all failures are `fail`; and all passes are `pass`.

## Quick start

```bash
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python scripts/build_fixtures.py
python scripts/export_schemas.py
ruff check .
ruff format --check .
mypy src
pytest
ccm-controls validate-pack fixtures/cloud-baseline.pack.json
ccm-controls evaluate fixtures/cloud-baseline.pack.json fixtures/resource-inventory.json
```

## Mapping boundary

Mappings preserve external identifiers, relation, source reference, licensing context, and review metadata. They do not carry copied framework text. NIST describes Organizational Profiles as a way to compare current and target outcomes, and describes Informative References as information about ways to achieve Core outcomes; a non-NIST submitted mapping listed by NIST is not an endorsement. [1] [2]

See [docs/design.md](docs/design.md) for syntax, integrity, compatibility, and failure semantics.

## Security

Report vulnerabilities privately through GitHub Security Advisories. Do not submit customer resources, evidence payloads, credentials, private mapping material, or exploit details in public issues.

## License

Apache-2.0. See [LICENSE](LICENSE).

## References

[1] [NIST, *CSF 2.0 Profiles*](https://www.nist.gov/cyberframework/profiles)

[2] [NIST, *CSF 2.0 Informative References*](https://www.nist.gov/cyberframework/informative-references)
