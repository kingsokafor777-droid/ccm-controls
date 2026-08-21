# Contributing

Contributions must retain deterministic, offline DSL behavior. A public semantic change requires a compatibility decision, new or revised control-pack fixture, schema update, canonical-hash assessment, negative test, and documentation update. Do not add cloud SDKs, database clients, credential providers, network access, templating, shell execution, or copied licensed framework text.

Before submitting a pull request, regenerate fixtures and schemas, then run `ruff check .`, `ruff format --check .`, `mypy src`, `pytest`, and `make package-check`.
