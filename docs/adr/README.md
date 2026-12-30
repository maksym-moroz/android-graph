# Architecture Decision Records

These records capture the non-obvious architectural invariants that bound `android-graph` v1. Each file states a single rule in its title and explains the context, decision, rejected alternatives, and consequences.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-extractors-parse-a-closed-grammar-and-fail-loud.md) | Extractors parse a closed static grammar and fail loud | accepted |
| [0002](0002-one-strict-sqlite-store-feeds-cli-and-mcp-while-projections-stays-stateless.md) | One STRICT SQLite store feeds CLI and MCP while projections stays stateless | accepted |
| [0003](0003-graph-identities-are-semantic-and-independent-of-source-position.md) | Graph identities are semantic and independent of source position | accepted |
| [0004](0004-strict-projections-reject-incomplete-or-unrepresentable-graphs.md) | Strict projections reject incomplete or unrepresentable graphs | accepted |
| [0005](0005-room-schema-truth-comes-from-exported-json-not-entity-reconstruction.md) | Room schema truth comes from exported JSON, not entity reconstruction | accepted |
| [0006](0006-declarative-repo-config-semantic-adapters.md) | Declarative `.android-graph.toml` semantic adapters bridge repo conventions without blind suppressions | accepted |
| [0007](0007-di-models-orthogonal-capabilities-across-annotation-and-dsl-frameworks.md) | DI models orthogonal capabilities across annotation and DSL frameworks | accepted |

## Conventions

See [`docs/CONVENTIONS.md`](../CONVENTIONS.md#4-architecture-decision-records-docsadr) for the full ADR write bar and formatting rules:

- **Naming:** `docs/adr/NNNN-<assertive-invariant-slug>.md`, using the invariant itself as the H1 title (no numeric prefix in the heading).
- **Status line:** `Status: accepted, DD Month YYYY.` Small clarifications may note `Revised DD Month YYYY ...`; real reversals get a new ADR that supersedes the old one.
- **Structure:** `Context`, `Decision`, `Considered options` (when real alternatives were weighed), `Consequences`, and a final one-line pointer to the living doc that owns current operational details.
