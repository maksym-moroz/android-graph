# Repository Conventions

`android-graph` adopts a **closed set of 6 repository conventions** covering commits, versioning, changelogs, architectural decisions, supply-chain hygiene, and human/agent code review. Anything outside this list is intentionally omitted until a concrete need justifies adding it.

---

## 1. Conventional Commits (`v1.0.0`)

Every commit message and squash-merge PR title follows [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<optional-scope>)[!]: <short imperative summary>

[optional body: explain why, not what the diff already shows]

[optional footer(s): BREAKING CHANGE: ..., Closes #123]
```

**Allowed types (closed set):**

| Type | Use for |
| --- | --- |
| `feat` | New user-facing capability or contract addition |
| `fix` | Bug fix to shipped behavior |
| `docs` | Documentation, setup guides, examples, ADRs, changelogs |
| `refactor` | Structural code change with identical behavior |
| `test` | Adding or adjusting tests, fixtures, or falsifiers |
| `perf` | Measurable performance or memory improvement |
| `build` | Cargo dependencies, lockfile, or build-profile changes |
| `ci` | GitHub Actions workflows, Scorecard, Dependabot |
| `chore` | Mechanical maintenance that fits none of the above |

**Common scopes:** `analysis`, `gradle`, `room`, `manifest`, `di`, `store`, `cli`, `mcp`, `projections`, `pack`, `adr`, `contributing`, `deps`.

**Breaking changes:** Add `!` immediately after `<type>` or `(<scope>)` (e.g., `feat(cli)!: ...`) and/or include a `BREAKING CHANGE: <description>` footer explaining the migration impact.

---

## 2. Semantic Versioning (`v2.0.0`)

Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html), tagged as `vX.Y.Z` (e.g., `v0.1.0`). Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml).

| Commit / Change | During `0.x.y` | At `1.0.0+` |
| --- | --- | --- |
| `fix:` | Bump `PATCH` (`0.1.0 → 0.1.1`) | Bump `PATCH` (`1.0.0 → 1.0.1`) |
| `feat:` | Bump `MINOR` (`0.1.0 → 0.2.0`) | Bump `MINOR` (`1.0.0 → 1.1.0`) |
| `!` / `BREAKING CHANGE:` (CLI flags, MCP schemas, `projections` contracts, `GRAMMAR.md`) | Bump `MINOR` (`0.1.0 → 0.2.0`) | Bump `MAJOR` (`1.0.0 → 2.0.0`) |
| Standalone `docs:`, `chore:`, `test:`, `ci:`, `refactor:` | No version bump | No version bump |

---

## 3. Keep a Changelog (`v1.1.0`)

[`CHANGELOG.md`](../CHANGELOG.md) follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/):

- Add user-facing entries under `## [Unreleased]` as changes land.
- Use only the 6 canonical section headings: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
- When cutting a release tag `vX.Y.Z`, roll `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD` and update the comparison links at the bottom of the file.

---

## 4. Architecture Decision Records (`docs/adr/`)

Non-obvious, hard-to-reverse invariants live under [`docs/adr/`](./adr/README.md).

- **Write bar:** Record a decision only when a competent engineer could plausibly build the opposite if it weren't written down. Do not add ADRs for routine bug fixes or table-stakes security/style hygiene owned by `SECURITY.md` or linters.
- **File naming & title:** `docs/adr/NNNN-<assertive-invariant-slug>.md`, using the invariant itself as the H1 heading (no numeric prefix in the heading).
- **Status line:** `Status: accepted, DD Month YYYY.` Small clarifications may note `Revised DD Month YYYY ...` inline; real reversals add a new ADR that supersedes the old one.
- **Sections:** `Context`, `Decision`, optional `Considered options` (bolded lead-in prose explaining why each rejected option fails), `Consequences`, and a final one-line pointer to the living doc that owns current operational details.

---

## 5. OpenSSF Scorecard & Supply-Chain Hygiene

All CI and release automation follows [OpenSSF Scorecard](https://scorecard.dev/) defaults:

- **Pin GitHub Actions to full 40-character commit SHAs** with a trailing version comment (e.g., `# v7.0.1`).
- **Least-privilege `permissions:`** at the top of every workflow (`contents: read` or `{}`); grant write permissions only on the specific job that requires them (e.g., `publish` in `release.yml`).
- **Disable persisted git credentials** (`persist-credentials: false`) on `actions/checkout`.
- **Automated dependency hygiene** via weekly [`.github/dependabot.yml`](../.github/dependabot.yml) updates for both `cargo` and `github-actions`.
- **Continuous Scorecard scanning** via [`.github/workflows/scorecard.yml`](../.github/workflows/scorecard.yml) (`cache-mode: none`, SARIF upload to Code Scanning).
- **Protected `main` branch:** Changes land through pull requests with required CI status checks (`CI/check-and-test`, `CI/msrv`).

---

## 6. Agent-Safe Conventional Comments (Narrowed Closed Set)

Inspired by [Conventional Comments](https://conventionalcomments.org/), review feedback is intentionally narrowed to prevent coding-agent over-compliance, false severity escalation, and sycophancy/framing bias.

```text
<label> (<blocking|non-blocking>): <subject>

[optional evidence: file:line, repro command, or broken invariant]
```

**Closed active labels:**

| Label | Default decoration | Intent |
| --- | --- | --- |
| `issue` | `(blocking)` | Concrete defect, broken invariant, or contract violation |
| `chore` | `(blocking)` | Required mechanical follow-up (e.g., bump `EXTRACTOR_VERSION`, update `GRAMMAR.md`) |
| `suggestion` | `(non-blocking)` | Alternative design or simplification; optional for the author |
| `question` | `(non-blocking)` | Genuine clarification request, not a disguised rewrite demand |

Human reviewers may optionally add `nitpick (non-blocking):` or `praise:`. **AI review agents must omit `praise:`, `thought:`, and style `nitpick:`** already enforced by deterministic tooling (`clippy`, clean-room checks, tests, `projections` rules).

**Mandatory agent-safety rules:**

1. **Evidence first:** Every `(blocking)` comment must cite a concrete failure mode, `file:line`, or broken invariant — never vague preference ("this could be cleaner").
2. **Falsify before fixing:** A coding agent receiving `issue (blocking):` must verify or reproduce the claim against the code before editing rather than blindly complying.
3. **No solo-LLM merge gate:** Single-model AI findings default to non-blocking until confirmed by a deterministic check or a human reviewer.
