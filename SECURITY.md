# Security Policy

## Scope & Threat Model

`android-graph` is an offline, read-only static analyzer:

- **No network calls and no Gradle/JVM execution:** Source files are parsed locally with native parsers (`tree-sitter`, `roxmltree`, `toml`, `sqlparser`). Local indexing invokes `git --no-optional-locks rev-parse`/`status` only when `.git` exists to capture optional metadata.
- **Filesystem boundaries:** Unix file access runs through `SafeFsReader` using `openat`/`O_NOFOLLOW` with a `64 MiB` per-file read limit. `open_index` (used by `index` and standalone `projections-emit --repo`) allows contained in-repo symlinks; `open_projections` (`--projections-stdin`) forbids all symlink traversal. Opening a WAL-mode SQLite DB read-only may recreate zero-byte `-wal` and `32 KiB` `-shm` sidecars.
- **XML safety budgets:** `AndroidManifest.xml` parsing enforces `4 MiB` max file size, depth `64`, `20,000` elements, `128` attributes per element, `16 KiB` attribute values, `500,000` `roxmltree` nodes, and disabled DTD/entity resolution.
- **MCP bounds:** The stdio MCP server is read-only (`graph_status` verification reads the live repository without modifying files), uses `serde(deny_unknown_fields)` on all tool inputs, caps inbound lines at `256 KiB` and `tools/call` responses at `32,768 B`, and omits host filesystem paths from `graph_status` and error summaries.
- **`projections --trust` boundary:** The `projections` pack executes `android-graph projections-emit` from `PATH`. Review installed `.projections/` definitions and `PATH` resolution before passing `--trust` to upstream `githubnext/projections`.
- **Privacy hygiene:** `android-manifest` omits `<meta-data android:value>` and raw XML excerpts.

## Reporting a Vulnerability

Do not open public issues for suspected security vulnerabilities (such as path traversal, symlink escapes, parser panics/DoS on hostile repositories, or unexpected command execution).

Report vulnerabilities privately through **GitHub Security Advisories** on the repository. Include the version/commit, minimal reproduction fixture, and expected vs. observed behavior.
